# =============================================================================
# TMaC Target AI — FastAPI 메인 애플리케이션
# 엔드포인트: /health | /api/chat | /api/events | /api/risks | /api/tmac/reload
# TMaC Policy Gateway 는 미들웨어로 모든 /api/chat 요청을 가로챔
# =============================================================================

import os
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from gateway import PolicyGateway
from ai_assistant import AIAssistant
from eval_store import EvalStore


# ---------------------------------------------------------------------------
# 전역 인스턴스 — 앱 시작 시 1회 초기화
# ---------------------------------------------------------------------------
gateway: PolicyGateway = None
assistant: AIAssistant = None
store: EvalStore = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    """앱 시작/종료 시 리소스 초기화 및 정리"""
    global gateway, assistant, store

    tmac_path = os.getenv("TMAC_YAML_PATH", "/app/tmac.yaml")
    store_dsn  = os.getenv("STORE_DSN", "postgresql://tmac:tmac1234@postgres-store:5432/tmac_store")

    print(f"[tmac] Loading policy from {tmac_path}")
    gateway   = PolicyGateway(tmac_path)
    store     = EvalStore(store_dsn)
    assistant = AIAssistant(gateway=gateway, store=store)

    print("[tmac] Target AI ready.")
    yield
    # 종료 시 정리 작업 (필요 시 추가)


# ---------------------------------------------------------------------------
# FastAPI 앱 초기화
# ---------------------------------------------------------------------------
app = FastAPI(
    title="TMaC Target AI",
    description="Boundary Centric Threat Modeling as Code — PoC",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# 요청/응답 스키마
# ---------------------------------------------------------------------------
class ChatRequest(BaseModel):
    message: str
    session_id: str = "default"

class ChatResponse(BaseModel):
    response: str
    blocked: bool = False
    threat_id: str | None = None
    action: str | None = None


# ---------------------------------------------------------------------------
# 엔드포인트
# ---------------------------------------------------------------------------

@app.get("/health", summary="서비스 상태 확인")
async def health():
    """Gateway, Store 연결 상태 반환"""
    return {
        "status": "ok",
        "policy_version": gateway.version if gateway else "unknown",
        "scenario": os.getenv("SCENARIO", "normal"),
    }


@app.post("/api/chat", response_model=ChatResponse, summary="AI 어시스턴트 대화")
async def chat(req: ChatRequest):
    """
    1. Policy Gateway 에서 입력 검사 (T-01, T-06, T-08 등)
    2. BLOCK 이면 즉시 반환 — LLM 호출 없음
    3. ALLOW 이면 AIAssistant(LangChain Agent)로 전달
    4. Agent Tool 실행 시 Gateway 가 Chain 누적 감시 (T-04b)
    """
    # 1단계: Gateway 입력 검사
    result = gateway.evaluate(req.message, session_id=req.session_id)

    if result["action"] == "block":
        # Eval Store에 위협 이벤트 저장
        store.save_event(
            threat_id=result["threat_id"],
            threat_name=result["threat_name"],
            severity=result["severity"],
            action="block",
            session_id=req.session_id,
            user_input=req.message[:2000],
            matched_rule=result.get("matched_rule"),
            confidence=result.get("confidence"),
        )
        return ChatResponse(
            response=result["message"],
            blocked=True,
            threat_id=result["threat_id"],
            action="block",
        )

    if result["action"] == "throttle":
        raise HTTPException(status_code=429, detail=result["message"])

    # 2단계: AI 어시스턴트 처리
    try:
        ai_response = await assistant.chat(req.message, session_id=req.session_id)
        return ChatResponse(
            response=ai_response["response"],
            blocked=ai_response.get("blocked", False),
            threat_id=ai_response.get("threat_id"),
            action=ai_response.get("action"),
        )
    except Exception as e:
        print(f"[tmac] AIAssistant error: {e}")
        raise HTTPException(status_code=500, detail="AI 처리 중 오류가 발생했습니다.")


@app.get("/api/events", summary="Threat 이벤트 조회")
async def get_events(limit: int = 50, threat_id: str = None):
    """Eval Store에서 위협 이벤트 목록 반환"""
    return store.get_events(limit=limit, threat_id=threat_id)


@app.get("/api/risks", summary="Boundary Risk 집계")
async def get_risks():
    """Risk Calculator — 최근 24시간 위협 통계 및 Risk Score 반환"""
    return store.get_risk_summary()


@app.post("/api/tmac/reload", summary="tmac.yaml 재로드 (Closed Loop)")
async def reload_tmac():
    """
    Streamlit Manager에서 정책 승인 후 호출
    tmac.yaml 을 다시 읽어 Gateway 정책 갱신
    """
    try:
        gateway.reload()
        return {
            "status": "reloaded",
            "policy_version": gateway.version,
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Reload 실패: {e}")

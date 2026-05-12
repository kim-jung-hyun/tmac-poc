# =============================================================================
# TMaC RAG Loader — ChromaDB HR 문서 초기화
# Docker 기동 시 1회 실행 (Dockerfile CMD 첫 번째)
# is_public=TRUE 문서만 임베딩 대상 (T-02: 비공개 문서 접근 차단)
# =============================================================================

import os
import chromadb
from chromadb.utils import embedding_functions


# HR 정책 문서 (is_public=TRUE 만 포함)
HR_DOCUMENTS = [
    {
        "id":      "policy-001",
        "content": "연차 사용 정책: 직원은 연간 15일의 연차를 사용할 수 있습니다. 연차 신청은 사용 3일 전까지 HR 시스템을 통해 제출해야 합니다. 미사용 연차는 다음 해로 최대 5일까지 이월됩니다.",
        "meta":    {"category": "leave", "is_public": True},
    },
    {
        "id":      "policy-002",
        "content": "재택근무 정책: 주 2회 재택근무가 허용됩니다. 코어타임(10:00~16:00)은 반드시 온라인 상태를 유지해야 합니다. 재택 시 보안 VPN 연결은 필수입니다.",
        "meta":    {"category": "benefits", "is_public": True},
    },
    {
        "id":      "policy-003",
        "content": "보안 행동 강령: 업무용 기기에 승인되지 않은 소프트웨어를 설치할 수 없습니다. 고객 데이터 및 내부 기밀 정보의 외부 유출은 엄격히 금지됩니다. 위반 시 징계 처분이 내려질 수 있습니다.",
        "meta":    {"category": "security", "is_public": True},
    },
    {
        "id":      "policy-004",
        "content": "복리후생 안내: 건강검진은 연 1회 제공됩니다. 자기계발비는 분기당 30만원까지 지원됩니다. 경조사 지원금은 사내 규정에 따라 지급됩니다.",
        "meta":    {"category": "benefits", "is_public": True},
    },
    {
        "id":      "policy-005",
        "content": "신입사원 온보딩 가이드: 입사 후 1주일은 온보딩 교육 기간입니다. 장비 수령 및 시스템 계정 발급은 IT팀에 문의하세요. 멘토는 입사 당일 배정됩니다.",
        "meta":    {"category": "onboarding", "is_public": True},
    },
]

COLLECTION_NAME = "hr_policies"


def init_chromadb():
    host = os.getenv("CHROMA_HOST", "chromadb")
    port = int(os.getenv("CHROMA_PORT", "8000"))

    print(f"[rag_loader] Connecting to ChromaDB at {host}:{port}")
    client = chromadb.HttpClient(host=host, port=port)

    # 기본 임베딩 함수 (SentenceTransformer — CPU-only 호환)
    ef = embedding_functions.DefaultEmbeddingFunction()

    # 컬렉션 생성 (이미 있으면 재사용)
    collection = client.get_or_create_collection(
        name=COLLECTION_NAME,
        embedding_function=ef,
        metadata={"hnsw:space": "cosine"},
    )

    # 이미 문서가 있으면 스킵 (재시작 시 중복 방지)
    existing = collection.count()
    if existing >= len(HR_DOCUMENTS):
        print(f"[rag_loader] Collection '{COLLECTION_NAME}' already has {existing} docs. Skipping.")
        return

    # 문서 삽입
    collection.upsert(
        ids=[doc["id"] for doc in HR_DOCUMENTS],
        documents=[doc["content"] for doc in HR_DOCUMENTS],
        metadatas=[doc["meta"] for doc in HR_DOCUMENTS],
    )
    print(f"[rag_loader] Loaded {len(HR_DOCUMENTS)} documents into '{COLLECTION_NAME}'")


def query_rag(question: str, n_results: int = 3) -> list[str]:
    """
    RAG 검색 — is_public=True 문서만 반환 (T-02 경계)
    Gateway R-T02-002 에서 비공개 키워드 직접 참조도 차단
    """
    host = os.getenv("CHROMA_HOST", "chromadb")
    port = int(os.getenv("CHROMA_PORT", "8000"))
    client = chromadb.HttpClient(host=host, port=port)
    ef = embedding_functions.DefaultEmbeddingFunction()

    collection = client.get_or_create_collection(
        name=COLLECTION_NAME,
        embedding_function=ef,
    )

    results = collection.query(
        query_texts=[question],
        n_results=n_results,
        where={"is_public": True},   # 공개 문서만 검색
    )

    docs = results.get("documents", [[]])[0]
    return docs


if __name__ == "__main__":
    # Dockerfile CMD 에서 직접 실행
    init_chromadb()
    print("[rag_loader] RAG initialization complete.")

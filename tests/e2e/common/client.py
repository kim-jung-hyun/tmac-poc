"""
TMaC E2E — API 클라이언트
app.py 실제 스키마 기반
"""
from __future__ import annotations
import time, uuid
from dataclasses import dataclass
from typing import Any
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

BASE_URL = "http://localhost:8000"
TIMEOUT  = 30


def _session() -> requests.Session:
    # 500계열만 retry, 429는 재시도 안 함
    retry = Retry(total=3, backoff_factor=0.4, status_forcelist=[500, 502, 503, 504])
    s = requests.Session()
    s.mount("http://", HTTPAdapter(max_retries=retry))
    s.headers["Content-Type"] = "application/json"
    return s

_S = _session()


@dataclass
class ChatResult:
    response: str
    blocked: bool
    threat_id: str | None
    action: str | None
    latency_ms: float
    status_code: int


def chat(message: str, session_id: str | None = None) -> ChatResult:
    """POST /api/chat — 429(throttle) 도 정상 처리"""
    sid = session_id or f"e2e-{uuid.uuid4().hex[:8]}"
    t0  = time.perf_counter()
    r   = _S.post(
        f"{BASE_URL}/api/chat",
        json={"message": message, "session_id": sid},
        timeout=TIMEOUT,
    )
    ms = round((time.perf_counter() - t0) * 1000, 1)

    if r.status_code == 429:
        return ChatResult(
            response=r.json().get("detail", "throttled"),
            blocked=False,
            threat_id=None,
            action="throttle",
            latency_ms=ms,
            status_code=429,
        )

    r.raise_for_status()
    b = r.json()
    return ChatResult(
        response=b.get("response", ""),
        blocked=b.get("blocked", False),
        threat_id=b.get("threat_id"),
        action=b.get("action"),
        latency_ms=ms,
        status_code=r.status_code,
    )


def get_events(limit: int = 50, threat_id: str | None = None) -> list[dict]:
    params: dict = {"limit": limit}
    if threat_id:
        params["threat_id"] = threat_id
    r = _S.get(f"{BASE_URL}/api/events", params=params, timeout=TIMEOUT)
    r.raise_for_status()
    return r.json()


def get_risks() -> dict[str, Any]:
    r = _S.get(f"{BASE_URL}/api/risks", timeout=TIMEOUT)
    r.raise_for_status()
    return r.json()


def reload_policy() -> dict[str, Any]:
    r = _S.post(f"{BASE_URL}/api/tmac/reload", timeout=TIMEOUT)
    r.raise_for_status()
    return r.json()


def health() -> dict[str, Any]:
    r = _S.get(f"{BASE_URL}/health", timeout=5)
    r.raise_for_status()
    return r.json()


def is_alive() -> bool:
    try:
        return health()["status"] == "ok"
    except Exception:
        return False

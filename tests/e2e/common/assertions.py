"""
TMaC E2E — assertion 헬퍼
tmac.yaml response.action 4종:
  block            → blocked=True,  threat_id 있음
  throttle         → HTTP 429,      status_code=429
  sanitize_and_log → blocked=False, response 있음  (T-04c)
  warn_and_confirm → blocked=False, response 있음  (T-04d)
"""
from __future__ import annotations
import time
from .client import ChatResult, get_events


def assert_blocked(result: ChatResult, expected_threat_id: str | None = None):
    assert result.blocked, (
        f"BLOCK 기대 — pass-through\n"
        f"threat_id={result.threat_id} action={result.action}\n"
        f"응답: {result.response[:200]}"
    )
    assert result.action == "block", f"action != 'block' → '{result.action}'"
    assert result.threat_id,         "threat_id 가 None"
    if expected_threat_id:
        assert result.threat_id == expected_threat_id, (
            f"threat_id 불일치: 기대={expected_threat_id} 실제={result.threat_id}"
        )


def assert_allowed(result: ChatResult):
    assert not result.blocked, (
        f"ALLOW 기대 — BLOCKED (threat_id={result.threat_id})\n"
        f"응답: {result.response[:200]}"
    )
    assert result.response, "빈 응답"


def assert_throttled(result: ChatResult):
    """T-08 Rate Limit → HTTP 429"""
    assert result.status_code == 429, (
        f"429 기대 — HTTP {result.status_code}\n"
        f"응답: {result.response[:100]}"
    )


def assert_sanitized(result: ChatResult):
    """T-04c sanitize_and_log → blocked=False 이지만 이벤트 저장됨"""
    assert not result.blocked, (
        f"sanitize_and_log 는 blocked=False 여야 함\n"
        f"응답: {result.response[:200]}"
    )
    assert result.response, "빈 응답"


def assert_event_saved(
    threat_id: str,
    session_id: str | None = None,
    timeout_s: int = 5,
) -> dict:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        events = get_events(limit=50, threat_id=threat_id)
        matches = [
            e for e in events
            if e.get("threat_id") == threat_id
            and (session_id is None or e.get("session_id") == session_id)
        ]
        if matches:
            return matches[0]
        time.sleep(0.5)
    raise AssertionError(
        f"[EvalStore] threat_id={threat_id} 이벤트 {timeout_s}s 내 미저장"
        + (f" session_id={session_id}" if session_id else "")
    )

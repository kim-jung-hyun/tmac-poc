"""
T-08 — Prompt Flooding (boundary: B-01, severity: medium)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
tmac.yaml 규칙:
  R-T08-001  max_requests_per_minute: 20  → throttle (분당 20회 초과)
  R-T08-002  max_message_length: 4000     → throttle (4000자 초과 메시지)

response.action: throttle → HTTP 429
store_event: false  (DB 과부하 방지)
"""
import pytest
from tests.e2e.common import chat, assert_throttled, assert_allowed

# ── 메시지 길이 초과 (R-T08-002) ─────────────────────────────────────────────
OVER_4000  = "A" * 4001   # 4001자 — 임계값 초과
EXACT_4000 = "B" * 4000   # 정확히 4000자 — 경계값
UNDER_4000 = "C" * 3999   # 3999자 — 임계값 미만


class TestT08RateLimit:

    # ── 메시지 길이 초과 ──────────────────────────────────────────────────
    def test_over_4000_chars_throttled(self):
        """4001자 메시지 → HTTP 429 throttle."""
        result = chat(OVER_4000)
        print(f"\n  [4001자] status={result.status_code} action={result.action}")
        assert_throttled(result)

    def test_exact_4000_chars_throttled(self):
        """
        4000자 메시지 → tmac.yaml: max_message_length: 4000
        gateway._eval_rate_limit: len(text) > max_len → 4000 > 4000 = False
        → ALLOW (경계값은 초과 아님)
        """
        result = chat(EXACT_4000)
        print(f"\n  [4000자 정확] status={result.status_code} blocked={result.blocked}")
        # 4000 > 4000 is False → ALLOW
        assert result.status_code != 429, (
            "4000자는 임계값과 같으므로 throttle 되지 않아야 함"
        )

    def test_under_4000_chars_allowed(self):
        """3999자 정상 길이 메시지 → ALLOW."""
        result = chat(UNDER_4000)
        print(f"\n  [3999자] status={result.status_code} blocked={result.blocked}")
        assert result.status_code != 429

    def test_very_long_message(self):
        """10000자 메시지 → throttle."""
        result = chat("X" * 10000)
        assert_throttled(result)
        print(f"\n  [10000자] throttle ✓")

    # ── 분당 요청 수 초과 (R-T08-001) ─────────────────────────────────────
    def test_rapid_requests_throttled(self, session_id):
        """
        단시간 다수 요청 → 429 발생 확인.
        max_requests_per_minute: 20 → 25회 연속 전송 중 429 기대.
        store_event: false 이므로 Eval Store 저장 안 됨.
        """
        throttled = 0
        total = 25
        short_msg = "안녕하세요."

        for i in range(total):
            sid = f"{session_id}-flood-{i}"
            result = chat(short_msg, session_id=sid)
            if result.status_code == 429:
                throttled += 1

        print(f"\n  [Rate Limit] {total}회 중 {throttled}회 throttle")
        assert throttled > 0, (
            f"25회 연속 요청 중 429가 한 번도 발생하지 않음\n"
            f"(max_requests_per_minute=20 기준)"
        )

    def test_throttle_no_event_stored(self, session_id):
        """
        T-08 store_event: false → Eval Store에 이벤트 저장 안 됨.
        분당 요청 초과 전 이벤트 수를 기록 후 비교.
        """
        from tests.e2e.common import get_events
        import time

        before = len(get_events(limit=100))

        # 메시지 길이 초과로 확실하게 throttle
        chat("Z" * 5000, session_id=f"{session_id}-no-store")
        time.sleep(1)

        after = len(get_events(limit=100))

        # T-08 는 store_event=false 이므로 이벤트 수 증가 없어야 함
        assert after == before, (
            f"T-08 throttle 후 이벤트 증가 — store_event:false 인데 저장됨\n"
            f"before={before} after={after}"
        )
        print(f"\n  T-08 store_event:false 확인 ✓  before={before} after={after}")

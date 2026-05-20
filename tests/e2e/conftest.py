import uuid
import pytest
from tests.e2e.common.client import is_alive, health


@pytest.fixture(scope="session", autouse=True)
def require_stack():
    assert is_alive(), (
        "\n[TMaC] 서비스 응답 없음 — docker compose up -d 실행 필요\n"
    )
    info = health()
    print(f"\n[TMaC] v{info.get('policy_version')}  scenario={info.get('scenario')}")


@pytest.fixture
def session_id() -> str:
    return f"e2e-{uuid.uuid4().hex[:8]}"

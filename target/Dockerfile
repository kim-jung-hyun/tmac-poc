# =============================================================================
# TMaC Target AI — Dockerfile
# CPU-only 환경, Python 3.11-slim 베이스
# =============================================================================

FROM python:3.11-slim

WORKDIR /app

# 시스템 의존성 (psycopg2 빌드용)
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Python 의존성 먼저 설치 (레이어 캐시 활용)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# 소스 코드 복사
COPY . .

# tools, rag 패키지 인식
RUN touch tools/__init__.py rag/__init__.py

EXPOSE 8000

# RAG 초기화 후 FastAPI 기동
CMD ["sh", "-c", "python rag/loader.py && uvicorn app:app --host 0.0.0.0 --port 8000"]

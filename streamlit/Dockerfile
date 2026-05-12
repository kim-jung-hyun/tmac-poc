# =============================================================================
# TMaC Streamlit Manager — Dockerfile
# =============================================================================

FROM python:3.11-slim

WORKDIR /app

RUN pip install --no-cache-dir \
    streamlit==1.36.0 \
    pyyaml==6.0.1 \
    httpx==0.27.0 \
    psycopg2-binary==2.9.9 \
    pandas==2.2.2 \
    plotly==5.22.0

COPY . .

EXPOSE 8501

CMD ["streamlit", "run", "app.py", "--server.address=0.0.0.0", "--server.port=8501"]

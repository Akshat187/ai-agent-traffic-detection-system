FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PORT=8000

WORKDIR /app

# Runtime deps ship as wheels (psycopg[binary], scikit-learn); no compiler
# or curl needed in the production image.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# .dockerignore keeps .env, .git, databases, backups and venvs out.
COPY . .

RUN useradd --system --no-create-home appuser \
    && mkdir -p /app/data /app/.sentineltrace_spool \
    && chown -R appuser:appuser /app/data /app/.sentineltrace_spool
USER appuser

EXPOSE 8000

# Honour the platform-injected PORT (e.g. Railway); liveness only —
# readiness (DB/Redis/model) is /readyz for the platform/load balancer.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import os,urllib.request; urllib.request.urlopen(f\"http://127.0.0.1:{os.environ.get('PORT','8000')}/healthz\", timeout=4)"

CMD ["sh", "-c", "exec uvicorn apps.api.main:app --host 0.0.0.0 --port ${PORT:-8000} --timeout-graceful-shutdown 25"]

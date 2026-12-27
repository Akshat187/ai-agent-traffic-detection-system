FROM python:3.12-slim

# The image defaults to production: startup runs the strict deployment
# check and refuses to serve on unsafe config. Local development must
# opt out explicitly (see docker-compose.yml: ENVIRONMENT=development
# plus SENTINELTRACE_ALLOW_NONPRODUCTION_STARTUP=true, loopback only).
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    ENVIRONMENT=production \
    PORT=8000

WORKDIR /app

# Runtime deps ship as wheels (psycopg[binary], scikit-learn); no compiler
# or curl needed in the production image. postgresql-client provides
# pg_dump/pg_restore so scripts/db_ops.py backups work inside the
# container against managed PostgreSQL.
RUN apt-get update \
    && apt-get install -y --no-install-recommends postgresql-client util-linux \
    && rm -rf /var/lib/apt/lists/*
COPY requirements.txt requirements.lock .
RUN pip install --no-cache-dir -r requirements.lock

# .dockerignore keeps .env, .git, keys/credentials, databases, backups,
# spool files and venvs out at any depth (**/ patterns).
COPY . .

RUN useradd --system --no-create-home appuser \
    && mkdir -p /app/data /app/.sentineltrace_spool /data/spool /data/backups \
    && chown -R appuser:appuser /app/data /app/.sentineltrace_spool /data
USER appuser

# /data/spool + /data/backups are pre-created appuser-owned so a fresh
# named volume mounted at /data inherits writable ownership. Volume
# ownership bootstrap: on Railway the /data volume mounts as root,
# so set RAILWAY_RUN_UID=0 and this entrypoint chowns only the spool/backup
# dirs, then drops to appuser before exec'ing the server (never serves as
# root). Without that variable it runs as appuser and is a no-op pass-through.
ENTRYPOINT ["sh", "scripts/docker_entrypoint.sh"]

EXPOSE 8000

# Honour the platform-injected PORT (e.g. Railway); liveness only —
# readiness (DB/Redis/model) is /readyz for the platform/load balancer.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import os,urllib.request; p=int(os.environ.get('PORT','8000')); assert 1 <= p <= 65535; urllib.request.urlopen(f'http://127.0.0.1:{p}/healthz', timeout=4)"

# Startup enforcement: validate PORT (digits only, 1-65535, quoted so a
# value like '8000 --workers 4' cannot inject extra uvicorn args), run
# the deployment config check, and only then exec the server. The check
# is strict production by default; --allow-nonproduction additionally
# requires an explicit ENVIRONMENT=development/local/test, so setting
# the opt-out variable alone on a production service changes nothing.
CMD ["sh", "-c", "port=\"${PORT:-8000}\"; case \"$port\" in ''|*[!0-9]*) echo 'PORT must be an integer between 1 and 65535' >&2; exit 1;; esac; if [ \"$port\" -lt 1 ] || [ \"$port\" -gt 65535 ]; then echo 'PORT must be an integer between 1 and 65535' >&2; exit 1; fi; if [ \"${SENTINELTRACE_ALLOW_NONPRODUCTION_STARTUP:-}\" = \"true\" ]; then python scripts/check_deployment.py --allow-nonproduction || exit 1; else python scripts/check_deployment.py || exit 1; fi; exec uvicorn apps.api.main:app --host 0.0.0.0 --port \"$port\" --timeout-graceful-shutdown 25"]

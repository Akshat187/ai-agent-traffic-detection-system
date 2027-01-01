"""
WebSense — Web Interaction Intelligence Platform
FastAPI Application Entrypoint.
Serves REST API, static assets, and web honey-site experiences.
"""

import asyncio
import hmac
import ipaddress
import logging
import os
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional, Tuple
from fastapi import Depends, FastAPI, HTTPException, Query, Request, status, __version__ as fastapi_version
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, RedirectResponse, FileResponse, JSONResponse, PlainTextResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import text

import packages.database.db as db_module
from packages.database.models import SessionRecord, SiteRecord
from apps.api.auth import (
    ADMIN_COOKIE_NAME,
    AdminLoginRedirectException,
    AdminPrincipal,
    LEGACY_DEFAULT_SITE_KEYS,
    authenticate_connection,
    ensure_env_super_admin,
    extract_client_ip,
    generate_site_api_key,
    hash_site_api_key,
    mask_site_api_key,
    password_login_configured,
    record_audit_log,
    require_admin_page,
    require_permission,
)
from apps.api.config import settings
from apps.api.distributed import current_shared_backend_name
from apps.api.observability import (
    alert_manager,
    configure_structured_logging,
    metrics_registry,
    prune_old_realtime_events,
)
from apps.api.routes import sessions, stats, experiments, adversarial, seed, sites, ws, model, webhooks, gate
from apps.api.routes.auth import audit_router, auth_router, signup_protection_state
from apps.api.routes.users import roles_router, users_router
from apps.api.routes.sessions import _origin_matches_allowed_origins
from apps.api.security import (
    cached_site_origin_policies,
    has_wildcard_origin_token,
    resolve_bool_setting,
    resolve_default_site_allowed_origins,
    sanitize_extension_origin_policy,
    strip_wildcard_origin_tokens,
)
from apps.api.webhooks import run_webhook_dispatcher_loop, summarize_webhook_counts

configure_structured_logging()

# Setup base directories
BASE_DIR = Path(__file__).resolve().parent.parent.parent
STATIC_DIR = BASE_DIR / "apps" / "web" / "public"
TEMPLATES_DIR = BASE_DIR / "apps" / "web" / "templates"


def _migrate_legacy_labels(db) -> int:
    """
    Migrates legacy class labels to new actor terminology.
    BOT → TRADITIONAL_AUTOMATION
    AI_AGENT → AGENTIC_AI
    """
    migrated = 0
    label_map = {
        "BOT": "TRADITIONAL_AUTOMATION",
        "AI_AGENT": "AGENTIC_AI",
    }
    for old_label, new_label in label_map.items():
        result = db.query(SessionRecord).filter(
            SessionRecord.predicted_label == old_label
        ).all()
        for session in result:
            session.predicted_label = new_label
            migrated += 1

        result_gt = db.query(SessionRecord).filter(
            SessionRecord.ground_truth_label == old_label
        ).all()
        for session in result_gt:
            session.ground_truth_label = new_label
            migrated += 1

    if migrated > 0:
        db.commit()
    return migrated


def _ensure_default_sites(db):
    """
    Provisions default sites with restrictive origins and randomized hashed keys
    (no wildcard defaults, no hardcoded secrets), rotating legacy keys on startup.
    """
    legacy_hashes = {hash_site_api_key(k) for k in LEGACY_DEFAULT_SITE_KEYS}
    default_origin_policy = resolve_default_site_allowed_origins(
        settings.DEFAULT_SITE_ALLOWED_ORIGINS,
        settings.PUBLIC_BASE_URL,
    )
    extension_origin_policy_raw = (
        os.getenv("EXTENSION_ALLOWED_ORIGINS", "").strip()
        or settings.EXTENSION_ALLOWED_ORIGINS
    )
    # A wildcard token in the configured policy never activates the site:
    # only exact extension IDs (or other explicit origins) survive.
    extension_origin_policy = sanitize_extension_origin_policy(
        extension_origin_policy_raw
    )
    enforce_existing_tightening = bool(
        os.getenv("DEFAULT_SITE_ALLOWED_ORIGINS", "").strip()
        or os.getenv("PUBLIC_BASE_URL", "").strip()
        or os.getenv("RAILWAY_ENVIRONMENT", "").strip()
    )

    default_sites = [
        {
            "site_id": settings.DEFAULT_SITE_ID,
            "name": "Meridian Honey-Suite (Official)",
            "allowed_origins": default_origin_policy,
            "is_active": True,
        },
        {
            "site_id": settings.EXTENSION_SITE_ID,
            "name": "SentinelTrace Chrome Extension",
            "allowed_origins": extension_origin_policy,
            # Inactive until an explicit extension origin is configured.
            "is_active": bool(extension_origin_policy),
        },
    ]
    for site_data in default_sites:
        existing = db.query(SiteRecord).filter(SiteRecord.site_id == site_data["site_id"]).first()
        if not existing:
            raw_key = generate_site_api_key()
            try:
                with db.begin_nested():
                    db.add(
                        SiteRecord(
                            site_id=site_data["site_id"],
                            name=site_data["name"],
                            allowed_origins=site_data["allowed_origins"],
                            api_key=None,
                            api_key_hash=hash_site_api_key(raw_key),
                            api_key_prefix=mask_site_api_key(raw_key),
                            is_active=site_data["is_active"],
                        )
                    )
                    db.flush()
            except Exception:
                # Sibling worker provisioned this default site concurrently; reload and continue.
                existing = db.query(SiteRecord).filter(SiteRecord.site_id == site_data["site_id"]).first()
        if existing and site_data["site_id"] == settings.EXTENSION_SITE_ID:
            if (extension_origin_policy_raw or "").strip():
                # Configured policy is authoritative for the extension row:
                # an exact ID replaces any existing wildcard row (the
                # documented upgrade path) and ID rotation updates the row
                # and its active flag. Wildcard tokens were stripped above,
                # so a wildcard-only config retires/deactivates the row.
                new_active = bool(extension_origin_policy)
                if (existing.allowed_origins or "") != extension_origin_policy \
                        or bool(existing.is_active) != new_active:
                    existing.allowed_origins = extension_origin_policy
                    existing.is_active = new_active
                    record_audit_log(
                        db, actor="system", auth_method="system",
                        action="site.origins.hardened", target_type="site",
                        target_id=site_data["site_id"],
                        details={
                            "allowed_origins": extension_origin_policy,
                            "is_active": new_active,
                            "reason": "extension origin policy applied from EXTENSION_ALLOWED_ORIGINS",
                        },
                    )
            elif has_wildcard_origin_token(existing.allowed_origins):
                # Retire any wildcard token, in any case or position in the
                # comma list (the matcher lower-cases tokens, so e.g.
                # "CHROME-EXTENSION://*" or "chrome-extension://*,https://x"
                # are live wildcards). Fail closed: clear and deactivate.
                existing.allowed_origins = ""
                existing.is_active = False
                record_audit_log(
                    db, actor="system", auth_method="system",
                    action="site.origins.hardened", target_type="site",
                    target_id=site_data["site_id"],
                    details={"allowed_origins": "", "reason": "extension wildcard default retired"},
                )
            # No configured policy and no wildcard: an exact-ID row set by
            # the operator is preserved untouched.
        if existing and existing.name == "WebSense Chrome Extension":
            existing.name = "SentinelTrace Chrome Extension"
        if existing and site_data["site_id"] != settings.EXTENSION_SITE_ID and (existing.allowed_origins or "").strip() in ("", "*") and site_data["allowed_origins"]:
            existing.allowed_origins = site_data["allowed_origins"]
            record_audit_log(
                db,
                actor="system",
                auth_method="system",
                action="site.origins.hardened",
                target_type="site",
                target_id=site_data["site_id"],
                details={"allowed_origins": site_data["allowed_origins"]},
            )

    db.flush()

    # Retire legacy wildcard origin tokens on every site. Explicit origins
    # in the same policy survive; a wildcard-only customer site is
    # deactivated until an operator configures explicit origins.
    all_sites = db.query(SiteRecord).all()
    for site in all_sites:
        if site.site_id in (settings.DEFAULT_SITE_ID, settings.EXTENSION_SITE_ID):
            continue
        if not has_wildcard_origin_token(site.allowed_origins):
            continue
        cleaned = strip_wildcard_origin_tokens(site.allowed_origins)
        site.allowed_origins = cleaned
        if not cleaned:
            site.is_active = False
        record_audit_log(
            db, actor="system", auth_method="system",
            action="site.origins.hardened", target_type="site",
            target_id=site.site_id,
            details={
                "allowed_origins": cleaned,
                "is_active": bool(site.is_active),
                "reason": "legacy wildcard origin token retired",
            },
        )

    # Harden any legacy plaintext or predictable default keys across all sites
    rotated_count = 0
    for site in all_sites:
        is_legacy_default = (
            (site.api_key in LEGACY_DEFAULT_SITE_KEYS)
            or (site.api_key_hash in legacy_hashes)
        )
        if is_legacy_default:
            new_key = generate_site_api_key()
            new_prefix = mask_site_api_key(new_key)
            site.api_key = None
            site.api_key_hash = hash_site_api_key(new_key)
            site.api_key_prefix = new_prefix
            rotated_count += 1
            record_audit_log(
                db,
                actor="system",
                auth_method="system",
                action="site.key.legacy_rotated",
                target_type="site",
                target_id=site.site_id,
                details={"api_key_prefix": new_prefix},
            )
        elif site.api_key:
            # Migrate non-default plaintext key -> SHA-256 hash + masked prefix
            site.api_key_hash = site.api_key_hash or hash_site_api_key(site.api_key)
            site.api_key_prefix = site.api_key_prefix or mask_site_api_key(site.api_key)
            site.api_key = None

    if rotated_count > 0:
        print(f"[SentinelTrace Security] Rotated {rotated_count} legacy default site API key(s) to cryptographic keys.")
    db.commit()


async def _run_observability_loop(stop_event: asyncio.Event) -> None:
    """Flushes shared worker metrics, refreshes heartbeats, evaluates thresholds, and prunes old events."""
    obs_loop_logger = logging.getLogger("sentineltrace.observability.loop")
    last_hb = 0.0
    last_prune = 0.0
    consecutive_failures = 0
    while not stop_event.is_set():
        now_m = time.monotonic()
        iteration_ok = True
        try:
            await asyncio.to_thread(metrics_registry.flush)
            if getattr(metrics_registry, "_last_flush_failed", False):
                iteration_ok = False
                consecutive_failures += 1
                metrics_registry.record_worker_loop_error()
                obs_loop_logger.warning("observability_metrics_flush_failed consecutive_failures=%d", consecutive_failures)
                alert_manager.emit_alert(
                    alert_key="worker:observability_loop",
                    severity="warning" if consecutive_failures < 3 else "critical",
                    component="worker",
                    event_type="observability_loop_failure",
                    message="Metrics flush failed inside background observability loop.",
                    details={"consecutive_failures": consecutive_failures},
                )
            if (now_m - last_hb) >= 5.0:
                ws_cnt = ws.ws_manager.connection_count()
                worker_status = "degraded" if consecutive_failures >= 3 else "healthy"
                await asyncio.to_thread(
                    metrics_registry.heartbeat_worker,
                    status=worker_status,
                    ws_connections=ws_cnt,
                )
                await asyncio.to_thread(
                    metrics_registry.evaluate_operational_conditions,
                    None,
                    emit_alerts=True,
                )
                last_hb = now_m
            if (now_m - last_prune) >= max(5.0, float(settings.REALTIME_PRUNE_INTERVAL_SECONDS)):
                await asyncio.to_thread(
                    prune_old_realtime_events,
                    max_age_hours=settings.REALTIME_EVENT_RETENTION_HOURS,
                    batch_size=settings.REALTIME_PRUNE_BATCH_SIZE,
                )
                last_prune = now_m
            if iteration_ok and consecutive_failures > 0:
                obs_loop_logger.info(
                    "observability_loop_recovered after_failures=%d",
                    consecutive_failures,
                )
                alert_manager.resolve_alert("worker:observability_loop")
                consecutive_failures = 0
        except Exception as exc:
            consecutive_failures += 1
            metrics_registry.record_worker_loop_error()
            metrics_registry.record_worker_processing_failure(1)
            if consecutive_failures >= 3:
                obs_loop_logger.error(
                    "observability_loop_unhealthy consecutive_failures=%d err=%s",
                    consecutive_failures,
                    type(exc).__name__,
                    exc_info=True,
                )
            else:
                obs_loop_logger.warning(
                    "observability_loop_error consecutive_failures=%d err=%s",
                    consecutive_failures,
                    type(exc).__name__,
                    exc_info=True,
                )
            alert_manager.emit_alert(
                alert_key="worker:observability_loop",
                severity="critical" if consecutive_failures >= 3 else "warning",
                component="worker",
                event_type="observability_loop_failure",
                message="Background observability worker encountered an unhandled processing error.",
                details={
                    "consecutive_failures": consecutive_failures,
                    "error_type": type(exc).__name__,
                },
            )
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=1.0)
            break
        except asyncio.TimeoutError:
            pass


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Initializes database on startup.
    Runs label migration and provisions/hardens default sites.
    Seeds minimal demo data if the database is empty.
    """
    db_module.init_db()
    db = db_module.SessionLocal()
    try:
        # Phase 1: Migrate any legacy labels
        migrated = _migrate_legacy_labels(db)
        if migrated > 0:
            print(f"[SentinelTrace] Label migration complete — {migrated} rows updated.")

        # Phase 2: Ensure default sites exist and legacy keys are rotated/hashed
        _ensure_default_sites(db)

        # Phase 2b: Ensure environment Super Admin user is bootstrapped in DB
        ensure_env_super_admin(db)
        db.commit()

        # Phase 3: Seed demo data ONLY when explicitly opted in via ENABLE_DEMO_SEED=true
        count = db.query(SessionRecord).count()
        if count == 0:
            if resolve_bool_setting("ENABLE_DEMO_SEED", settings.ENABLE_DEMO_SEED):
                from apps.api.dependencies import detection_engine
                seed._seed_demo_sessions(count_per_class=10, seed=42, db=db, engine=detection_engine)
                print("[SentinelTrace] Demo dataset seeded (ENABLE_DEMO_SEED=true).")
            else:
                print("[SentinelTrace] Database initialized empty; startup demo seeding disabled (ENABLE_DEMO_SEED=false).")
    finally:
        db.close()

    await asyncio.to_thread(metrics_registry.heartbeat_worker, ws_connections=0)
    await ws.ws_manager.start()

    webhook_stop_event = asyncio.Event()
    webhook_task = asyncio.create_task(run_webhook_dispatcher_loop(webhook_stop_event))
    obs_task = asyncio.create_task(_run_observability_loop(webhook_stop_event))
    try:
        yield
    finally:
        webhook_stop_event.set()
        for bg_task in (webhook_task, obs_task):
            try:
                await asyncio.wait_for(bg_task, timeout=2.5)
            except asyncio.TimeoutError:
                bg_task.cancel()
                try:
                    await bg_task
                except (asyncio.CancelledError, Exception):
                    pass
            except Exception:
                pass
        try:
            await ws.ws_manager.stop()
        except Exception:
            pass
        await asyncio.to_thread(metrics_registry.mark_worker_stopped)


http_logger = logging.getLogger("websense.http")


# Initialize FastAPI App
_API_DOCS_ENABLED = (
    settings.APP_ENV not in ("production", "prod") or settings.ENABLE_API_DOCS
)
app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Web Interaction Intelligence Platform — classifies sessions into Human, Traditional Automation, Agentic AI, and Uncertain.",
    docs_url="/docs" if _API_DOCS_ENABLED else None,
    redoc_url="/redoc" if _API_DOCS_ENABLED else None,
    openapi_url="/openapi.json" if _API_DOCS_ENABLED else None,
    lifespan=lifespan
)


class _BodySizeLimitMiddleware:
    """Reject oversized request bodies before FastAPI parses them (DoS)."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        try:
            max_bytes = int(os.getenv("MAX_REQUEST_BODY_BYTES", "") or settings.MAX_REQUEST_BODY_BYTES)
        except ValueError:
            max_bytes = settings.MAX_REQUEST_BODY_BYTES
        headers = dict(scope.get("headers") or [])
        length = headers.get(b"content-length")
        if length is not None:
            try:
                if int(length) > max_bytes:
                    await self._reject(send)
                    return
            except ValueError:
                pass
        seen = 0
        exceeded = False

        async def counting_receive():
            nonlocal seen, exceeded
            message = await receive()
            if message.get("type") == "http.request":
                seen += len(message.get("body") or b"")
                if seen > max_bytes:
                    exceeded = True
                    return {"type": "http.disconnect"}
            return message

        async def guarded_send(message):
            if exceeded and message.get("type") == "http.response.start":
                await self._reject(send)
                return
            if not exceeded:
                await send(message)

        await self.app(scope, counting_receive, guarded_send)

    async def _reject(self, send):
        body = b'{"detail":"Request body too large."}'
        await send({
            "type": "http.response.start", "status": 413,
            "headers": [(b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode())],
        })
        await send({"type": "http.response.body", "body": body})


app.add_middleware(_BodySizeLimitMiddleware)

def _current_admin_cors_origins() -> list[str]:
    """Resolves allowed CORS origins dynamically so env overrides apply immediately."""
    raw = os.getenv("CORS_ORIGINS")
    if raw is not None and raw.strip():
        return [o.strip().rstrip("/") for o in raw.split(",") if o.strip()]
    return [o.rstrip("/") for o in (settings.CORS_ORIGINS or []) if o]


def _is_admin_origin_allowed(origin: str) -> bool:
    if not origin:
        return False
    allowed = _current_admin_cors_origins()
    if "*" in allowed and settings.APP_ENV not in ("production", "prod"):
        return True
    return origin.rstrip("/") in allowed


def _load_active_site_origin_policies():
    db = db_module.SessionLocal()
    try:
        return [row[0] for row in db.query(SiteRecord.allowed_origins)
                .filter(SiteRecord.is_active.is_(True)).all()]
    finally:
        db.close()


def _is_ingest_origin_allowed(origin: str) -> bool:
    """Checks whether an Origin is allowed to send SDK telemetry via POST /api/v1/sessions."""
    if _is_admin_origin_allowed(origin):
        return True
    try:
        policies = cached_site_origin_policies(_load_active_site_origin_policies)
    except Exception:
        return False
    return any(_origin_matches_allowed_origins(origin, policy) for policy in policies)


_PUBLIC_SDK_PATHS = frozenset({"/sentinel.js", "/collector.js", "/static/collector.js"})


@app.middleware("http")
async def security_cors_and_timing_middleware(request: Request, call_next):
    """
    Applies path-aware CORS policy and logs request timing:
    - Public SDK JS & cross-origin ingest respect per-site allowed_origins.
    - Admin & analytics endpoints strictly enforce settings.CORS_ORIGINS (never '*' by default).
    """
    start = time.perf_counter()
    path = request.url.path
    method = request.method.upper()
    origin = (request.headers.get("origin") or "").strip()

    is_sdk_script = path in _PUBLIC_SDK_PATHS
    is_sdk_ingest = path == "/api/v1/sessions" and method in ("POST", "OPTIONS")

    # Handle CORS preflight cleanly before FastAPI router sees it
    if method == "OPTIONS" and origin and "access-control-request-method" in request.headers and not is_sdk_script:
        if is_sdk_ingest:
            if _is_ingest_origin_allowed(origin):
                resp = PlainTextResponse(
                    "",
                    status_code=204,
                    headers={
                        "Access-Control-Allow-Origin": origin,
                        "Access-Control-Allow-Methods": "POST, OPTIONS",
                        "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Sentinel-Site-ID",
                        "Access-Control-Max-Age": "600",
                        "Vary": "Origin",
                    },
                )
            else:
                resp = PlainTextResponse("Disallowed CORS origin", status_code=403)
        else:
            if _is_admin_origin_allowed(origin):
                allowed = _current_admin_cors_origins()
                allow_origin = "*" if "*" in allowed else origin
                headers = {
                    "Access-Control-Allow-Origin": allow_origin,
                    "Access-Control-Allow-Methods": "GET, POST, PATCH, PUT, DELETE, OPTIONS",
                    "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Admin-Key",
                    "Access-Control-Max-Age": "600",
                    "Vary": "Origin",
                }
                if allow_origin != "*":
                    headers["Access-Control-Allow-Credentials"] = "true"
                resp = PlainTextResponse("", status_code=204, headers=headers)
            else:
                resp = PlainTextResponse("Disallowed CORS origin", status_code=403)

        metrics_registry.record_http(method, resp.status_code)
        return resp

    # CSRF defence-in-depth: cookie-authenticated mutations must come from
    # this origin or an explicitly allowed admin origin. SameSite=Lax alone
    # does not cover same-site subdomain attackers. API-key clients without
    # the session cookie are unaffected.
    if (
        method in ("POST", "PUT", "PATCH", "DELETE")
        and path.startswith("/api/")
        and request.cookies.get(ADMIN_COOKIE_NAME)
        and origin
    ):
        from urllib.parse import urlparse as _urlparse
        origin_host = _urlparse(origin).netloc.lower()
        if origin_host != (request.headers.get("host") or "").lower() and not _is_admin_origin_allowed(origin):
            resp = JSONResponse({"detail": "Cross-origin request rejected."}, status_code=403)
            metrics_registry.record_http(method, resp.status_code)
            return resp

    response = await call_next(request)

    if origin and not is_sdk_script:
        if is_sdk_ingest:
            if response.status_code < 400 and _is_ingest_origin_allowed(origin):
                response.headers["Access-Control-Allow-Origin"] = origin
                response.headers.setdefault("Vary", "Origin")
        elif _is_admin_origin_allowed(origin):
            allowed = _current_admin_cors_origins()
            allow_origin = "*" if "*" in allowed else origin
            response.headers["Access-Control-Allow-Origin"] = allow_origin
            if allow_origin != "*":
                response.headers["Access-Control-Allow-Credentials"] = "true"
            response.headers.setdefault("Vary", "Origin")

    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if not is_sdk_script:
        no_frame_paths = ("/login", "/signup", "/verify-email", "/invite", "/forgot-password", "/reset-password")
        response.headers.setdefault(
            "X-Frame-Options",
            "DENY" if (path.startswith("/api/") or path in no_frame_paths) else "SAMEORIGIN",
        )
        content_type = response.headers.get("content-type", "").lower()
        if content_type.startswith("text/html"):
            frame_ancestors = "'none'" if path in no_frame_paths else "'self'"
            # /dashboard ships no inline scripts/handlers, so it gets a
            # strict script-src; other templates still use inline scripts.
            script_src = ("script-src 'self'; " if path == "/dashboard"
                          else "script-src 'self' 'unsafe-inline' https://challenges.cloudflare.com; ")
            csp = (
                "default-src 'self'; "
                + script_src +
                "style-src 'self' 'unsafe-inline'; "
                "font-src 'self' data:; "
                "img-src 'self' data: blob:; "
                "connect-src 'self' ws: wss: https://challenges.cloudflare.com; "
                "frame-src https://challenges.cloudflare.com; "
                f"frame-ancestors {frame_ancestors}; "
                "base-uri 'self'; "
                "form-action 'self'; "
                "object-src 'none'"
            )
            response.headers.setdefault("Content-Security-Policy", csp)

    forwarded_proto = (
        request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        if settings.TRUST_PROXY_HEADERS
        else ""
    )
    if request.url.scheme == "https" or forwarded_proto == "https":
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

    duration_ms = round((time.perf_counter() - start) * 1000, 1)
    metrics_registry.record_http(method, response.status_code, duration_ms=duration_ms)
    http_logger.info(
        "%s %s -> %s duration_ms=%s",
        method,
        path,
        response.status_code,
        duration_ms,
    )
    return response


@app.exception_handler(404)
async def _handle_not_found(request: Request, exc):
    """Browser navigations get a readable HTML 404; API clients keep JSON."""
    accept = request.headers.get("accept", "")
    if request.url.path.startswith("/api/") or "text/html" not in accept:
        return JSONResponse(status_code=404, content={"detail": getattr(exc, "detail", "Not Found")})
    return HTMLResponse(
        status_code=404,
        content=(
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<title>Page not found — SentinelTrace</title></head>"
            "<body style='font-family:system-ui;background:#0d0a1f;color:#f4f2ff;"
            "display:grid;place-items:center;min-height:100vh;margin:0'>"
            "<main style='text-align:center;padding:2rem'>"
            "<h1>404 — Page not found</h1>"
            "<p>That page does not exist on SentinelTrace.</p>"
            "<p><a style='color:#c4b5fd' href='/'>Go to home</a> · "
            "<a style='color:#c4b5fd' href='/dashboard'>Dashboard</a> · "
            "<a style='color:#c4b5fd' href='/login'>Sign in</a></p>"
            "</main></body></html>"
        ),
    )


@app.exception_handler(Exception)
async def _handle_unexpected_error(request: Request, exc: Exception):
    """Never leak a bare plain-text 500 to API/browser clients.

    The exact exception is logged server-side (Railway logs) with the
    method/path; the client gets a clear, actionable JSON detail so
    forms like sign-up can show what to do instead of a generic
    "Could not create account." fallback. No exception text, SQL, or
    secrets are returned.
    """
    logging.getLogger("sentineltrace.http").exception(
        "unhandled error %s %s", request.method, request.url.path
    )
    if request.url.path.startswith("/api/"):
        return JSONResponse(
            status_code=500,
            content={
                "detail": (
                    "Server error while processing your request. "
                    "Nothing was saved by this attempt unless the page "
                    "says otherwise. Please wait a minute and try again; "
                    "if it keeps happening, contact the administrator "
                    "with the time of the attempt."
                )
            },
        )
    return HTMLResponse(
        status_code=500,
        content=(
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<title>Server error — SentinelTrace</title></head>"
            "<body style='font-family:system-ui;background:#0d0a1f;color:#f4f2ff;"
            "display:grid;place-items:center;min-height:100vh;margin:0'>"
            "<main style='text-align:center;padding:2rem'>"
            "<h1>500 — Server error</h1>"
            "<p>Something failed on the server. Please wait a minute and try again.</p>"
            "<p><a style='color:#c4b5fd' href='/'>Go to home</a></p>"
            "</main></body></html>"
        ),
    )


@app.exception_handler(AdminLoginRedirectException)
async def _handle_admin_login_redirect(_request: Request, exc: AdminLoginRedirectException):
    target_url = f"/login?next={exc.next_path}"
    if getattr(exc, "mfa_pending", False):
        target_url = f"{target_url}&mfa=1"
    return RedirectResponse(
        url=target_url,
        status_code=302,
        headers={"Cache-Control": "no-store, max-age=0"},
    )


def _resolve_dynamic_bool(env_name: str, default_val: bool) -> bool:
    if env_name in os.environ:
        return resolve_bool_setting(env_name, default_val)
    return bool(default_val)


def _client_ip_in_allowed_cidrs(request: Request, cidrs_csv: str) -> bool:
    raw_csv = (cidrs_csv or "").strip()
    if not raw_csv:
        return False
    client_ip_str = extract_client_ip(request)
    if not client_ip_str:
        return False
    try:
        ip_obj = ipaddress.ip_address(client_ip_str.strip())
    except ValueError:
        return False
    for raw_entry in raw_csv.split(","):
        entry = raw_entry.strip()
        if not entry:
            continue
        try:
            net = ipaddress.ip_network(entry, strict=False)
            if ip_obj in net:
                return True
        except ValueError:
            continue
    return False


def _authorize_monitoring_request(
    request: Request,
    *,
    require_auth: bool = True,
) -> Tuple[bool, Optional[AdminPrincipal]]:
    """
    Validates monitoring access via METRICS_AUTH_TOKEN, METRICS_ALLOWED_CIDRS, or
    an authenticated RBAC principal with ``system.health.read``.
    Raises HTTPException(401/403) when ``require_auth=True`` and access is denied.
    """
    configured_token = (
        os.environ.get("METRICS_AUTH_TOKEN", settings.METRICS_AUTH_TOKEN) or ""
    ).strip()
    auth_header = (request.headers.get("authorization") or "").strip()
    bearer_token = (
        auth_header[7:].strip()
        if auth_header.lower().startswith("bearer ")
        else ""
    )
    metrics_hdr_token = (request.headers.get("x-metrics-token") or "").strip()
    supplied_token = metrics_hdr_token or bearer_token

    if configured_token and supplied_token:
        if hmac.compare_digest(supplied_token, configured_token):
            return True, None

    if metrics_hdr_token:
        # Explicit X-Metrics-Token header did not match METRICS_AUTH_TOKEN: fail closed even inside CIDR.
        if require_auth:
            metrics_registry.record_auth_failure("monitoring_invalid_token")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid monitoring token.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return False, None

    allow_admin = _resolve_dynamic_bool(
        "METRICS_ALLOW_ADMIN_AUTH", settings.METRICS_ALLOW_ADMIN_AUTH
    )
    principal: Optional[AdminPrincipal] = None
    if allow_admin:
        principal = authenticate_connection(request, allow_mfa_pending=True)

    if bearer_token and principal is None:
        # Explicit Bearer credential matched neither METRICS_AUTH_TOKEN nor admin API key.
        if require_auth:
            metrics_registry.record_auth_failure("monitoring_invalid_token")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid monitoring token.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return False, None

    if principal is not None:
        if principal.is_mfa_pending:
            if require_auth:
                metrics_registry.record_auth_failure("monitoring_mfa_pending")
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Multi-factor authentication verification required.",
                )
            return False, None
        if not principal.has_permission("system.health.read"):
            if require_auth:
                metrics_registry.record_auth_failure("monitoring_forbidden")
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Insufficient permissions for monitoring endpoint.",
                )
            return False, None
        if not (principal.all_sites_access or principal.is_super_admin):
            # /metrics and the detailed /readyz payload are platform-global
            # (cross-tenant aggregates, global alert counts); a site-scoped
            # health reader gets the scoped summary endpoint instead.
            # Operator-configured token/CIDR auth above/below is unaffected.
            if require_auth:
                metrics_registry.record_auth_failure("monitoring_forbidden")
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Platform monitoring requires all-sites access.",
                )
            return False, None
        return True, principal

    cidrs_csv = (
        os.environ.get("METRICS_ALLOWED_CIDRS", settings.METRICS_ALLOWED_CIDRS) or ""
    ).strip()
    if cidrs_csv and _client_ip_in_allowed_cidrs(request, cidrs_csv):
        return True, None

    if require_auth:
        metrics_registry.record_auth_failure("monitoring_unauthenticated")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Monitoring authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return False, None


@app.get("/metrics", tags=["Observability"])
def prometheus_metrics(request: Request):
    """Exposes authenticated Prometheus-format operational metrics without leaking secrets or PII."""
    _authorize_monitoring_request(request, require_auth=True)
    return PlainTextResponse(
        content=metrics_registry.render_prometheus(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


# Mount Static Files & Templates
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

# Include API Routers
app.include_router(auth_router)
app.include_router(audit_router)
app.include_router(users_router)
app.include_router(roles_router)
app.include_router(sessions.router)
app.include_router(stats.router)
app.include_router(experiments.router)
app.include_router(adversarial.router)
app.include_router(seed.router)
app.include_router(sites.router)
app.include_router(webhooks.router)
app.include_router(ws.router)
app.include_router(model.router)
app.include_router(gate.router)


# Direct SDK Script Endpoint
# SRI with crossOrigin="anonymous" needs CORS, but the SDK is consumed only
# by explicitly registered first-party origins. Keep this list exact and
# review additions as security-sensitive changes.
_SDK_SCRIPT_ALLOWED_ORIGINS = frozenset({
    "https://fogrescue-akshat.centralindia.cloudapp.azure.com",
    "https://muhurat.amplify.app",
    "https://sentineltrace.4.188.117.135.sslip.io",
})
_SDK_SCRIPT_BASE_HEADERS = {
    "Cache-Control": "public, max-age=0, must-revalidate",
    "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    # CORS headers vary by request Origin even when the Origin is denied
    # or absent. Always vary so shared caches cannot reuse an allowed
    # response (with ACAO) for a different origin, or vice versa.
    "Vary": "Origin",
    "Cross-Origin-Resource-Policy": "cross-origin",
    "X-Content-Type-Options": "nosniff",
}


def _sdk_script_headers(origin: str = ""):
    headers = dict(_SDK_SCRIPT_BASE_HEADERS)
    normalized = (origin or "").strip().rstrip("/")
    if normalized in _SDK_SCRIPT_ALLOWED_ORIGINS:
        headers["Access-Control-Allow-Origin"] = normalized
    return headers


def _sentinel_script_response(origin: str = ""):
    js_path = STATIC_DIR / "sentinel.js"
    return FileResponse(
        js_path,
        media_type="application/javascript; charset=utf-8",
        headers=_sdk_script_headers(origin),
    )


# Separate GET/HEAD routes: one api_route listing both methods generated
# two OpenAPI operations with the same ID
# (get_sentinel_script_sentinel_js_get duplicate-operation warning),
# and a GET-only route returns 405 for HEAD in this FastAPI version.
@app.get("/sentinel.js", tags=["SDK"])
def get_sentinel_script(request: Request):
    """Serves the standalone embeddable Sentinel SDK directly from root."""
    return _sentinel_script_response(request.headers.get("origin", ""))


@app.head("/sentinel.js", tags=["SDK"], include_in_schema=False)
def head_sentinel_script(request: Request):
    return _sentinel_script_response(request.headers.get("origin", ""))


@app.options("/sentinel.js", tags=["SDK"], include_in_schema=False)
def options_sentinel_script(request: Request):
    """Handles CORS preflight only for explicitly allowed SDK consumers."""
    origin = (request.headers.get("origin") or "").strip().rstrip("/")
    if origin not in _SDK_SCRIPT_ALLOWED_ORIGINS:
        return PlainTextResponse(
            "Disallowed CORS origin",
            status_code=403,
            headers={"Vary": "Origin"},
        )
    headers = _sdk_script_headers(origin)
    headers["Access-Control-Max-Age"] = "600"
    return PlainTextResponse("", status_code=204, headers=headers)


@app.get("/collector.js", tags=["SDK"], include_in_schema=False)
@app.get("/static/collector.js", tags=["SDK"], include_in_schema=False)
def get_collector_legacy(request: Request):
    """Legacy alias redirecting to /sentinel.js."""
    return RedirectResponse(
        url="/sentinel.js",
        status_code=301,
        headers=_sdk_script_headers(request.headers.get("origin", "")),
    )


# Health Check Endpoints
@app.get("/healthz", tags=["Health"])
def health_check():
    """Liveness health check with runtime framework metadata."""
    return {
        "status": "healthy",
        "service": "SentinelTrace API",
        "version": settings.APP_VERSION,
        "framework": f"FastAPI v{fastapi_version}",
        "fastapi_version": fastapi_version,
        "model_version": settings.MODEL_VERSION,
    }


@app.get("/readyz", tags=["Health"])
def readiness_check(request: Request):
    """
    Readiness probe separating public safe status from authenticated operational diagnostics.
    Returns 503 Unavailable if database or required workers are unavailable, 200 Degraded if Redis
    or non-critical thresholds are degraded, and 200 Ready when healthy.
    """
    from apps.api.dependencies import detection_engine

    protect_readyz = _resolve_dynamic_bool("PROTECT_READYZ", settings.PROTECT_READYZ)
    is_authorized, _ = _authorize_monitoring_request(
        request, require_auth=protect_readyz
    )

    db = None
    try:
        db = db_module.SessionLocal()
        snap = metrics_registry.build_operational_snapshot(
            db=db,
            ws_status=ws.ws_manager.get_status_snapshot(),
        )
    except Exception:
        snap = metrics_registry.build_operational_snapshot(
            db=None,
            ws_status=ws.ws_manager.get_status_snapshot(),
        )
    finally:
        if db is not None:
            db.close()

    comps = snap["components"]
    db_info = comps["database"]
    redis_info = comps["redis"]
    rt_info = comps["realtime"]
    wh_info = comps["webhooks"]
    db_healthy = db_info["status"] == "healthy"
    worker_ok = bool(snap.get("worker_requirement_met", True))

    ml_health = detection_engine.ml_health_status()
    model_degraded = ml_health.get("status") == "degraded"
    if model_degraded:
        alert_manager.emit_alert(
            alert_key="model:health_degraded", severity="warning",
            component="model", event_type="model_health_degraded",
            message="Detection model health is degraded; verdicts may use fallback.",
            details={"init_status": ml_health.get("init_status"),
                     "integrity_failure": bool(ml_health.get("integrity_failure"))},
        )
    else:
        alert_manager.resolve_alert("model:health_degraded")
    condition = snap["condition"]
    if model_degraded and condition == "healthy":
        condition = "degraded"
    if not db_healthy or not worker_ok:
        ready_status = "unavailable"
        http_code = 503
    elif condition == "degraded":
        ready_status = "degraded"
        http_code = 200
    else:
        ready_status = "ready"
        http_code = 200

    worker_check_status = (
        "unavailable"
        if not worker_ok
        else (
            "degraded"
            if (
                int(snap.get("workers_stale", 0)) > 0
                or int(snap.get("workers_warning", 0)) > 0
            )
            else (
                "healthy"
                if int(snap.get("workers_active", 0)) > 0
                else "not_started"
            )
        )
    )
    redis_check_status = (
        "not_configured"
        if not redis_info.get("configured")
        else ("healthy" if redis_info.get("status") == "healthy" else "degraded")
    )
    spool_write_healthy = bool(rt_info.get("spool_write_healthy", True))
    spool_persist_cfg = bool(rt_info.get("spool_persistent_configured", False))
    spool_persist_req = bool(rt_info.get("spool_persistent_required", False))
    spool_check_status = (
        "degraded"
        if (not spool_write_healthy or (spool_persist_req and not spool_persist_cfg))
        else "healthy"
    )

    if not is_authorized:
        # Strict public response: no DB backend, schema rev, worker IDs, Redis errors, or internals.
        public_payload = {
            "status": ready_status,
            "condition": condition,
            "checks": {
                "database": "healthy" if db_healthy else "unavailable",
                "redis": redis_check_status,
                "workers": worker_check_status,
                "spool": spool_check_status,
                "model": "degraded" if model_degraded else "healthy",
            },
        }
        return JSONResponse(status_code=http_code, content=public_payload)

    ml_trained = bool(getattr(detection_engine.ml, "is_trained", False))
    ml_name = (
        detection_engine.ml.metrics.get("model_name")
        if isinstance(getattr(detection_engine.ml, "metrics", None), dict)
        else None
    ) or getattr(detection_engine.ml, "model_type", "ExtraTrees")
    replay_count = (
        detection_engine.replay.get_cache_count()
        if hasattr(detection_engine.replay, "get_cache_count")
        else len(getattr(detection_engine.replay, "session_cache", []) or [])
    )
    replay_capacity = int(getattr(detection_engine.replay, "max_history_size", 25))

    safe_redis = {
        "configured": bool(redis_info.get("configured")),
        "status": redis_info.get("status", "unknown"),
        "health": redis_info.get("health", "unknown"),
        "latency_ms": redis_info.get("latency_ms"),
        "error_count": int(redis_info.get("error_count", 0)),
    }
    comps["redis"] = safe_redis
    comps["ml_engine"] = {
        "status": ml_health["status"],
        "model_trained": ml_health["model_trained"],
        "model_name": ml_name,
        "model_version": settings.MODEL_VERSION,
        "init_status": ml_health["init_status"],
        "ml_init_error": ml_health["ml_init_error"],
        "ml_init_warning": ml_health["ml_init_warning"],
        "integrity_failure": ml_health["integrity_failure"],
    }

    payload = {
        "status": ready_status,
        "condition": condition,
        "checks": {
            "database": "healthy" if db_healthy else "unavailable",
            "redis": redis_check_status,
            "workers": worker_check_status,
            "spool": spool_check_status,
            "model": "degraded" if model_degraded else "healthy",
        },
        "worker_id": snap["worker_id"],
        "workers_active": snap["workers_active"],
        "workers_stale": snap.get("workers_stale", 0),
        "worker_requirement_met": worker_ok,
        "database": "connected" if db_healthy else "error",
        "database_backend": db_info["backend"],
        "database_latency_ms": db_info["latency_ms"],
        "schema_version": db_info["schema_version"],
        "rate_limit_backend": current_shared_backend_name(),
        "replay_backend": getattr(detection_engine.replay, "backend_name", "memory"),
        "redis": safe_redis,
        "realtime": rt_info,
        "model_version": settings.MODEL_VERSION,
        "model_name": ml_name,
        "model_trained": ml_trained,
        "ml_init_status": ml_health["init_status"],
        "ml_init_error": ml_health["ml_init_error"],
        "ml_integrity_failure": ml_health["integrity_failure"],
        "replay_cache_count": replay_count,
        "replay_cache_capacity": replay_capacity,
        "webhook_queue": wh_info["queue"],
        "components": comps,
        "collector_throttle_ms": 25,
    }
    return JSONResponse(status_code=http_code, content=payload)


@app.get("/api/v1/observability/summary", tags=["Observability"])
def observability_summary(
    admin: AdminPrincipal = Depends(require_permission("system.health.read")),
):
    """Admin-authenticated cross-worker operational telemetry & health summary."""
    from apps.api.dependencies import detection_engine

    all_sites = bool(admin.all_sites_access or admin.is_super_admin)
    allowed_sites = set(admin.allowed_site_ids)
    scoped_wh_queue: Optional[dict] = None
    db = None
    try:
        db = db_module.SessionLocal()
        snap = metrics_registry.build_operational_snapshot(
            db=db,
            ws_status=ws.ws_manager.get_status_snapshot(),
        )
        if not all_sites:
            scoped_wh_queue = summarize_webhook_counts(
                db, allowed_site_ids=frozenset(allowed_sites)
            )
    except Exception:
        snap = metrics_registry.build_operational_snapshot(
            db=None,
            ws_status=ws.ws_manager.get_status_snapshot(),
        )
        if not all_sites:
            scoped_wh_queue = {
                "pending": 0,
                "retrying": 0,
                "delivering": 0,
                "delivered": 0,
                "failed": 0,
            }
    finally:
        if db is not None:
            db.close()

    recent_alerts = alert_manager.list_alerts(
        limit=25, allowed_site_ids=allowed_sites, all_sites=all_sites
    )
    alerts_summary = alert_manager.get_summary(
        allowed_site_ids=allowed_sites, all_sites=all_sites
    )

    ml_trained = bool(getattr(detection_engine.ml, "is_trained", False))
    ml_name = (
        detection_engine.ml.metrics.get("model_name")
        if isinstance(getattr(detection_engine.ml, "metrics", None), dict)
        else None
    ) or getattr(detection_engine.ml, "model_type", "ExtraTrees")
    replay_count = (
        detection_engine.replay.get_cache_count()
        if hasattr(detection_engine.replay, "get_cache_count")
        else len(getattr(detection_engine.replay, "session_cache", []) or [])
    )
    replay_capacity = int(getattr(detection_engine.replay, "max_history_size", 25))

    comps = dict(snap["components"])
    if scoped_wh_queue is not None and "webhooks" in comps:
        comps["webhooks"] = {**comps["webhooks"], "queue": scoped_wh_queue}
    redis_raw = dict(comps.get("redis", {}))
    comps["redis"] = {
        "configured": bool(redis_raw.get("configured")),
        "status": redis_raw.get("status", "unknown"),
        "health": redis_raw.get("health", "unknown"),
        "latency_ms": redis_raw.get("latency_ms"),
        "error_count": int(redis_raw.get("error_count", 0)),
    }

    if not all_sites:
        # Site-scoped principals keep the response shape and coarse
        # status/health enums (the point of system.health.read, and no more
        # than public /readyz discloses), but every platform-global quantity
        # -- cross-tenant traffic, queue depths, worker counts, latencies,
        # schema/model identifiers -- is zeroed/nulled. Only own-site data
        # (alerts above, webhook queue) carries real values.
        def _scrub_global(mapping: dict, keep: set) -> dict:
            scrubbed = {}
            for key, value in mapping.items():
                if key in keep:
                    scrubbed[key] = value
                elif isinstance(value, bool):
                    scrubbed[key] = False
                elif isinstance(value, (int, float)):
                    scrubbed[key] = type(value)(0)
                elif isinstance(value, dict):
                    scrubbed[key] = {}
                else:
                    scrubbed[key] = None
            return scrubbed

        db_raw = dict(comps.get("database", {}))
        comps["database"] = {
            "status": db_raw.get("status", "unknown"),
            "health": db_raw.get("health", "unknown"),
            "backend": None,
            "latency_ms": None,
            "schema_version": None,
        }
        comps["redis"] = {
            **comps["redis"],
            "latency_ms": None,
            "error_count": 0,
        }
        if "realtime" in comps:
            comps["realtime"] = _scrub_global(
                dict(comps["realtime"]),
                keep={"status", "backend", "pubsub_status", "spool_write_healthy"},
            )
        if "webhooks" in comps:
            wh_scrubbed = _scrub_global(dict(comps["webhooks"]), keep={"queue"})
            queue = wh_scrubbed.get("queue") or {}
            wh_scrubbed["status"] = (
                "degraded"
                if (queue.get("failed", 0) > 0 and queue.get("delivered", 0) == 0)
                else "healthy"
            )
            comps["webhooks"] = wh_scrubbed

    return {
        "scope": "all_sites" if all_sites else "site_scoped",
        "global_metrics_available": all_sites,
        "scope_notice": (
            None if all_sites else
            "Site-scoped health view: platform-global quantities are withheld and shown as unavailable, not measured zeroes."
        ),
        "condition": (
            "degraded"
            if snap["condition"] == "healthy"
            and detection_engine.ml_health_status().get("status") == "degraded"
            else snap["condition"]
        ),
        "health_indicators": snap.get("health_indicators", {}),
        "worker_id": snap["worker_id"] if all_sites else "scoped",
        "workers_active": snap["workers_active"] if all_sites else 0,
        "workers_warning": snap.get("workers_warning", 0) if all_sites else 0,
        "workers_stale": snap.get("workers_stale", 0) if all_sites else 0,
        "workers_total_registered": (
            snap.get("workers_total_registered", 0) if all_sites else 0
        ),
        "worker_restarts_total": (
            snap.get("worker_restarts_total", 0) if all_sites else 0
        ),
        "worker_processing_failures_total": (
            snap.get("worker_processing_failures_total", 0) if all_sites else 0
        ),
        "workers": snap["workers"] if all_sites else [],
        "alerts_summary": alerts_summary,
        "recent_alerts": recent_alerts,
        "components": {
            **comps,
            "ml_engine": {
                "status": detection_engine.ml_health_status()["status"],
                "model_trained": ml_trained,
                "model_name": ml_name if all_sites else None,
                "model_version": settings.MODEL_VERSION if all_sites else None,
                "init_status": detection_engine.ml_health_status()["init_status"] if all_sites else None,
                "ml_init_error": detection_engine.ml_health_status()["ml_init_error"] if all_sites else None,
                "ml_init_warning": detection_engine.ml_health_status()["ml_init_warning"] if all_sites else None,
                "integrity_failure": detection_engine.ml_health_status()["integrity_failure"] if all_sites else None,
            },
        },
        "http": {
            "requests_total": snap["http"]["requests_total"] if all_sites else 0,
            "errors_total": snap["http"]["errors_total"] if all_sites else 0,
            "error_rate_pct": snap["http"]["error_rate_pct"] if all_sites else 0.0,
            "recent_requests": (
                snap["http"].get("recent_requests", 0) if all_sites else 0
            ),
            "recent_5xx_errors": (
                snap["http"].get("recent_5xx_errors", 0) if all_sites else 0
            ),
            "recent_5xx_rate_pct": (
                snap["http"].get("recent_5xx_rate_pct", 0.0) if all_sites else 0.0
            ),
            "avg_latency_ms": snap["http"]["avg_latency_ms"] if all_sites else 0.0,
            "p50_latency_ms": snap["http"]["p50_latency_ms"] if all_sites else 0.0,
            "p95_latency_ms": snap["http"]["p95_latency_ms"] if all_sites else 0.0,
        },
        "auth": snap.get("auth", {"failures_total": 0})
        if all_sites
        else {"failures_total": 0},
        "detection": {
            "classifications": (
                snap["detection"]["classifications"] if all_sites else {}
            ),
            "total_classified": (
                snap["detection"]["total_classified"] if all_sites else 0
            ),
            "avg_latency_ms": (
                snap["detection"]["avg_latency_ms"] if all_sites else 0.0
            ),
            "layer_avg_ms": snap["detection"]["layer_avg_ms"] if all_sites else {},
        },
        "replay_cache": {
            "backend": (
                getattr(detection_engine.replay, "backend_name", "memory")
                if all_sites
                else None
            ),
            "count": replay_count if all_sites else 0,
            "capacity": replay_capacity if all_sites else 0,
        },
        "collector_throttle_ms": 25,
    }


@app.get("/api/v1/observability/alerts", tags=["Observability"])
def list_operational_alerts(
    status_filter: Optional[str] = Query(None, alias="status"),
    severity: Optional[str] = Query(None),
    limit: int = Query(50, ge=1, le=200),
    admin: AdminPrincipal = Depends(require_permission("system.health.read")),
):
    """Returns deduplicated, tenant-scoped operational alerts and active counts."""
    all_sites = bool(admin.all_sites_access or admin.is_super_admin)
    allowed_sites = set(admin.allowed_site_ids)
    items = alert_manager.list_alerts(
        status=status_filter,
        severity=severity,
        limit=limit,
        allowed_site_ids=allowed_sites,
        all_sites=all_sites,
    )
    summary = alert_manager.get_summary(
        allowed_site_ids=allowed_sites, all_sites=all_sites
    )
    return {"alerts": items, "count": len(items), "summary": summary}


@app.post("/api/v1/observability/alerts/{alert_id}/acknowledge", tags=["Observability"])
def acknowledge_operational_alert(
    alert_id: str,
    request: Request,
    admin: AdminPrincipal = Depends(require_permission("system.health.write")),
):
    """Acknowledges an active operational alert within the caller's authorized scope.

    Acknowledgement mutates alert state and suppresses re-notification, so it
    requires ``system.health.write``; ``system.health.read`` alone (read-only
    monitoring) is rejected with 403 before any alert lookup.
    """
    all_sites = bool(admin.all_sites_access or admin.is_super_admin)
    allowed_sites = set(admin.allowed_site_ids)
    updated = alert_manager.acknowledge_alert(
        alert_id,
        actor_user_id=admin.user_id,
        allowed_site_ids=allowed_sites,
        all_sites=all_sites,
    )
    if updated is None:
        raise HTTPException(status_code=404, detail="Operational alert not found.")
    db = db_module.SessionLocal()
    try:
        record_audit_log(
            db,
            actor=admin.username,
            actor_user_id=admin.user_id,
            auth_method=admin.auth_method,
            action="observability.alert.acknowledged",
            target_type="operational_alert",
            target_id=alert_id,
            details={"alert_key": updated.get("alert_key")},
            client_ip=extract_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            commit=True,
        )
    finally:
        db.close()
    return {"acknowledged": True, "alert": updated}


# Web Page Routes
@app.get("/", response_class=HTMLResponse, tags=["Web"])
def root(request: Request):
    """Landing page for signed-out visitors; signed-in users go to dashboard."""
    if authenticate_connection(request):
        return RedirectResponse(url="/dashboard")
    return templates.TemplateResponse(
        request=request,
        name="landing.html",
        context={
            "request": request,
            "signup_enabled": signup_protection_state()["available"],
        },
    )


def _safe_next_path(raw_next: str | None) -> str:
    """Restricts post-login redirect target to local relative paths."""
    if not raw_next:
        return "/dashboard"
    cleaned = raw_next.strip()
    # WHATWG URL parsing treats "\\" as "/" and strips tabs/newlines, so
    # "/\\evil.com" and "/\t/evil.com" are protocol-relative in browsers.
    if (
        cleaned.startswith("/")
        and not cleaned.startswith("//")
        and "\\" not in cleaned
        and not any(ord(c) < 0x20 or ord(c) == 0x7F for c in cleaned)
    ):
        return cleaned
    return "/dashboard"


@app.get("/login", response_class=HTMLResponse, tags=["Web"])
def render_login(request: Request, next: str = "/dashboard"):
    """Renders the WebSense Admin Login page, or redirects if already signed in."""
    safe_next = _safe_next_path(next)
    if authenticate_connection(request):
        return RedirectResponse(
            url=safe_next,
            status_code=302,
            headers={"Cache-Control": "no-store, max-age=0"},
        )
    pending = authenticate_connection(request, allow_mfa_pending=True)
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={
            "request": request,
            "next_path": safe_next,
            "password_configured": password_login_configured(),
            "signup_enabled": signup_protection_state()["available"],
            "mfa_pending": bool(pending and pending.is_mfa_pending),
        },
        headers={
            "Cache-Control": "no-store, max-age=0",
            "X-Frame-Options": "DENY",
        },
    )


@app.get("/signup", response_class=HTMLResponse, tags=["Web"])
def render_signup(request: Request):
    """Renders public self-service sign-up (viewer + own site), or redirects if signed in."""
    if authenticate_connection(request):
        return RedirectResponse(
            url="/dashboard",
            status_code=302,
            headers={"Cache-Control": "no-store, max-age=0"},
        )
    protections = signup_protection_state()
    return templates.TemplateResponse(
        request=request,
        name="signup.html",
        context={
            "request": request,
            "signup_enabled": settings.PUBLIC_SIGNUP_ENABLED,
            "signup_available": protections["available"],
            "signup_unavailable_reason": protections["unavailable_reason"],
            "captcha_site_key": protections["captcha_site_key"],
            "require_email_verification": protections["require_email_verification"],
            "require_site_ownership": protections["require_site_ownership"],
        },
        headers={
            "Cache-Control": "no-store, max-age=0",
            "X-Frame-Options": "DENY",
        },
    )


@app.get("/verify-email", response_class=HTMLResponse, tags=["Web"])
def render_verify_email(request: Request):
    """Email-verification landing page; the token is consumed only on click."""
    return templates.TemplateResponse(
        request=request,
        name="verify_email.html",
        context={"request": request},
        headers={
            "Cache-Control": "no-store, max-age=0",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
        },
    )


@app.get("/privacy", response_class=HTMLResponse, tags=["Web"])
def render_privacy(request: Request):
    return templates.TemplateResponse(
        request=request, name="privacy.html", context={"request": request}
    )


@app.get("/terms", response_class=HTMLResponse, tags=["Web"])
def render_terms(request: Request):
    return templates.TemplateResponse(
        request=request, name="terms.html", context={"request": request}
    )


@app.get("/invite", response_class=HTMLResponse, tags=["Web"])
def render_invite_accept(request: Request):
    """Renders the team member invitation acceptance & account activation page."""
    return templates.TemplateResponse(
        request=request,
        name="invite_accept.html",
        context={
            "request": request,
            "password_configured": password_login_configured(),
        },
        headers={
            "Cache-Control": "no-store, max-age=0",
            "X-Frame-Options": "DENY",
        },
    )


@app.get("/forgot-password", response_class=HTMLResponse, tags=["Web"])
def render_forgot_password(request: Request):
    """Renders the forgot-password request page."""
    return templates.TemplateResponse(
        request=request,
        name="forgot_password.html",
        context={"request": request},
        headers={
            "Cache-Control": "no-store, max-age=0",
            "X-Frame-Options": "DENY",
        },
    )


@app.get("/reset-password", response_class=HTMLResponse, tags=["Web"])
def render_reset_password(request: Request):
    """Renders the password reset completion page."""
    return templates.TemplateResponse(
        request=request,
        name="reset_password.html",
        context={"request": request},
        headers={
            "Cache-Control": "no-store, max-age=0",
            "X-Frame-Options": "DENY",
        },
    )


@app.get("/dashboard", response_class=HTMLResponse, tags=["Web"])
def render_dashboard(
    request: Request,
    admin: AdminPrincipal = Depends(require_admin_page),
):
    """Renders the WebSense Behavioral Intelligence Dashboard (RBAC Authenticated)."""
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "request": request,
            "admin_username": admin.username,
            "admin_auth_method": admin.auth_method,
            "admin_role": admin.role,
            "admin_full_name": admin.full_name or admin.username,
            "admin_email": admin.email or "",
            "admin_mfa_setup_required": admin.mfa_setup_required,
            "admin_permissions": sorted(admin.permissions),
            "app_version": settings.APP_VERSION,
            "api_docs_enabled": _API_DOCS_ENABLED,
        },
        headers={
            "Cache-Control": "no-store, max-age=0",
            "X-Frame-Options": "SAMEORIGIN",
        },
    )


@app.get("/gate", response_class=HTMLResponse, tags=["Web"])
def render_gate(
    request: Request,
    admin: AdminPrincipal = Depends(require_admin_page),
):
    """Minimal prevention-gate page: status, real dataset, honest accuracy."""
    return templates.TemplateResponse(
        request=request,
        name="gate.html",
        context={"request": request, "admin_username": admin.username},
        headers={
            "Cache-Control": "no-store, max-age=0",
            "X-Frame-Options": "SAMEORIGIN",
        },
    )


@app.get("/visitor", response_class=HTMLResponse, tags=["Web"])
def render_visitor_home(request: Request):
    """Renders the Meridian interaction suite landing page."""
    return templates.TemplateResponse(request=request, name="visitor_home.html", context={"request": request})


@app.get("/visitor/shop", response_class=HTMLResponse, tags=["Web"])
def render_visitor_shop(request: Request):
    """Renders the Shopping behavioral collection site."""
    return templates.TemplateResponse(request=request, name="visitor_shop.html", context={"request": request})


@app.get("/visitor/travel", response_class=HTMLResponse, tags=["Web"])
def render_visitor_travel(request: Request):
    """Renders the Travel Booking behavioral collection site."""
    return templates.TemplateResponse(request=request, name="visitor_travel.html", context={"request": request})


@app.get("/visitor/forum", response_class=HTMLResponse, tags=["Web"])
def render_visitor_forum(request: Request):
    """Renders the Community Forum behavioral collection site."""
    return templates.TemplateResponse(request=request, name="visitor_forum.html", context={"request": request})


@app.get("/visitor/community", response_class=HTMLResponse, tags=["Web"])
def render_visitor_community(request: Request):
    """Alias for Community Forum behavioral collection site."""
    return templates.TemplateResponse(request=request, name="visitor_forum.html", context={"request": request})


@app.get("/visitor/study", response_class=HTMLResponse, tags=["Web"])
def render_visitor_study(request: Request):
    """Renders the consented real-human interaction recording study portal."""
    return templates.TemplateResponse(request=request, name="visitor_study.html", context={"request": request})


@app.get("/standalone_demo", response_class=HTMLResponse, tags=["Web"])
def render_standalone_demo(request: Request):
    """Renders external embedded test demo page."""
    return templates.TemplateResponse(request=request, name="standalone_demo.html", context={"request": request})


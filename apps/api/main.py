"""
WebSense — Web Interaction Intelligence Platform
FastAPI Application Entrypoint.
Serves REST API, static assets, and web honey-site experiences.
"""

import asyncio
import logging
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import Depends, FastAPI, Request, __version__ as fastapi_version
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
    configure_structured_logging,
    metrics_registry,
    prune_old_realtime_events,
)
from apps.api.routes import sessions, stats, experiments, adversarial, seed, sites, ws, model, webhooks
from apps.api.routes.auth import auth_router, audit_router
from apps.api.routes.users import roles_router, users_router
from apps.api.routes.sessions import _origin_matches_allowed_origins
from apps.api.security import (
    has_wildcard_origin_token,
    resolve_bool_setting,
    resolve_default_site_allowed_origins,
    sanitize_extension_origin_policy,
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
            "name": "WebSense Chrome Extension",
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
        if existing and site_data["site_id"] != settings.EXTENSION_SITE_ID and enforce_existing_tightening and (existing.allowed_origins or "").strip() in ("", "*") and site_data["allowed_origins"]:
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

    # Harden any legacy plaintext or predictable default keys across all sites
    all_sites = db.query(SiteRecord).all()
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
        print(f"[WebSense Security] Rotated {rotated_count} legacy default site API key(s) to cryptographic keys.")
    db.commit()


async def _run_observability_loop(stop_event: asyncio.Event) -> None:
    """Flushes shared worker metrics, refreshes heartbeats, and prunes expired realtime events."""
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
            if (now_m - last_hb) >= 5.0:
                ws_cnt = ws.ws_manager.connection_count()
                worker_status = "degraded" if consecutive_failures >= 3 else "healthy"
                await asyncio.to_thread(
                    metrics_registry.heartbeat_worker,
                    status=worker_status,
                    ws_connections=ws_cnt,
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
                consecutive_failures = 0
        except Exception as exc:
            consecutive_failures += 1
            metrics_registry.record_worker_loop_error()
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
            print(f"[WebSense] Label migration complete — {migrated} rows updated.")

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
                print("[WebSense] Demo dataset seeded (ENABLE_DEMO_SEED=true).")
            else:
                print("[WebSense] Database initialized empty; startup demo seeding disabled (ENABLE_DEMO_SEED=false).")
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
            except Exception:
                pass
        try:
            await ws.ws_manager.stop()
        except Exception:
            pass
        await asyncio.to_thread(metrics_registry.mark_worker_stopped)


http_logger = logging.getLogger("websense.http")


# Initialize FastAPI App
app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Web Interaction Intelligence Platform — classifies sessions into Human, Traditional Automation, Agentic AI, and Uncertain.",
    docs_url="/docs",
    redoc_url="/redoc",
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
    if "*" in allowed:
        return True
    return origin.rstrip("/") in allowed


def _is_ingest_origin_allowed(origin: str) -> bool:
    """Checks whether an Origin is allowed to send SDK telemetry via POST /api/v1/sessions."""
    if _is_admin_origin_allowed(origin):
        return True
    db = db_module.SessionLocal()
    try:
        active_sites = db.query(SiteRecord.allowed_origins).filter(SiteRecord.is_active.is_(True)).all()
        return any(_origin_matches_allowed_origins(origin, row[0]) for row in active_sites)
    except Exception:
        return False
    finally:
        db.close()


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
        no_frame_paths = ("/login", "/invite", "/forgot-password", "/reset-password")
        response.headers.setdefault(
            "X-Frame-Options",
            "DENY" if (path.startswith("/api/") or path in no_frame_paths) else "SAMEORIGIN",
        )
        content_type = response.headers.get("content-type", "").lower()
        if content_type.startswith("text/html"):
            frame_ancestors = "'none'" if path in no_frame_paths else "'self'"
            csp = (
                "default-src 'self'; "
                "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://cdn.jsdelivr.net https://unpkg.com; "
                "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdn.jsdelivr.net; "
                "font-src 'self' https://fonts.gstatic.com data:; "
                "img-src 'self' data: blob:; "
                "connect-src 'self' ws: wss:; "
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


@app.get("/metrics", tags=["Observability"])
def prometheus_metrics():
    """Exposes Prometheus-format metrics for HTTP requests, errors, verdicts, and L1-L5 latency."""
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


# Direct SDK Script Endpoint
_SDK_SCRIPT_HEADERS = {
    "Cache-Control": "public, max-age=3600, stale-while-revalidate=86400",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
    "Access-Control-Allow-Headers": "*",
    "Cross-Origin-Resource-Policy": "cross-origin",
    "X-Content-Type-Options": "nosniff",
}


@app.api_route("/sentinel.js", methods=["GET", "HEAD"], tags=["SDK"])
def get_sentinel_script():
    """Serves the standalone embeddable Sentinel SDK directly from root."""
    js_path = STATIC_DIR / "sentinel.js"
    return FileResponse(
        js_path,
        media_type="application/javascript; charset=utf-8",
        headers=_SDK_SCRIPT_HEADERS,
    )


@app.options("/sentinel.js", tags=["SDK"], include_in_schema=False)
def options_sentinel_script():
    """Handles CORS preflight requests for the hosted /sentinel.js SDK."""
    return PlainTextResponse("", status_code=204, headers=_SDK_SCRIPT_HEADERS)


@app.get("/collector.js", tags=["SDK"], include_in_schema=False)
@app.get("/static/collector.js", tags=["SDK"], include_in_schema=False)
def get_collector_legacy():
    """Legacy alias redirecting to /sentinel.js."""
    return RedirectResponse(
        url="/sentinel.js",
        status_code=301,
        headers={
            "Cache-Control": "public, max-age=3600",
            "Access-Control-Allow-Origin": "*",
            "Cross-Origin-Resource-Policy": "cross-origin",
        },
    )


# Health Check Endpoints
@app.get("/healthz", tags=["Health"])
def health_check():
    """Liveness health check with runtime framework metadata."""
    return {
        "status": "healthy",
        "service": "WebSense API",
        "version": settings.APP_VERSION,
        "framework": f"FastAPI v{fastapi_version}",
        "fastapi_version": fastapi_version,
        "model_version": settings.MODEL_VERSION,
    }


@app.get("/readyz", tags=["Health"])
def readiness_check():
    """Readiness probe distinguishing Healthy, Degraded (Redis fallback), and Unavailable states."""
    from apps.api.dependencies import detection_engine

    db = db_module.SessionLocal()
    try:
        snap = metrics_registry.build_operational_snapshot(
            db=db,
            ws_status=ws.ws_manager.get_status_snapshot(),
        )
    finally:
        db.close()

    comps = snap["components"]
    db_info = comps["database"]
    redis_info = comps["redis"]
    rt_info = comps["realtime"]
    wh_info = comps["webhooks"]
    db_healthy = db_info["status"] == "healthy"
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

    condition = snap["condition"]
    if not db_healthy:
        ready_status = "unavailable"
        http_code = 503
    elif condition == "degraded":
        ready_status = "degraded"
        http_code = 200
    else:
        ready_status = "ready"
        http_code = 200

    ml_health = detection_engine.ml_health_status()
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
        "worker_id": snap["worker_id"],
        "workers_active": snap["workers_active"],
        "database": "connected" if db_healthy else "error",
        "database_backend": db_info["backend"],
        "database_latency_ms": db_info["latency_ms"],
        "schema_version": db_info["schema_version"],
        "rate_limit_backend": current_shared_backend_name(),
        "replay_backend": getattr(detection_engine.replay, "backend_name", "memory"),
        "redis": redis_info,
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
def observability_summary(admin: AdminPrincipal = Depends(require_permission("system.health.read"))):
    """Admin-authenticated cross-worker operational telemetry & health summary."""
    from apps.api.dependencies import detection_engine

    db = db_module.SessionLocal()
    try:
        snap = metrics_registry.build_operational_snapshot(
            db=db,
            ws_status=ws.ws_manager.get_status_snapshot(),
        )
    finally:
        db.close()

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

    return {
        "condition": snap["condition"],
        "worker_id": snap["worker_id"],
        "workers_active": snap["workers_active"],
        "workers": snap["workers"],
        "components": {
            **snap["components"],
            "ml_engine": {
                "status": detection_engine.ml_health_status()["status"],
                "model_trained": ml_trained,
                "model_name": ml_name,
                "model_version": settings.MODEL_VERSION,
                "init_status": detection_engine.ml_health_status()["init_status"],
                "ml_init_error": detection_engine.ml_health_status()["ml_init_error"],
                "ml_init_warning": detection_engine.ml_health_status()["ml_init_warning"],
                "integrity_failure": detection_engine.ml_health_status()["integrity_failure"],
            },
        },
        "http": {
            "requests_total": snap["http"]["requests_total"],
            "errors_total": snap["http"]["errors_total"],
            "error_rate_pct": snap["http"]["error_rate_pct"],
            "avg_latency_ms": snap["http"]["avg_latency_ms"],
            "p50_latency_ms": snap["http"]["p50_latency_ms"],
            "p95_latency_ms": snap["http"]["p95_latency_ms"],
        },
        "detection": {
            "classifications": snap["detection"]["classifications"],
            "total_classified": snap["detection"]["total_classified"],
            "avg_latency_ms": snap["detection"]["avg_latency_ms"],
            "layer_avg_ms": snap["detection"]["layer_avg_ms"],
        },
        "replay_cache": {
            "backend": getattr(detection_engine.replay, "backend_name", "memory"),
            "count": replay_count,
            "capacity": replay_capacity,
        },
        "collector_throttle_ms": 25,
    }


# Web Page Routes
@app.get("/", response_class=HTMLResponse, tags=["Web"])
def root():
    """Redirect root to the WebSense dashboard."""
    return RedirectResponse(url="/dashboard")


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
            "mfa_pending": bool(pending and pending.is_mfa_pending),
        },
        headers={
            "Cache-Control": "no-store, max-age=0",
            "X-Frame-Options": "DENY",
        },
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
        },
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


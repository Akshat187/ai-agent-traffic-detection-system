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
from fastapi.responses import HTMLResponse, RedirectResponse, FileResponse, PlainTextResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import text

import packages.database.db as db_module
from packages.database.models import SessionRecord, SiteRecord
from apps.api.auth import (
    AdminLoginRedirectException,
    AdminPrincipal,
    LEGACY_DEFAULT_SITE_KEYS,
    authenticate_connection,
    generate_site_api_key,
    hash_site_api_key,
    mask_site_api_key,
    password_login_configured,
    record_audit_log,
    require_admin_page,
)
from apps.api.config import settings
from apps.api.distributed import current_shared_backend_name
from apps.api.observability import configure_structured_logging, metrics_registry
from apps.api.routes import sessions, stats, experiments, adversarial, seed, sites, ws, model, webhooks
from apps.api.routes.auth import auth_router, audit_router
from apps.api.routes.sessions import _origin_matches_allowed_origins
from apps.api.security import resolve_bool_setting, resolve_default_site_allowed_origins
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
    extension_origin_policy = (
        os.getenv("EXTENSION_ALLOWED_ORIGINS", "").strip()
        or settings.EXTENSION_ALLOWED_ORIGINS
        or "chrome-extension://*"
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
            "is_active": True,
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
        if existing and enforce_existing_tightening and (existing.allowed_origins or "").strip() in ("", "*"):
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

    webhook_stop_event = asyncio.Event()
    webhook_task = asyncio.create_task(run_webhook_dispatcher_loop(webhook_stop_event))
    try:
        yield
    finally:
        webhook_stop_event.set()
        try:
            await asyncio.wait_for(webhook_task, timeout=2.5)
        except asyncio.TimeoutError:
            webhook_task.cancel()
        except Exception:
            pass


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

    response = await call_next(request)

    if origin and not is_sdk_script:
        if is_sdk_ingest:
            if response.status_code < 400:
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
        response.headers.setdefault("X-Frame-Options", "DENY" if path.startswith(("/api/", "/login")) else "SAMEORIGIN")
        content_type = response.headers.get("content-type", "").lower()
        if content_type.startswith("text/html"):
            frame_ancestors = "'none'" if path == "/login" else "'self'"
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
    metrics_registry.record_http(method, response.status_code)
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
    return RedirectResponse(
        url=f"/login?next={exc.next_path}",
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
    """Readiness probe reporting live DB, ML model, and replay cache state."""
    from apps.api.dependencies import detection_engine

    db_status = "disconnected"
    db_backend = "Unknown"
    webhook_counts = {"pending": 0, "retrying": 0, "delivering": 0, "delivered": 0, "failed": 0}
    db = db_module.SessionLocal()
    try:
        db.execute(text("SELECT 1"))
        db_status = "connected"
        dialect = db.get_bind().dialect.name if db.get_bind() is not None else "unknown"
        db_backend = "PostgreSQL" if "postgres" in dialect else ("SQLite" if "sqlite" in dialect else dialect.title())
        webhook_counts = summarize_webhook_counts(db)
        schema_version = db_module.get_schema_revision(db.get_bind())
    except Exception:
        db_status = "error"
        schema_version = "unknown"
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
        "status": "ready" if db_status == "connected" else "degraded",
        "database": db_status,
        "database_backend": db_backend,
        "schema_version": schema_version,
        "rate_limit_backend": current_shared_backend_name(),
        "replay_backend": getattr(detection_engine.replay, "backend_name", "memory"),
        "model_version": settings.MODEL_VERSION,
        "model_name": ml_name,
        "model_trained": ml_trained,
        "ml_init_status": getattr(detection_engine, "ml_init_status", "unknown"),
        "replay_cache_count": replay_count,
        "replay_cache_capacity": replay_capacity,
        "webhook_queue": webhook_counts,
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
    if cleaned.startswith("/") and not cleaned.startswith("//"):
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
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={
            "request": request,
            "next_path": safe_next,
            "password_configured": password_login_configured(),
        },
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
    """Renders the WebSense Behavioral Intelligence Dashboard (Admin Authenticated)."""
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "request": request,
            "admin_username": admin.username,
            "admin_auth_method": admin.auth_method,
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


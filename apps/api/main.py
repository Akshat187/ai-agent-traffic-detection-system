"""
WebSense — Web Interaction Intelligence Platform
FastAPI Application Entrypoint.
Serves REST API, static assets, and web honey-site experiences.
"""

import logging
import time
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, Request, __version__ as fastapi_version
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, RedirectResponse, FileResponse, PlainTextResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import text

import packages.database.db as db_module
from packages.database.models import SessionRecord, SiteRecord
from apps.api.config import settings
from apps.api.observability import configure_structured_logging, metrics_registry
from apps.api.routes import sessions, stats, experiments, adversarial, seed, sites, ws, model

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
    """Provisions default sites if not already present."""
    default_sites = [
        {
            "site_id": settings.DEFAULT_SITE_ID,
            "name": "Meridian Honey-Suite (Official)",
            "allowed_origins": "*",
            "api_key": "ws_live_meridian_default_key_2026",
            "is_active": True,
        },
        {
            "site_id": settings.EXTENSION_SITE_ID,
            "name": "WebSense Chrome Extension",
            "allowed_origins": "*",
            "api_key": "ws_live_chrome_ext_default_key",
            "is_active": True,
        },
    ]
    for site_data in default_sites:
        existing = db.query(SiteRecord).filter(SiteRecord.site_id == site_data["site_id"]).first()
        if not existing:
            db.add(SiteRecord(**site_data))
    db.commit()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Initializes database on startup.
    Runs label migration and provisions default sites.
    Seeds minimal demo data if the database is empty.
    """
    db_module.init_db()
    db = db_module.SessionLocal()
    try:
        # Phase 1: Migrate any legacy labels
        migrated = _migrate_legacy_labels(db)
        if migrated > 0:
            print(f"[WebSense] Label migration complete — {migrated} rows updated.")

        # Phase 2: Ensure default sites exist
        _ensure_default_sites(db)

        # Phase 3: Seed demo data if database is empty
        count = db.query(SessionRecord).count()
        if count == 0:
            from apps.api.dependencies import detection_engine
            seed.seed_demo_data(count_per_class=10, db=db, engine=detection_engine)
            print("[WebSense] Demo dataset seeded.")
    finally:
        db.close()
    yield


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

@app.middleware("http")
async def log_request_timing(request: Request, call_next):
    """Logs every request with method, path, status code, and wall-clock duration."""
    start = time.perf_counter()
    response = await call_next(request)
    duration_ms = round((time.perf_counter() - start) * 1000, 1)
    metrics_registry.record_http(request.method, response.status_code)
    http_logger.info(
        "%s %s -> %s duration_ms=%s",
        request.method,
        request.url.path,
        response.status_code,
        duration_ms,
    )
    return response


@app.get("/metrics", tags=["Observability"])
def prometheus_metrics():
    """Exposes Prometheus-format metrics for HTTP requests, errors, verdicts, and L1-L5 latency."""
    return PlainTextResponse(
        content=metrics_registry.render_prometheus(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


# CORS Middleware (Supports external embedded sites)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=("*" not in settings.CORS_ORIGINS),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount Static Files & Templates
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

# Include API Routers
app.include_router(sessions.router)
app.include_router(stats.router)
app.include_router(experiments.router)
app.include_router(adversarial.router)
app.include_router(seed.router)
app.include_router(sites.router)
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
    db = db_module.SessionLocal()
    try:
        db.execute(text("SELECT 1"))
        db_status = "connected"
        dialect = db.get_bind().dialect.name if db.get_bind() is not None else "unknown"
        db_backend = "PostgreSQL" if "postgres" in dialect else ("SQLite" if "sqlite" in dialect else dialect.title())
    except Exception:
        db_status = "error"
    finally:
        db.close()

    ml_trained = bool(getattr(detection_engine.ml, "is_trained", False))
    ml_name = (
        detection_engine.ml.metrics.get("model_name")
        if isinstance(getattr(detection_engine.ml, "metrics", None), dict)
        else None
    ) or getattr(detection_engine.ml, "model_type", "ExtraTrees")
    replay_count = len(getattr(detection_engine.replay, "session_cache", []) or [])
    replay_capacity = int(getattr(detection_engine.replay, "max_history_size", 25))

    return {
        "status": "ready" if db_status == "connected" else "degraded",
        "database": db_status,
        "database_backend": db_backend,
        "model_version": settings.MODEL_VERSION,
        "model_name": ml_name,
        "model_trained": ml_trained,
        "ml_init_status": getattr(detection_engine, "ml_init_status", "unknown"),
        "replay_cache_count": replay_count,
        "replay_cache_capacity": replay_capacity,
        "collector_throttle_ms": 25,
    }


# Web Page Routes
@app.get("/", response_class=HTMLResponse, tags=["Web"])
def root():
    """Redirect root to the WebSense dashboard."""
    return RedirectResponse(url="/dashboard")


@app.get("/dashboard", response_class=HTMLResponse, tags=["Web"])
def render_dashboard(request: Request):
    """Renders the WebSense Behavioral Intelligence Dashboard."""
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={"request": request},
        headers={"Cache-Control": "no-store, max-age=0"},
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


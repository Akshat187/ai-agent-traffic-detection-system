"""
Pydantic v2 Schemas — WebSense Web Interaction Intelligence Platform.
"""

from typing import List, Dict, Any, Optional, Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


# Identifiers are opaque random strings created by collectors. Restricting the
# alphabet and length keeps them safe for logs, URLs and the VARCHAR(64) columns.
ID_PATTERN = r"^[A-Za-z0-9_\-:.]{1,64}$"

# Accepted task values. Supports canonical site tasks and explicit workflow aliases.
TaskName = Literal[
    "general",
    "shopping",
    "travel",
    "forum",
    "custom",
    "flight_booking",
    "ecommerce_purchase",
    "forum_post",
    "lead_form",
    "other",
]
_TASK_ALIASES = {
    "community": "forum",
    "forum_post": "forum",
    "ecommerce": "shopping",
    "ecommerce_purchase": "shopping",
    "shop": "shopping",
    "flight_booking": "travel",
    "flights": "travel",
    "lead_form": "custom",
    "other": "custom",
}

# Per-chunk event caps. A delta chunk normally holds ~5 s of events; legacy
# full-blob snapshots are capped at 600 mouse events by the old collectors.
MAX_MOUSE_EVENTS_PER_CHUNK = 5000
MAX_KEYBOARD_EVENTS_PER_CHUNK = 2000
MAX_SCROLL_EVENTS_PER_CHUNK = 2000
MAX_CLICK_EVENTS_PER_CHUNK = 1000
MAX_TASK_ACTIONS_PER_CHUNK = 500

# Unix timestamps below this are seconds, above are milliseconds.
_UNIX_MS_THRESHOLD = 1e11


def normalize_task(value: Any) -> Any:
    """Lower-cases task names and maps legacy aliases; leaves validation to Literal."""
    if value is None:
        return "general"
    if isinstance(value, str):
        v = value.strip().lower()
        return _TASK_ALIASES.get(v, v)
    return value


class MouseEventSchema(BaseModel):
    x: float
    y: float
    t: float  # ms since session start
    type: str = Field("move", max_length=16)  # move, down, up


class KeyboardEventSchema(BaseModel):
    t: float  # ms since session start
    interval: float = 0.0  # inter-key latency
    hold: float = 0.0      # key hold duration
    is_paste: bool = False
    is_trusted: bool = True
    is_programmatic: bool = False
    input_type: Optional[str] = Field(default=None, max_length=64)
    length_delta: Optional[int] = None


class ScrollEventSchema(BaseModel):
    t: float
    scroll_y: float
    delta_y: float = 0.0


class ClickEventSchema(BaseModel):
    x: float
    y: float
    t: float
    target_category: str = Field("general", max_length=64)
    is_trusted: bool = True


class BrowserSignalsSchema(BaseModel):
    webdriver: bool = False
    pointer_type: Optional[str] = Field("mouse", max_length=32)
    screen_width: int = 1920
    screen_height: int = 1080
    viewport_width: int = 1280
    viewport_height: int = 720
    device_pixel_ratio: float = 1.0
    touch_support: bool = False
    hardware_concurrency: Optional[int] = 4
    platform: Optional[str] = Field("Win32", max_length=64)
    language: Optional[str] = Field("en-US", max_length=32)
    user_agent: Optional[str] = Field("", max_length=512)
    timezone_offset: Optional[int] = 0


class TaskActionSchema(BaseModel):
    action: str = Field(..., max_length=64)
    t: float
    details: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("details")
    @classmethod
    def _bound_details(cls, v: Dict[str, Any]) -> Dict[str, Any]:
        # Unbounded nested details are a storage/DoS vector (500 actions/chunk).
        import json as _json

        if len(_json.dumps(v, default=str)) > 4096:
            raise ValueError("task action details too large (max 4096 bytes serialized)")
        return v


class ClientContextSchema(BaseModel):
    tab_id: str = Field("", max_length=64)
    page_path: str = Field("", max_length=512)
    page_title: str = Field("", max_length=256)
    page_url: str = Field("", max_length=512)
    page_host: str = Field("", max_length=256)
    referrer_path: str = Field("", max_length=512)
    visibility_state: str = Field("visible", max_length=16)
    transmission_seq: int = 1
    sdk_version: str = Field("", max_length=64)
    collector: str = Field("", max_length=16)  # "sdk" | "ext" | "" (legacy)
    chain_status: str = Field("complete", max_length=64)
    pending_previous_visit_id: str = Field("", max_length=64)


class SiteCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=128)
    allowed_origins: str = Field(..., min_length=1, max_length=512, description="Comma-separated allowed domains e.g. https://example.com,http://localhost:3000")
    webhook_url: Optional[str] = Field(default=None, max_length=512)
    risk_threshold: int = Field(default=80, ge=0, le=100)
    enforcement_mode: Literal["monitor", "challenge", "block"] = "monitor"


class SiteUpdateRequest(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=128)
    allowed_origins: Optional[str] = Field(default=None, max_length=512)
    webhook_url: Optional[str] = Field(default=None, max_length=512)
    risk_threshold: Optional[int] = Field(default=None, ge=0, le=100)
    enforcement_mode: Optional[Literal["monitor", "challenge", "block"]] = None
    is_active: Optional[bool] = None


class SiteResponse(BaseModel):
    site_id: str
    name: str
    allowed_origins: str
    api_key: Optional[str] = None
    api_key_preview: Optional[str] = None
    webhook_url: Optional[str] = None
    risk_threshold: int = 80
    enforcement_mode: str = "monitor"
    is_active: bool = True
    ownership_status: str = "legacy_unverified"
    ownership_verified_at: Optional[str] = None
    ownership_dns_name: Optional[str] = None
    created_at: str
    total_sessions: int = 0
    embed_snippet: str = ""


class AuditLogEntryResponse(BaseModel):
    id: int
    actor: str
    auth_method: str
    action: str
    target_type: Optional[str] = None
    target_id: Optional[str] = None
    details: Dict[str, Any] = Field(default_factory=dict)
    client_ip: Optional[str] = None
    created_at: str


class AuditLogListResponse(BaseModel):
    logs: List[AuditLogEntryResponse]
    total: int


class SessionFeedbackRequest(BaseModel):
    analyst_label: Optional[Literal["HUMAN", "TRADITIONAL_AUTOMATION", "AGENTIC_AI", "UNCERTAIN"]] = None
    is_correct: Optional[bool] = None
    mark_disputed: bool = False
    notes: str = Field(default="", max_length=1000)


class SessionFeedbackResponse(BaseModel):
    id: int
    session_id: str
    predicted_label: Optional[str] = None
    analyst_label: str
    is_correct: Optional[bool] = None
    trust_status: str = "REVIEWED"
    provenance: str = "analyst_review"
    reviewer: Optional[str] = None
    label_confidence: float = 0.9
    notes: str
    created_at: str


class StudyConsentRequest(BaseModel):
    consent_granted: bool
    visitor_id: Optional[str] = Field(default=None, max_length=64)
    consent_timestamp: Optional[str] = Field(default=None, max_length=64)
    consent_form_version: Optional[str] = Field(default=None, max_length=32)
    notes: str = Field(default="", max_length=500)


class StudyConsentResponse(BaseModel):
    session_id: str
    ground_truth_label: Optional[str] = None
    data_source: str
    label_trust: str
    label_provenance: str
    label_confidence: float
    verification_status: str
    consent_recorded: bool
    consent_id: int
    consent_form_version: str
    server_consented_at: str
    feedback_id: Optional[int] = None
    evidence_summary: Dict[str, Any] = Field(default_factory=dict)


class SiteListResponse(BaseModel):
    sites: List[SiteResponse]


class IngestSessionRequest(BaseModel):
    """
    One transmission from a collector.

    Identity model: ``session_id`` identifies ONE page visit (it is the same
    value as ``page_visit_id``). ``journey_id`` groups the page visits of one
    tab, ``tab_id`` (in client_context) is metadata only.

    Protocol v2 (delta): the collector sets ``seq`` (1, 2, 3 … per page visit)
    and sends only the events recorded since the previous chunk. Retries reuse
    the same ``seq``. The server stores each chunk once and rebuilds features
    from all chunks of the visit.

    Legacy (snapshot): ``seq`` is absent and the payload holds ALL events since
    page load. ``client_context.transmission_seq`` (if present) orders snapshots;
    older snapshots are ignored.
    """

    session_id: str = Field(..., pattern=ID_PATTERN)
    site_id: Optional[str] = Field(None, pattern=ID_PATTERN)
    visitor_id: Optional[str] = Field(None, pattern=ID_PATTERN)
    page_visit_id: Optional[str] = Field(None, pattern=ID_PATTERN)
    journey_id: Optional[str] = Field(None, pattern=ID_PATTERN)
    previous_visit_id: Optional[str] = Field(None, pattern=ID_PATTERN)
    pending_previous_visit_id: Optional[str] = Field(None, pattern=ID_PATTERN)
    chain_status: str = Field("complete", max_length=64)

    task: TaskName = "general"
    custom_task: Optional[str] = Field(None, max_length=64)

    # Delta protocol
    seq: Optional[int] = Field(None, ge=1, le=1_000_000)
    final: bool = False  # last chunk of this page visit (pagehide / route change)

    start_time: float  # Unix epoch, milliseconds (seconds are auto-converted)
    end_time: float
    duration_ms: float = Field(0.0, ge=0)
    # Engaged time on the page: excludes hidden-tab time and idle gaps > 60 s.
    active_duration_ms: Optional[float] = Field(None, ge=0)

    # Accepted for wire compatibility only; server ignores these on public
    # ingest (clients cannot set synthetic/source/ground-truth provenance).
    ground_truth_label: Optional[str] = None
    is_synthetic: bool = False
    data_source: str = Field("realtime_sdk", max_length=64)
    client_context: Optional[ClientContextSchema] = None

    browser_signals: BrowserSignalsSchema = Field(default_factory=BrowserSignalsSchema)
    mouse_events: List[MouseEventSchema] = Field(default_factory=list, max_length=MAX_MOUSE_EVENTS_PER_CHUNK)
    keyboard_events: List[KeyboardEventSchema] = Field(default_factory=list, max_length=MAX_KEYBOARD_EVENTS_PER_CHUNK)
    scroll_events: List[ScrollEventSchema] = Field(default_factory=list, max_length=MAX_SCROLL_EVENTS_PER_CHUNK)
    click_events: List[ClickEventSchema] = Field(default_factory=list, max_length=MAX_CLICK_EVENTS_PER_CHUNK)
    task_actions: List[TaskActionSchema] = Field(default_factory=list, max_length=MAX_TASK_ACTIONS_PER_CHUNK)

    @field_validator("task", mode="before")
    @classmethod
    def _normalize_task(cls, v: Any) -> Any:
        return normalize_task(v)

    @model_validator(mode="after")
    def _normalize(self) -> "IngestSessionRequest":
        # page_visit_id is an alias of session_id; they must agree when both are sent.
        if self.page_visit_id and self.page_visit_id != self.session_id:
            raise ValueError("page_visit_id must equal session_id")
        # Always store milliseconds. Legacy sentinel.js sent Unix seconds.
        if 0 < self.start_time < _UNIX_MS_THRESHOLD:
            self.start_time *= 1000.0
        if 0 < self.end_time < _UNIX_MS_THRESHOLD:
            self.end_time *= 1000.0
        if self.task != "custom":
            self.custom_task = None
        return self

    @property
    def is_delta(self) -> bool:
        return self.seq is not None


class ClassificationResponse(BaseModel):
    session_id: str
    predicted_label: str  # HUMAN, TRADITIONAL_AUTOMATION, AGENTIC_AI, UNCERTAIN
    confidence: float
    risk_score: float
    l1_rule_score: float
    l2_ml_pred: str
    l3_is_anomaly: bool
    l4_is_replay: bool
    l5_context_valid: bool
    contributing_signals: List[str]
    counter_signals: List[str]
    human_explanation: str
    model_version: str
    action: Literal["ALLOW", "CHALLENGE", "BLOCK"] = "ALLOW"
    advisory_only: bool = True
    enforcement_enforced_by: str = "customer_integration"
    # Layer 5 status: "valid" | "violated" | "not_applicable"
    l5_status: str = "not_applicable"
    active_duration_ms: Optional[float] = None
    # Ingest protocol outcome
    page_visit_id: Optional[str] = None
    journey_visit_count: int = 1
    seq: Optional[int] = None
    last_seq: int = 0
    duplicate: bool = False   # this seq was already stored; nothing was written
    stale: bool = False       # legacy snapshot older than the stored one; ignored
    gap: bool = False         # seq skipped ahead (missing chunks may still arrive)


class SessionSummary(BaseModel):
    session_id: str
    site_id: Optional[str] = None
    visitor_id: Optional[str]
    task: str
    start_time: float
    duration_ms: float
    data_source: str = "realtime_sdk"
    ground_truth_label: Optional[str]
    label_trust: str = "UNVERIFIED"
    label_provenance: str = "unlabeled"
    label_confidence: float = 0.0
    label_verified_at: Optional[str] = None
    predicted_label: str
    confidence: float
    risk_score: float
    is_synthetic: bool
    created_at: str
    webdriver_flag: bool
    explanation_snippet: str
    tab_id: Optional[str] = None
    page_path: Optional[str] = None
    page_title: Optional[str] = None
    transmission_seq: Optional[int] = None
    client_context: Optional[Dict[str, Any]] = None
    data_quality: str = "standard"
    # Page-visit identity (session_id == page_visit_id)
    page_visit_id: Optional[str] = None
    journey_id: Optional[str] = None
    previous_visit_id: Optional[str] = None
    journey_visit_count: int = 1
    page_url: Optional[str] = None
    custom_task: Optional[str] = None
    last_seq: int = 0
    active_duration_ms: Optional[float] = None
    updated_at: Optional[str] = None
    feedback_is_correct: Optional[bool] = None
    feedback_label: Optional[str] = None


class SessionDetailResponse(BaseModel):
    session: SessionSummary
    features: Dict[str, Any]
    verdict: Dict[str, Any]
    telemetry: Dict[str, Any]


class OverviewStatsResponse(BaseModel):
    total_sessions: int
    human_count: int
    human_pct: float
    bot_count: int = 0
    bot_pct: float = 0.0
    automation_count: int = 0
    automation_pct: float = 0.0
    ai_agent_count: int = 0
    ai_agent_pct: float = 0.0
    traditional_automation_count: int = 0
    traditional_automation_pct: float = 0.0
    agentic_ai_count: int = 0
    agentic_ai_pct: float = 0.0
    agentic_count: int = 0
    agentic_pct: float = 0.0
    uncertain_count: int = 0
    uncertain_pct: float = 0.0
    mean_confidence: float = 0.0
    mean_risk_score: float = 0.0
    avg_confidence: float = 0.0
    avg_risk_score: float = 0.0
    recent_activity: List[SessionSummary] = Field(default_factory=list)
    detection_timeline: List[Dict[str, Any]] = Field(default_factory=list)
    low_signal_count: int = 0
    demo_mode: bool = False
    demo_seed_enabled: bool = False
    synthetic_excluded: bool = False
    synthetic_session_count: int = 0
    # Phase 8 additive analytics honesty fields
    other_count: int = 0
    other_pct: float = 0.0
    high_risk_count: int = 0
    future_dated_count: int = 0
    range: str = "all"
    window_start: Optional[str] = None
    window_end: Optional[str] = None
    bucket_seconds: float = 0.0
    generated_at: Optional[str] = None


class WebhookAttemptSummary(BaseModel):
    id: int
    attempt_number: int
    worker_id: Optional[str] = None
    success: bool
    http_status: Optional[int] = None
    error_code: Optional[str] = None
    error_message: Optional[str] = None
    response_snippet: Optional[str] = None
    duration_ms: float = 0.0
    started_at: str
    finished_at: str


class WebhookDeliverySummary(BaseModel):
    id: int
    event_id: str
    site_id: str
    site_name: Optional[str] = None
    session_id: Optional[str] = None
    target_url: str
    event_type: str
    status: str
    attempt_count: int
    max_attempts: int
    last_http_status: Optional[int] = None
    last_error: Optional[str] = None
    response_snippet: Optional[str] = None
    next_attempt_at: Optional[str] = None
    last_attempt_at: Optional[str] = None
    delivered_at: Optional[str] = None
    created_at: str
    attempts: List[WebhookAttemptSummary] = Field(default_factory=list)


class WebhookAttemptListResponse(BaseModel):
    delivery_id: int
    event_id: str
    attempts: List[WebhookAttemptSummary] = Field(default_factory=list)


class WebhookDeliveryListResponse(BaseModel):
    deliveries: List[WebhookDeliverySummary] = Field(default_factory=list)
    total: int = 0
    counts: Dict[str, int] = Field(default_factory=dict)


class WebhookRetryResponse(BaseModel):
    status: str
    delivery: WebhookDeliverySummary


# ─── Multi-User Authentication & RBAC Schemas ────────────────────────────────


class MfaVerifyRequest(BaseModel):
    code: str = Field(..., min_length=6, max_length=32)


class MfaConfirmRequest(BaseModel):
    code: str = Field(..., min_length=6, max_length=16)


class MfaDisableRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=256)
    code: Optional[str] = Field(default=None, min_length=6, max_length=32)


class ProfileUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    full_name: Optional[str] = Field(default=None, min_length=1, max_length=128)
    username: Optional[str] = Field(default=None, min_length=2, max_length=128)


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=256)
    new_password: str = Field(..., min_length=10, max_length=256)
    revoke_other_sessions: bool = True


class ForgotPasswordRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=255)


class ResetPasswordRequest(BaseModel):
    token: str = Field(..., min_length=16, max_length=256)
    new_password: str = Field(..., min_length=10, max_length=256)


class PublicSignupRequest(BaseModel):
    """Public self-service sign-up. Role/site scope are server-assigned;
    extra fields (e.g. role, all_sites_access) are rejected, never honoured."""

    model_config = ConfigDict(extra="forbid")

    full_name: str = Field(..., min_length=1, max_length=128)
    username: Optional[str] = Field(default=None, min_length=3, max_length=64)
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=10, max_length=256)
    website_name: str = Field(..., min_length=1, max_length=128)
    website_origin: str = Field(..., min_length=8, max_length=512)
    accept_terms: bool = False
    captcha_token: Optional[str] = Field(default=None, max_length=4096)
    # Honeypot: real browsers leave this hidden field empty.
    company_website: Optional[str] = Field(default=None, max_length=512)


class InviteUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., min_length=3, max_length=255)
    full_name: str = Field(default="", max_length=128)
    role: Literal["super_admin", "admin", "analyst", "viewer"] = "viewer"
    site_ids: List[str] = Field(default_factory=list, max_length=100)
    all_sites_access: bool = False
    can_invite_users: bool = False


class AcceptInviteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(..., min_length=16, max_length=256)
    full_name: Optional[str] = Field(default=None, min_length=1, max_length=128)
    username: Optional[str] = Field(default=None, min_length=2, max_length=128)
    password: str = Field(..., min_length=10, max_length=256)


class UserUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    full_name: Optional[str] = Field(default=None, min_length=1, max_length=128)
    role: Optional[Literal["super_admin", "admin", "analyst", "viewer"]] = None
    status: Optional[Literal["active", "inactive", "deactivated", "suspended"]] = None
    site_ids: Optional[List[str]] = Field(default=None, max_length=100)
    all_sites_access: Optional[bool] = None
    can_invite_users: Optional[bool] = None


class RolePermissionsUpdateRequest(BaseModel):
    permissions: Dict[str, bool] = Field(..., min_length=1, max_length=128)


class UserSummaryResponse(BaseModel):
    id: str
    email: str
    username: Optional[str] = None
    full_name: str = ""
    role: str
    role_display_name: str
    hierarchy_rank: int
    status: str
    all_sites_access: bool = False
    site_ids: List[str] = Field(default_factory=list)
    can_invite_users: bool = False
    is_system_owner: bool = False
    mfa_enabled: bool = False
    mfa_required: bool = False
    last_login_at: Optional[str] = None
    last_login_ip: Optional[str] = None
    created_at: str


class InvitationSummaryResponse(BaseModel):
    id: str
    email: str
    full_name: str = ""
    role: str
    site_ids: List[str] = Field(default_factory=list)
    all_sites_access: bool = False
    can_invite_users: bool = False
    status: str
    expires_at: str
    accepted_at: Optional[str] = None
    created_at: str
    invited_by_user_id: Optional[str] = None


class UserSessionSummaryResponse(BaseModel):
    session_id: str
    device_label: str
    ip_address: Optional[str] = None
    mfa_verified: bool = False
    is_current: bool = False
    created_at: str
    last_seen_at: str
    expires_at: str

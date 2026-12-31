"""
SQLAlchemy Database Models for WebSense.
Schema v1.1 — separates raw telemetry, derived features, predictions, ground truth, and experiment metadata.
"""

from datetime import datetime, timezone
from sqlalchemy import (
    BigInteger,
    Column,
    String,
    Float,
    Integer,
    Boolean,
    DateTime,
    Text,
    ForeignKey,
    JSON,
    Index,
    PrimaryKeyConstraint,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import relationship
from packages.database.db import Base
from packages.version import MODEL_VERSION, FEATURE_SCHEMA_VERSION


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class SiteRecord(Base):
    """
    Registered client site using the SentinelTrace embeddable SDK.
    Enforces origin verification, mitigation policy, and multi-site analytics.
    """

    __tablename__ = "sites"

    site_id = Column(String(64), primary_key=True, index=True)
    name = Column(String(128), nullable=False)
    allowed_origins = Column(String(512), default="")  # Explicit origins only; empty/wildcard fails closed at ingest
    api_key = Column(String(64), nullable=True)  # Legacy plaintext slot cleared once migrated to api_key_hash
    api_key_hash = Column(String(128), nullable=True, index=True)
    api_key_prefix = Column(String(32), nullable=True)
    webhook_url = Column(String(512), nullable=True)
    risk_threshold = Column(Integer, default=80)
    enforcement_mode = Column(String(16), default="monitor")  # monitor | challenge | block
    is_active = Column(Boolean, default=True)
    created_by_user_id = Column(String(64), nullable=True, index=True)
    ownership_status = Column(String(32), nullable=False, default="legacy_unverified", index=True)
    ownership_verified_at = Column(DateTime, nullable=True)
    ownership_token_hash = Column(String(128), nullable=True)
    ownership_token_created_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=_utcnow)

    sessions = relationship("SessionRecord", back_populates="site", cascade="all, delete-orphan")
    user_access = relationship("UserSiteAccess", back_populates="site", cascade="all, delete-orphan")


class AdminAuditLog(Base):
    """
    Immutable security audit trail capturing admin authentication and management mutations.
    Secrets (passwords, raw API keys) must never be written into details.
    """

    __tablename__ = "admin_audit_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    actor = Column(String(128), nullable=False, index=True)
    actor_user_id = Column(String(64), nullable=True, index=True)
    auth_method = Column(String(32), nullable=False)  # cookie | api_key | login_form | system
    action = Column(String(64), nullable=False, index=True)
    target_type = Column(String(64), nullable=True)
    target_id = Column(String(128), nullable=True)
    target_user_id = Column(String(64), nullable=True, index=True)
    status = Column(String(16), nullable=False, default="success")
    details = Column(JSON, default=dict)
    client_ip = Column(String(64), nullable=True)
    user_agent = Column(String(256), nullable=True)
    created_at = Column(DateTime, default=_utcnow, index=True)


class SessionFeedback(Base):
    """
    Analyst label overrides & verdict verifications for active learning and live accuracy.
    """

    __tablename__ = "session_feedback"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(String(64), ForeignKey("sessions.session_id", ondelete="CASCADE"), index=True, nullable=False)
    predicted_label = Column(String(32), nullable=True)
    analyst_label = Column(String(32), nullable=False)
    is_correct = Column(Boolean, nullable=True)
    trust_status = Column(String(24), default="REVIEWED", index=True)  # VERIFIED | REVIEWED | UNVERIFIED | DISPUTED | SYNTHETIC
    provenance = Column(String(64), default="analyst_review")
    reviewer = Column(String(128), nullable=True)
    label_confidence = Column(Float, default=0.9)
    notes = Column(Text, default="")
    created_at = Column(DateTime, default=_utcnow, index=True)


class ConsentRecord(Base):
    """
    Server-authoritative record for consented real-human study submissions.
    Unique per session_id to prevent duplicate consent tagging or replay forgery.
    """

    __tablename__ = "consent_records"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(
        String(64),
        ForeignKey("sessions.session_id", ondelete="CASCADE"),
        unique=True,
        index=True,
        nullable=False,
    )
    visitor_id = Column(String(64), index=True, nullable=True)
    site_id = Column(String(64), nullable=False, index=True)
    consent_granted = Column(Boolean, default=True, nullable=False)
    consent_form_version = Column(String(32), nullable=False, default="study_consent_v1.0")
    client_consent_timestamp = Column(String(64), nullable=True)
    server_consented_at = Column(DateTime, default=_utcnow, nullable=False, index=True)
    verification_status = Column(String(24), nullable=False, default="VERIFIED", index=True)  # VERIFIED | DISPUTED
    rejection_reason = Column(Text, nullable=True)
    evidence_summary = Column(JSON, default=dict)
    client_ip_hash = Column(String(64), nullable=True)
    user_agent = Column(String(512), nullable=True)

    session = relationship("SessionRecord", back_populates="consent_record")


class SessionRecord(Base):
    """
    Core session record. ONE ROW PER PAGE VISIT (session_id == page_visit_id).
    journey_id groups the page visits of one tab; tab_id is metadata only.
    data_source: 'realtime_sdk' | 'chrome_extension' | 'synthetic_demo' | ...
    """

    __tablename__ = "sessions"

    session_id = Column(String(64), primary_key=True, index=True)
    site_id = Column(String(64), ForeignKey("sites.site_id"), index=True, nullable=True)
    visitor_id = Column(String(64), index=True, nullable=True)

    # general | shopping | travel | forum | custom  (validated at ingest)
    task = Column(String(64), default="general", index=True)
    custom_task = Column(String(64), nullable=True)

    # Unix epoch milliseconds (ingest normalizes legacy seconds)
    start_time = Column(Float, nullable=True)
    end_time = Column(Float, nullable=True)
    duration_ms = Column(Float, default=0.0)
    active_ms = Column(Float, nullable=True)  # engaged time reported by the collector
    user_agent = Column(String(512), nullable=True)
    ip_hash = Column(String(64), nullable=True)

    # Provenance — always set so dashboard can label DEMO DATA vs LIVE SDK clearly
    data_source = Column(String(64), default="realtime_sdk", index=True)

    # Ground truth and verification provenance
    ground_truth_label = Column(String(32), nullable=True, index=True)
    label_trust = Column(String(24), default="UNVERIFIED", index=True)  # VERIFIED | REVIEWED | UNVERIFIED | DISPUTED | SYNTHETIC
    label_provenance = Column(String(64), default="unlabeled", index=True)
    label_confidence = Column(Float, default=0.0)
    label_verified_at = Column(DateTime, nullable=True)
    is_synthetic = Column(Boolean, default=False)

    # Final classification
    predicted_label = Column(String(32), default="UNCERTAIN", index=True)
    confidence = Column(Float, default=0.0)
    risk_score = Column(Float, default=0.0)

    # Versioning — every prediction records which model produced it
    model_version = Column(String(64), default=MODEL_VERSION)
    feature_schema_version = Column(String(16), default=FEATURE_SCHEMA_VERSION)

    # Page-visit identity
    journey_id = Column(String(64), index=True, nullable=True)
    previous_visit_id = Column(String(64), nullable=True)
    page_url = Column(String(512), nullable=True)

    # Tab / page identification metadata from client_context
    tab_id = Column(String(64), index=True, nullable=True)
    page_path = Column(String(256), nullable=True)
    page_title = Column(String(256), nullable=True)
    transmission_seq = Column(Integer, default=1)  # kept for API compat; == last_seq
    client_context = Column(JSON, nullable=True)

    # Ingest protocol state: highest accepted seq for this page visit
    last_seq = Column(Integer, nullable=False, default=0)

    created_at = Column(DateTime, default=_utcnow, index=True)
    updated_at = Column(DateTime, default=_utcnow, index=True)
    # Data quality flag: 'standard' | 'low_signal' (e.g. near-empty sessions with insufficient events)
    data_quality = Column(String(32), default="standard", index=True)

    @property
    def page_visit_id(self) -> str:
        return self.session_id

    @property
    def is_final(self) -> bool:
        return any(bool(c.is_final) for c in self.chunks)

    __table_args__ = (
        Index("ix_sessions_site_visitor_start", "site_id", "visitor_id", "start_time"),
        Index("ix_sessions_site_page", "site_id", "page_path"),
    )

    # Relationships
    site = relationship("SiteRecord", back_populates="sessions")
    telemetry = relationship(
        "RawTelemetry", back_populates="session", uselist=False, cascade="all, delete-orphan"
    )
    features = relationship(
        "FeatureRecord", back_populates="session", uselist=False, cascade="all, delete-orphan"
    )
    verdict = relationship(
        "DetectionVerdict", back_populates="session", uselist=False, cascade="all, delete-orphan"
    )
    chunks = relationship(
        "TelemetryChunk", back_populates="session", cascade="all, delete-orphan",
        order_by="TelemetryChunk.seq", lazy="dynamic",
    )
    verdict_history = relationship(
        "VerdictHistory", back_populates="session", cascade="all, delete-orphan",
        order_by="VerdictHistory.seq", lazy="dynamic",
    )
    feedbacks = relationship(
        "SessionFeedback",
        backref="session",
        cascade="all, delete-orphan",
        order_by="SessionFeedback.created_at.desc()",
    )
    consent_record = relationship(
        "ConsentRecord",
        back_populates="session",
        uselist=False,
        cascade="all, delete-orphan",
    )


class TelemetryChunk(Base):
    """
    One accepted transmission for a page visit. (session_id, seq) is unique, which
    makes ingest idempotent: a retried chunk can never be stored twice.

    kind: 'delta'    — events recorded since the previous chunk (protocol v2)
          'snapshot' — all events since page load (legacy collectors)
    payload holds the privacy-filtered event lists + browser_signals.
    """

    __tablename__ = "telemetry_chunks"

    session_id = Column(String(64), ForeignKey("sessions.session_id", ondelete="CASCADE"), nullable=False)
    seq = Column(Integer, nullable=False)
    kind = Column(String(16), nullable=False, default="delta")
    is_final = Column(Boolean, default=False)
    event_count = Column(Integer, default=0)
    received_at = Column(DateTime, default=_utcnow)
    payload = Column(JSON, nullable=True)

    __table_args__ = (PrimaryKeyConstraint("session_id", "seq", name="pk_telemetry_chunks"),)

    session = relationship("SessionRecord", back_populates="chunks")

    @property
    def final(self) -> bool:
        return bool(self.is_final)


class VerdictHistory(Base):
    """Verdict after each accepted chunk — gives the per-visit confidence timeline."""

    __tablename__ = "verdict_history"

    session_id = Column(String(64), ForeignKey("sessions.session_id", ondelete="CASCADE"), nullable=False)
    seq = Column(Integer, nullable=False)
    label = Column(String(32))
    confidence = Column(Float, default=0.0)
    risk_score = Column(Float, default=0.0)
    event_count = Column(Integer, default=0)
    evidence = Column(JSON, nullable=True)  # {contributing: [...], counter: [...], l5_status}
    model_version = Column(String(64), default=MODEL_VERSION)
    created_at = Column(DateTime, default=_utcnow, index=True)

    __table_args__ = (PrimaryKeyConstraint("session_id", "seq", name="pk_verdict_history"),)

    session = relationship("SessionRecord", back_populates="verdict_history")


class RawTelemetry(Base):
    """
    Raw client-side telemetry.  Keyboard events store ONLY timing metadata —
    never character content, never passwords.
    """

    __tablename__ = "raw_telemetry"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(String(64), ForeignKey("sessions.session_id"), unique=True, index=True)

    mouse_events = Column(JSON, nullable=True)     # [{x, y, t, type}, ...]
    keyboard_events = Column(JSON, nullable=True)  # [{t, interval, hold, is_paste}, ...] NO CHARACTERS
    scroll_events = Column(JSON, nullable=True)    # [{t, scroll_y, delta_y}, ...]
    click_events = Column(JSON, nullable=True)     # [{x, y, t, target_category}, ...]
    browser_signals = Column(JSON, nullable=True)  # {webdriver, screen_w, screen_h, ...}
    task_actions = Column(JSON, nullable=True)     # [{action, t, details}, ...]

    session = relationship("SessionRecord", back_populates="telemetry")


class FeatureRecord(Base):
    """
    Extracted numerical behavioral features.  These are the inputs to the ML classifier.
    Separating features from raw telemetry allows recomputation without re-ingestion.
    """

    __tablename__ = "features"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(String(64), ForeignKey("sessions.session_id"), unique=True, index=True)

    # Mouse kinematics
    mouse_mean_velocity = Column(Float, default=0.0)
    mouse_velocity_std = Column(Float, default=0.0)
    mouse_acceleration_std = Column(Float, default=0.0)
    mouse_jerk_mean = Column(Float, default=0.0)
    mouse_straightness_ratio = Column(Float, default=1.0)
    mouse_micro_corrections = Column(Integer, default=0)
    mouse_direction_changes = Column(Integer, default=0)
    mouse_pause_ratio = Column(Float, default=0.0)
    mouse_low_speed_ratio = Column(Float, default=0.0)

    # Keyboard timing (NO character content)
    key_mean_latency = Column(Float, default=0.0)
    key_latency_std = Column(Float, default=0.0)
    key_latency_cv = Column(Float, default=0.0)   # CV = std/mean; bots → near 0
    key_mean_hold_time = Column(Float, default=0.0)
    key_paste_count = Column(Integer, default=0)

    # Scroll dynamics
    scroll_velocity_mean = Column(Float, default=0.0)
    scroll_velocity_std = Column(Float, default=0.0)
    scroll_discrete_jump_ratio = Column(Float, default=0.0)

    # Interaction timing
    interaction_first_action_delay = Column(Float, default=0.0)
    interaction_click_interval_std = Column(Float, default=0.0)
    interaction_density = Column(Float, default=0.0)

    # Browser environment
    webdriver_flag = Column(Boolean, default=False)

    # Full feature vector (JSON) for ML and ablation experiments
    all_features_json = Column(JSON, nullable=True)

    session = relationship("SessionRecord", back_populates="features")


class DetectionVerdict(Base):
    """
    Layer-by-layer detection results and explainability output.
    """

    __tablename__ = "detection_verdicts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(String(64), ForeignKey("sessions.session_id"), unique=True, index=True)

    # Layer 1: Rules
    l1_rule_score = Column(Float, default=0.0)
    l1_flags = Column(JSON, default=list)

    # Layer 2: Behavioral ML
    l2_ml_pred = Column(String(32), default="UNCERTAIN")
    l2_ml_confidence = Column(Float, default=0.0)
    l2_ml_probabilities = Column(JSON, default=dict)

    # Layer 3: Anomaly Detection
    l3_anomaly_score = Column(Float, default=0.0)
    l3_is_anomaly = Column(Boolean, default=False)

    # Layer 4: Trajectory Replay Defense
    l4_replay_similarity = Column(Float, default=0.0)
    l4_matched_session_id = Column(String(64), nullable=True)
    l4_is_replay = Column(Boolean, default=False)

    # Layer 5: Contextual Validation
    l5_context_valid = Column(Boolean, default=True)
    l5_context_violations = Column(JSON, default=list)
    l5_status = Column(String(16), default="not_applicable")  # valid | violated | not_applicable

    # Unified decision
    final_verdict = Column(String(32), default="UNCERTAIN")
    confidence = Column(Float, default=0.0)
    risk_score = Column(Float, default=0.0)

    # Explainability
    contributing_signals = Column(JSON, default=list)
    counter_signals = Column(JSON, default=list)
    human_explanation = Column(Text, default="")
    model_version = Column(String(64), default=MODEL_VERSION)

    session = relationship("SessionRecord", back_populates="verdict")


class ExperimentRecord(Base):
    """
    Stores metadata and metrics from each experiment run.
    Every field required for full reproducibility.
    """

    __tablename__ = "experiment_records"

    id = Column(String(64), primary_key=True)
    name = Column(String(128), index=True)
    description = Column(Text, nullable=True)

    # Reproducibility fields
    dataset_version = Column(String(64), nullable=True)   # hash/label of dataset used
    random_seed = Column(Integer, default=42)
    training_config = Column(JSON, default=dict)          # model hyperparameters
    feature_set = Column(String(64))                      # browser_only / mouse_only / combined / etc.

    # Model info
    model_name = Column(String(64))
    model_version = Column(String(64), default=MODEL_VERSION)

    # Metrics — all computed from REAL evaluation, never hardcoded
    accuracy = Column(Float, default=0.0)
    precision_macro = Column(Float, default=0.0)
    recall_macro = Column(Float, default=0.0)
    f1_macro = Column(Float, default=0.0)
    per_class_metrics = Column(JSON, default=dict)
    confusion_matrix = Column(JSON, default=list)
    feature_importance = Column(JSON, default=list)

    sample_size = Column(Integer, default=0)
    train_size = Column(Integer, default=0)
    test_size = Column(Integer, default=0)

    created_at = Column(DateTime, default=_utcnow)
    notes = Column(Text, nullable=True)


class WebhookDelivery(Base):
    """
    Durable outbox & delivery log for outgoing security webhooks.
    Persists event payload and event_id prior to HTTP delivery so retries and
    restarts never drop notifications and receiving endpoints can deduplicate.
    """

    __tablename__ = "webhook_deliveries"

    id = Column(Integer, primary_key=True, autoincrement=True)
    event_id = Column(String(64), unique=True, index=True, nullable=False)
    site_id = Column(String(64), ForeignKey("sites.site_id", ondelete="CASCADE"), index=True, nullable=False)
    session_id = Column(String(64), ForeignKey("sessions.session_id", ondelete="CASCADE"), index=True, nullable=True)
    target_url = Column(String(512), nullable=False)
    target_url_redacted = Column(String(512), nullable=False)
    event_type = Column(String(48), nullable=False, default="session.high_risk")
    payload = Column(JSON, nullable=False, default=dict)
    status = Column(String(24), nullable=False, default="pending", index=True)  # pending | delivering | retrying | delivered | failed
    attempt_count = Column(Integer, nullable=False, default=0)
    max_attempts = Column(Integer, nullable=False, default=5)
    next_attempt_at = Column(DateTime, nullable=True, index=True)
    last_attempt_at = Column(DateTime, nullable=True)
    delivered_at = Column(DateTime, nullable=True)
    last_http_status = Column(Integer, nullable=True)
    last_error = Column(Text, nullable=True)
    response_snippet = Column(Text, nullable=True)
    locked_by = Column(String(64), nullable=True)
    locked_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=_utcnow, nullable=False, index=True)
    updated_at = Column(DateTime, default=_utcnow, nullable=False)

    __table_args__ = (
        Index("ix_wh_status_next_attempt", "status", "next_attempt_at"),
        Index("ix_wh_site_created", "site_id", "created_at"),
    )

    attempts = relationship(
        "WebhookDeliveryAttempt",
        back_populates="delivery",
        cascade="all, delete-orphan",
        order_by="WebhookDeliveryAttempt.attempt_number.asc()",
    )


class WebhookDeliveryAttempt(Base):
    """Per-attempt audit record for each outbound webhook delivery try."""

    __tablename__ = "webhook_delivery_attempts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    delivery_id = Column(
        Integer,
        ForeignKey("webhook_deliveries.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    attempt_number = Column(Integer, nullable=False)
    worker_id = Column(String(64), nullable=True)
    started_at = Column(DateTime, nullable=False, default=_utcnow)
    finished_at = Column(DateTime, nullable=False, default=_utcnow)
    duration_ms = Column(Float, nullable=False, default=0.0)
    success = Column(Boolean, nullable=False, default=False)
    http_status = Column(Integer, nullable=True)
    error_code = Column(String(64), nullable=True)
    error_message = Column(Text, nullable=True)
    response_snippet = Column(Text, nullable=True)

    __table_args__ = (
        Index("ix_wh_attempts_delivery_num", "delivery_id", "attempt_number"),
    )

    delivery = relationship("WebhookDelivery", back_populates="attempts")


class RateLimitBucket(Base):
    """
    Coordination row per (namespace, bucket_key) so DB-backed sliding-window checks
    serialize atomically via row lock (SELECT ... FOR UPDATE on Postgres; immediate UPDATE on SQLite).
    """

    __tablename__ = "rate_limit_buckets"

    namespace = Column(String(48), nullable=False)
    bucket_key = Column(String(160), nullable=False)
    updated_at_ms = Column(Float, nullable=False, default=0.0)

    __table_args__ = (
        PrimaryKeyConstraint("namespace", "bucket_key", name="pk_rate_limit_buckets"),
    )


class RateLimitEntry(Base):
    """
    Database-backed sliding-window counter fallback shared across API workers
    when REDIS_URL is not configured.
    """

    __tablename__ = "rate_limit_entries"

    id = Column(Integer, primary_key=True, autoincrement=True)
    namespace = Column(String(48), nullable=False, index=True)
    bucket_key = Column(String(160), nullable=False, index=True)
    created_at_ms = Column(Float, nullable=False, index=True)

    __table_args__ = (
        Index("ix_rl_ns_key_ts", "namespace", "bucket_key", "created_at_ms"),
    )


class RevokedSessionNonce(Base):
    """Shared store for logged-out admin cookie nonces across workers and restarts."""

    __tablename__ = "revoked_session_nonces"

    nonce = Column(String(64), primary_key=True)
    expires_at_ts = Column(Integer, nullable=False, index=True)
    created_at = Column(DateTime, default=_utcnow, nullable=False)


class ReplayTrajectoryRecord(Base):
    """
    Shared Layer-4 trajectory replay cache entries persisted across workers
    (used directly or as durable fallback when REDIS_URL is unset).
    """

    __tablename__ = "replay_trajectories"

    session_id = Column(String(64), primary_key=True)
    scope = Column(String(64), nullable=False, default="global", index=True)
    aspect_ratio = Column(Float, nullable=False, default=1.0)
    event_count = Column(Integer, nullable=False, default=0)
    straightness = Column(Float, nullable=False, default=0.0)
    endpoints = Column(JSON, nullable=False, default=list)
    resampled = Column(JSON, nullable=False, default=list)
    created_at = Column(DateTime, default=_utcnow, nullable=False, index=True)

    __table_args__ = (
        Index("ix_replay_scope_created", "scope", "created_at"),
    )


class RuntimeConfigEntry(Base):
    """Shared runtime threshold/model configuration synchronized across workers."""

    __tablename__ = "runtime_config"

    key = Column(String(64), primary_key=True)
    value = Column(JSON, nullable=False, default=dict)
    version = Column(Integer, nullable=False, default=1)
    updated_at = Column(DateTime, default=_utcnow, nullable=False)


class RealtimeEventRecord(Base):
    """
    Durable shared WebSocket event log & transactional outbox.

    Stores only sanitized operational verdict fields (never raw kinematics or PII).
    Used as the durable source of truth across:
      - Cross-worker fan-out (with Redis Pub/Sub providing low-latency wakeups)
      - Cursor-paginated reconnect catch-up and ACK-backed replay recovery
    """

    __tablename__ = "realtime_events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    event_id = Column(String(64), nullable=False, unique=True, index=True)
    event_type = Column(String(48), nullable=False, default="session.classified")
    site_id = Column(String(64), nullable=True, index=True)
    session_id = Column(String(64), nullable=True, index=True)
    sequence_key = Column(String(160), nullable=True, index=True)
    commit_seq = Column(BigInteger, nullable=True)
    is_alert = Column(Boolean, nullable=False, default=False, index=True)
    origin_worker = Column(String(80), nullable=False)
    payload = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime, default=_utcnow, nullable=False, index=True)
    expires_at = Column(DateTime, nullable=True, index=True)

    __table_args__ = (
        Index("ix_rt_created_id", "created_at", "id"),
        Index("ix_rt_alert_id", "is_alert", "id"),
        Index("ix_rt_site_id_id", "site_id", "id"),
        Index("ix_rt_commit_seq", "commit_seq", unique=True),
        Index("ix_rt_site_commit_seq", "site_id", "commit_seq"),
        Index(
            "ix_rt_unpromoted",
            "id",
            postgresql_where=text("commit_seq IS NULL"),
            sqlite_where=text("commit_seq IS NULL"),
        ),
    )


class RealtimeDeliverySequence(Base):
    """Single-row monotonic commit sequence counter resilient to event pruning."""

    __tablename__ = "realtime_delivery_seq"

    id = Column(Integer, primary_key=True)
    last_commit_seq = Column(BigInteger, nullable=False, default=0)
    updated_at = Column(DateTime, default=_utcnow, nullable=False)


class RealtimeConsumerCursor(Base):
    """Persistent consumer checkpoint bound to an authenticated user + site scope + client_id."""

    __tablename__ = "realtime_consumer_cursors"

    id = Column(Integer, primary_key=True, autoincrement=True)
    consumer_key = Column(String(160), nullable=False, unique=True, index=True)
    user_id = Column(String(64), nullable=True, index=True)
    client_id = Column(String(80), nullable=False)
    site_scope = Column(String(64), nullable=False, default="ALL")
    last_acked_cursor = Column(BigInteger, nullable=False, default=0)
    last_acked_event_id = Column(String(64), nullable=True)
    last_seen_at = Column(DateTime, default=_utcnow, nullable=False, index=True)
    created_at = Column(DateTime, default=_utcnow, nullable=False)
    updated_at = Column(DateTime, default=_utcnow, nullable=False)


class RealtimeEventAck(Base):
    """Idempotent per-consumer per-event acknowledgement ledger."""

    __tablename__ = "realtime_event_acks"

    id = Column(Integer, primary_key=True, autoincrement=True)
    consumer_key = Column(String(160), nullable=False, index=True)
    event_id = Column(String(64), nullable=False, index=True)
    event_cursor = Column(BigInteger, nullable=False, default=0, index=True)
    acked_at = Column(DateTime, default=_utcnow, nullable=False, index=True)

    __table_args__ = (
        UniqueConstraint("consumer_key", "event_id", name="uq_rt_ack_consumer_event"),
        Index("ix_rt_ack_consumer_cursor", "consumer_key", "event_cursor"),
    )


class RealtimeEventDelivery(Base):
    """Server-side ledger verifying which events were actually delivered to each consumer."""

    __tablename__ = "realtime_event_deliveries"

    id = Column(Integer, primary_key=True, autoincrement=True)
    consumer_key = Column(String(160), nullable=False, index=True)
    event_id = Column(String(64), nullable=False, index=True)
    event_cursor = Column(BigInteger, nullable=False, default=0, index=True)
    site_id = Column(String(64), nullable=True, index=True)
    delivery_channel = Column(String(16), nullable=False, default="ws")
    delivered_at = Column(DateTime, default=_utcnow, nullable=False, index=True)

    __table_args__ = (
        UniqueConstraint("consumer_key", "event_id", name="uq_rt_deliv_consumer_event"),
        Index("ix_rt_deliv_consumer_cursor", "consumer_key", "event_cursor"),
    )


class MetricAggregateRecord(Base):
    """Cluster-wide shared operational counter store synced across workers and restarts."""

    __tablename__ = "metric_aggregates"

    metric_key = Column(String(160), primary_key=True)
    value = Column(Float, nullable=False, default=0.0)
    updated_at = Column(DateTime, default=_utcnow, nullable=False)


class WorkerHeartbeatRecord(Base):
    """Shared liveness registry tracking active API worker processes and realtime status."""

    __tablename__ = "worker_heartbeats"

    worker_id = Column(String(80), primary_key=True)
    pid = Column(Integer, nullable=False)
    hostname = Column(String(128), nullable=False)
    worker_group = Column(String(64), nullable=False, default="api")
    status = Column(String(24), nullable=False, default="healthy")
    redis_status = Column(String(24), nullable=False, default="not_configured")
    ws_connections = Column(Integer, nullable=False, default=0)
    restart_count = Column(Integer, nullable=False, default=0)
    last_processed_at = Column(DateTime, nullable=True)
    processing_failures = Column(Integer, nullable=False, default=0)
    started_at = Column(DateTime, default=_utcnow, nullable=False)
    last_heartbeat_at = Column(DateTime, default=_utcnow, nullable=False, index=True)


class OperationalAlertRecord(Base):
    """Structured operational alerts with deduplication and safe diagnostic payloads."""

    __tablename__ = "operational_alerts"

    id = Column(String(64), primary_key=True)
    alert_key = Column(String(160), nullable=False, index=True)
    severity = Column(String(24), nullable=False, default="warning", index=True)
    component = Column(String(64), nullable=False, index=True)
    event_type = Column(String(64), nullable=False, index=True)
    status = Column(String(24), nullable=False, default="active", index=True)
    site_id = Column(String(64), nullable=True, index=True)
    worker_id = Column(String(80), nullable=True)
    message = Column(String(500), nullable=False)
    details = Column(JSON, nullable=True)
    occurrence_count = Column(Integer, nullable=False, default=1)
    first_seen_at = Column(DateTime, default=_utcnow, nullable=False)
    last_seen_at = Column(DateTime, default=_utcnow, nullable=False, index=True)
    last_notified_at = Column(DateTime, nullable=True)
    notification_status = Column(String(24), nullable=False, default="none")
    notification_error = Column(String(300), nullable=True)
    acknowledged_by = Column(String(64), nullable=True)
    acknowledged_at = Column(DateTime, nullable=True)
    resolved_at = Column(DateTime, nullable=True)

    __table_args__ = (
        Index("ix_op_alerts_status_last_seen", "status", "last_seen_at"),
        Index("ix_op_alerts_key_status", "alert_key", "status"),
        Index(
            "uq_op_alerts_unresolved_scope_key",
            func.coalesce(site_id, ""),
            "alert_key",
            unique=True,
            sqlite_where=text("status IN ('active', 'acknowledged')"),
            postgresql_where=text("status IN ('active', 'acknowledged')"),
        ),
    )


# ─── Multi-User Authentication & RBAC Models ─────────────────────────────────


class RoleRecord(Base):
    """RBAC role definition with hierarchy rank to prevent privilege escalation."""

    __tablename__ = "roles"

    id = Column(String(32), primary_key=True)
    name = Column(String(32), unique=True, nullable=False, index=True)
    display_name = Column(String(64), nullable=False)
    description = Column(Text, nullable=False, default="")
    hierarchy_rank = Column(Integer, nullable=False, default=25)
    is_system = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, default=_utcnow, nullable=False)

    users = relationship("UserRecord", back_populates="role")
    role_permissions = relationship(
        "RolePermissionRecord",
        back_populates="role",
        cascade="all, delete-orphan",
    )


class PermissionRecord(Base):
    """Fine-grained RBAC capability grouped by domain category."""

    __tablename__ = "permissions"

    id = Column(String(64), primary_key=True)
    category = Column(String(32), nullable=False, index=True)
    display_name = Column(String(96), nullable=False)
    description = Column(Text, nullable=False, default="")


class RolePermissionRecord(Base):
    """Join table controlling granted permissions per role."""

    __tablename__ = "role_permissions"

    role_id = Column(String(32), ForeignKey("roles.id", ondelete="CASCADE"), nullable=False)
    permission_id = Column(String(64), ForeignKey("permissions.id", ondelete="CASCADE"), nullable=False)
    granted = Column(Boolean, nullable=False, default=True)
    updated_at = Column(DateTime, default=_utcnow, nullable=False)

    __table_args__ = (
        PrimaryKeyConstraint("role_id", "permission_id", name="pk_role_permissions"),
    )

    role = relationship("RoleRecord", back_populates="role_permissions")
    permission = relationship("PermissionRecord")


class UserRecord(Base):
    """Individual SentinelTrace platform user account with Argon2id auth and optional/mandatory MFA."""

    __tablename__ = "users"

    id = Column(String(64), primary_key=True, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    username = Column(String(128), unique=True, nullable=True, index=True)
    full_name = Column(String(128), nullable=False, default="")
    password_hash = Column(Text, nullable=False)
    role_id = Column(String(32), ForeignKey("roles.id"), nullable=False, index=True)
    status = Column(String(32), nullable=False, default="active", index=True)  # pending_email_verification | active | inactive | deactivated | suspended
    all_sites_access = Column(Boolean, nullable=False, default=False)
    can_invite_users = Column(Boolean, nullable=False, default=False)
    is_system_owner = Column(Boolean, nullable=False, default=False)
    is_env_bootstrapped = Column(Boolean, nullable=False, default=False)
    mfa_enabled = Column(Boolean, nullable=False, default=False)
    mfa_required = Column(Boolean, nullable=False, default=False)
    mfa_secret_encrypted = Column(Text, nullable=True)
    mfa_recovery_codes_hash = Column(JSON, nullable=True)
    mfa_last_used_step = Column(Integer, nullable=True)
    token_version = Column(Integer, nullable=False, default=1)
    last_login_at = Column(DateTime, nullable=True)
    last_login_ip = Column(String(64), nullable=True)
    password_changed_at = Column(DateTime, nullable=True)
    invited_by_user_id = Column(String(64), nullable=True)
    email_verified_at = Column(DateTime, nullable=True)
    terms_accepted_at = Column(DateTime, nullable=True)
    terms_version = Column(String(32), nullable=True)
    created_at = Column(DateTime, default=_utcnow, nullable=False)
    updated_at = Column(DateTime, default=_utcnow, nullable=False)

    role = relationship("RoleRecord", back_populates="users")
    site_access = relationship(
        "UserSiteAccess",
        back_populates="user",
        foreign_keys="UserSiteAccess.user_id",
        cascade="all, delete-orphan",
    )
    sessions = relationship(
        "UserSession",
        back_populates="user",
        cascade="all, delete-orphan",
    )


class UserSiteAccess(Base):
    """Per-user website authorization mapping."""

    __tablename__ = "user_site_access"

    user_id = Column(String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    site_id = Column(String(64), ForeignKey("sites.site_id", ondelete="CASCADE"), nullable=False, index=True)
    granted_by_user_id = Column(String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime, default=_utcnow, nullable=False)

    __table_args__ = (
        PrimaryKeyConstraint("user_id", "site_id", name="pk_user_site_access"),
    )

    user = relationship("UserRecord", back_populates="site_access", foreign_keys=[user_id])
    site = relationship("SiteRecord", back_populates="user_access")


class UserInvitation(Base):
    """Single-use hashed invitation token for email-based user onboarding."""

    __tablename__ = "user_invitations"

    id = Column(String(64), primary_key=True)
    email = Column(String(255), nullable=False, index=True)
    full_name = Column(String(128), nullable=False, default="")
    role_id = Column(String(32), ForeignKey("roles.id"), nullable=False)
    site_ids = Column(JSON, nullable=False, default=list)
    all_sites_access = Column(Boolean, nullable=False, default=False)
    can_invite_users = Column(Boolean, nullable=False, default=False)
    token_hash = Column(String(128), unique=True, nullable=False, index=True)
    invited_by_user_id = Column(String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    status = Column(String(24), nullable=False, default="pending", index=True)  # pending | accepted | revoked | expired
    expires_at = Column(DateTime, nullable=False, index=True)
    accepted_at = Column(DateTime, nullable=True)
    accepted_user_id = Column(String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime, default=_utcnow, nullable=False)

    role = relationship("RoleRecord")


class PasswordResetToken(Base):
    """Single-use hashed password reset token with strict TTL."""

    __tablename__ = "password_reset_tokens"

    id = Column(String(64), primary_key=True)
    user_id = Column(String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_hash = Column(String(128), unique=True, nullable=False, index=True)
    expires_at = Column(DateTime, nullable=False, index=True)
    used_at = Column(DateTime, nullable=True)
    requested_ip = Column(String(64), nullable=True)
    created_at = Column(DateTime, default=_utcnow, nullable=False)

    user = relationship("UserRecord")


class EmailVerificationToken(Base):
    """Single-use hashed email-verification token for public sign-up."""

    __tablename__ = "email_verification_tokens"

    id = Column(String(64), primary_key=True)
    user_id = Column(String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_hash = Column(String(128), unique=True, nullable=False, index=True)
    expires_at = Column(DateTime, nullable=False, index=True)
    used_at = Column(DateTime, nullable=True)
    requested_ip = Column(String(64), nullable=True)
    created_at = Column(DateTime, default=_utcnow, nullable=False)

    user = relationship("UserRecord")


class UserSession(Base):
    """Server-side multi-device session record backing signed HttpOnly cookies and instant revocation."""

    __tablename__ = "user_sessions"

    session_id = Column(String(64), primary_key=True)
    user_id = Column(String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_nonce = Column(String(64), nullable=False, index=True)
    token_version = Column(Integer, nullable=False, default=1)
    mfa_verified = Column(Boolean, nullable=False, default=False)
    is_mfa_pending = Column(Boolean, nullable=False, default=False)
    device_label = Column(String(128), nullable=False, default="Unknown Device")
    user_agent = Column(String(512), nullable=True)
    ip_address = Column(String(64), nullable=True)
    created_at = Column(DateTime, default=_utcnow, nullable=False)
    last_seen_at = Column(DateTime, default=_utcnow, nullable=False)
    expires_at = Column(DateTime, nullable=False, index=True)
    revoked_at = Column(DateTime, nullable=True, index=True)
    revoked_reason = Column(String(64), nullable=True)

    __table_args__ = (
        Index("ix_user_sessions_user_active", "user_id", "revoked_at", "expires_at"),
    )

    user = relationship("UserRecord", back_populates="sessions")


class ShadowGateDecision(Base):
    """
    Immutable audit record for the Option A shadow-only prevention gate.
    Stores server-side evaluations only; never blocks or modifies caller outcomes.
    No raw PII, passwords, payment payloads, or untrusted client label values are stored.
    """

    __tablename__ = "shadow_gate_decisions"

    decision_id = Column(String(64), primary_key=True)
    site_id = Column(String(64), nullable=False, index=True)
    session_id = Column(String(64), nullable=True, index=True)
    http_method = Column(String(16), nullable=False, default="POST")
    endpoint = Column(String(256), nullable=False)
    idempotency_key = Column(String(128), nullable=True)
    user_ctx_hash = Column(String(64), nullable=True)
    action_hash = Column(String(64), nullable=True)
    mode = Column(String(16), nullable=False, default="shadow")
    policy_version = Column(String(64), nullable=False)
    model_version = Column(String(64), nullable=False)
    server_verdict = Column(String(32), nullable=False)
    server_risk_score = Column(Float, nullable=False, default=0.0)
    server_confidence = Column(Float, nullable=False, default=0.0)
    shadow_decision = Column(String(24), nullable=False)  # would_allow | would_challenge | would_block | unavailable
    probabilities_json = Column(JSON, nullable=False, default=dict)
    latency_ms = Column(Float, nullable=False, default=0.0)
    fallback_used = Column(Boolean, nullable=False, default=False)
    failure_reason = Column(String(256), nullable=True)
    client_label_ignored = Column(Boolean, nullable=False, default=False)
    ignored_client_fields = Column(JSON, nullable=False, default=list)
    outcome_unchanged = Column(Boolean, nullable=False, default=True)
    original_outcome_status = Column(Integer, nullable=True)
    reason_codes = Column(JSON, nullable=False, default=list)
    protected_action = Column(String(128), nullable=True)
    token_nonce_hash = Column(String(64), nullable=True, index=True)
    token_status = Column(String(16), nullable=True)  # issued | redeemed
    token_expires_at = Column(DateTime, nullable=True)
    redeemed_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=_utcnow, nullable=False, index=True)

    __table_args__ = (
        UniqueConstraint("site_id", "endpoint", "idempotency_key", name="uq_shadow_gate_idempotency"),
        Index("ix_shadow_gate_site_created", "site_id", "created_at"),
        Index("ix_shadow_gate_site_decision", "site_id", "shadow_decision"),
        Index("ix_shadow_gate_session_created", "session_id", "created_at"),
    )



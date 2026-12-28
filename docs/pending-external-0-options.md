# Pending external items — $0 options (no signup/cost done)
- External alerts: Healthchecks.io free (ping URL into /etc/sentineltrace-ops.env) + UptimeRobot free monitor on /healthz; existing webhook env OPERATIONAL_ALERT_WEBHOOK_URL can point to free webhook receiver. Needs Akshat account creation.
- SMTP: Brevo free tier already used for Muhurat OTP; reuse separate sender/API key for SentinelTrace (do not share Muhurat key), or Gmail app password. Needs Akshat key entry on VM only.
- Off-VM backup: weekly scp of /data/spool/backups newest to laptop (existing SSH, $0), or Azure Blob free/student credit (cost approval first), or Google Drive manual upload. Restore drill: local isolated roundtrip tests pass (test_phase9); VM restore into throwaway DB needs approval, never production DB.
- Exact AI detection: cannot guarantee; pacing-only stays UNCERTAIN. Needs labelled real agent/human traces to measure FP/accuracy before promoting verdicts.
- CI note 28 Dec 2026: duplicate test runs on same head disagreed (1 pass, 1 fail); retriggering to confirm flake before merge.

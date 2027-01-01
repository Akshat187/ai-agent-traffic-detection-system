# SentinelTrace UI — KEEP / REMOVE / REPLACE (2027-01-01)

Branch: `feat/ui-minimal-20270101` (local only, no push/merge/deploy).
Rule from Akshat: remove useless UI; keep gate status, pre-booking/payment
decision, simple block reason, real dataset count, real accuracy with sample
size, recent blocked attempts, one strictness setting. No fake accuracy,
no 5-layer story, no hero/marketing filler.

## Landing (`landing.html`)
| Element | Verdict | Reason |
|---|---|---|
| Hero headline + gradient + proof card (synthetic session, risk 92/8) | REMOVE | Marketing filler; invented-looking numbers |
| Watch/Verify/Intervene stage cards + mini terminals | REMOVE | 5-layer-era story, example numbers |
| Evidence feature cards incl. "benchmark 360/360 synthetic" | REMOVE | Fake/empty benchmark impression |
| FAQ (consent, honest accuracy, invite-only, Uncertain) | KEEP | Honest limits |
| Sign in / invite-only / Privacy / Terms links | KEEP | Needed routes |
| One-line gate explanation (challenge/block before booking/payment, shadow first) | REPLACE hero | The actual product value |

## Dashboard (`dashboard.html`, 2042 lines; `dashboard.js` 4617 lines)
| Tab / element | Verdict | Reason |
|---|---|---|
| Overview: stat counters, confidence %, avg risk, live-accuracy line | REPLACE | Excess counters; confidence ≠ accuracy. Replaced by `/gate` minimal page |
| Overview: topology diagram, incident queue, timeline + distribution charts | REMOVE | Decorative/excess charts |
| Live Traffic (sessions table) | KEEP (later, slim) | Recent attempts source; slim to time/site/decision/reason |
| Session Explorer (tab_id, hashes, layer/flag scores, feedback picker) | REMOVE from main UI | Technical explorer; keep API only for dataset labelling |
| Attack Simulator (adversarial) | REMOVE | Not owner value; test tool only |
| Benchmark Lab (experiments) | REMOVE | Empty/fake benchmark; accuracy shown only with real sample size on `/gate` |
| Sites & SDK | KEEP | Needed to install/verify SDK |
| Team Management | KEEP (admin only) | Needed, already permission-gated |
| System Health infra cards | REPLACE | One gate-status line (healthy/degraded) is enough |
| Detection Settings (many thresholds/retrain) | REPLACE | One strictness setting only |
| Profile / Account Security / MFA | KEEP | Needed |
| Duplicate nav groups (Monitoring/Threat/Model/Management/Account) | REMOVE | One short nav: Gate, Sites, Team, Security |

## New minimal page (`/gate`, this branch)
KEEP only: gate status (shadow, enforced: false), real dataset counts
(Human/Bot/Agent, honest "—" until wired to verified counts), accuracy
"not measured yet" until real labelled test exists, recent would-block
attempts (empty state, no invented rows), one strictness setting
(disabled until enforcement is approved).

## Not done in this branch (needs Akshat preview approval first)
Deleting dashboard tabs/sections and `dashboard.js` code, wiring `/gate`
to live shadow-gate/dataset APIs (shadow gate PR is separate work),
removing chart/lucide vendor assets.

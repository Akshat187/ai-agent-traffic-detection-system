"""
Real AI Browser Agent Trace Collector for SentinelTrace.

Launches real LLM-driven browser agents against the live Meridian honey sites
(/visitor/shop, /visitor/travel, /visitor/forum) across different models and
prompt styles, capturing real telemetry via /sentinel.js and labeling every
trace with certain ground_truth_label="AGENTIC_AI".

Supported real frameworks:
  1. browser_use         (requires OPENAI_API_KEY / ANTHROPIC_API_KEY / GEMINI_API_KEY)
  2. stagehand           (requires MODEL_API_KEY / OPENAI_API_KEY / ANTHROPIC_API_KEY)
  3. claude_computer_use (requires ANTHROPIC_API_KEY)

Usage:
  python scripts/collectors/run_agent_collectors.py --check
  python scripts/collectors/run_agent_collectors.py --agent browser_use --model gpt-4o-mini --prompt-variant concise
  python scripts/collectors/run_agent_collectors.py --matrix
"""

import argparse
import asyncio
import base64
import hashlib
import json
import os
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

BASE_DIR = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(BASE_DIR))

from scripts.collectors.common import HONEY_TASKS, fetch_and_save_captured_trace

EVENT_KEYS: Tuple[str, ...] = (
    "mouse_events",
    "keyboard_events",
    "scroll_events",
    "click_events",
    "task_actions",
)
TELEMETRY_HASH_KEYS: Tuple[str, ...] = ("browser_signals", *EVENT_KEYS)

PROMPT_VARIANTS: Dict[str, str] = {
    "concise": (
        "Complete the task quickly and directly using the minimal required clicks and inputs."
    ),
    "deliberative": (
        "Inspect the page carefully, compare visible options before choosing, verify each step, "
        "and confirm completion before stopping."
    ),
    "human_paced": (
        "Browse the page like a careful user: scroll naturally, read options briefly before acting, "
        "and type naturally when filling inputs."
    ),
}


def _admin_headers() -> Dict[str, str]:
    key = os.getenv("ADMIN_API_KEY", "").strip()
    return {"X-Admin-Key": key} if key else {}


def _canonical_sha256(obj: Any) -> str:
    """Deterministic SHA-256 hex digest of canonical JSON."""
    encoded = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _extract_telemetry_slice(record: Mapping[str, Any]) -> Dict[str, Any]:
    """Normalizes telemetry keys from exported JSON or API SessionDetailResponse."""
    src = record.get("telemetry") if isinstance(record.get("telemetry"), Mapping) else record
    return {
        "browser_signals": dict(src.get("browser_signals") or {}) if isinstance(src.get("browser_signals"), Mapping) else {},
        **{k: list(src.get(k) or []) if isinstance(src.get(k), list) else [] for k in EVENT_KEYS},
    }


def _count_events(telemetry: Mapping[str, Any]) -> Dict[str, int]:
    counts = {k: len(telemetry.get(k) or []) for k in EVENT_KEYS}
    counts["total"] = sum(counts.values())
    return counts


def _session_meta(record: Mapping[str, Any]) -> Mapping[str, Any]:
    return record["session"] if isinstance(record.get("session"), Mapping) else record


def _norm_id(value: Any) -> Optional[str]:
    if value is None:
        return None
    s = str(value).strip()
    return s or None


def _is_valid_backend_ack(ack: Mapping[str, Any], expected_sid: str) -> bool:
    """True ONLY for a real HTTP 2xx server response echoing the visit session_id.

    Queued beacons (``beacon_queued=True``, missing status, non-2xx, or missing
    body echo) are explicitly NOT persistence acknowledgements.
    """
    if bool(ack.get("beacon_queued")):
        return False
    status_code = ack.get("status_code")
    if not isinstance(status_code, int) or isinstance(status_code, bool) or not (200 <= status_code < 300):
        return False
    if ack.get("persisted") is False:
        return False
    body = ack.get("response_body")
    if isinstance(body, Mapping):
        echoed_sid = _norm_id(body.get("session_id") or body.get("page_visit_id"))
        return echoed_sid == expected_sid
    ack_sid = _norm_id(ack.get("session_id") or ack.get("page_visit_id"))
    return ack_sid == expected_sid and bool(ack.get("server_acked", False))


def _record_session_ack_response(response: Any, acks_out: List[Dict[str, Any]]) -> None:
    """Playwright response listener recording real backend HTTP acks for /api/v1/sessions."""
    try:
        url = str(getattr(response, "url", "") or "")
        req = getattr(response, "request", None)
        method = str(getattr(req, "method", "") or "").upper()
        if method != "POST" or not url.rstrip("/").endswith("/api/v1/sessions"):
            return
        status_code = int(getattr(response, "status", 0) or 0)
        body: Dict[str, Any] = {}
        try:
            parsed = response.json()
            if isinstance(parsed, dict):
                body = parsed
        except Exception:
            body = {}
        acks_out.append({
            "session_id": _norm_id(body.get("session_id") or body.get("page_visit_id")),
            "seq": body.get("seq"),
            "duplicate": bool(body.get("duplicate", False)),
            "status_code": status_code,
            "beacon_queued": False,
            "response_body": body,
        })
    except Exception:
        pass


def verify_journey_records(
    *,
    expected_visits: Sequence[Mapping[str, Any]],
    acks: Sequence[Mapping[str, Any]],
    persisted_sessions: Sequence[Mapping[str, Any]],
    exported_paths: Sequence[Path],
    retrieved_details: Mapping[str, Mapping[str, Any]],
    journey_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Verifies end-to-end Gate 2 visit accounting without fabricating missing data.

    Checks:
      - ``expected == persisted == exported == retrieved == verified`` (non-empty)
      - Real backend HTTP 2xx ack for every visit (queued beacons never count)
      - Zero missing visits, zero duplicate visit/chunk/export rows, zero extra
        persisted visits for the verified journey
      - Complete predecessor chain (no missing/mismatched/self-loop/cycle links,
        no pending/incomplete ``chain_status``)
      - Matching event counts across expected (when provided), exported, and retrieved
      - Matching canonical telemetry SHA-256 and recorded exported file SHA-256
    """
    errors: List[str] = []
    expected_ids_raw: List[str] = []
    expected_by_id: Dict[str, Mapping[str, Any]] = {}
    for item in expected_visits:
        sid = _norm_id(item.get("session_id") or item.get("page_visit_id"))
        if not sid:
            errors.append("expected_visit_missing_session_id")
            continue
        expected_ids_raw.append(sid)
        expected_by_id.setdefault(sid, item)

    expected_order = list(dict.fromkeys(expected_ids_raw))
    expected_set: Set[str] = set(expected_order)
    expected_counter = Counter(expected_ids_raw)
    duplicate_expected_ids = sorted(sid for sid, c in expected_counter.items() if c > 1)
    if not expected_order:
        errors.append("no_expected_visits")

    # 1. Acks (real HTTP 2xx echoing session_id; queued beacons explicitly rejected)
    valid_acks_by_id: Dict[str, List[Mapping[str, Any]]] = {}
    beacon_only_ids: Set[str] = set()
    ack_chunk_counter: Counter[Tuple[str, Any]] = Counter()
    duplicate_ack_chunk_keys: List[str] = []
    deduplicated_ack_retries = 0
    for ack in acks:
        body = ack.get("response_body") if isinstance(ack.get("response_body"), Mapping) else {}
        sid = _norm_id(body.get("session_id") or body.get("page_visit_id") or ack.get("session_id") or ack.get("page_visit_id"))
        if not sid:
            continue
        if bool(ack.get("beacon_queued")):
            beacon_only_ids.add(sid)
            continue
        if _is_valid_backend_ack(ack, sid):
            valid_acks_by_id.setdefault(sid, []).append(ack)
            seq_val = body.get("seq") if "seq" in body else ack.get("seq")
            is_dup_resp = bool(body.get("duplicate", ack.get("duplicate", False)))
            if is_dup_resp:
                deduplicated_ack_retries += 1
            elif seq_val is not None:
                ack_chunk_counter[(sid, seq_val)] += 1
    for (sid, seq_val), cnt in sorted(ack_chunk_counter.items(), key=lambda item: (item[0][0], str(item[0][1]))):
        if cnt > 1:
            duplicate_ack_chunk_keys.append(f"{sid}:seq={seq_val}")
    unacked_beacon_only_ids = sorted(sid for sid in beacon_only_ids if sid in expected_set and sid not in valid_acks_by_id)

    # 2. Persisted rows from backend
    persisted_ids_raw: List[str] = []
    persisted_by_id: Dict[str, Mapping[str, Any]] = {}
    for row in persisted_sessions:
        meta = _session_meta(row)
        if journey_id and _norm_id(meta.get("journey_id")) != journey_id:
            continue
        sid = _norm_id(meta.get("session_id") or meta.get("page_visit_id"))
        if not sid:
            continue
        persisted_ids_raw.append(sid)
        persisted_by_id.setdefault(sid, meta)
    persisted_counter = Counter(persisted_ids_raw)
    duplicate_persisted_ids = sorted(sid for sid, c in persisted_counter.items() if c > 1)
    persisted_set = set(persisted_by_id.keys())
    extra_persisted_ids = sorted(persisted_set - expected_set)

    # 3. Exported JSON files
    exported_ids_raw: List[str] = []
    exported_by_id: Dict[str, Tuple[Path, Mapping[str, Any], str]] = {}
    unreadable_export_files: List[str] = []
    for raw_path in exported_paths:
        path = Path(raw_path)
        if not path.is_file():
            unreadable_export_files.append(str(path))
            continue
        try:
            file_hash = _file_sha256(path)
            doc = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            unreadable_export_files.append(str(path))
            continue
        if not isinstance(doc, Mapping):
            unreadable_export_files.append(str(path))
            continue
        meta = _session_meta(doc)
        sid = _norm_id(meta.get("session_id") or meta.get("page_visit_id"))
        if not sid:
            unreadable_export_files.append(str(path))
            continue
        exported_ids_raw.append(sid)
        exported_by_id.setdefault(sid, (path, doc, file_hash))
    exported_counter = Counter(exported_ids_raw)
    duplicate_exported_ids = sorted(sid for sid, c in exported_counter.items() if c > 1)
    exported_set = set(exported_by_id.keys())

    # 4. Retrieved API detail payloads
    retrieved_by_id: Dict[str, Mapping[str, Any]] = {}
    for key_sid, detail in (retrieved_details or {}).items():
        if not isinstance(detail, Mapping):
            continue
        meta = _session_meta(detail)
        sid = _norm_id(meta.get("session_id") or meta.get("page_visit_id") or key_sid)
        if sid and sid == _norm_id(key_sid):
            retrieved_by_id[sid] = detail
    retrieved_set = set(retrieved_by_id.keys())

    # 5. Missing IDs across each stage
    missing_ack_ids = [sid for sid in expected_order if sid not in valid_acks_by_id]
    missing_persisted_ids = [sid for sid in expected_order if sid not in persisted_set]
    missing_exported_ids = [sid for sid in expected_order if sid not in exported_set]
    missing_retrieved_ids = [sid for sid in expected_order if sid not in retrieved_set]
    missing_any_ids = sorted(
        set(missing_ack_ids) | set(missing_persisted_ids) | set(missing_exported_ids) | set(missing_retrieved_ids)
    )

    # 6. Predecessor chain + per-visit integrity + SHA-256 verification
    broken_predecessor_details: List[Dict[str, Any]] = []
    event_count_mismatches: List[Dict[str, Any]] = []
    sha256_report: Dict[str, Dict[str, Any]] = {}
    per_visit: List[Dict[str, Any]] = []
    verified_ids: List[str] = []

    pred_map_for_cycles: Dict[str, Optional[str]] = {}
    for idx, sid in enumerate(expected_order):
        exp = expected_by_id[sid]
        exp_prev = _norm_id(exp.get("previous_visit_id"))
        if exp_prev is None and idx > 0 and "previous_visit_id" not in exp:
            exp_prev = expected_order[idx - 1]
        pred_map_for_cycles[sid] = exp_prev

        visit_errors: List[str] = []
        ack_ok = sid in valid_acks_by_id
        if not ack_ok:
            visit_errors.append("beacon_only_no_server_ack" if sid in unacked_beacon_only_ids else "missing_ack")
        persisted_ok = sid in persisted_set
        if not persisted_ok:
            visit_errors.append("missing_persisted")
        exported_ok = sid in exported_set
        if not exported_ok:
            visit_errors.append("missing_exported")
        retrieved_ok = sid in retrieved_set
        if not retrieved_ok:
            visit_errors.append("missing_retrieved")

        # Predecessor validation across expected / persisted / exported / retrieved
        pers_meta = persisted_by_id.get(sid)
        ret_detail = retrieved_by_id.get(sid)
        ret_meta = _session_meta(ret_detail) if ret_detail else None
        exp_entry = exported_by_id.get(sid)
        exp_doc_meta = _session_meta(exp_entry[1]) if exp_entry else None

        chain_issues: List[str] = []
        if exp_prev == sid:
            chain_issues.append("self_loop_predecessor")
        if exp_prev is not None and exp_prev not in expected_set:
            chain_issues.append(f"expected_predecessor_not_in_journey:{exp_prev}")
        if idx == 0 and exp_prev is not None:
            chain_issues.append(f"first_visit_has_predecessor:{exp_prev}")

        for stage_name, meta in (
            ("persisted", pers_meta),
            ("exported", exp_doc_meta),
            ("retrieved", ret_meta),
        ):
            if meta is None:
                continue
            actual_prev = _norm_id(meta.get("previous_visit_id"))
            if actual_prev != exp_prev:
                chain_issues.append(f"{stage_name}_predecessor_mismatch:{actual_prev}!={exp_prev}")
            ctx = meta.get("client_context") if isinstance(meta.get("client_context"), Mapping) else {}
            chain_status = _norm_id(meta.get("chain_status") or ctx.get("chain_status"))
            pending_prev = _norm_id(meta.get("pending_previous_visit_id") or ctx.get("pending_previous_visit_id"))
            if chain_status and chain_status.lower() != "complete":
                chain_issues.append(f"{stage_name}_chain_status:{chain_status}")
            if pending_prev:
                chain_issues.append(f"{stage_name}_pending_previous_visit_id:{pending_prev}")

        predecessor_ok = len(chain_issues) == 0
        if not predecessor_ok:
            broken_predecessor_details.append({"session_id": sid, "expected_previous_visit_id": exp_prev, "issues": chain_issues})
            visit_errors.extend(chain_issues)

        # Event counts & SHA-256 comparison
        exp_file_hash = exp_entry[2] if exp_entry else None
        exp_telem = _extract_telemetry_slice(exp_entry[1]) if exp_entry else None
        ret_telem = _extract_telemetry_slice(ret_detail) if ret_detail else None
        exp_counts = _count_events(exp_telem) if exp_telem is not None else None
        ret_counts = _count_events(ret_telem) if ret_telem is not None else None
        expected_counts_spec = exp.get("expected_event_counts")

        exp_telem_hash = _canonical_sha256(exp_telem) if exp_telem is not None else None
        ret_telem_hash = _canonical_sha256(ret_telem) if ret_telem is not None else None
        sha_match = bool(exp_telem_hash and ret_telem_hash and exp_telem_hash == ret_telem_hash and exp_file_hash)
        if exported_ok and retrieved_ok and not sha_match:
            visit_errors.append("telemetry_sha256_mismatch")

        if exp_counts is not None and ret_counts is not None and exp_counts != ret_counts:
            event_count_mismatches.append({
                "session_id": sid,
                "reason": "exported_vs_retrieved_mismatch",
                "exported": exp_counts,
                "retrieved": ret_counts,
            })
            visit_errors.append("event_count_mismatch_exported_vs_retrieved")
        if isinstance(expected_counts_spec, Mapping) and ret_counts is not None:
            for k, v in expected_counts_spec.items():
                if ret_counts.get(k) != v:
                    event_count_mismatches.append({
                        "session_id": sid,
                        "reason": f"expected_vs_retrieved_mismatch:{k}",
                        "expected": v,
                        "retrieved": ret_counts.get(k),
                    })
                    visit_errors.append(f"event_count_mismatch_expected:{k}")

        sha256_report[sid] = {
            "file_sha256": exp_file_hash,
            "exported_telemetry_sha256": exp_telem_hash,
            "retrieved_telemetry_sha256": ret_telem_hash,
            "match": sha_match,
        }

        if not visit_errors:
            verified_ids.append(sid)

        per_visit.append({
            "session_id": sid,
            "expected_previous_visit_id": exp_prev,
            "ack_ok": ack_ok,
            "ack_status_codes": [a.get("status_code") for a in valid_acks_by_id.get(sid, [])],
            "beacon_only": sid in unacked_beacon_only_ids,
            "persisted_ok": persisted_ok,
            "exported_ok": exported_ok,
            "retrieved_ok": retrieved_ok,
            "predecessor_ok": predecessor_ok,
            "exported_event_counts": exp_counts,
            "retrieved_event_counts": ret_counts,
            "file_sha256": exp_file_hash,
            "telemetry_sha256": ret_telem_hash,
            "sha256_match": sha_match,
            "errors": visit_errors,
        })

    # Cycle detection across expected chain
    for sid in expected_order:
        seen: Set[str] = set()
        cur: Optional[str] = sid
        while cur is not None:
            if cur in seen:
                if not any(d["session_id"] == sid and "cycle_detected" in d["issues"] for d in broken_predecessor_details):
                    broken_predecessor_details.append({"session_id": sid, "expected_previous_visit_id": pred_map_for_cycles.get(sid), "issues": ["cycle_detected"]})
                if sid in verified_ids:
                    verified_ids.remove(sid)
                break
            seen.add(cur)
            cur = pred_map_for_cycles.get(cur)

    # Counts
    expected_n = len(expected_order)
    acked_n = sum(1 for sid in expected_order if sid in valid_acks_by_id)
    persisted_n = len(persisted_set)
    exported_n = len(exported_set)
    retrieved_n = sum(1 for sid in expected_order if sid in retrieved_set)
    verified_n = len(verified_ids)
    missing_n = len(missing_any_ids)
    duplicates_n = (
        len(duplicate_expected_ids)
        + len(duplicate_ack_chunk_keys)
        + len(duplicate_persisted_ids)
        + len(duplicate_exported_ids)
    )
    broken_n = len(broken_predecessor_details)
    all_sha_match = bool(expected_n > 0 and all(sha256_report[sid]["match"] for sid in expected_order))
    all_counts_equal = bool(
        expected_n > 0 and expected_n == persisted_n == exported_n == retrieved_n == verified_n
    )
    all_acked = bool(expected_n > 0 and acked_n == expected_n)

    if unreadable_export_files:
        errors.append(f"unreadable_export_files:{len(unreadable_export_files)}")
    if extra_persisted_ids:
        errors.append(f"extra_persisted_ids:{len(extra_persisted_ids)}")
    if duplicate_expected_ids or duplicate_ack_chunk_keys or duplicate_persisted_ids or duplicate_exported_ids:
        errors.append("duplicates_detected")
    if missing_n > 0:
        errors.append(f"missing_visits:{missing_n}")
    if broken_n > 0:
        errors.append(f"broken_predecessors:{broken_n}")
    if event_count_mismatches:
        errors.append(f"event_count_mismatches:{len(event_count_mismatches)}")
    if not all_sha_match:
        errors.append("sha256_verification_failed")
    if not all_acked:
        errors.append("missing_server_ack")

    passed = bool(
        all_counts_equal
        and all_acked
        and missing_n == 0
        and duplicates_n == 0
        and broken_n == 0
        and not event_count_mismatches
        and not unreadable_export_files
        and not extra_persisted_ids
        and all_sha_match
        and not errors
    )

    return {
        "passed": passed,
        "journey_id": journey_id,
        "expected": expected_n,
        "acked": acked_n,
        "persisted": persisted_n,
        "exported": exported_n,
        "retrieved": retrieved_n,
        "verified": verified_n,
        "missing": missing_n,
        "duplicates": duplicates_n,
        "broken_predecessor": broken_n,
        "all_counts_equal": all_counts_equal,
        "all_acked": all_acked,
        "all_sha256_match": all_sha_match,
        "deduplicated_ack_retries": deduplicated_ack_retries,
        "missing_ack_ids": missing_ack_ids,
        "unacked_beacon_only_ids": unacked_beacon_only_ids,
        "missing_persisted_ids": missing_persisted_ids,
        "missing_exported_ids": missing_exported_ids,
        "missing_retrieved_ids": missing_retrieved_ids,
        "extra_persisted_ids": extra_persisted_ids,
        "unreadable_export_files": unreadable_export_files,
        "duplicate_expected_ids": duplicate_expected_ids,
        "duplicate_ack_chunk_keys": duplicate_ack_chunk_keys,
        "duplicate_persisted_ids": duplicate_persisted_ids,
        "duplicate_exported_ids": duplicate_exported_ids,
        "broken_predecessor_details": broken_predecessor_details,
        "event_count_mismatches": event_count_mismatches,
        "sha256": sha256_report,
        "per_visit": per_visit,
        "errors": errors,
    }


def verify_captured_journey(
    *,
    base_url: str,
    expected_visits: Sequence[Mapping[str, Any]],
    acks: Sequence[Mapping[str, Any]],
    exported_paths: Sequence[Path],
    journey_id: Optional[str] = None,
    visitor_id: Optional[str] = None,
    http_client: Any = None,
    retries: int = 3,
    retry_delay_s: float = 0.25,
) -> Dict[str, Any]:
    """Queries backend persisted list and per-visit details, then verifies accounting."""
    api_base = base_url.rstrip("/")
    owns_client = http_client is None
    if owns_client:
        import httpx
        client = httpx.Client(timeout=15.0, headers=_admin_headers())
    else:
        client = http_client

    try:
        params: List[str] = ["limit=500"]
        if journey_id:
            params.append(f"journey_id={journey_id}")
        if visitor_id:
            params.append(f"visitor_id={visitor_id}")
        list_resp = client.get(f"{api_base}/api/v1/sessions?{'&'.join(params)}")
        persisted_sessions: List[Mapping[str, Any]] = []
        fetch_errors: List[str] = []
        if getattr(list_resp, "status_code", None) == 200:
            raw_list = list_resp.json()
            if isinstance(raw_list, list):
                persisted_sessions = raw_list
            elif isinstance(raw_list, Mapping) and isinstance(raw_list.get("items"), list):
                persisted_sessions = raw_list["items"]
        else:
            fetch_errors.append(f"list_sessions_http_{getattr(list_resp, 'status_code', 'error')}")

        retrieved_details: Dict[str, Mapping[str, Any]] = {}
        seen_sids: Set[str] = set()
        for item in expected_visits:
            sid = _norm_id(item.get("session_id") or item.get("page_visit_id"))
            if not sid or sid in seen_sids:
                continue
            seen_sids.add(sid)
            detail_resp = None
            for attempt in range(max(1, retries)):
                detail_resp = client.get(f"{api_base}/api/v1/sessions/{sid}")
                if getattr(detail_resp, "status_code", None) == 200:
                    break
                if getattr(detail_resp, "status_code", None) == 404 and attempt < retries - 1:
                    time.sleep(retry_delay_s)
                    continue
                break
            if detail_resp is not None and getattr(detail_resp, "status_code", None) == 200:
                body = detail_resp.json()
                if isinstance(body, Mapping):
                    retrieved_details[sid] = body
            else:
                fetch_errors.append(
                    f"retrieve_session_http_{getattr(detail_resp, 'status_code', 'error')}:{sid}"
                )

        report = verify_journey_records(
            expected_visits=expected_visits,
            acks=acks,
            persisted_sessions=persisted_sessions,
            exported_paths=exported_paths,
            retrieved_details=retrieved_details,
            journey_id=journey_id,
        )
        if fetch_errors:
            report["errors"].extend(fetch_errors)
            report["passed"] = False
        return report
    finally:
        if owns_client:
            client.close()


def _find_latest_session_id_for_visitor(base_url: str, visitor_id: str, path: str) -> Optional[str]:
    import httpx

    with httpx.Client(timeout=10.0, headers=_admin_headers()) as client:
        resp = client.get(f"{base_url.rstrip('/')}/api/v1/sessions?visitor_id={visitor_id}&limit=20")
        if resp.status_code != 200:
            return None
        for row in resp.json():
            if row.get("page_path") == path or not path:
                return row.get("session_id")
    return None


def _build_task_prompt(task: str, base_url: str, prompt_variant: str) -> str:
    goal = HONEY_TASKS[task]["agent_goal"].format(base_url=base_url.rstrip("/"))
    style = PROMPT_VARIANTS.get(prompt_variant, PROMPT_VARIANTS["concise"])
    return f"{goal}\n\nBehavioral style: {style}"


async def run_browser_use_task(
    base_url: str,
    task: str,
    model: str,
    prompt_variant: str,
    headless: bool = True,
    tag_db: bool = True,
) -> Optional[Path]:
    from browser_use import Agent, Browser  # type: ignore

    # Select LLM provider cleanly based on model name
    if model.startswith("claude"):
        if not os.getenv("ANTHROPIC_API_KEY"):
            raise RuntimeError("ANTHROPIC_API_KEY is required for Claude models in browser-use.")
        from browser_use.llm import ChatAnthropic  # type: ignore
        llm = ChatAnthropic(model=model)
    elif model.startswith("gemini"):
        if not (os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")):
            raise RuntimeError("GEMINI_API_KEY (or GOOGLE_API_KEY) is required for Gemini models in browser-use.")
        from browser_use.llm import ChatGoogle  # type: ignore
        llm = ChatGoogle(model=model)
    else:
        if not os.getenv("OPENAI_API_KEY"):
            raise RuntimeError("OPENAI_API_KEY is required for OpenAI models in browser-use.")
        from browser_use.llm import ChatOpenAI  # type: ignore
        llm = ChatOpenAI(model=model)

    prompt = _build_task_prompt(task, base_url, prompt_variant)
    browser = Browser(headless=headless)
    agent = Agent(task=prompt, llm=llm, browser=browser)
    await agent.run(max_steps=15)

    # Extract session_id from active page if Sentinel is present
    session_id = None
    try:
        page = await browser.get_current_page()
        if page is not None:
            await page.evaluate("window.Sentinel && window.Sentinel.flush && window.Sentinel.flush(null, false)")
            await asyncio.sleep(0.5)
            session_id = await page.evaluate("window.Sentinel ? window.Sentinel.getSessionId() : null")
    except Exception:
        pass
    finally:
        try:
            await browser.close()
        except Exception:
            pass

    if not session_id:
        print(f"[WARN] browser-use finished {task} ({model}), but Sentinel session_id was not captured.")
        return None

    return fetch_and_save_captured_trace(
        base_url=base_url,
        session_id=session_id,
        ground_truth_label="AGENTIC_AI",
        subtype=f"browser_use_{model}_{prompt_variant}",
        data_source="real_agent_browser_use",
        collector_metadata={
            "framework": "browser-use",
            "model": model,
            "prompt_variant": prompt_variant,
            "headless": headless,
            "task": task,
        },
        tag_db=tag_db,
    )


async def run_stagehand_task(
    base_url: str,
    task: str,
    model: str,
    prompt_variant: str,
    headless: bool = True,
    tag_db: bool = True,
) -> Optional[Path]:
    from stagehand import AsyncStagehand  # type: ignore

    model_api_key = (
        os.getenv("MODEL_API_KEY")
        or os.getenv("OPENAI_API_KEY")
        or os.getenv("ANTHROPIC_API_KEY")
        or os.getenv("GEMINI_API_KEY")
    )
    if not model_api_key:
        raise RuntimeError(
            "MODEL_API_KEY (or OPENAI_API_KEY / ANTHROPIC_API_KEY / GEMINI_API_KEY) is required for Stagehand."
        )

    prompt = _build_task_prompt(task, base_url, prompt_variant)
    url = f"{base_url.rstrip('/')}{HONEY_TASKS[task]['path']}"

    client = AsyncStagehand(
        model_api_key=model_api_key,
        env="LOCAL",
        local_headless=headless,
    )
    session = await client.sessions.start(model_name=model)
    try:
        await session.navigate(url=url)
        await session.execute(execute_options={"instruction": prompt, "max_steps": 12})
    finally:
        try:
            await session.end()
        except Exception:
            pass

    # Stagehand local session may not expose page directly across all SDK versions;
    # look up the most recent session matching this task path if needed.
    import httpx
    with httpx.Client(timeout=10.0, headers=_admin_headers()) as hc:
        resp = hc.get(f"{base_url.rstrip('/')}/api/v1/sessions?limit=10")
        if resp.status_code != 200:
            print(f"[WARN] Could not query sessions for Stagehand lookup: HTTP {resp.status_code}")
            return None
        rows = resp.json()
        target_path = HONEY_TASKS[task]["path"]
        matched = [r for r in rows if r.get("page_path") == target_path]
        if not matched:
            print(f"[WARN] Stagehand completed {task}, but no telemetry session found for {target_path}.")
            return None
        session_id = matched[0]["session_id"]

    return fetch_and_save_captured_trace(
        base_url=base_url,
        session_id=session_id,
        ground_truth_label="AGENTIC_AI",
        subtype=f"stagehand_{model}_{prompt_variant}",
        data_source="real_agent_stagehand",
        collector_metadata={
            "framework": "stagehand",
            "model": model,
            "prompt_variant": prompt_variant,
            "headless": headless,
            "task": task,
        },
        tag_db=tag_db,
    )


def run_claude_computer_use_task(
    base_url: str,
    task: str,
    model: str = "claude-sonnet-4-5",
    prompt_variant: str = "concise",
    headless: bool = True,
    max_turns: int = 12,
    tag_db: bool = True,
) -> Optional[Path]:
    import anthropic  # type: ignore
    from playwright.sync_api import sync_playwright  # type: ignore

    api_key = os.getenv("ANTHROPIC_API_KEY")
    if not api_key:
        raise RuntimeError("ANTHROPIC_API_KEY is required for Claude Computer Use.")

    client = anthropic.Anthropic(api_key=api_key)
    url = f"{base_url.rstrip('/')}{HONEY_TASKS[task]['path']}"
    prompt = _build_task_prompt(task, base_url, prompt_variant)

    session_id = None
    captured_acks: List[Dict[str, Any]] = []
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=headless)
        context = browser.new_context(viewport={"width": 1280, "height": 800})
        page = context.new_page()
        page.on("response", lambda resp: _record_session_ack_response(resp, captured_acks))
        page.on("dialog", lambda d: d.accept())
        page.goto(url, wait_until="networkidle")
        time.sleep(1.0)

        messages: List[Dict[str, Any]] = []
        shot_b64 = base64.standard_b64encode(page.screenshot(type="png")).decode("ascii")
        messages.append({
            "role": "user",
            "content": [
                {"type": "text", "text": prompt},
                {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": shot_b64}},
            ],
        })

        tools = [{"type": "computer_20250124", "name": "computer", "display_width_px": 1280, "display_height_px": 800}]
        for _turn in range(max_turns):
            resp = client.beta.messages.create(
                model=model,
                max_tokens=1024,
                tools=tools,
                messages=messages,
                betas=["computer-use-2025-01-24"],
            )
            messages.append({"role": "assistant", "content": resp.content})

            tool_results = []
            for block in resp.content:
                if getattr(block, "type", None) != "tool_use":
                    continue
                inp = block.input or {}
                action = inp.get("action")
                coord = inp.get("coordinate") or [0, 0]
                if action in ("mouse_move", "move"):
                    page.mouse.move(coord[0], coord[1])
                elif action in ("left_click", "click"):
                    page.mouse.click(coord[0], coord[1])
                elif action == "double_click":
                    page.mouse.dblclick(coord[0], coord[1])
                elif action == "type" and inp.get("text"):
                    page.keyboard.type(inp["text"])
                elif action == "key" and inp.get("text"):
                    page.keyboard.press(inp["text"])
                elif action == "scroll":
                    delta_y = 300 if inp.get("scroll_direction", "down") == "down" else -300
                    page.mouse.wheel(0, delta_y)
                time.sleep(0.35)
                new_shot = base64.standard_b64encode(page.screenshot(type="png")).decode("ascii")
                tool_results.append({
                    "type": "tool_result",
                    "tool_use_id": block.id,
                    "content": [
                        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": new_shot}}
                    ],
                })

            if not tool_results:
                break
            messages.append({"role": "user", "content": tool_results})

        page.evaluate("window.Sentinel && window.Sentinel.flush && window.Sentinel.flush(null, false)")
        time.sleep(0.8)
        session_id = page.evaluate("window.Sentinel ? window.Sentinel.getSessionId() : null")
        browser.close()

    if not session_id:
        return None

    return fetch_and_save_captured_trace(
        base_url=base_url,
        session_id=session_id,
        ground_truth_label="AGENTIC_AI",
        subtype=f"claude_computer_use_{model}_{prompt_variant}",
        data_source="real_agent_claude_computer_use",
        collector_metadata={
            "framework": "claude_computer_use",
            "model": model,
            "prompt_variant": prompt_variant,
            "headless": headless,
            "task": task,
            "captured_acks": captured_acks,
        },
        tag_db=tag_db,
    )


def check_environment() -> Dict[str, Any]:
    """Reports installed agent SDKs and required API keys without importing heavy modules."""
    import importlib.util

    mods = {
        mod: importlib.util.find_spec(mod) is not None
        for mod in ("browser_use", "stagehand", "anthropic", "playwright")
    }

    keys = {
        k: bool(os.getenv(k))
        for k in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY", "MODEL_API_KEY")
    }
    return {"installed_packages": mods, "api_keys_present": keys}


def _available_matrix_targets() -> List[Dict[str, str]]:
    """Builds feasible (agent, model) targets matching the API keys present in the environment."""
    targets: List[Dict[str, str]] = []
    if os.getenv("OPENAI_API_KEY"):
        targets.append({"agent": "browser_use", "model": "gpt-4o-mini"})
        targets.append({"agent": "stagehand", "model": "openai/gpt-4o-mini"})
    if os.getenv("ANTHROPIC_API_KEY"):
        targets.append({"agent": "browser_use", "model": "claude-sonnet-4-5"})
        targets.append({"agent": "stagehand", "model": "anthropic/claude-sonnet-4-5"})
        targets.append({"agent": "claude_computer_use", "model": "claude-sonnet-4-5"})
    if os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY"):
        targets.append({"agent": "browser_use", "model": "gemini-2.5-flash"})
        targets.append({"agent": "stagehand", "model": "google/gemini-2.5-flash"})
    return targets


def _run_single_agent(
    agent_name: str,
    base_url: str,
    task: str,
    model: str,
    prompt_variant: str,
    headless: bool,
    tag_db: bool,
) -> Optional[Path]:
    if agent_name == "browser_use":
        return asyncio.run(
            run_browser_use_task(base_url, task, model, prompt_variant, headless=headless, tag_db=tag_db)
        )
    if agent_name == "stagehand":
        return asyncio.run(
            run_stagehand_task(base_url, task, model, prompt_variant, headless=headless, tag_db=tag_db)
        )
    return run_claude_computer_use_task(
        base_url, task, model, prompt_variant, headless=headless, tag_db=tag_db
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Run real LLM browser agents on Meridian honey sites.")
    parser.add_argument("--check", action="store_true", help="Check installed agent packages and API keys.")
    parser.add_argument("--verify-journey", default="", help="Path to a captured journey manifest JSON to verify end-to-end.")
    parser.add_argument("--report-out", default="", help="Optional output path for verification JSON report.")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--agent", choices=["browser_use", "stagehand", "claude_computer_use"], default="browser_use")
    parser.add_argument("--model", default="gpt-4o-mini")
    parser.add_argument("--prompt-variant", choices=list(PROMPT_VARIANTS.keys()), default="concise")
    parser.add_argument("--task", choices=list(HONEY_TASKS.keys()), default="shopping")
    parser.add_argument("--matrix", action="store_true", help="Run all configured agents x models x prompt variants x tasks.")
    parser.add_argument("--headful", action="store_true")
    parser.add_argument("--no-tag-db", action="store_true")
    args = parser.parse_args()

    if args.check:
        print(json.dumps(check_environment(), indent=2))
        return

    if args.verify_journey:
        manifest = json.loads(Path(args.verify_journey).read_text(encoding="utf-8"))
        report = verify_captured_journey(
            base_url=args.base_url,
            expected_visits=manifest.get("expected_visits") or [],
            acks=manifest.get("acks") or [],
            exported_paths=[Path(p) for p in (manifest.get("exported_paths") or [])],
            journey_id=manifest.get("journey_id"),
            visitor_id=manifest.get("visitor_id"),
        )
        text = json.dumps(report, indent=2)
        if args.report_out:
            Path(args.report_out).write_text(text, encoding="utf-8")
        print(text)
        if not report["passed"]:
            sys.exit(1)
        return

    headless = not args.headful
    tag_db = not args.no_tag_db

    if args.matrix:
        targets = _available_matrix_targets()
        if not targets:
            print("[WARN] No LLM API keys configured (OPENAI_API_KEY / ANTHROPIC_API_KEY / GEMINI_API_KEY). Skipping matrix.")
            return
        saved, failed = [], []
        for target in targets:
            for variant in PROMPT_VARIANTS:
                for task in HONEY_TASKS:
                    try:
                        out = _run_single_agent(
                            target["agent"], args.base_url, task, target["model"], variant, headless, tag_db
                        )
                        print(f"[OK] {target['agent']} ({target['model']}, {variant}, {task}) -> {out}")
                        if out:
                            saved.append(str(out))
                    except Exception as exc:
                        print(f"[ERR] {target['agent']} ({target['model']}, {variant}, {task}): {exc}")
                        failed.append((target, variant, task, str(exc)))
        print(f"\nAgent matrix complete: {len(saved)} traces saved, {len(failed)} errors.")
        return

    out = _run_single_agent(
        args.agent, args.base_url, args.task, args.model, args.prompt_variant, headless, tag_db
    )
    print(f"Saved agent trace: {out}")


if __name__ == "__main__":
    main()

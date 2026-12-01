"""
Tests for Real Trace Provenance Store, Real Bot & Agent Collector Registries,
and Honey-Site Flow Orchestration (mocked browser/network, zero side effects on data/real/).
"""

from pathlib import Path
from unittest.mock import patch
import pytest

from packages.collectors.trace_store import (
    build_real_trace_record,
    save_raw_real_trace,
    split_raw_real_traces,
)
from packages.detection.dataset_splits import load_traces_from_dir, verify_frozen_manifest
from scripts.collectors.run_bot_collectors import (
    RUNNER_CONFIGS,
    _accept_consent_banner,
    _execute_forum_task,
    _execute_shopping_task,
    _execute_travel_task,
    check_environment as check_bot_env,
)
from scripts.collectors.run_agent_collectors import (
    PROMPT_VARIANTS,
    _build_task_prompt,
    check_environment as check_agent_env,
)


class _RecordingFakeBot:
    def __init__(self, session_id: str = "st_fake_bot_001"):
        self.ops = []
        self.session_id = session_id

    def goto(self, url: str) -> None:
        self.ops.append(("goto", url))

    def wait_visible(self, selector: str, timeout_s: float = 8.0) -> bool:
        self.ops.append(("wait_visible", selector))
        return True

    def click(self, selector: str) -> None:
        self.ops.append(("click", selector))

    def fill(self, selector: str, text: str) -> None:
        self.ops.append(("fill", selector, text))

    def select_value(self, selector: str, value: str) -> None:
        self.ops.append(("select_value", selector, value))

    def scroll_by(self, dy: int) -> None:
        self.ops.append(("scroll_by", dy))

    def pause(self, min_s: float = 0.08, max_s: float = 0.25) -> None:
        pass

    def eval_js(self, script: str):
        self.ops.append(("eval_js", script))
        if "getSessionId" in script:
            return self.session_id
        return None


def test_bot_and_agent_collector_check_environment():
    bot_info = check_bot_env()
    assert "playwright_vanilla" in bot_info["runners"]
    assert "selenium_stealth_humanizer" in bot_info["runners"]
    assert "undetected_chromedriver" in bot_info["runners"]
    assert len(RUNNER_CONFIGS) == 10

    agent_info = check_agent_env()
    assert set(agent_info["installed_packages"].keys()) == {
        "browser_use",
        "stagehand",
        "anthropic",
        "playwright",
    }
    prompt = _build_task_prompt("shopping", "http://127.0.0.1:8000", "deliberative")
    assert "/visitor/shop" in prompt
    assert PROMPT_VARIANTS["deliberative"] in prompt


def test_unified_bot_task_flows_hit_expected_honey_site_selectors():
    bot = _RecordingFakeBot()
    _accept_consent_banner(bot)
    assert ("click", "#consent-accept") in bot.ops

    _execute_shopping_task(bot)
    assert ("fill", "#shopSearch", "Earbuds") in bot.ops
    assert ("click", "#checkoutBtn") in bot.ops

    bot_travel = _RecordingFakeBot()
    _execute_travel_task(bot_travel)
    assert ("select_value", "#travelFrom", "DEL") in bot_travel.ops
    assert ("click", "#searchFlights") in bot_travel.ops
    assert ("click", "#bookingModalOk") in bot_travel.ops

    bot_forum = _RecordingFakeBot()
    _execute_forum_task(bot_forum)
    assert ("select_value", "#newPostTopic", "travel") in bot_forum.ops
    assert ("click", "#postBtn") in bot_forum.ops


def test_real_trace_store_builds_saves_and_splits_without_visitor_leakage(tmp_path: Path):
    raw_dir = tmp_path / "raw"
    dev_dir = tmp_path / "real_dev"
    test_dir = tmp_path / "real_test"

    sample_specs = [
        ("st_r_h1", "vis_rh_1", "HUMAN", "human_consent", "real_human_consent"),
        ("st_r_h2", "vis_rh_2", "HUMAN", "human_consent", "real_human_consent"),
        ("st_r_b1", "vis_rb_1", "TRADITIONAL_AUTOMATION", "playwright_vanilla", "real_bot_playwright_vanilla"),
        ("st_r_b2", "vis_rb_2", "TRADITIONAL_AUTOMATION", "selenium_stealth", "real_bot_selenium_stealth"),
        ("st_r_a1", "vis_ra_1", "AGENTIC_AI", "browser_use_gpt-4o-mini_concise", "real_agent_browser_use"),
        ("st_r_a2", "vis_ra_2", "AGENTIC_AI", "claude_computer_use_sonnet_deliberative", "real_agent_claude_computer_use"),
    ]
    for sid, vid, lbl, st, src in sample_specs:
        rec = build_real_trace_record(
            session_payload={
                "session_id": sid,
                "visitor_id": vid,
                "task": "shopping",
                "mouse_events": [{"x": 10, "y": 20, "t": 100, "type": "move"}],
                "keyboard_events": [],
                "scroll_events": [],
                "click_events": [],
                "task_actions": [],
            },
            ground_truth_label=lbl,
            subtype=st,
            data_source=src,
            collector_metadata={"runner": st},
        )
        out = save_raw_real_trace(rec, raw_dir=raw_dir)
        assert out.exists()

    with patch("packages.collectors.trace_store.REAL_DEV_DIR", dev_dir), \
         patch("packages.collectors.trace_store.REAL_TEST_DIR", test_dir):
        report = split_raw_real_traces(raw_dir=raw_dir, dev_ratio=0.5, freeze_test=True)

    assert report["total"] == 6
    assert report["frozen"] is True
    assert report["dev"] >= 2 and report["test"] >= 2

    dev_traces = load_traces_from_dir(dev_dir)
    test_traces = load_traces_from_dir(test_dir)
    assert not ({t["visitor_id"] for t in dev_traces} & {t["visitor_id"] for t in test_traces})
    assert verify_frozen_manifest(test_dir)["verified"] is True


def test_agent_collector_admin_headers_include_x_admin_key(monkeypatch):
    from scripts.collectors import run_agent_collectors

    monkeypatch.setenv("ADMIN_API_KEY", "st_test_collector_admin_key")
    assert run_agent_collectors._admin_headers() == {"X-Admin-Key": "st_test_collector_admin_key"}

    monkeypatch.delenv("ADMIN_API_KEY", raising=False)
    assert run_agent_collectors._admin_headers() == {}

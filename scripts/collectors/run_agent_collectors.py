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
import os
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

BASE_DIR = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(BASE_DIR))

from scripts.collectors.common import HONEY_TASKS, fetch_and_save_captured_trace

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
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=headless)
        context = browser.new_context(viewport={"width": 1280, "height": 800})
        page = context.new_page()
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
        import json
        print(json.dumps(check_environment(), indent=2))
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

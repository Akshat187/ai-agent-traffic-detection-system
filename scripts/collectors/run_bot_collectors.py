"""
Real Traditional Automation & Stealth Bot Trace Collector for SentinelTrace.

Launches real browser automation runners against the live Meridian honey sites
(/visitor/shop, /visitor/travel, /visitor/forum) across Playwright, Selenium,
and undetected-chromedriver, with and without stealth plugins and cursor-humanizer
libraries, capturing real telemetry via /sentinel.js and labeling every trace with
certain ground_truth_label="TRADITIONAL_AUTOMATION".

Supported runners:
  - playwright_vanilla
  - playwright_stealth
  - playwright_humanizer               (python-ghost-cursor + jittered keystrokes)
  - playwright_stealth_humanizer
  - selenium_vanilla
  - selenium_stealth
  - selenium_humanizer                 (humancursor WebCursor + jittered keystrokes)
  - selenium_stealth_humanizer
  - undetected_chromedriver
  - undetected_chromedriver_humanizer

Usage:
  python scripts/collectors/run_bot_collectors.py --check
  python scripts/collectors/run_bot_collectors.py --runner playwright_vanilla --task shopping
  python scripts/collectors/run_bot_collectors.py --matrix --runs-per-combo 1
"""

import argparse
import os
import random
import sys
import time
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

BASE_DIR = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(BASE_DIR))

from scripts.collectors.common import HONEY_TASKS, fetch_and_save_captured_trace

RUNNER_CONFIGS: Dict[str, Dict[str, Any]] = {
    "playwright_vanilla": {"engine": "playwright", "stealth": False, "humanizer": False},
    "playwright_stealth": {"engine": "playwright", "stealth": True, "humanizer": False},
    "playwright_humanizer": {"engine": "playwright", "stealth": False, "humanizer": True},
    "playwright_stealth_humanizer": {"engine": "playwright", "stealth": True, "humanizer": True},
    "selenium_vanilla": {"engine": "selenium", "uc": False, "stealth": False, "humanizer": False},
    "selenium_stealth": {"engine": "selenium", "uc": False, "stealth": True, "humanizer": False},
    "selenium_humanizer": {"engine": "selenium", "uc": False, "stealth": False, "humanizer": True},
    "selenium_stealth_humanizer": {"engine": "selenium", "uc": False, "stealth": True, "humanizer": True},
    "undetected_chromedriver": {"engine": "selenium", "uc": True, "stealth": False, "humanizer": False},
    "undetected_chromedriver_humanizer": {"engine": "selenium", "uc": True, "stealth": False, "humanizer": True},
}


class _BaseBotAdapter(ABC):
    """Unified browser driver facade so honey-site tasks are defined once without duplication."""

    def __init__(self, humanizer: bool = False, rng_seed: Optional[int] = None):
        self.humanizer = humanizer
        self.rng = random.Random(rng_seed)

    @abstractmethod
    def goto(self, url: str) -> None:
        pass

    @abstractmethod
    def wait_visible(self, selector: str, timeout_s: float = 8.0) -> bool:
        pass

    @abstractmethod
    def click(self, selector: str) -> None:
        pass

    @abstractmethod
    def fill(self, selector: str, text: str) -> None:
        pass

    @abstractmethod
    def select_value(self, selector: str, value: str) -> None:
        pass

    @abstractmethod
    def scroll_by(self, dy: int) -> None:
        pass

    @abstractmethod
    def eval_js(self, script: str) -> Any:
        pass

    @abstractmethod
    def close(self) -> None:
        pass

    def pause(self, min_s: float = 0.08, max_s: float = 0.25) -> None:
        if self.humanizer:
            time.sleep(self.rng.uniform(min_s, max_s))
        else:
            time.sleep(0.05)


class _PlaywrightBotAdapter(_BaseBotAdapter):
    def __init__(self, headless: bool, stealth: bool, humanizer: bool, channel: Optional[str] = None):
        super().__init__(humanizer=humanizer)
        from playwright.sync_api import sync_playwright  # type: ignore

        self._pw_cm = sync_playwright()
        self._pw = self._pw_cm.start()

        launch_kwargs: Dict[str, Any] = {"headless": headless}
        if channel:
            launch_kwargs["channel"] = channel

        try:
            self.browser = self._pw.chromium.launch(**launch_kwargs)
        except Exception:
            if channel is None:
                # Fallback to installed system Chrome when Playwright's bundled Chromium is unavailable
                launch_kwargs["channel"] = "chrome"
                self.browser = self._pw.chromium.launch(**launch_kwargs)
            else:
                raise

        self.context = self.browser.new_context(viewport={"width": 1366, "height": 840})
        self.page = self.context.new_page()
        if stealth:
            from playwright_stealth import Stealth  # type: ignore
            Stealth().apply_stealth_sync(self.page)

        self.page.on("dialog", lambda d: d.accept())
        self._cursor_pos: Dict[str, float] = {"x": 200.0, "y": 160.0}

    def goto(self, url: str) -> None:
        self.page.goto(url, wait_until="domcontentloaded")
        self.page.wait_for_timeout(350)

    def wait_visible(self, selector: str, timeout_s: float = 8.0) -> bool:
        try:
            self.page.locator(selector).first.wait_for(state="visible", timeout=int(timeout_s * 1000))
            return True
        except Exception:
            return False

    def _move_humanized_to(self, selector: str) -> Tuple[float, float]:
        from python_ghost_cursor import path as ghost_path  # type: ignore

        loc = self.page.locator(selector).first
        loc.scroll_into_view_if_needed()
        box = loc.bounding_box()
        if not box:
            raise RuntimeError(f"Bounding box unavailable for selector: {selector}")
        target = {
            "x": box["x"] + box["width"] * self.rng.uniform(0.25, 0.75),
            "y": box["y"] + box["height"] * self.rng.uniform(0.25, 0.75),
        }
        pts = ghost_path(self._cursor_pos, target)
        # Subsample overly dense points slightly so Playwright RPC stays smooth (~25-45 moves)
        step = max(1, len(pts) // 35)
        for pt in pts[::step]:
            self.page.mouse.move(float(pt["x"]), float(pt["y"]))
            time.sleep(self.rng.uniform(0.004, 0.012))
        self.page.mouse.move(float(target["x"]), float(target["y"]))
        self._cursor_pos = target
        return float(target["x"]), float(target["y"])

    def click(self, selector: str) -> None:
        if self.humanizer:
            tx, ty = self._move_humanized_to(selector)
            self.pause(0.06, 0.18)
            self.page.mouse.down()
            time.sleep(self.rng.uniform(0.035, 0.085))
            self.page.mouse.up()
        else:
            self.page.locator(selector).first.click()

    def fill(self, selector: str, text: str) -> None:
        self.click(selector)
        if self.humanizer:
            self.page.locator(selector).first.fill("")
            for ch in text:
                self.page.keyboard.type(ch, delay=self.rng.randint(35, 110))
        else:
            self.page.locator(selector).first.fill(text)

    def select_value(self, selector: str, value: str) -> None:
        if self.humanizer:
            self._move_humanized_to(selector)
            self.pause(0.05, 0.14)
        self.page.locator(selector).first.select_option(value)

    def scroll_by(self, dy: int) -> None:
        if self.humanizer:
            chunks = max(2, abs(dy) // 120)
            step = dy / chunks
            for _ in range(chunks):
                self.page.mouse.wheel(0, step)
                time.sleep(self.rng.uniform(0.04, 0.11))
        else:
            self.page.mouse.wheel(0, dy)

    def eval_js(self, script: str) -> Any:
        return self.page.evaluate(script)

    def close(self) -> None:
        try:
            self.context.close()
            self.browser.close()
        finally:
            self._pw.stop()


class _SeleniumBotAdapter(_BaseBotAdapter):
    def __init__(self, use_uc: bool, headless: bool, stealth: bool, humanizer: bool):
        super().__init__(humanizer=humanizer)
        from selenium import webdriver  # type: ignore

        if use_uc:
            import undetected_chromedriver as uc  # type: ignore

            options = uc.ChromeOptions()
            options.add_argument("--window-size=1366,840")
            if headless:
                options.add_argument("--headless=new")
            self.driver = uc.Chrome(options=options, headless=headless)
        else:
            options = webdriver.ChromeOptions()
            options.add_argument("--window-size=1366,840")
            options.add_argument("--disable-gpu")
            if headless:
                options.add_argument("--headless=new")
            self.driver = webdriver.Chrome(options=options)
            if stealth:
                from selenium_stealth import stealth as apply_selenium_stealth  # type: ignore

                apply_selenium_stealth(
                    self.driver,
                    languages=["en-US", "en"],
                    vendor="Google Inc.",
                    platform="Win32",
                    webgl_vendor="Intel Inc.",
                    renderer="Intel Iris OpenGL Engine",
                    fix_hairline=True,
                )

        self._human_cursor = None
        if humanizer:
            from humancursor import WebCursor  # type: ignore
            self._human_cursor = WebCursor(self.driver)

    def _find(self, selector: str):
        from selenium.webdriver.common.by import By  # type: ignore
        return self.driver.find_element(By.CSS_SELECTOR, selector)

    def _dismiss_alert_if_present(self) -> None:
        try:
            alert = self.driver.switch_to.alert
            alert.accept()
        except Exception:
            pass

    def goto(self, url: str) -> None:
        self.driver.get(url)
        time.sleep(0.45)

    def wait_visible(self, selector: str, timeout_s: float = 8.0) -> bool:
        from selenium.webdriver.common.by import By  # type: ignore
        from selenium.webdriver.support.ui import WebDriverWait  # type: ignore
        from selenium.webdriver.support import expected_conditions as EC  # type: ignore

        try:
            WebDriverWait(self.driver, timeout_s).until(
                EC.visibility_of_element_located((By.CSS_SELECTOR, selector))
            )
            return True
        except Exception:
            return False

    def click(self, selector: str) -> None:
        el = self._find(selector)
        self.driver.execute_script("arguments[0].scrollIntoView({block: 'center'});", el)
        if self._human_cursor is not None:
            try:
                self._human_cursor.click_on(el)
            except Exception:
                el.click()
        else:
            el.click()
        self._dismiss_alert_if_present()

    def fill(self, selector: str, text: str) -> None:
        el = self._find(selector)
        self.driver.execute_script("arguments[0].scrollIntoView({block: 'center'});", el)
        if self._human_cursor is not None:
            try:
                self._human_cursor.click_on(el)
            except Exception:
                el.click()
            el.clear()
            for ch in text:
                el.send_keys(ch)
                time.sleep(self.rng.uniform(0.035, 0.11))
        else:
            el.click()
            el.clear()
            el.send_keys(text)

    def select_value(self, selector: str, value: str) -> None:
        from selenium.webdriver.support.ui import Select  # type: ignore

        el = self._find(selector)
        if self._human_cursor is not None:
            try:
                self._human_cursor.move_to(el)
            except Exception:
                pass
        Select(el).select_by_value(value)

    def scroll_by(self, dy: int) -> None:
        if self.humanizer:
            chunks = max(2, abs(dy) // 120)
            step = int(dy / chunks)
            for _ in range(chunks):
                self.driver.execute_script(f"window.scrollBy(0, {step});")
                time.sleep(self.rng.uniform(0.04, 0.11))
        else:
            self.driver.execute_script(f"window.scrollBy(0, {dy});")

    def eval_js(self, script: str) -> Any:
        self._dismiss_alert_if_present()
        return self.driver.execute_script(f"return ({script});")

    def close(self) -> None:
        self._dismiss_alert_if_present()
        try:
            self.driver.quit()
        finally:
            try:
                self.driver.quit = lambda: None  # type: ignore[method-assign]
            except Exception:
                pass


def _create_adapter(runner: str, headless: bool, channel: Optional[str]) -> _BaseBotAdapter:
    cfg = RUNNER_CONFIGS[runner]
    if cfg["engine"] == "playwright":
        return _PlaywrightBotAdapter(
            headless=headless,
            stealth=cfg["stealth"],
            humanizer=cfg["humanizer"],
            channel=channel,
        )
    return _SeleniumBotAdapter(
        use_uc=cfg.get("uc", False),
        headless=headless,
        stealth=cfg["stealth"],
        humanizer=cfg["humanizer"],
    )


def _accept_consent_banner(bot: _BaseBotAdapter) -> None:
    """Meridian honey sites show the consent banner 800ms after load; accept it first so telemetry attaches."""
    if bot.wait_visible("#consent-accept", timeout_s=3.5):
        # Wait for the consent banner slide-in transition before cursor targeting
        time.sleep(0.45)
        bot.click("#consent-accept")
        bot.pause(0.25, 0.5)
    granted = bot.eval_js(
        "Boolean(window.localStorage && localStorage.getItem('meridian_telemetry_consent') === 'granted')"
    )
    if not granted:
        bot.eval_js("window.Sentinel && window.Sentinel.grantConsent && window.Sentinel.grantConsent()")
        bot.pause(0.2, 0.3)


def _execute_shopping_task(bot: _BaseBotAdapter) -> None:
    cfg = HONEY_TASKS["shopping"]
    bot.click(f".filter-chip[data-filter='{cfg['filter_cat']}']")
    bot.pause(0.2, 0.45)
    bot.scroll_by(220)
    bot.fill("#shopSearch", cfg["search_query"])
    bot.pause(0.25, 0.6)
    bot.click(f".product-card[data-name='{cfg['product_name']}'] .add-to-cart-btn")
    bot.pause(0.25, 0.5)
    bot.click("#cartToggle")
    # Wait for the bottom-right #cartToast banner (2.8s auto-hide) to clear before clicking Checkout
    deadline = time.time() + 3.5
    while time.time() < deadline:
        if not bot.eval_js("Boolean(document.querySelector('#cartToast.show'))"):
            break
        time.sleep(0.25)
    bot.pause(0.3, 0.6)
    bot.click("#checkoutBtn")


def _execute_travel_task(bot: _BaseBotAdapter) -> None:
    cfg = HONEY_TASKS["travel"]
    bot.scroll_by(180)
    bot.select_value("#travelFrom", cfg["from_city"])
    bot.pause(0.15, 0.35)
    bot.select_value("#travelTo", cfg["to_city"])
    bot.pause(0.15, 0.35)
    bot.click(f"label.radio-pill:has(input[name='cabin'][value='{cfg['cabin']}'])")
    bot.pause(0.15, 0.35)
    bot.select_value("#passengers", cfg["passengers"])
    bot.pause(0.2, 0.4)
    bot.click("#searchFlights")
    if bot.wait_visible(".flight-book-btn[data-flight='0']", timeout_s=5.0):
        bot.pause(0.25, 0.6)
        bot.click(".flight-book-btn[data-flight='0']")
    if bot.wait_visible("#bookingModalOk", timeout_s=4.0):
        bot.pause(0.25, 0.5)
        bot.click("#bookingModalOk")


def _execute_forum_task(bot: _BaseBotAdapter) -> None:
    cfg = HONEY_TASKS["forum"]
    bot.click(f".filter-chip[data-topic='{cfg['topic']}']")
    bot.pause(0.2, 0.5)
    bot.scroll_by(240)
    bot.click(f".thread-card[data-topic='{cfg['topic']}'] [data-vote]")
    bot.pause(0.2, 0.5)
    bot.select_value("#newPostTopic", cfg["topic"])
    bot.fill("#newPostInput", cfg["reply_text"])
    bot.pause(0.25, 0.5)
    bot.click("#postBtn")


_TASK_RUNNERS = {
    "shopping": _execute_shopping_task,
    "travel": _execute_travel_task,
    "forum": _execute_forum_task,
}


def run_bot_collector_task(
    runner: str,
    task: str,
    base_url: str = "http://127.0.0.1:8000",
    headless: bool = True,
    channel: Optional[str] = None,
    tag_db: bool = True,
) -> Optional[Path]:
    if runner not in RUNNER_CONFIGS:
        raise ValueError(f"Unsupported runner {runner!r}. Choices: {sorted(RUNNER_CONFIGS)}")
    if task not in _TASK_RUNNERS:
        raise ValueError(f"Unsupported task {task!r}. Choices: {sorted(_TASK_RUNNERS)}")

    url = f"{base_url.rstrip('/')}{HONEY_TASKS[task]['path']}"
    bot = _create_adapter(runner=runner, headless=headless, channel=channel)
    session_id = None
    try:
        bot.goto(url)
        _accept_consent_banner(bot)
        _TASK_RUNNERS[task](bot)
        bot.pause(0.25, 0.5)
        bot.eval_js("window.Sentinel && window.Sentinel.flush && window.Sentinel.flush(null, false)")
        time.sleep(1.0)
        if not bot.eval_js("Boolean(window.Sentinel && window.Sentinel.getLatestVerdict())"):
            bot.eval_js("window.Sentinel && window.Sentinel.flush && window.Sentinel.flush(null, false)")
            time.sleep(1.0)
        session_id = bot.eval_js("window.Sentinel ? window.Sentinel.getSessionId() : null")
    finally:
        bot.close()

    if not session_id:
        print(f"[WARN] {runner} completed {task}, but Sentinel session_id was not captured.")
        return None

    return fetch_and_save_captured_trace(
        base_url=base_url,
        session_id=session_id,
        ground_truth_label="TRADITIONAL_AUTOMATION",
        subtype=runner,
        data_source=f"real_bot_{runner}",
        collector_metadata={
            "runner": runner,
            "engine": RUNNER_CONFIGS[runner]["engine"],
            "stealth": RUNNER_CONFIGS[runner]["stealth"],
            "humanizer": RUNNER_CONFIGS[runner]["humanizer"],
            "uc": RUNNER_CONFIGS[runner].get("uc", False),
            "headless": headless,
            "task": task,
        },
        tag_db=tag_db,
    )


def check_environment() -> Dict[str, Any]:
    """Reports installed browser automation packages and Chrome binary availability."""
    import importlib.util

    mods = {
        mod: importlib.util.find_spec(mod) is not None
        for mod in (
            "playwright",
            "playwright_stealth",
            "selenium",
            "selenium_stealth",
            "undetected_chromedriver",
            "humancursor",
            "python_ghost_cursor",
        )
    }

    chrome_paths = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ]
    return {
        "installed_packages": mods,
        "system_chrome_found": any(Path(p).exists() for p in chrome_paths),
        "runners": list(RUNNER_CONFIGS.keys()),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run real Playwright/Selenium/UDC bot collectors.")
    parser.add_argument("--check", action="store_true", help="Check installed bot packages and browser binaries.")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--runner", choices=list(RUNNER_CONFIGS.keys()), default="playwright_vanilla")
    parser.add_argument("--task", choices=list(HONEY_TASKS.keys()), default="shopping")
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--matrix", action="store_true", help="Run all 10 bot runners across tasks.")
    parser.add_argument("--headful", action="store_true")
    parser.add_argument("--channel", default=None, help="Playwright browser channel override (e.g. 'chrome').")
    parser.add_argument("--no-tag-db", action="store_true")
    args = parser.parse_args()

    if args.check:
        import json
        print(json.dumps(check_environment(), indent=2))
        return

    headless = not args.headful
    tag_db = not args.no_tag_db

    if args.matrix:
        saved = []
        failed = []
        for runner in RUNNER_CONFIGS:
            for task in HONEY_TASKS:
                for run_idx in range(args.runs):
                    try:
                        out = run_bot_collector_task(
                            runner=runner,
                            task=task,
                            base_url=args.base_url,
                            headless=headless,
                            channel=args.channel,
                            tag_db=tag_db,
                        )
                        print(f"[OK] {runner} | {task} (#{run_idx + 1}) -> {out}")
                        if out:
                            saved.append(str(out))
                    except Exception as exc:
                        print(f"[ERR] {runner} | {task} (#{run_idx + 1}): {exc}")
                        failed.append((runner, task, str(exc)))
        print(f"\nSummary: {len(saved)} traces saved, {len(failed)} errors.")
        return

    for run_idx in range(args.runs):
        out = run_bot_collector_task(
            runner=args.runner,
            task=args.task,
            base_url=args.base_url,
            headless=headless,
            channel=args.channel,
            tag_db=tag_db,
        )
        print(f"Saved bot trace (#{run_idx + 1}): {out}")


if __name__ == "__main__":
    main()

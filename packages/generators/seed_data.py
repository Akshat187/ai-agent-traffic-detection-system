"""
Synthetic Ground-Truth Dataset Generator for WebSense — v1.1

Generates physically-grounded behavioral sessions for three agent classes:
  - HUMAN: organic Bézier curves, variable typing, natural pauses
  - BOT: several subtypes (deterministic, randomized, evasive) with different webdriver strategies
  - AI_AGENT: segmented deliberate motion, uniform-ish typing, labelled as simulated

FIXES from v1.0:
  - BOT webdriver flag is now stochastic (evasive bots have webdriver=False)
  - AI_AGENT webdriver flag is stochastic (non-headless agents won't have it True)
  - Task-action names are now TASK-AGNOSTIC to prevent task→class leakage
  - Action names are drawn from a shared vocabulary across all classes
  - Human behavioral variation is wider (more realistic inter-person variance)
  - All sessions carry data_source label for dashboard demarcation
"""

import math
import random
import time
from typing import List, Dict, Any, Optional


# ─── Shared Action Vocabulary ─────────────────────────────────────────────────
# Task-agnostic action names used across ALL classes and ALL tasks.
# This prevents the model from learning task→class correlations.
SHARED_ACTIONS = {
    "shopping": ["browsed_listing", "filter_applied", "item_selected", "quantity_updated", "checkout_initiated"],
    "travel":   ["browsed_listing", "filter_applied", "item_selected", "quantity_updated", "checkout_initiated"],
    "forum":    ["browsed_listing", "filter_applied", "item_selected", "quantity_updated", "checkout_initiated"],
}


# ─── Mouse Path Generators ────────────────────────────────────────────────────

def generate_human_mouse_path(
    start_x: int, start_y: int,
    end_x:   int, end_y:   int,
    duration_ms: int,
    rng: Optional[random.Random] = None,
) -> List[Dict[str, Any]]:
    """
    Organic human-like Bézier trajectory with:
    - Ease-in/ease-out temporal warping
    - Gaussian micro-corrections (physiological hand tremor)
    - Random overshoots and self-corrections near target
    """
    if rng is None:
        rng = random
    events = []
    steps = max(15, int(duration_ms / 25))

    # Two random control points
    ctrl1_x = start_x + (end_x - start_x) * rng.uniform(0.15, 0.45) + rng.gauss(0, 55)
    ctrl1_y = start_y + (end_y - start_y) * rng.uniform(0.15, 0.45) + rng.gauss(0, 55)
    ctrl2_x = start_x + (end_x - start_x) * rng.uniform(0.55, 0.85) + rng.gauss(0, 55)
    ctrl2_y = start_y + (end_y - start_y) * rng.uniform(0.55, 0.85) + rng.gauss(0, 55)

    for i in range(steps + 1):
        t = i / float(steps)
        # Ease-in/ease-out temporal warping
        t_warped = (math.sin((t - 0.5) * math.pi) + 1.0) / 2.0

        # Cubic Bézier
        bx = ((1-t)**3 * start_x + 3*(1-t)**2 * t * ctrl1_x
              + 3*(1-t) * t**2 * ctrl2_x + t**3 * end_x)
        by = ((1-t)**3 * start_y + 3*(1-t)**2 * t * ctrl1_y
              + 3*(1-t) * t**2 * ctrl2_y + t**3 * end_y)

        # Physiological jitter — stronger in mid-path
        jitter_scale = 2.0 if 0.1 < t < 0.9 else 0.6
        jitter_x = rng.gauss(0, jitter_scale)
        jitter_y = rng.gauss(0, jitter_scale)

        events.append({
            "x":    round(bx + jitter_x),
            "y":    round(by + jitter_y),
            "t":    round(t_warped * duration_ms),
            "type": "move",
        })
    return events


def generate_bot_mouse_path(
    start_x: int, start_y: int,
    end_x:   int, end_y:   int,
    duration_ms: int,
    jitter_sigma: float = 0.0,
    rng: Optional[random.Random] = None,
) -> List[Dict[str, Any]]:
    """
    Robotic linear trajectory.
    jitter_sigma=0.0 → deterministic (Playwright default).
    jitter_sigma>0.0 → randomized/evasive bots adding Gaussian noise.
    """
    if rng is None:
        rng = random
    events = []
    steps = max(5, int(duration_ms / 30))
    for i in range(steps + 1):
        t = i / float(steps)
        noise_x = rng.gauss(0, jitter_sigma) if jitter_sigma > 0 else 0.0
        noise_y = rng.gauss(0, jitter_sigma) if jitter_sigma > 0 else 0.0
        events.append({
            "x":    round(start_x + t * (end_x - start_x) + noise_x),
            "y":    round(start_y + t * (end_y - start_y) + noise_y),
            "t":    round(t * duration_ms),
            "type": "move",
        })
    return events


def generate_agent_mouse_path(
    waypoints: List[tuple],
    duration_ms: int,
    rng: Optional[random.Random] = None,
) -> List[Dict[str, Any]]:
    """
    Segmented linear motion with deliberate planning pauses.
    Characteristic of autonomous AI agents: each DOM target is approached
    separately with a deliberation gap before each move.
    """
    if rng is None:
        rng = random
    events = []
    cur_t = 0
    seg_time = int(duration_ms / max(1, len(waypoints) - 1))

    for i in range(len(waypoints) - 1):
        p1 = waypoints[i]
        p2 = waypoints[i + 1]
        steps = rng.randint(6, 10)
        move_fraction = rng.uniform(0.60, 0.80)   # proportion of seg_time spent moving

        for j in range(steps + 1):
            t = j / float(steps)
            events.append({
                "x":    round(p1[0] + t * (p2[0] - p1[0])),
                "y":    round(p1[1] + t * (p2[1] - p1[1])),
                "t":    round(cur_t + t * (seg_time * move_fraction)),
                "type": "move",
            })

        cur_t += seg_time    # includes both the move and the planning pause

    return events


# ─── Scroll Generators ────────────────────────────────────────────────────────

def generate_human_scroll(duration_ms: int, rng: Optional[random.Random] = None) -> List[Dict]:
    """Human scroll: variable speed, clusters of small increments."""
    if rng is None:
        rng = random
    events = []
    scroll_y = 0
    t = int(duration_ms * 0.1)
    while t < int(duration_ms * 0.9) and len(events) < 40:
        delta = rng.randint(30, 180)
        scroll_y += delta
        events.append({"t": t, "scroll_y": scroll_y, "delta_y": delta})
        t += rng.randint(150, 600)
    return events


def generate_bot_scroll(duration_ms: int, rng: Optional[random.Random] = None) -> List[Dict]:
    """Bot scroll: uniform large jumps (JavaScript window.scrollTo)."""
    if rng is None:
        rng = random
    events = []
    step_y = rng.randint(300, 500)   # large fixed steps
    scroll_y = 0
    t = int(duration_ms * 0.05)
    while t < int(duration_ms * 0.9) and len(events) < 10:
        scroll_y += step_y
        events.append({"t": t, "scroll_y": scroll_y, "delta_y": step_y})
        t += rng.randint(100, 200)   # very fast, uniform
    return events


def generate_agent_scroll(duration_ms: int, rng: Optional[random.Random] = None) -> List[Dict]:
    """Agent scroll: infrequent, deliberate, medium-sized jumps."""
    if rng is None:
        rng = random
    events = []
    scroll_y = 0
    t = int(duration_ms * 0.2)
    for _ in range(rng.randint(2, 5)):
        delta = rng.randint(200, 400)
        scroll_y += delta
        events.append({"t": t, "scroll_y": scroll_y, "delta_y": delta})
        t += rng.randint(800, 2000)
    return events


# ——— Session Generator ——————————————————————————————————————————————————————

def generate_synthetic_session(
    label: str,
    task: str = "shopping",
    index: int = 0,
    seed: Optional[int] = None,
    subtype: Optional[str] = None
) -> Dict[str, Any]:
    """
    Generates a single physically grounded interaction session.

    Args:
        label: "HUMAN" | "TRADITIONAL_AUTOMATION" (or "BOT") | "AGENTIC_AI" (or "AI_AGENT")
        task:  "shopping" | "travel" | "forum"
            (controls which workflow actions appear, but NOT which behavioral signals)
        index: Session index for unique ID generation.
        seed:  Optional random seed for reproducibility.
        subtype: Optional subtype for the label (e.g. "deterministic", "randomized", "evasive" for bots).

    Returns:
        A dict matching IngestSessionRequest schema.
    """
    rng = random.Random(seed) if seed is not None else random.Random()

    # Validate task
    if task not in SHARED_ACTIONS:
        task = "shopping"

    # Use shared task-agnostic action names to avoid task→class leakage
    actions_vocab = SHARED_ACTIONS[task]

    label_upper = label.upper()
    if label_upper in ("TRADITIONAL_AUTOMATION", "BOT"):
        target_label = "TRADITIONAL_AUTOMATION"
    elif label_upper in ("AGENTIC_AI", "AI_AGENT"):
        target_label = "AGENTIC_AI"
    else:
        target_label = "HUMAN"

    # Base session ID includes unix timestamp for uniqueness
    ts = int(time.time())
    session_id = f"demo_{target_label.lower()}_{task}_{index:03d}_{ts}"
    visitor_id = f"vis_{target_label.lower()}_{index:03d}"

    # ——— HUMAN ————————————————————————————————————————————————————————————————
    if target_label == "HUMAN":
        human_subtype = subtype or "organic_mouse"

        if human_subtype in ("keyboard_focused", "prompt_typing"):
            # Keyboard-centric / prompt-typing human: minimal or zero mouse movement,
            # organic typing + occasional paste, 2-6s reading/prompting pauses, trusted submit.
            duration = rng.randint(4500, 16000)
            if human_subtype == "prompt_typing":
                # Short initial move to focus prompt input, then cursor stays parked while typing
                sx, sy = rng.randint(150, 400), rng.randint(200, 500)
                ex, ey = rng.randint(420, 680), rng.randint(480, 620)
                mouse_events = generate_human_mouse_path(sx, sy, ex, ey, 450, rng)
                click_events = [
                    {"x": ex, "y": ey, "t": 460, "target_category": "input", "is_trusted": True},
                    {"x": ex + 120, "y": ey + 10, "t": int(duration * 0.90), "target_category": "button", "is_trusted": True},
                ]
                task_actions = [
                    {"action": "input_focus", "t": 460, "details": {"trusted": True}},
                    {"action": "button_trigger", "t": int(duration * 0.90), "details": {"trusted": True}},
                ]
            else:
                mouse_events = []
                click_events = [
                    {"x": 420, "y": 380, "t": int(duration * 0.85), "target_category": "button", "is_trusted": True},
                ]
                task_actions = [
                    {"action": actions_vocab[0], "t": int(duration * 0.20), "details": {"trusted": True}},
                    {"action": actions_vocab[4], "t": int(duration * 0.85), "details": {"trusted": True}},
                ]

            keyboard_events = []
            cur_k_t = 600 if human_subtype == "prompt_typing" else int(duration * 0.15)
            is_fast_typist = rng.random() < 0.25
            for k_idx in range(rng.randint(8, 24)):
                base_interval = rng.gauss(135 if is_fast_typist else 190, 55 if is_fast_typist else 75)
                inv = max(35, round(base_interval, 1))
                cur_k_t += int(inv)
                keyboard_events.append({
                    "t":        cur_k_t,
                    "interval": inv,
                    "hold":     rng.randint(26 if is_fast_typist else 38, 105),
                    "is_paste": (human_subtype == "prompt_typing" and k_idx == 0 and rng.random() < 0.30),
                    "is_trusted": True,
                })

            scroll_events = generate_human_scroll(duration, rng) if human_subtype == "keyboard_focused" else []
            browser_signals = {
                "webdriver":           False,
                "pointer_type":        "mouse",
                "screen_width":        rng.choice([1920, 1440, 1536, 1280]),
                "screen_height":       rng.choice([1080, 900, 864, 800]),
                "viewport_width":      rng.choice([1280, 1440, 1200]),
                "viewport_height":     rng.choice([720, 800, 680]),
                "device_pixel_ratio":  rng.choice([1.0, 1.25, 1.5, 2.0]),
                "touch_support":       False,
                "hardware_concurrency": rng.choice([4, 8, 12, 16]),
                "platform":            rng.choice(["Win32", "MacIntel", "Linux x86_64"]),
                "language":            "en-US",
                "user_agent":          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
            }
            data_source = f"synthetic_{human_subtype}"
        else:
            # Wide duration range — humans vary enormously in pace.
            # Short sessions (3.5–6s) can look more bot-like — intentional class boundary noise.
            duration = rng.randint(3500, 18000)

            sx, sy = rng.randint(80, 350), rng.randint(80, 350)
            ex, ey = rng.randint(550, 1100), rng.randint(350, 750)
            mouse_events = generate_human_mouse_path(sx, sy, ex, ey, int(duration * 0.65), rng)

            # Variable typing — CV typically 0.3–0.6 for humans.
            # Some fast typists have lower CV that can overlap with bot range.
            keyboard_events = []
            cur_k_t = int(duration * rng.uniform(0.15, 0.25))
            is_fast_typist = rng.random() < 0.15
            for _ in range(rng.randint(8, 22)):
                base_interval = rng.gauss(145 if is_fast_typist else 195, 55 if is_fast_typist else 68)
                cur_k_t += max(35, int(base_interval))
                keyboard_events.append({
                    "t":        cur_k_t,
                    "interval": max(35, round(base_interval, 1)),
                    "hold":     rng.randint(35, 110),
                    "is_paste": False,
                    "is_trusted": True,
                })

            scroll_events = generate_human_scroll(duration, rng)

            click_events = [
                {"x": rng.randint(ex - 25, ex + 25), "y": rng.randint(ey - 25, ey + 25),
                 "t": int(duration * 0.70), "target_category": "button", "is_trusted": True},
            ]

            browser_signals = {
                "webdriver":           False,
                "pointer_type":        "mouse",
                "screen_width":        rng.choice([1920, 1440, 1536, 1280]),
                "screen_height":       rng.choice([1080, 900, 864, 800]),
                "viewport_width":      rng.choice([1280, 1440, 1200]),
                "viewport_height":     rng.choice([720, 800, 680]),
                "device_pixel_ratio":  rng.choice([1.0, 1.25, 1.5, 2.0]),
                "touch_support":       False,
                "hardware_concurrency": rng.choice([4, 8, 12, 16]),
                "platform":            rng.choice(["Win32", "MacIntel", "Linux x86_64"]),
                "language":            "en-US",
                "user_agent":          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
            }

            task_actions = [
                {"action": actions_vocab[0], "t": int(duration * 0.15), "details": {}},
                {"action": actions_vocab[1], "t": int(duration * 0.40), "details": {}},
                {"action": actions_vocab[2], "t": int(duration * 0.65), "details": {}},
                {"action": actions_vocab[4], "t": int(duration * 0.88), "details": {}},
            ]
            data_source = "synthetic_human"
            if human_subtype == "mobile_touch":
                mouse_events = []
                browser_signals["touch_support"] = True
                browser_signals["pointer_type"] = "touch"
                browser_signals["webdriver"] = False
                browser_signals["screen_width"] = 390
                browser_signals["screen_height"] = 844
                data_source = "synthetic_mobile_touch"
            elif human_subtype == "copy_paste_filler":
                for kb in keyboard_events[:2]:
                    kb["is_paste"] = True
                data_source = "synthetic_copy_paste_filler"
            elif human_subtype == "fast_power_user":
                for ev in mouse_events:
                    ev["t"] = max(1, int(ev["t"] * 0.65))
                duration = max(800, int(duration * 0.65))
                data_source = "synthetic_fast_power_user"
            elif human_subtype == "slow_network_lag":
                for i, act in enumerate(task_actions):
                    act["t"] = act.get("t", 1000) + i * rng.randint(1500, 3500)
                duration = duration + 4500
                data_source = "synthetic_slow_network_lag"

    # ——— BOT ——————————————————————————————————————————————————————————————————
    elif target_label == "TRADITIONAL_AUTOMATION":
        # Three bot subtypes with different evasion capabilities
        bot_subtype = subtype or rng.choice(["deterministic", "randomized", "evasive", "headless_dom"])

        if bot_subtype == "headless_dom":
            # Fast headless crawler / script: direct DOM clicks/submits, sub-80ms intervals, no cursor
            duration = rng.randint(250, 650)
            webdriver = True
            mouse_events = []
            keyboard_events = []
            scroll_events = []
            click_events = [
                {"x": 400, "y": 300, "t": 80, "target_category": "button"},
                {"x": 600, "y": 500, "t": 140, "target_category": "button"},
            ]
            browser_signals = {
                "webdriver":           True,
                "screen_width":        1280,
                "screen_height":       800,
                "viewport_width":      1280,
                "viewport_height":     800,
                "device_pixel_ratio":  1.0,
                "touch_support":       False,
                "hardware_concurrency": 2,
                "platform":            "Linux x86_64",
                "language":            "en-US",
                "user_agent":          "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/124.0.0.0 Safari/537.36",
            }
            task_actions = [
                {"action": actions_vocab[0], "t": 50, "details": {}},
                {"action": actions_vocab[2], "t": 95, "details": {}},
                {"action": actions_vocab[4], "t": 160, "details": {}},
            ]
            data_source = "synthetic_automation"
        else:
            if bot_subtype == "deterministic":
                # Classic Playwright/Selenium: webdriver=True, zero jitter, very fast
                duration = rng.randint(300, 900)
                jitter_sigma = 0.0
                webdriver = True
                fixed_interval = rng.randint(35, 55)   # very uniform
                typing_variance = 2
            elif bot_subtype == "randomized":
                # Adds some Gaussian jitter to paths but still webdriver=True
                duration = rng.randint(600, 1800)
                jitter_sigma = rng.uniform(3.0, 8.0)
                webdriver = True
                fixed_interval = rng.randint(50, 100)
                typing_variance = 15
            else:  # evasive
                # Attempts to look more human: webdriver=False, larger jitter, slower.
                # jitter_sigma now wider (up to 22) so some evasive bot paths are nearly
                # indistinguishable from human Bézier paths — intentional boundary noise.
                duration = rng.randint(1200, 4500)
                jitter_sigma = rng.uniform(8.0, 22.0)
                webdriver = False    # evasive: hides webdriver flag
                fixed_interval = rng.randint(55, 140)
                typing_variance = 30

            mouse_events = generate_bot_mouse_path(
                200, 200, 800, 600, int(duration * 0.8), jitter_sigma, rng
            )

            # Robotic typing: low CV for deterministic/randomized; evasive bots
            # have some hold-time overlap with the human range to make detection harder.
            keyboard_events = []
            cur_k_t = 50
            for _ in range(rng.randint(8, 14)):
                inv = fixed_interval + rng.randint(-typing_variance, typing_variance)
                cur_k_t += max(20, inv)
                # Evasive bots inject longer occasional holds to mimic human finger release
                if bot_subtype == "evasive" and rng.random() < 0.25:
                    hold = rng.randint(40, 65)   # bleeds into low end of human range (45-110)
                else:
                    hold = rng.randint(15, 30)   # classic robotic hold
                keyboard_events.append({
                    "t":        cur_k_t,
                    "interval": max(20, inv),
                    "hold":     hold,
                    "is_paste": False,
                })

            scroll_events = generate_bot_scroll(duration, rng)

            click_events = [
                {"x": 800, "y": 600, "t": int(duration * 0.85), "target_category": "button"},
            ]

            browser_signals = {
                "webdriver":           webdriver,
                "screen_width":        1280,
                "screen_height":       800,
                "viewport_width":      1280,
                "viewport_height":     800,
                "device_pixel_ratio":  1.0,
                "touch_support":       False,
                "hardware_concurrency": 2,
                "platform":            "Linux x86_64",
                "language":            "en-US",
                "user_agent":          (
                    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) HeadlessChrome/124.0.0.0 Safari/537.36"
                    if webdriver else
                    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                    "Chrome/124.0.0.0 Safari/537.36"
                ),
            }

            task_actions = [
                {"action": actions_vocab[1], "t": int(duration * 0.35), "details": {}},
                {"action": actions_vocab[3], "t": int(duration * 0.60), "details": {}},
                {"action": actions_vocab[4], "t": int(duration * 0.80), "details": {}},
            ]
            data_source = "synthetic_automation"

    # ── AI_AGENT ──────────────────────────────────────────────────────────────
    else:
        # AI agent — diverse real-world profiles (DOM-direct, trajectory-based, hybrid).
        agent_subtype = subtype or rng.choice(["trajectory_agent", "dom_agent", "hybrid_agent"])
        webdriver = rng.random() < 0.60   # 60% headless, 40% non-headless

        browser_signals = {
            "webdriver":           webdriver,
            "screen_width":        1920,
            "screen_height":       1080,
            "viewport_width":      1280,
            "viewport_height":     800,
            "device_pixel_ratio":  1.0,
            "touch_support":       False,
            "hardware_concurrency": rng.choice([4, 8]),
            "platform":            "Win32",
            "language":            "en-US",
            "user_agent":          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36",
        }

        if agent_subtype == "dom_agent":
            # Real LLM browser agent (e.g. Stagehand, Browser-use) operating via direct DOM actions.
            # Characterized by 1.5 - 4.5s model inference planning gaps and zero cursor trajectory.
            t0 = rng.randint(400, 1200)       # Page scan & DOM inspection wait
            t1 = t0 + rng.randint(1800, 3600)  # First LLM thinking pause
            t2 = t1 + rng.randint(1500, 4200)  # Second LLM thinking pause
            t3 = t2 + rng.randint(1400, 3500)  # Third LLM thinking pause
            duration = t3 + rng.randint(400, 1000)

            mouse_events = []
            click_events = [
                {"x": 300, "y": 250, "t": t0, "target_category": "input"},
                {"x": 520, "y": 380, "t": t1, "target_category": "button"},
                {"x": 750, "y": 620, "t": t2, "target_category": "button"},
            ]
            keyboard_events = []
            scroll_events = generate_agent_scroll(duration, rng)
            task_actions = [
                {"action": actions_vocab[0], "t": t0, "details": {"target": "search_input"}},
                {"action": actions_vocab[2], "t": t1, "details": {"target": "item_card"}},
                {"action": actions_vocab[3], "t": t2, "details": {"target": "action_button"}},
                {"action": actions_vocab[4], "t": t3, "details": {"target": "confirm_button"}},
            ]
            data_source = "synthetic_simulated_agent"

        elif agent_subtype == "hybrid_agent":
            # Hybrid agent: reading scroll + deliberate target clicks with variable LLM pauses
            t0 = rng.randint(600, 1500)
            t1 = t0 + rng.randint(2200, 4500)
            t2 = t1 + rng.randint(1800, 3800)
            duration = t2 + rng.randint(800, 1500)

            # Minimal direct hop mouse points
            mouse_events = [
                {"x": 200, "y": 150, "t": 100, "type": "move"},
                {"x": 450, "y": 320, "t": t0, "type": "move"},
                {"x": 680, "y": 540, "t": t1, "type": "move"},
            ]
            click_events = [
                {"x": 450, "y": 320, "t": t0, "target_category": "button"},
                {"x": 680, "y": 540, "t": t1, "target_category": "button"},
            ]
            keyboard_events = []
            scroll_events = generate_agent_scroll(duration, rng)
            task_actions = [
                {"action": actions_vocab[0], "t": t0, "details": {}},
                {"action": actions_vocab[2], "t": t1, "details": {}},
                {"action": actions_vocab[4], "t": t2, "details": {}},
            ]
            data_source = "synthetic_simulated_agent"

        else:
            # Trajectory-based agent (Claude Computer Use / coordinate-driven cursor)
            duration = rng.randint(5000, 13000)
            waypoints = [
                (150, 200),
                (rng.randint(350, 550), rng.randint(200, 350)),
                (rng.randint(600, 800), rng.randint(400, 600)),
                (rng.randint(800, 1000), rng.randint(550, 700)),
            ]
            mouse_events = generate_agent_mouse_path(waypoints, int(duration * 0.70), rng)

            keyboard_events = []
            cur_k_t = int(duration * 0.25)
            if rng.random() < 0.25:
                cur_k_t += rng.randint(800, 2200)
            for _ in range(rng.randint(5, 14)):
                if rng.random() < 0.15:
                    inv = rng.randint(300, 900)
                else:
                    inv = rng.randint(55, 145)
                cur_k_t += inv
                keyboard_events.append({
                    "t":        cur_k_t,
                    "interval": inv,
                    "hold":     rng.randint(25, 55),
                    "is_paste": False,
                })

            scroll_events = generate_agent_scroll(duration, rng)
            click_events = [
                {"x": waypoints[1][0], "y": waypoints[1][1],
                 "t": int(duration * 0.35), "target_category": "input"},
                {"x": waypoints[-1][0], "y": waypoints[-1][1],
                 "t": int(duration * 0.80), "target_category": "button"},
            ]
            task_actions = [
                {"action": actions_vocab[0], "t": int(duration * 0.20), "details": {}},
                {"action": actions_vocab[2], "t": int(duration * 0.50), "details": {}},
                {"action": actions_vocab[3], "t": int(duration * 0.75), "details": {}},
                {"action": actions_vocab[4], "t": int(duration * 0.90), "details": {}},
            ]
            data_source = "synthetic_simulated_agent"

    resolved_subtype = (
        human_subtype if target_label == "HUMAN"
        else (bot_subtype if target_label == "TRADITIONAL_AUTOMATION" else agent_subtype)
    )

    base_ts = 1724900000000 + (index * 60000)
    return {
        "session_id":          session_id,
        "visitor_id":          visitor_id,
        "task":                task,
        "start_time":          base_ts,
        "end_time":            base_ts + duration,
        "duration_ms":         float(duration),
        "ground_truth_label":  target_label,
        "subtype":             resolved_subtype,
        "is_synthetic":        True,
        "data_source":         data_source,
        "browser_signals":     browser_signals,
        "mouse_events":        mouse_events,
        "keyboard_events":     keyboard_events,
        "scroll_events":       scroll_events,
        "click_events":        click_events,
        "task_actions":        task_actions,
    }


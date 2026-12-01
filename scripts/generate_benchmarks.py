"""
Synthetic Benchmark Generator & Dataset Assembler for SentinelTrace.

Creates a persistent, versioned SYNTHETIC benchmark dataset on disk in data/dev/
spanning diverse operational profiles (including hard-negative human, evasive
automation, and diverse agentic subtypes).

Provenance guarantee:
  - Every generated session has is_synthetic=True and data_source="synthetic_*".
  - Synthetic sessions are NEVER marked as empirical/real traces.
  - Refuses to touch frozen data/test/.
"""

import argparse
import json
import sys
import random
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from packages.detection.dataset_splits import DEV_DIR, assert_not_frozen_test
from packages.generators.seed_data import generate_synthetic_session

DATA_DIR = DEV_DIR


def _apply_hard_negative_profile(session: dict, subtype: str, rng: random.Random) -> dict:
    """Shapes hard-negative human edge cases without leaking into automation."""
    if subtype == "mobile_touch":
        session["mouse_events"] = []
        session["browser_signals"]["touch_support"] = True
        session["browser_signals"]["pointer_type"] = "touch"
        session["browser_signals"]["webdriver"] = False
        session["browser_signals"]["screen_width"] = 390
        session["browser_signals"]["screen_height"] = 844
    elif subtype == "copy_paste_filler":
        for kb in session.get("keyboard_events", [])[:2]:
            kb["is_paste"] = True
    elif subtype == "fast_power_user":
        for ev in session.get("mouse_events", []):
            ev["t"] = max(1, int(ev["t"] * 0.65))
        session["duration_ms"] = max(800.0, session.get("duration_ms", 4000.0) * 0.65)
    elif subtype == "slow_network_lag":
        # Long dwell/network pause without <400ms burstiness
        for i, act in enumerate(session.get("task_actions", [])):
            act["t"] = act.get("t", 1000) + i * rng.randint(1500, 3500)
        session["duration_ms"] = session.get("duration_ms", 5000.0) + 4500.0
    return session


def generate_benchmark_dataset(output_dir: Path = DATA_DIR, total_per_class: int = 100, seed: int = 202609):
    assert_not_frozen_test(output_dir, action="overwrite")
    print(f"Creating persistent SYNTHETIC benchmark dataset in: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)

    classes = {
        "HUMAN": {
            "dir": output_dir / "human",
            "subtypes": [
                "organic_mouse",
                "browsing_human",
                "keyboard_focused",
                "prompt_typing",
                "fast_power_user",
                "mobile_touch",
                "copy_paste_filler",
                "slow_network_lag",
                "straight_mouse_human",
            ],
            "count": total_per_class,
        },
        "TRADITIONAL_AUTOMATION": {
            "dir": output_dir / "traditional_automation",
            "subtypes": ["deterministic", "randomized", "evasive", "headless_dom", "stealth_humanized_bot"],
            "count": total_per_class,
        },
        "AGENTIC_AI": {
            "dir": output_dir / "agentic_ai",
            "subtypes": ["dom_agent", "hybrid_agent", "trajectory_agent", "fast_agent"],
            "count": total_per_class,
        },
    }

    tasks = ["shopping", "travel", "forum"]
    rng = random.Random(seed)
    manifest = {
        "dataset_name": "SentinelTrace Synthetic Behavioral Benchmark (Dev Split)",
        "data_provenance": "synthetic_simulator",
        "is_synthetic": True,
        "version": "2.0.0",
        "total_traces": total_per_class * 3,
        "classes": {},
    }

    total_created = 0
    for cls_name, cls_info in classes.items():
        cls_dir = cls_info["dir"]
        cls_dir.mkdir(parents=True, exist_ok=True)
        # Clean old trace files so stale counts don't mix
        for old_file in cls_dir.glob("*.json"):
            old_file.unlink()

        manifest["classes"][cls_name] = {
            "count": cls_info["count"],
            "subtypes": list(set(cls_info["subtypes"])),
            "files": [],
        }

        for i in range(cls_info["count"]):
            subtype = cls_info["subtypes"][i % len(cls_info["subtypes"])]
            base_subtype = (
                "organic_mouse"
                if subtype in ("fast_power_user", "mobile_touch", "copy_paste_filler", "slow_network_lag")
                else subtype
            )
            task = tasks[i % len(tasks)]
            item_seed = rng.randint(1000, 999999)

            session = generate_synthetic_session(
                label=cls_name,
                task=task,
                index=i + 1,
                seed=item_seed,
                subtype=base_subtype,
            )
            if cls_name == "HUMAN":
                session = _apply_hard_negative_profile(session, subtype, rng)

            session["is_synthetic"] = True
            session["subtype"] = subtype
            session["data_source"] = f"synthetic_benchmark_{subtype}"
            session["visitor_id"] = f"vis_dev_{cls_name.lower()}_{i+1:03d}"
            session["session_id"] = f"dev_{cls_name.lower()}_{subtype}_{task}_{i+1:03d}"

            if subtype == "dom_agent":
                session["active_duration_ms"] = session.get("duration_ms", 6000.0)

            filename = f"{cls_name.lower()}_{subtype}_{i+1:03d}.json"
            filepath = cls_dir / filename
            with open(filepath, "w", encoding="utf-8") as f:
                json.dump(session, f, indent=2)

            manifest["classes"][cls_name]["files"].append(filename)
            total_created += 1

    metadata_path = output_dir / "metadata.json"
    with open(metadata_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    print(f"Successfully generated {total_created} dev benchmark sessions across 3 classes.")
    print(f"Metadata written to {metadata_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate SentinelTrace dev benchmark dataset (never touches frozen data/test/).")
    parser.add_argument("--output-dir", type=Path, default=DATA_DIR)
    parser.add_argument("--per-class", type=int, default=100)
    parser.add_argument("--seed", type=int, default=202609)
    args = parser.parse_args()
    generate_benchmark_dataset(output_dir=args.output_dir, total_per_class=args.per_class, seed=args.seed)

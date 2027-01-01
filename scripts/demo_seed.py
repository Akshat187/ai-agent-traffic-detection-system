"""
Standalone Demo Data Seeder for SentinelTrace.
Run: python scripts/demo_seed.py
"""

import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from packages.database.db import init_db, SessionLocal
from packages.detection.engine import DecisionEngine
from apps.api.routes.seed import _seed_demo_sessions

if __name__ == "__main__":
    print("[SentinelTrace] Initializing database and seeding realistic demo dataset...")
    init_db()
    db = SessionLocal()
    engine = DecisionEngine()
    try:
        res = _seed_demo_sessions(count_per_class=12, seed=42, db=db, engine=engine)
        count = res.get('created', res.get('count', 0))
        print(f"[SentinelTrace] Successfully populated {count} labeled sessions across HUMAN, TRADITIONAL_AUTOMATION, and AGENTIC_AI classes!")
    finally:
        db.close()


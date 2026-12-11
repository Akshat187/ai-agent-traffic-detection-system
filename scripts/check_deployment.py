"""Pre-deploy configuration check. Exit 1 on production-unsafe config.

Usage: ENVIRONMENT=production python scripts/check_deployment.py
Never prints secret values.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from apps.api.config import validate_deployment_config  # noqa: E402

if __name__ == "__main__":
    result = validate_deployment_config()
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["ok"] else 1)

"""Pre-deploy / container-startup configuration check.

By default this validates the environment *as production* and exits 1 on
any production-unsafe configuration, even when ENVIRONMENT is unset: a
missing environment marker must never downgrade the gate to warnings.

``--allow-nonproduction`` is the explicit local-development opt-out (used
by docker-compose.yml on a loopback bind). It only takes effect when
ENVIRONMENT/APP_ENV explicitly names a development/local/test
environment; with no explicit marker, or a production marker, the strict
production validation still runs.

Usage:
    python scripts/check_deployment.py
    ENVIRONMENT=development python scripts/check_deployment.py --allow-nonproduction

Never prints secret or origin values.
"""
import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from apps.api.config import validate_deployment_config  # noqa: E402

_DEV_NAMES = frozenset({"development", "dev", "local", "test", "testing"})


def _explicit_dev_environment(env) -> bool:
    names = [env.get(key, "").strip().lower()
             for key in ("ENVIRONMENT", "APP_ENV")]
    names = [name for name in names if name]
    return bool(names) and all(name in _DEV_NAMES for name in names)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate deployment configuration (strict production "
                    "rules by default).")
    parser.add_argument(
        "--allow-nonproduction", action="store_true",
        help="local development only: validate as non-production, and only "
             "when ENVIRONMENT/APP_ENV explicitly names a "
             "development/local/test environment")
    args = parser.parse_args(argv)

    if args.allow_nonproduction and _explicit_dev_environment(os.environ):
        result = validate_deployment_config()
    else:
        result = validate_deployment_config(production=True)
        if args.allow_nonproduction:
            result["warnings"].append(
                "--allow-nonproduction ignored: ENVIRONMENT/APP_ENV does "
                "not explicitly name a development/local/test environment")
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

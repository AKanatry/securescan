"""Out-of-process scan runner.

Untrusted code is only ever *parsed* (never executed), but pathological inputs can still be expensive.
Running the engine in a child process lets the server enforce wall-clock and memory limits and keeps the
API process safe from crashes. Usage: ``python -m securescan_server.runner ROOT OUT [CONFIG_JSON]``.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

SAFE_CONFIG_KEYS = {"exclude", "exclude_tests", "disable_rules", "min_severity", "min_confidence",
                    "severity_overrides", "audit", "max_file_size_kb"}


def sanitize_config(raw: dict[str, Any] | None) -> dict[str, Any]:
    """Only whitelisted scan options may come from users (never file-system paths such as custom_rules)."""
    return {k: v for k, v in (raw or {}).items() if k in SAFE_CONFIG_KEYS}


def run_scan(root: Path, config: dict[str, Any]) -> dict[str, Any]:
    from securescan import Config, Scanner

    cfg = Config.from_dict(sanitize_config(config))
    cfg.max_files = min(cfg.max_files, 20_000)
    return Scanner(cfg).scan_paths([root]).to_dict()


def _limit_memory(megabytes: int) -> None:
    try:
        import resource  # POSIX only

        limit = megabytes * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    except (ImportError, ValueError, OSError):
        pass


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: runner ROOT OUT [CONFIG_JSON]", file=sys.stderr)
        return 2
    root, out = Path(argv[0]), Path(argv[1])
    config = json.loads(Path(argv[2]).read_text("utf-8")) if len(argv) > 2 else {}
    _limit_memory(int(config.pop("_memory_mb", 2048)) if isinstance(config, dict) else 2048)
    try:
        payload = run_scan(root, config)
    except MemoryError:
        out.write_text(json.dumps({"error": "scan exceeded the memory limit"}), "utf-8")
        return 3
    except Exception as exc:  # noqa: BLE001 - reported back to the server, never raised through the pipe
        out.write_text(json.dumps({"error": f"{type(exc).__name__}: {exc}"}), "utf-8")
        return 3
    out.write_text(json.dumps(payload), "utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

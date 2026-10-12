"""Populate a running SecureScan server with demo data (projects built from real, intentionally-vulnerable apps).

    python scripts/seed_demo.py --url http://127.0.0.1:8000 --email demo@securescan.dev --password 'demo-password-123'

Each project is scanned twice (the second time after a "fix" commit) so the dashboard shows trends, new/fixed counts
and time-to-fix. Source trees are taken from ``benchmarks/external`` (clone them first) and ``benchmarks/corpus``.
"""

from __future__ import annotations

import argparse
import io
import sys
import time
import zipfile
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent


def zip_dir(path: Path, skip: set[str] | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(path.rglob("*")):
            if p.is_file() and p.suffix in {".py", ".yml", ".yaml", ".json"} and not any(
                part in {".git", "node_modules", "__pycache__"} for part in p.parts
            ):
                rel = p.relative_to(path).as_posix()
                if skip and rel in skip:
                    continue
                zf.write(p, rel)
    return buf.getvalue()


def wait(client: httpx.Client, scan_id: str) -> dict:
    for _ in range(300):
        s = client.get(f"/api/scans/{scan_id}").json()
        if s["status"] in {"completed", "failed", "cancelled"}:
            return s
        time.sleep(0.5)
    raise SystemExit("scan timed out")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8000")
    ap.add_argument("--email", default="demo@securescan.dev")
    ap.add_argument("--password", default="demo-password-123")
    args = ap.parse_args()

    client = httpx.Client(base_url=args.url, timeout=120)
    r = client.post("/api/auth/register", json={"email": args.email, "password": args.password, "display_name": "Demo User"})
    if r.status_code == 409:
        r = client.post("/api/auth/login", json={"email": args.email, "password": args.password})
    r.raise_for_status()
    client.headers["Authorization"] = f"Bearer {r.json()['access_token']}"

    ext = ROOT / "benchmarks" / "external"
    corpus = ROOT / "benchmarks" / "corpus"
    plan = [
        ("vulnerable-flask-app", "Flask app with SQLi, SSTI, JWT and deserialization flaws", ext / "Vulnerable-Flask-App", None),
        ("vampi-api", "Vulnerable REST API (OpenAPI/connexion)", ext / "VAmPI", None),
        ("pygoat", "Django training app covering the OWASP Top 10", ext / "pygoat", None),
        ("dvpwa", "aiohttp web app with SQL injection", ext / "dvpwa", None),
        ("benchmark-corpus", "SecureScan's labeled accuracy corpus", corpus, None),
    ]
    for name, desc, path, skip in plan:
        if not path.exists():
            print(f"skip {name}: {path} not found")
            continue
        p = client.post("/api/projects", json={"name": name, "description": desc, "ai_enabled": True})
        if p.status_code == 409:
            print(f"{name}: already exists")
            continue
        p.raise_for_status()
        pid = p.json()["id"]
        blob = zip_dir(path, skip)
        s = client.post(f"/api/projects/{pid}/scans", data={"label": "initial import"},
                        files={"file": (f"{name}.zip", blob, "application/zip")})
        s.raise_for_status()
        done = wait(client, s.json()["id"])
        print(f"{name}: {done['status']} - {done['total_findings']} findings")
        # a follow-up scan without the noisiest files, to demonstrate 'fixed' tracking
        py = [q for q in path.rglob("*.py") if q.is_file() and "__pycache__" not in q.parts]
        if len(py) > 3:
            drop = {q.relative_to(path).as_posix() for q in py[:: max(2, len(py) // 4)][:3]}
            s2 = client.post(f"/api/projects/{pid}/scans", data={"label": "after cleanup"},
                             files={"file": (f"{name}.zip", zip_dir(path, drop), "application/zip")})
            s2.raise_for_status()
            d2 = wait(client, s2.json()["id"])
            print(f"{name}: follow-up {d2['status']} - {d2['total_findings']} findings, {d2['fixed_count']} fixed")
    print(f"\nSign in at {args.url} as {args.email}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Prometheus metrics."""

from __future__ import annotations

from prometheus_client import Counter, Gauge, Histogram

HTTP_REQUESTS = Counter("securescan_http_requests_total", "HTTP requests", ["method", "route", "status"])
HTTP_LATENCY = Histogram("securescan_http_request_seconds", "HTTP request latency", ["method", "route"],
                         buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10))
SCANS_QUEUED = Counter("securescan_scans_queued_total", "Scans submitted to the executor")
SCANS_TOTAL = Counter("securescan_scans_total", "Finished scans", ["status"])
SCAN_SECONDS = Histogram("securescan_scan_seconds", "Scan wall-clock duration",
                         buckets=(0.5, 1, 2, 5, 10, 30, 60, 120, 300, 600))
FINDINGS_TOTAL = Counter("securescan_findings_ingested_total", "Findings ingested", ["severity"])
LOGINS = Counter("securescan_logins_total", "Login attempts", ["outcome"])
AI_REQUESTS = Counter("securescan_ai_requests_total", "AI assistance requests", ["provider", "outcome"])
ACTIVE_SCANS = Gauge("securescan_scans_running", "Scans currently running")
QUEUE_DEPTH = Gauge("securescan_queue_depth", "Scans waiting for a worker")
QUEUE_OLDEST = Gauge("securescan_queue_oldest_seconds", "Age of the oldest scan waiting for a worker")

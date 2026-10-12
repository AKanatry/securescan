"""SecureScan: a static security analysis engine for Python."""

__version__ = "0.1.0"

from securescan.config import Config
from securescan.engine import Scanner, scan_source
from securescan.model import Confidence, Finding, ScanResult, Severity

__all__ = ["Config", "Confidence", "Finding", "ScanResult", "Scanner", "Severity", "__version__", "scan_source"]

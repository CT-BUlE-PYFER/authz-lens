"""AuthzLens - authorization-gate analyzer for WordPress plugins."""
from .analyzer import Finding, scan_plugin

__all__ = ["Finding", "scan_plugin"]
__version__ = "0.1.0"
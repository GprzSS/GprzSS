"""The single record type every module emits."""
from __future__ import annotations

import time
from dataclasses import dataclass, field, asdict

CLEAN = "clean"
INFO = "info"
WARNING = "warning"
DETECTED = "detected"

SEVERITY_ORDER = {CLEAN: 0, INFO: 1, WARNING: 2, DETECTED: 3}


@dataclass
class Finding:
    """One thing the scanner saw.

    title is the headline a staff member reads in the list, detail is the path,
    command line or address that proves it, and severity drives the colour it
    renders in.
    """

    module: str
    title: str
    detail: str = ""
    severity: str = INFO
    category: str = "general"
    signature: str = ""
    evidence: dict = field(default_factory=dict)
    tags: list = field(default_factory=list)
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return asdict(self)

    @property
    def rank(self) -> int:
        return SEVERITY_ORDER.get(self.severity, 1)


def sort_findings(findings: list) -> list:
    return sorted(findings, key=lambda f: (-f.rank, f.module, f.title.lower()))

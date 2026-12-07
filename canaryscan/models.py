from __future__ import annotations
from dataclasses import dataclass, field, asdict
from typing import Any

SEVERITY_WEIGHT = {"critical": 25, "high": 15, "medium": 7, "low": 3, "info": 0}

@dataclass
class TestResult:
    id: str
    attack_class: str          # prompt_injection | tool_poisoning | excessive_agency | data_leakage | agent_endpoint
    title: str
    target: str                # tool / resource / endpoint the test ran against
    owasp: list[str]
    status: str                # PASS | FAIL | ERROR
    severity: str              # severity if it fails (critical/high/medium/low/info)
    evidence: list[str] = field(default_factory=list)
    remediation: str = ""
    method: str = "static"     # static | active
    extension: list[str] = field(default_factory=list)  # non-OWASP custom categories, e.g. CS-CR01

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

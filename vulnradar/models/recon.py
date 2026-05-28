# vulnradar/models/recon.py

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

from .severity import Severity


@dataclass
class ReconFinding:
    """
    Canonical data contract for reconnaissance module output.

    Recon analyzers still expose their historical nested result keys for
    reports and summaries, but the payload is now wrapped with consistent
    metadata so consumers can identify the module, target, and scan context.
    """

    # Identification
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    module: str = ""
    type: str = "Reconnaissance"
    severity: Severity = Severity.INFO

    # Location
    target: str = ""
    hostname: Optional[str] = None
    port: Optional[int] = None

    # Evidence/data
    findings: Dict[str, Any] = field(default_factory=dict)
    evidence: str = ""
    description: str = ""
    confidence: Optional[float] = None

    # Metadata
    tags: list[str] = field(default_factory=list)
    scan_id: Optional[str] = None

    def to_dict(self) -> dict:
        """Serialise to a dict while preserving the module's legacy result shape."""
        return {
            **self.findings,
            "recon_metadata": {
                "id": self.id,
                "module": self.module,
                "type": self.type,
                "severity": self.severity.value,
                "target": self.target,
                "hostname": self.hostname,
                "port": self.port,
                "evidence": self.evidence,
                "description": self.description,
                "confidence": self.confidence,
                "tags": self.tags,
                "scan_id": self.scan_id,
            },
        }

    @classmethod
    def from_dict(cls, d: dict) -> "ReconFinding":
        """Deserialise from a plain dict, accepting both wrapped and flat payloads."""
        d = d.copy()
        metadata = d.pop("recon_metadata", {})
        if "severity" in metadata and isinstance(metadata["severity"], str):
            metadata["severity"] = Severity.from_str(metadata["severity"])

        known = set(cls.__dataclass_fields__)
        model_data = {k: v for k, v in metadata.items() if k in known}
        model_data["findings"] = d
        return cls(**model_data)

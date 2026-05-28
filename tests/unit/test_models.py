# tests/unit/test_models.py - Tests for VulnRadar data models

import pytest

from vulnradar.models.finding import Finding
from vulnradar.models.recon import ReconFinding
from vulnradar.models.severity import Severity


# ============================================================================
# Severity Tests
# ============================================================================

class TestSeverity:
    """Tests for the Severity enum."""

    def test_severity_values(self):
        """Test that all severity levels have correct string values."""
        assert Severity.CRITICAL.value == "Critical"
        assert Severity.HIGH.value == "High"
        assert Severity.MEDIUM.value == "Medium"
        assert Severity.LOW.value == "Low"
        assert Severity.INFO.value == "Info"

    def test_severity_from_str_case_insensitive(self):
        """Test that from_str is case insensitive."""
        assert Severity.from_str("critical") == Severity.CRITICAL
        assert Severity.from_str("CRITICAL") == Severity.CRITICAL
        assert Severity.from_str("Critical") == Severity.CRITICAL
        assert Severity.from_str("high") == Severity.HIGH
        assert Severity.from_str("MEDIUM") == Severity.MEDIUM
        assert Severity.from_str("Low") == Severity.LOW
        assert Severity.from_str("INFO") == Severity.INFO

    def test_severity_from_str_with_whitespace(self):
        """Test that from_str handles whitespace."""
        assert Severity.from_str("  critical  ") == Severity.CRITICAL
        assert Severity.from_str("\tmedium\n") == Severity.MEDIUM

    def test_severity_from_str_invalid_value(self):
        """Test that from_str raises ValueError for invalid values."""
        with pytest.raises(ValueError) as exc_info:
            Severity.from_str("invalid")
        assert "Unknown severity value" in str(exc_info.value)

        with pytest.raises(ValueError):
            Severity.from_str("")

        with pytest.raises(ValueError):
            Severity.from_str("criticality")

    @pytest.mark.parametrize("value,expected", [
        ("critical", Severity.CRITICAL),
        ("high", Severity.HIGH),
        ("medium", Severity.MEDIUM),
        ("low", Severity.LOW),
        ("info", Severity.INFO),
    ])
    def test_severity_from_str_parametrized(self, value, expected):
        """Parametrized test for from_str."""
        assert Severity.from_str(value) == expected


# ============================================================================
# Finding Tests
# ============================================================================

class TestFinding:
    """Tests for the Finding dataclass."""

    def test_finding_creation_defaults(self):
        """Test Finding creation with default values."""
        finding = Finding(type="SQL Injection")

        assert finding.type == "SQL Injection"
        assert finding.severity == Severity.MEDIUM
        assert finding.endpoint == ""
        assert finding.parameter is None
        assert finding.method == "GET"
        assert finding.payload is None
        assert finding.evidence == ""
        assert finding.description == ""
        assert finding.remediation == ""
        assert finding.subtype is None
        assert finding.cvss_score is None
        assert finding.cwe_id is None
        assert finding.owasp_category is None
        assert finding.tags == []
        assert finding.scan_id is None

    def test_finding_creation_with_all_fields(self):
        """Test Finding creation with all fields specified."""
        finding = Finding(
            id="test-id-123",
            type="SQL Injection",
            severity=Severity.HIGH,
            endpoint="/api/users",
            parameter="id",
            method="POST",
            payload="' OR '1'='1",
            evidence="Error: SQL syntax error",
            description="SQL injection detected",
            remediation="Use parameterized queries",
            subtype="union-based",
            cvss_score=8.5,
            cwe_id="CWE-89",
            owasp_category="A03:2021 - Injection",
            tags=["owasp", "injection", "database"],
            scan_id="scan-123",
        )

        assert finding.id == "test-id-123"
        assert finding.type == "SQL Injection"
        assert finding.severity == Severity.HIGH
        assert finding.endpoint == "/api/users"
        assert finding.parameter == "id"
        assert finding.method == "POST"
        assert finding.payload == "' OR '1'='1"
        assert finding.evidence == "Error: SQL syntax error"
        assert finding.description == "SQL injection detected"
        assert finding.remediation == "Use parameterized queries"
        assert finding.subtype == "union-based"
        assert finding.cvss_score == 8.5
        assert finding.cwe_id == "CWE-89"
        assert finding.owasp_category == "A03:2021 - Injection"
        assert finding.tags == ["owasp", "injection", "database"]
        assert finding.scan_id == "scan-123"

    def test_finding_to_dict(self):
        """Test Finding serialization to dictionary."""
        finding = Finding(
            type="XSS",
            severity=Severity.HIGH,
            endpoint="/search",
            parameter="q",
            payload="<script>alert(1)</script>",
            evidence="Reflected in response",
            description="Cross-site scripting vulnerability",
            remediation="Sanitize user input",
            cvss_score=7.3,
            cwe_id="CWE-79",
            owasp_category="A03:2021 - Injection",
            tags=["xss", "web"],
        )

        result = finding.to_dict()

        assert isinstance(result, dict)
        assert result["type"] == "XSS"
        assert result["severity"] == "High"
        assert result["endpoint"] == "/search"
        assert result["parameter"] == "q"
        assert result["payload"] == "<script>alert(1)</script>"
        assert result["evidence"] == "Reflected in response"
        assert result["description"] == "Cross-site scripting vulnerability"
        assert result["remediation"] == "Sanitize user input"
        assert result["cvss_score"] == 7.3
        assert result["cwe_id"] == "CWE-79"
        assert result["owasp_category"] == "A03:2021 - Injection"
        assert result["tags"] == ["xss", "web"]
        # id should be included
        assert "id" in result

    def test_finding_to_dict_excludes_private_fields(self):
        """Test that to_dict excludes private fields like _working_credential."""
        finding = Finding(type="Test")
        result = finding.to_dict()

        assert "_working_credential" not in result

    def test_finding_from_dict(self):
        """Test Finding deserialization from dictionary."""
        data = {
            "id": "test-id",
            "type": "SQL Injection",
            "severity": "High",
            "endpoint": "/admin",
            "parameter": "id",
            "method": "GET",
            "payload": "1' OR '1'='1",
            "evidence": "Error",
            "description": "Test",
            "remediation": "Fix it",
            "subtype": "blind",
            "cvss_score": 9.0,
            "cwe_id": "CWE-89",
            "owasp_category": "A03:2021",
            "tags": ["test"],
            "scan_id": "scan-1",
        }

        finding = Finding.from_dict(data)

        assert finding.id == "test-id"
        assert finding.type == "SQL Injection"
        assert finding.severity == Severity.HIGH
        assert finding.endpoint == "/admin"
        assert finding.parameter == "id"
        assert finding.method == "GET"
        assert finding.payload == "1' OR '1'='1"
        assert finding.evidence == "Error"
        assert finding.description == "Test"
        assert finding.remediation == "Fix it"
        assert finding.subtype == "blind"
        assert finding.cvss_score == 9.0
        assert finding.cwe_id == "CWE-89"
        assert finding.owasp_category == "A03:2021"
        assert finding.tags == ["test"]
        assert finding.scan_id == "scan-1"

    def test_finding_from_dict_with_string_severity(self):
        """Test that from_dict handles string severity correctly."""
        data = {"type": "Test", "severity": "Critical"}
        finding = Finding.from_dict(data)
        assert finding.severity == Severity.CRITICAL

    def test_finding_from_dict_ignores_unknown_fields(self):
        """Test that from_dict ignores unknown fields."""
        data = {
            "type": "Test",
            "unknown_field": "should be ignored",
            "another_unknown": 123,
        }
        finding = Finding.from_dict(data)
        assert finding.type == "Test"
        assert not hasattr(finding, "unknown_field")

    def test_finding_from_dict_missing_fields(self):
        """Test that from_dict works with missing optional fields."""
        data = {"type": "Test"}
        finding = Finding.from_dict(data)

        assert finding.type == "Test"
        assert finding.severity == Severity.MEDIUM  # default

    def test_finding_id_is_unique(self):
        """Test that each Finding gets a unique ID by default."""
        finding1 = Finding(type="Test 1")
        finding2 = Finding(type="Test 2")

        assert finding1.id != finding2.id
        assert len(finding1.id) == 36  # UUID format

    def test_finding_payload_can_be_dict(self):
        """Test that Finding payload can be a dictionary."""
        payload = {"username": "admin", "password": "password123"}
        finding = Finding(type="Broken Auth", payload=payload)

        assert finding.payload == payload
        result = finding.to_dict()
        assert result["payload"] == payload

    def test_finding_roundtrip_serialization(self):
        """Test that Finding survives a roundtrip through to_dict and from_dict."""
        original = Finding(
            type="Test",
            severity=Severity.HIGH,
            endpoint="/api/test",
            payload={"key": "value"},
            cwe_id="CWE-123",
        )

        serialized = original.to_dict()
        restored = Finding.from_dict(serialized)

        assert restored.type == original.type
        assert restored.severity == original.severity
        assert restored.endpoint == original.endpoint
        assert restored.payload == original.payload
        assert restored.cwe_id == original.cwe_id


# ============================================================================
# ReconFinding Tests
# ============================================================================

class TestReconFinding:
    """Tests for the ReconFinding dataclass."""

    def test_recon_finding_creation_defaults(self):
        """Test ReconFinding creation with default values."""
        finding = ReconFinding(module="network")

        assert finding.module == "network"
        assert finding.type == "Reconnaissance"
        assert finding.severity == Severity.INFO
        assert finding.target == ""
        assert finding.hostname is None
        assert finding.port is None
        assert finding.findings == {}
        assert finding.evidence == ""
        assert finding.description == ""
        assert finding.confidence is None
        assert finding.tags == []
        assert finding.scan_id is None

    def test_recon_finding_to_dict_preserves_legacy_shape(self):
        """Test ReconFinding serialization keeps analyzer keys at the top level."""
        finding = ReconFinding(
            module="security",
            type="Security Reconnaissance",
            target="https://example.com",
            hostname="example.com",
            port=443,
            findings={"waf": {"detected": True, "type": "Cloudflare"}},
            evidence="WAF header detected",
            description="Security infrastructure analysis",
            confidence=0.9,
            tags=["reconnaissance", "security"],
            scan_id="scan-123",
        )

        result = finding.to_dict()

        assert result["waf"] == {"detected": True, "type": "Cloudflare"}
        assert result["recon_metadata"]["module"] == "security"
        assert result["recon_metadata"]["type"] == "Security Reconnaissance"
        assert result["recon_metadata"]["severity"] == "Info"
        assert result["recon_metadata"]["target"] == "https://example.com"
        assert result["recon_metadata"]["hostname"] == "example.com"
        assert result["recon_metadata"]["port"] == 443
        assert result["recon_metadata"]["confidence"] == 0.9
        assert result["recon_metadata"]["tags"] == ["reconnaissance", "security"]
        assert result["recon_metadata"]["scan_id"] == "scan-123"

    def test_recon_finding_from_dict(self):
        """Test ReconFinding deserialization from wrapped recon output."""
        data = {
            "dns": {"A": ["93.184.216.34"]},
            "recon_metadata": {
                "id": "recon-id",
                "module": "network",
                "type": "Network Reconnaissance",
                "severity": "Info",
                "target": "https://example.com",
                "hostname": "example.com",
                "port": 443,
                "description": "Network analysis",
                "tags": ["network"],
                "scan_id": "scan-1",
            },
        }

        finding = ReconFinding.from_dict(data)

        assert finding.id == "recon-id"
        assert finding.module == "network"
        assert finding.type == "Network Reconnaissance"
        assert finding.severity == Severity.INFO
        assert finding.target == "https://example.com"
        assert finding.hostname == "example.com"
        assert finding.port == 443
        assert finding.findings == {"dns": {"A": ["93.184.216.34"]}}
        assert finding.description == "Network analysis"
        assert finding.tags == ["network"]
        assert finding.scan_id == "scan-1"

    def test_recon_finding_roundtrip_serialization(self):
        """Test that ReconFinding survives a roundtrip through to_dict/from_dict."""
        original = ReconFinding(
            module="webapp",
            target="https://example.com",
            findings={"technologies": {"servers": ["nginx"]}},
            tags=["webapp"],
        )

        restored = ReconFinding.from_dict(original.to_dict())

        assert restored.id == original.id
        assert restored.module == original.module
        assert restored.target == original.target
        assert restored.findings == original.findings
        assert restored.tags == original.tags

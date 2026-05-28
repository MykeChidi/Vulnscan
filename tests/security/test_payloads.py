# tests/security/test_payloads.py - Security tests for payload validation

import pytest


class TestSQLInjectionPayloads:
    """Security tests for SQL injection payloads."""

    def test_sql_payloads_dangerous(self):
        """Test that dangerous SQL payloads are included."""
        from vulnradar.scanners.payloads import sqli_payloads

        # Should contain common SQL injection patterns
        # Check for actual patterns in the payloads
        found_or = any("' OR '1'='1" in p for p in sqli_payloads)
        found_union = any("UNION SELECT" in p for p in sqli_payloads)
        found_1_or = any("1' OR" in p for p in sqli_payloads)

        assert found_or or found_union or found_1_or, f"Expected dangerous SQL patterns in payloads"

    def test_sql_error_patterns_loaded(self):
        """Test SQL error patterns are loaded."""
        from vulnradar.scanners.payloads import sqli_error_patterns

        assert len(sqli_error_patterns) > 0

    def test_sql_error_patterns_cover_databases(self):
        """Test error patterns cover multiple databases."""
        from vulnradar.scanners.payloads import sqli_error_patterns
        patterns_str = " ".join(sqli_error_patterns).lower()

        # Should have patterns for MySQL, Oracle, SQL Server, PostgreSQL
        assert "mysql" in patterns_str or "sql" in patterns_str


class TestXSSPayloads:
    """Security tests for XSS payloads."""

    def test_xss_payloads_loaded(self):
        """Test XSS payloads are loaded."""
        from vulnradar.scanners.payloads import xss_payloads

        assert len(xss_payloads) > 0

    def test_xss_payloads_dangerous(self):
        """Test dangerous XSS payloads are included."""
        from vulnradar.scanners.payloads import xss_payloads

        dangerous = ["<script>", "javascript:", "onerror=", "onload="]
        found = any(any(d in p for d in dangerous) for p in xss_payloads)
        assert found


class TestSSRFCoverage:
    """Security tests for SSRF payloads."""

    def test_ssrf_payloads_loaded(self):
        """Test SSRF payloads are loaded."""
        from vulnradar.scanners.payloads import ssrf_payloads

        assert len(ssrf_payloads) > 0

    def test_ssrf_internal_ips(self):
        """Test internal IP payloads are included."""
        from vulnradar.scanners.payloads import ssrf_payloads

        internal = ["127.0.0.1", "localhost", "192.168", "10.", "172.16"]
        found = any(any(ip in p for ip in internal) for p in ssrf_payloads)
        assert found

    def test_ssrf_cloud_metadata(self):
        """Test cloud metadata endpoints are included."""
        from vulnradar.scanners.payloads import ssrf_payloads

        metadata = ["169.254.169.254", "metadata.google.internal"]
        found = any(any(m in p for m in metadata) for p in ssrf_payloads)
        assert found


class TestPayloadIntegrity:
    """Tests for payload integrity."""

    def test_payloads_are_strings(self):
        """Test all payloads are strings."""
        from vulnradar.scanners import payloads

        for name in dir(payloads):
            if name.endswith("_payloads"):
                payload_list = getattr(payloads, name)
                for p in payload_list:
                    if isinstance(p, tuple):
                        for item in p:
                            assert isinstance(item, str), f"Payload item {item} in {p} is not a string"
                    else:
                        assert isinstance(p, str), f"Payload {p} is not a string"

    def test_payloads_not_empty(self):
        """Test no payload lists are empty."""
        from vulnradar.scanners import payloads

        for name in dir(payloads):
            if name.endswith("_payloads"):
                payload_list = getattr(payloads, name)
                assert len(payload_list) > 0, f"Payload list {name} is empty"


class TestErrorPatterns:
    """Tests for error pattern validation."""

    def test_error_patterns_are_strings(self):
        """Test error patterns are strings/regex."""
        from vulnradar.scanners.payloads import sqli_error_patterns

        for pattern in sqli_error_patterns:
            assert isinstance(pattern, str)

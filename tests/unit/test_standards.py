# tests/unit/test_standards.py - Tests for standards module

import pytest


class TestStandards:
    """Tests for security standards."""

    def test_get_standards_function_exists(self):
        """Test get_standards function exists."""
        from vulnradar.models.standards import get_standards
        assert callable(get_standards)

    def test_get_standards_sql_injection(self):
        """Test SQL injection standards."""
        from vulnradar.models.standards import get_standards

        standards = get_standards("SQL Injection")

        assert isinstance(standards, dict)
        assert "cwe_id" in standards or "cvss_score" in standards

    def test_get_standards_xss(self):
        """Test XSS standards."""
        from vulnradar.models.standards import get_standards

        standards = get_standards("XSS")

        assert isinstance(standards, dict)

    def test_get_standards_unknown(self):
        """Test unknown vulnerability type."""
        from vulnradar.models.standards import get_standards

        standards = get_standards("UnknownVulnerability")

        # Should return empty dict for unknown types
        assert isinstance(standards, dict)

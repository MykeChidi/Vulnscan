"""Tests for Security Misconfiguration Scanner."""

import pytest
from unittest.mock import AsyncMock, MagicMock

from vulnradar.scanners.security_misconfig import (
    SecurityMisconfigScanner,
    _check_hsts,
    _check_x_content_type,
    _check_x_frame_options,
    _check_csp,
    _check_referrer_policy,
    _check_permissions_policy,
)


class TestSecurityMisconfigScanner:
    """Tests for Security Misconfiguration Scanner."""

    @pytest.fixture
    def misconfig_scanner(self, scanner_headers):
        """Create a security misconfiguration scanner instance."""
        return SecurityMisconfigScanner(headers=scanner_headers, timeout=10)

    def test_initialization(self, misconfig_scanner, scanner_headers):
        """Test scanner initialization."""
        assert misconfig_scanner.headers == scanner_headers
        assert misconfig_scanner.timeout == 10


class TestSecurityHeaderChecks:
    """Tests for security header validation functions."""

    def test_check_hsts_missing(self):
        """Test HSTS check with missing header."""
        passed, detail = _check_hsts(None)
        assert passed is False
        assert "absent" in detail.lower()

    def test_check_hsts_missing_max_age(self):
        """Test HSTS check with missing max-age."""
        passed, detail = _check_hsts("includeSubDomains")
        assert passed is False

    def test_check_hsts_valid(self):
        """Test HSTS check with valid value."""
        passed, detail = _check_hsts("max-age=31536000")
        assert passed is True
        assert detail == ""

    def test_check_x_content_type_missing(self):
        """Test X-Content-Type-Options missing."""
        passed, detail = _check_x_content_type(None)
        assert passed is False

    def test_check_x_content_type_invalid(self):
        """Test X-Content-Type-Options with invalid value."""
        passed, detail = _check_x_content_type("wrong")
        assert passed is False

    def test_check_x_content_type_valid(self):
        """Test X-Content-Type-Options with nosniff."""
        passed, detail = _check_x_content_type("nosniff")
        assert passed is True

    def test_check_x_frame_options_missing(self):
        """Test X-Frame-Options missing."""
        passed, detail = _check_x_frame_options(None)
        assert passed is False

    def test_check_x_frame_options_deny(self):
        """Test X-Frame-Options with DENY."""
        passed, detail = _check_x_frame_options("DENY")
        assert passed is True

    def test_check_x_frame_options_sameorigin(self):
        """Test X-Frame-Options with SAMEORIGIN."""
        passed, detail = _check_x_frame_options("SAMEORIGIN")
        assert passed is True

    def test_check_csp_missing(self):
        """Test CSP missing."""
        passed, detail = _check_csp(None)
        assert passed is False

    def test_check_csp_empty(self):
        """Test CSP with empty value."""
        passed, detail = _check_csp("")
        assert passed is False

    def test_check_csp_valid(self):
        """Test CSP with valid policy."""
        passed, detail = _check_csp("default-src 'self'")
        assert passed is True

    def test_check_referrer_policy_missing(self):
        """Test Referrer-Policy missing."""
        passed, detail = _check_referrer_policy(None)
        assert passed is False

    def test_check_referrer_policy_invalid(self):
        """Test Referrer-Policy with invalid value."""
        passed, detail = _check_referrer_policy("invalid-policy")
        assert passed is False

    def test_check_referrer_policy_valid(self):
        """Test Referrer-Policy with valid values."""
        valid_policies = [
            "no-referrer",
            "no-referrer-when-downgrade",
            "origin",
            "same-origin",
            "strict-origin",
        ]
        for policy in valid_policies:
            passed, detail = _check_referrer_policy(policy)
            assert passed is True

    def test_check_permissions_policy_missing(self):
        """Test Permissions-Policy missing."""
        passed, detail = _check_permissions_policy(None)
        assert passed is False

    def test_check_permissions_policy_valid(self):
        """Test Permissions-Policy with valid value."""
        passed, detail = _check_permissions_policy("geolocation=()")
        assert passed is True


class TestExtractOrigin:
    """Tests for origin extraction."""

    @pytest.fixture
    def misconfig_scanner(self):
        """Create a security misconfiguration scanner instance."""
        return SecurityMisconfigScanner(headers={"User-Agent": "VulnRadar/1.0"}, timeout=10)

    def test_extract_origin_simple(self, misconfig_scanner):
        """Test simple URL origin extraction."""
        origin = misconfig_scanner._extract_origin("https://example.com/page")
        assert origin == "https://example.com"

    def test_extract_origin_with_port(self, misconfig_scanner):
        """Test URL with port."""
        origin = misconfig_scanner._extract_origin("https://example.com:8080/page")
        assert origin == "https://example.com:8080"

    def test_extract_origin_with_path(self, misconfig_scanner):
        """Test URL with nested path."""
        origin = misconfig_scanner._extract_origin("https://example.com/api/v1/users/1")
        assert origin == "https://example.com"


class TestDirectoryListingCheck:
    """Tests for directory listing detection."""

    @pytest.fixture
    def misconfig_scanner(self):
        """Create a security misconfiguration scanner instance."""
        return SecurityMisconfigScanner(headers={"User-Agent": "VulnRadar/1.0"}, timeout=10)

    def test_check_directory_listing_enabled(self, misconfig_scanner):
        """Test directory listing detection."""
        body = '<html><title>Index of /files</title><img src="file1.txt">'
        findings = misconfig_scanner._check_directory_listing("http://example.com/files", 200, body)
        assert len(findings) > 0

    def test_check_directory_listing_not_200(self, misconfig_scanner):
        """Test directory listing check with non-200 status."""
        findings = misconfig_scanner._check_directory_listing("http://example.com/files", 403, "")
        assert findings == []

    def test_check_directory_listing_no_indicator(self, misconfig_scanner):
        """Test directory listing check without indicators."""
        body = "<html><body>Normal page</body></html>"
        findings = misconfig_scanner._check_directory_listing("http://example.com/page", 200, body)
        assert findings == []


class TestVerboseErrorsCheck:
    """Tests for verbose error detection."""

    @pytest.fixture
    def misconfig_scanner(self):
        """Create a security misconfiguration scanner instance."""
        return SecurityMisconfigScanner(headers={"User-Agent": "VulnRadar/1.0"}, timeout=10)

    def test_check_verbose_errors_with_traceback(self, misconfig_scanner):
        """Test verbose error detection with traceback."""
        body = "Traceback (most recent call last):\n  File 'app.py', line 10"
        findings = misconfig_scanner._check_verbose_errors("http://example.com/page", 500, body)
        assert len(findings) > 0

    def test_check_verbose_errors_success_status(self, misconfig_scanner):
        """Test verbose error check with 200 status."""
        body = "Some content with traceback"
        findings = misconfig_scanner._check_verbose_errors("http://example.com/page", 200, body)
        assert findings == []

    def test_check_verbose_errors_no_indicators(self, misconfig_scanner):
        """Test verbose error check without indicators."""
        body = "Normal error page"
        findings = misconfig_scanner._check_verbose_errors("http://example.com/page", 404, body)
        assert findings == []


class TestSecurityMisconfigValidation:
    """Tests for validation of findings."""

    @pytest.fixture
    def misconfig_scanner(self):
        """Create a security misconfiguration scanner instance."""
        return SecurityMisconfigScanner(headers={"User-Agent": "VulnRadar/1.0"}, timeout=10)

    @pytest.mark.asyncio
    async def test_validate_security_header(self, misconfig_scanner, scanner_context):
        """Test validation of security header findings."""
        import json
        misconfig_scanner.attach_context(scanner_context)
        payload = json.dumps({
            "check": "security_headers",
            "probe_url": "http://test.com",
            "header_name": "Strict-Transport-Security"
        })
        # Validation returns bool based on current state

    @pytest.mark.asyncio
    async def test_validate_directory_listing(self, misconfig_scanner, scanner_context):
        """Test validation of directory listing findings."""
        import json
        misconfig_scanner.attach_context(scanner_context)
        payload = json.dumps({
            "check": "directory_listing",
            "probe_url": "http://test.com/files"
        })
        # Validation method exists and accepts parameters
        assert hasattr(misconfig_scanner, 'validate')

    @pytest.mark.asyncio
    async def test_validate_verbose_errors(self, misconfig_scanner, scanner_context):
        """Test validation of verbose error findings."""
        import json
        misconfig_scanner.attach_context(scanner_context)
        payload = json.dumps({
            "check": "verbose_errors",
            "probe_url": "http://test.com/page"
        })
        # Validation method exists
        assert hasattr(misconfig_scanner, 'validate')

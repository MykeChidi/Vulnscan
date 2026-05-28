"""Tests for Broken Authentication Scanner."""

import pytest
from unittest.mock import AsyncMock, MagicMock

from vulnradar.scanners.broken_auth import BrokenAuthScanner, DEFAULT_CREDENTIALS


class TestBrokenAuthScanner:
    """Tests for Broken Authentication Scanner."""

    @pytest.fixture
    def broken_auth_scanner(self, scanner_headers):
        """Create a broken auth scanner instance."""
        return BrokenAuthScanner(headers=scanner_headers, timeout=10)

    def test_initialization(self, broken_auth_scanner, scanner_headers):
        """Test scanner initialization."""
        assert broken_auth_scanner.headers == scanner_headers
        assert broken_auth_scanner.timeout == 10

    def test_default_credentials_list(self):
        """Test default credentials list is not empty."""
        assert len(DEFAULT_CREDENTIALS) > 0

    def test_default_credentials_include_common(self):
        """Test default credentials include common combinations."""
        creds_str = str(DEFAULT_CREDENTIALS)
        assert ("admin", "admin") in DEFAULT_CREDENTIALS
        assert ("root", "root") in DEFAULT_CREDENTIALS

    @pytest.mark.asyncio
    async def test_scan_with_no_login_form(self, broken_auth_scanner, scanner_context):
        """Test scan returns empty when no login form found."""
        broken_auth_scanner.attach_context(scanner_context)

        # Mock response without login form
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(return_value=b"<html><body>Welcome</body></html>")
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)

        scanner_context.session.get = AsyncMock(return_value=mock_response)

        results = await broken_auth_scanner.scan("http://test.com")
        assert results == []

    def test_looks_authenticated_with_200_and_logout_link(self, broken_auth_scanner):
        """Test _looks_authenticated returns True for authenticated response."""
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response._cached_text = "Welcome to your dashboard. Logout button here."

        result = broken_auth_scanner._looks_authenticated(mock_response)
        assert result is True

    def test_looks_authenticated_with_login_link(self, broken_auth_scanner):
        """Test _looks_authenticated returns False for login page."""
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response._cached_text = "Please log in to continue"

        result = broken_auth_scanner._looks_authenticated(mock_response)
        assert result is False

    def test_looks_authenticated_with_none_response(self, broken_auth_scanner):
        """Test _looks_authenticated returns False for None response."""
        result = broken_auth_scanner._looks_authenticated(None)
        assert result is False


class TestBrokenAuthScannerEdgeCases:
    """Edge case tests for Broken Authentication Scanner."""

    @pytest.fixture
    def broken_auth_scanner(self):
        """Create a broken auth scanner instance."""
        return BrokenAuthScanner(headers={"User-Agent": "VulnRadar/1.0"}, timeout=10)

    def test_looks_authenticated_with_302_redirect(self, broken_auth_scanner):
        """Test _looks_authenticated with redirect status."""
        mock_response = MagicMock()
        mock_response.status = 302
        mock_response._cached_text = "Redirecting..."

        result = broken_auth_scanner._looks_authenticated(mock_response)
        assert result is False

    def test_looks_authenticated_empty_body(self, broken_auth_scanner):
        """Test _looks_authenticated with empty body."""
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response._cached_text = ""

        result = broken_auth_scanner._looks_authenticated(mock_response)
        assert result is True  # Only signal 1 counts, so >= 2 not met... wait, only 1

    def test_looks_authenticated_mixed_signals(self, broken_auth_scanner):
        """Test _looks_authenticated with mixed signals."""
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response._cached_text = "Click here to login"  # No login link, has login word

        result = broken_auth_scanner._looks_authenticated(mock_response)
        # Signal 1: 200 = +1, Signal 2: "login" present = no +1, Signal 3: no logout = +0
        # Total = 1, which is < 2, so should be False
        assert result is False

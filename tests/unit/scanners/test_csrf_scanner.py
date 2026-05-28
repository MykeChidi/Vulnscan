"""Tests for CSRF Scanner."""

import pytest
from unittest.mock import AsyncMock, MagicMock

from vulnradar.scanners.csrf import CSRFScanner


class TestCSRFScanner:
    """Tests for CSRF Scanner."""

    @pytest.fixture
    def csrf_scanner(self, scanner_headers):
        """Create a CSRF scanner instance."""
        return CSRFScanner(headers=scanner_headers, timeout=10)

    @pytest.fixture
    def mock_form_without_csrf(self):
        """Mock form without CSRF token."""
        return {
            "action": "http://test.com/login",
            "method": "post",
            "inputs": [
                {"name": "username", "type": "text", "value": ""},
                {"name": "password", "type": "password", "value": ""},
            ],
        }

    @pytest.fixture
    def mock_form_with_csrf(self):
        """Mock form with CSRF token."""
        return {
            "action": "http://test.com/login",
            "method": "post",
            "inputs": [
                {"name": "username", "type": "text", "value": ""},
                {"name": "password", "type": "password", "value": ""},
                {"name": "csrf_token", "type": "hidden", "value": "abc123"},
            ],
        }

    def test_initialization(self, csrf_scanner, scanner_headers):
        """Test scanner initialization."""
        assert csrf_scanner.headers == scanner_headers
        assert csrf_scanner.timeout == 10
        assert len(csrf_scanner.csrf_token_names) > 0
        assert len(csrf_scanner.csrf_headers) > 0

    def test_csrf_token_names_contain_common_names(self, csrf_scanner):
        """Test that common CSRF token names are present."""
        common_names = ["csrf_token", "csrf", "_token", "token", "authenticity_token"]
        for name in common_names:
            assert name in csrf_scanner.csrf_token_names

    def test_has_csrf_token_returns_true_for_form_with_token(self, csrf_scanner, mock_form_with_csrf):
        """Test _has_csrf_token returns True for form with CSRF token."""
        assert csrf_scanner._has_csrf_token(mock_form_with_csrf) is True

    def test_has_csrf_token_returns_false_for_form_without_token(self, csrf_scanner, mock_form_without_csrf):
        """Test _has_csrf_token returns False for form without CSRF token."""
        assert csrf_scanner._has_csrf_token(mock_form_without_csrf) is False

    def test_has_csrf_token_case_insensitive(self, csrf_scanner):
        """Test _has_csrf_token is case insensitive."""
        form = {
            "action": "http://test.com/login",
            "method": "post",
            "inputs": [
                {"name": "CSRF", "type": "hidden", "value": "token"},
            ],
        }
        assert csrf_scanner._has_csrf_token(form) is True

    @pytest.mark.asyncio
    async def test_scan_with_no_forms(self, csrf_scanner, scanner_context):
        """Test scan returns empty list when no forms found."""
        csrf_scanner.attach_context(scanner_context)
        scanner_context.session.get = AsyncMock(return_value=MagicMock(
            __aenter__=AsyncMock(return_value=MagicMock(
                status=200,
                content=MagicMock(read=AsyncMock(return_value=b"<html><body>No forms</body></html>")),
            )),
            __aexit__=AsyncMock(return_value=None),
        ))

        results = await csrf_scanner.scan("http://test.com")
        assert results == []

    @pytest.mark.asyncio
    async def test_scan_get_form_skipped(self, csrf_scanner, scanner_context):
        """Test that GET forms are skipped in CSRF scan."""
        csrf_scanner.attach_context(scanner_context)

        # Mock response with GET form
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(return_value=b"""
            <html><body>
            <form method="get" action="/search">
                <input name="q" type="text"/>
            </form>
            </body></html>
        """)
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)

        scanner_context.session.get = AsyncMock(return_value=mock_response)

        results = await csrf_scanner.scan("http://test.com")
        assert results == []

    @pytest.mark.asyncio
    async def test_validate_returns_false_for_invalid_url(self, csrf_scanner, scanner_context):
        """Test validate returns False for invalid URL."""
        csrf_scanner.attach_context(scanner_context)

        result = await csrf_scanner.validate("http://invalid", "{}", "evidence")
        assert result is False


class TestCSRFScannerEdgeCases:
    """Edge case tests for CSRF Scanner."""

    @pytest.fixture
    def csrf_scanner(self):
        """Create a CSRF scanner instance."""
        return CSRFScanner(headers={"User-Agent": "VulnRadar/1.0"}, timeout=10)

    def test_has_csrf_token_empty_inputs(self, csrf_scanner):
        """Test _has_csrf_token with empty inputs."""
        form = {
            "action": "http://test.com/login",
            "method": "post",
            "inputs": [],
        }
        assert csrf_scanner._has_csrf_token(form) is False

    def test_has_csrf_token_with_unknown_token_names(self, csrf_scanner):
        """Test _has_csrf_token with unknown token names."""
        form = {
            "action": "http://test.com/login",
            "method": "post",
            "inputs": [
                {"name": "custom_token", "type": "hidden", "value": "abc"},
            ],
        }
        assert csrf_scanner._has_csrf_token(form) is True

"""Tests for Open Redirect Scanner."""

import pytest
from unittest.mock import AsyncMock, MagicMock

from vulnradar.scanners.open_redirect import OpenRedirectScanner


class TestOpenRedirectScanner:
    """Tests for Open Redirect Scanner."""

    @pytest.fixture
    def open_redirect_scanner(self, scanner_headers):
        """Create an open redirect scanner instance."""
        return OpenRedirectScanner(headers=scanner_headers, timeout=10)

    def test_initialization(self, open_redirect_scanner, scanner_headers):
        """Test scanner initialization."""
        assert open_redirect_scanner.headers == scanner_headers
        assert open_redirect_scanner.timeout == 10

    def test_payloads_present(self, open_redirect_scanner):
        """Test that payloads are defined."""
        assert hasattr(open_redirect_scanner, 'payloads')

    @pytest.mark.asyncio
    async def test_scan_with_no_params(self, open_redirect_scanner, scanner_context):
        """Test scan with no redirect parameters."""
        open_redirect_scanner.attach_context(scanner_context)

        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(return_value=b"<html><body>Test</body></html>")
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)

        scanner_context.session.get = AsyncMock(return_value=mock_response)

        results = await open_redirect_scanner.scan("http://test.com/page")
        assert isinstance(results, list)


class TestOpenRedirectDetection:
    """Tests for open redirect detection."""

    @pytest.fixture
    def open_redirect_scanner(self):
        """Create an open redirect scanner instance."""
        return OpenRedirectScanner(headers={"User-Agent": "VulnRadar/1.0"}, timeout=10)

    def test_vulnerable_params_present(self, open_redirect_scanner):
        """Test that vulnerable params include redirect-related names."""
        assert hasattr(open_redirect_scanner, 'vulnerable_params')
        assert "redirect" in open_redirect_scanner.vulnerable_params
        assert "url" in open_redirect_scanner.vulnerable_params

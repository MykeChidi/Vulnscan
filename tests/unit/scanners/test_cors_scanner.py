"""Tests for CORS Scanner."""

import pytest
from unittest.mock import AsyncMock, MagicMock

from vulnradar.scanners.cors import CORSScanner


class TestCORSScanner:
    """Tests for CORS Scanner."""

    @pytest.fixture
    def cors_scanner(self, scanner_headers):
        """Create a CORS scanner instance."""
        return CORSScanner(headers=scanner_headers, timeout=10)

    def test_initialization(self, cors_scanner, scanner_headers):
        """Test scanner initialization."""
        assert cors_scanner.headers == scanner_headers
        assert cors_scanner.timeout == 10

    @pytest.mark.asyncio
    async def test_scan_with_no_cors(self, cors_scanner, scanner_context):
        """Test scan with no CORS headers."""
        cors_scanner.attach_context(scanner_context)

        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.headers = {"Content-Type": "text/html"}
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(return_value=b"<html><body>Test</body></html>")
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)

        scanner_context.session.get = AsyncMock(return_value=mock_response)

        results = await cors_scanner.scan("http://test.com")
        assert isinstance(results, list)


class TestCORSScannerEdgeCases:
    """Edge case tests for CORS Scanner."""

    @pytest.fixture
    def cors_scanner(self):
        """Create a CORS scanner instance."""
        return CORSScanner(headers={"User-Agent": "VulnRadar/1.0"}, timeout=10)

    def test_detects_wildcard_origin(self):
        """Test detection of wildcard origin."""
        # CORS scanner should detect Access-Control-Allow-Origin: *
        pass

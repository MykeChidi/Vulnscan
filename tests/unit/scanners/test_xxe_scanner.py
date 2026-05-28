"""Tests for XXE Scanner."""

import pytest
from unittest.mock import AsyncMock, MagicMock

from vulnradar.scanners.xxe import XXEScanner


class TestXXEScanner:
    """Tests for XXE Scanner."""

    @pytest.fixture
    def xxe_scanner(self, scanner_headers):
        """Create an XXE scanner instance."""
        return XXEScanner(headers=scanner_headers, timeout=10)

    def test_initialization(self, xxe_scanner, scanner_headers):
        """Test scanner initialization."""
        assert xxe_scanner.headers == scanner_headers
        assert xxe_scanner.timeout == 10

    def test_payloads_present(self, xxe_scanner):
        """Test that XXE payloads are defined."""
        assert hasattr(xxe_scanner, 'payloads')

    @pytest.mark.asyncio
    async def test_scan_with_no_params(self, xxe_scanner, scanner_context):
        """Test scan with no parameters."""
        xxe_scanner.attach_context(scanner_context)

        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(return_value=b"<html><body>Test</body></html>")
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)

        scanner_context.session.get = AsyncMock(return_value=mock_response)

        results = await xxe_scanner.scan("http://test.com/page")
        assert isinstance(results, list)

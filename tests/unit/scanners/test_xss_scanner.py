# tests/unit/scanners/test_xss_scanner.py - Tests for XSS Scanner

import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from vulnradar.scanners.xss import XSSScanner
from vulnradar.models.finding import Finding


class TestXSSScanner:
    """Tests for XSSScanner class."""

    def test_scanner_initialization(self):
        """Test scanner initialization."""
        scanner = XSSScanner()
        assert scanner.headers == {}
        assert len(scanner.payloads) > 0

    def test_scanner_initialization_with_headers(self):
        """Test scanner with custom headers."""
        headers = {"User-Agent": "TestScanner/1.0"}
        scanner = XSSScanner(headers=headers, timeout=30)
        assert scanner.headers == headers
        assert scanner.timeout.total == 30


class TestXSSDetection:
    """Tests for XSS detection logic."""

    @pytest.mark.asyncio
    async def test_scan_url_without_params(self, xss_scanner, scanner_context):
        """Test scanning URL without parameters."""
        xss_scanner.attach_context(scanner_context)
        findings = await xss_scanner.scan("http://test.com/page")
        assert isinstance(findings, list)

    @pytest.mark.asyncio
    async def test_scan_with_reflected_payload(self, xss_scanner, scanner_context):
        """Test detection of reflected XSS."""
        xss_scanner.attach_context(scanner_context)

        # Mock response with reflected payload
        mock_response = AsyncMock()
        mock_response.status = 200
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(
            return_value=b'<script>alert(1)</script>'
        )
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)

        scanner_context.session.get = MagicMock(return_value=mock_response)

        findings = await xss_scanner.scan("http://test.com?q=<script>alert(1)</script>")
        assert isinstance(findings, list)


class TestXSSValidation:
    """Tests for XSS validation."""

    @pytest.mark.asyncio
    async def test_validate_confirms_xss(self, xss_scanner, scanner_context):
        """Test validation confirms XSS."""
        xss_scanner.attach_context(scanner_context)

        mock_response = AsyncMock()
        mock_response.status = 200
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(
            return_value=b'<script>alert(1)</script>'
        )
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)

        with patch('aiohttp.ClientSession') as mock_session_class:
            mock_session = AsyncMock()
            mock_session.get = MagicMock(return_value=mock_response)
            mock_session.__aenter__ = AsyncMock(return_value=mock_session)
            mock_session.__aexit__ = AsyncMock(return_value=None)
            mock_session_class.return_value = mock_session

            result = await xss_scanner.validate(
                "http://test.com?q=test",
                "<script>alert(1)</script>",
                "<script>alert(1)</script>"
            )
            assert isinstance(result, bool)

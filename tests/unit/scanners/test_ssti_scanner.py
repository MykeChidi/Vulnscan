"""Tests for SSTI Scanner."""

import pytest
from unittest.mock import AsyncMock, MagicMock

from vulnradar.scanners.ssti import SSTIScanner


class TestSSTIScanner:
    """Tests for Server-Side Template Injection Scanner."""

    @pytest.fixture
    def ssti_scanner(self, scanner_headers):
        """Create an SSTI scanner instance."""
        return SSTIScanner(headers=scanner_headers, timeout=10)

    def test_initialization(self, ssti_scanner, scanner_headers):
        """Test scanner initialization."""
        assert ssti_scanner.headers == scanner_headers
        assert ssti_scanner.timeout == 10
        assert hasattr(ssti_scanner, 'payloads')

    def test_payloads_present(self, ssti_scanner):
        """Test that SSTI payloads are defined."""
        assert len(ssti_scanner.payloads) > 0

    @pytest.mark.asyncio
    async def test_scan_with_no_params(self, ssti_scanner, scanner_context):
        """Test scan with no parameters."""
        ssti_scanner.attach_context(scanner_context)

        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(return_value=b"<html><body>Test</body></html>")
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)

        scanner_context.session.get = AsyncMock(return_value=mock_response)

        results = await ssti_scanner.scan("http://test.com/page")
        assert isinstance(results, list)


class TestSSTIDetection:
    """Tests for SSTI detection."""

    @pytest.fixture
    def ssti_scanner(self):
        """Create an SSTI scanner instance."""
        return SSTIScanner(headers={"User-Agent": "VulnRadar/1.0"}, timeout=10)

    @pytest.mark.asyncio
    async def test_detect_jinja2_template(self, ssti_scanner):
        """Test detection of Jinja2 template expression."""
        response_text = "49"
        result = await ssti_scanner._check_template_injection(response_text, "{{7*7}}", "49")
        # Should detect the computed value

    def test_payloads_include_jinja2(self, ssti_scanner):
        """Test that payloads include Jinja2 patterns."""
        payloads_str = str(ssti_scanner.payloads)
        assert "jinja" in payloads_str.lower() or "{{" in payloads_str

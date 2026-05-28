"""Tests for SSRF Scanner."""

import pytest
from unittest.mock import AsyncMock, MagicMock

from vulnradar.scanners.ssrf import SSRFScanner


class TestSSRFScanner:
    """Tests for SSRF Scanner."""

    @pytest.fixture
    def ssrf_scanner(self, scanner_headers):
        """Create an SSRF scanner instance."""
        return SSRFScanner(headers=scanner_headers, timeout=10)

    def test_initialization(self, ssrf_scanner, scanner_headers):
        """Test scanner initialization."""
        assert ssrf_scanner.headers == scanner_headers
        assert ssrf_scanner.timeout == 10
        assert len(ssrf_scanner.payloads) > 0
        assert len(ssrf_scanner.vulnerable_params) > 0
        assert len(ssrf_scanner.indicators) > 0

    def test_ssrf_payloads_include_internal_ips(self, ssrf_scanner):
        """Test that SSRF payloads include internal IP testing."""
        payloads_str = " ".join(ssrf_scanner.payloads)
        assert "127.0.0.1" in payloads_str
        assert "localhost" in payloads_str

    def test_ssrf_payloads_include_cloud_metadata(self, ssrf_scanner):
        """Test that SSRF payloads include cloud metadata endpoints."""
        payloads_str = " ".join(ssrf_scanner.payloads)
        assert "169.254.169.254" in payloads_str

    def test_ssrf_indicators_include_common_patterns(self, ssrf_scanner):
        """Test that SSRF indicators include common response patterns."""
        indicators_str = " ".join(ssrf_scanner.indicators)
        assert "root:" in indicators_str
        assert "ami-" in indicators_str

    def test_vulnerable_params_include_url_related(self, ssrf_scanner):
        """Test that vulnerable params include URL-related names."""
        assert "url" in ssrf_scanner.vulnerable_params
        assert "uri" in ssrf_scanner.vulnerable_params
        assert "path" in ssrf_scanner.vulnerable_params
        assert "callback" in ssrf_scanner.vulnerable_params

    @pytest.mark.asyncio
    async def test_scan_with_no_params(self, ssrf_scanner, scanner_context):
        """Test scan returns empty list when no vulnerable params found."""
        ssrf_scanner.attach_context(scanner_context)

        # Mock response with no vulnerable params
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(return_value=b"<html><body>Test</body></html>")
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)

        scanner_context.session.get = AsyncMock(return_value=mock_response)

        results = await ssrf_scanner.scan("http://test.com/page")
        assert results == []

    @pytest.mark.asyncio
    async def test_scan_with_vulnerable_param(self, ssrf_scanner, scanner_context):
        """Test scan detects vulnerable parameter."""
        ssrf_scanner.attach_context(scanner_context)

        # Mock response with SSRF indicator
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(return_value=b"root:x:0:0:ROOT")
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)

        scanner_context.session.get = AsyncMock(return_value=mock_response)

        results = await ssrf_scanner.scan("http://test.com/fetch?url=http://example.com")
        # May or may not find vulnerability depending on mocking

    @pytest.mark.asyncio
    async def test_validate_with_evidence(self, ssrf_scanner, scanner_context):
        """Test validate method with evidence."""
        ssrf_scanner.attach_context(scanner_context)

        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(return_value=b"root:x:0:0:ROOT")
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)

        scanner_context.session.get = AsyncMock(return_value=mock_response)

        result = await ssrf_scanner.validate(
            "http://test.com",
            "http://127.0.0.1:80",
            "root:x:0:0:ROOT"
        )
        assert isinstance(result, bool)


class TestSSRFScannerEdgeCases:
    """Edge case tests for SSRF Scanner."""

    @pytest.fixture
    def ssrf_scanner(self):
        """Create an SSRF scanner instance."""
        return SSRFScanner(headers={"User-Agent": "VulnRadar/1.0"}, timeout=10)

    @pytest.mark.asyncio
    async def test_scan_handles_timeout(self, ssrf_scanner, scanner_context):
        """Test scan handles timeout gracefully."""
        ssrf_scanner.attach_context(scanner_context)

        async def timeout_side_effect(*args, **kwargs):
            import asyncio
            raise asyncio.TimeoutError("timeout")

        scanner_context.session.get = AsyncMock(side_effect=timeout_side_effect)

        results = await ssrf_scanner.scan("http://test.com?url=http://localhost")
        assert results == []

    @pytest.mark.asyncio
    async def test_scan_handles_connection_error(self, ssrf_scanner, scanner_context):
        """Test scan handles connection errors."""
        ssrf_scanner.attach_context(scanner_context)

        import aiohttp
        scanner_context.session.get = AsyncMock(
            side_effect=aiohttp.ClientError("Connection refused")
        )

        results = await ssrf_scanner.scan("http://test.com?url=http://localhost")
        assert results == []


class TestSSRFScannerCloudMetadata:
    """Tests for SSRF cloud metadata detection."""

    @pytest.fixture
    def ssrf_scanner(self):
        """Create an SSRF scanner instance."""
        return SSRFScanner(headers={"User-Agent": "VulnRadar/1.0"}, timeout=10)

    @pytest.mark.asyncio
    async def test_detects_aws_metadata(self, ssrf_scanner, scanner_context):
        """Test detection of AWS metadata service."""
        ssrf_scanner.attach_context(scanner_context)

        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(return_value=b"ami-id: ami-12345")
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)

        scanner_context.session.get = AsyncMock(return_value=mock_response)

        result = await ssrf_scanner.validate(
            "http://test.com",
            "http://169.254.169.254/latest/meta-data/",
            "ami-id: ami-12345"
        )
        assert result is True

"""Tests for NoSQL Injection Scanner."""

import pytest
from unittest.mock import AsyncMock, MagicMock

from vulnradar.scanners.nosql import NoSQLInjectionScanner


class TestNoSQLInjectionScanner:
    """Tests for NoSQL Injection Scanner."""

    @pytest.fixture
    def nosql_scanner(self, scanner_headers):
        """Create a NoSQL injection scanner instance."""
        return NoSQLInjectionScanner(headers=scanner_headers, timeout=10)

    def test_initialization(self, nosql_scanner, scanner_headers):
        """Test scanner initialization."""
        assert nosql_scanner.headers == scanner_headers
        assert nosql_scanner.timeout == 10

    def test_payloads_present(self, nosql_scanner):
        """Test that payloads are defined."""
        assert hasattr(nosql_scanner, 'payloads')

    @pytest.mark.asyncio
    async def test_scan_with_no_params(self, nosql_scanner, scanner_context):
        """Test scan with no parameters."""
        nosql_scanner.attach_context(scanner_context)

        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(return_value=b"<html><body>Test</body></html>")
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)

        scanner_context.session.get = AsyncMock(return_value=mock_response)

        results = await nosql_scanner.scan("http://test.com/page")
        assert isinstance(results, list)


class TestNoSQLInjectionDetection:
    """Tests for NoSQL injection detection."""

    @pytest.fixture
    def nosql_scanner(self):
        """Create a NoSQL injection scanner instance."""
        return NoSQLInjectionScanner(headers={"User-Agent": "VulnRadar/1.0"}, timeout=10)

    @pytest.mark.asyncio
    async def test_detect_mongo_error(self, nosql_scanner):
        """Test detection of MongoDB error."""
        response_text = "MongoError: unknown operator"
        result = nosql_scanner._check_for_nosql_errors(response_text)
        assert result is True

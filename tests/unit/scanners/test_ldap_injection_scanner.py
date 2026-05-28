"""Tests for LDAP Injection Scanner."""

import pytest
from unittest.mock import AsyncMock, MagicMock

from vulnradar.scanners.ldap_injection import LDAPInjectionScanner


class TestLDAPInjectionScanner:
    """Tests for LDAP Injection Scanner."""

    @pytest.fixture
    def ldap_scanner(self, scanner_headers):
        """Create an LDAP injection scanner instance."""
        return LDAPInjectionScanner(headers=scanner_headers, timeout=10)

    def test_initialization(self, ldap_scanner, scanner_headers):
        """Test scanner initialization."""
        assert ldap_scanner.headers == scanner_headers
        assert ldap_scanner.timeout == 10

    def test_payloads_present(self, ldap_scanner):
        """Test that payloads are defined."""
        assert hasattr(ldap_scanner, 'payloads')
        assert len(ldap_scanner.payloads) > 0

    @pytest.mark.asyncio
    async def test_scan_with_no_params(self, ldap_scanner, scanner_context):
        """Test scan with no parameters."""
        ldap_scanner.attach_context(scanner_context)

        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(return_value=b"<html><body>Test</body></html>")
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)

        scanner_context.session.get = AsyncMock(return_value=mock_response)

        results = await ldap_scanner.scan("http://test.com/page")
        assert isinstance(results, list)

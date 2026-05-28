"""Tests for JWT Scanner."""

import pytest
from unittest.mock import AsyncMock, MagicMock

from vulnradar.scanners.jwt_scanner import JWTScanner


class TestJWTScanner:
    """Tests for JWT Scanner."""

    @pytest.fixture
    def jwt_scanner(self, scanner_headers):
        """Create a JWT scanner instance."""
        return JWTScanner(headers=scanner_headers, timeout=10)

    def test_initialization(self, jwt_scanner, scanner_headers):
        """Test scanner initialization."""
        assert jwt_scanner.headers == scanner_headers
        assert jwt_scanner.timeout == 10

    def test_weak_algorithms_present(self, jwt_scanner):
        """Test that weak algorithms are defined."""
        assert hasattr(jwt_scanner, 'weak_algorithms')
        assert len(jwt_scanner.weak_algorithms) > 0

    @pytest.mark.asyncio
    async def test_scan_with_no_jwt(self, jwt_scanner, scanner_context):
        """Test scan with no JWT tokens found."""
        jwt_scanner.attach_context(scanner_context)

        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(return_value=b"<html><body>No JWT here</body></html>")
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)

        scanner_context.session.get = AsyncMock(return_value=mock_response)

        results = await jwt_scanner.scan("http://test.com")
        assert isinstance(results, list)


class TestJWTScannerEdgeCases:
    """Edge case tests for JWT Scanner."""

    @pytest.fixture
    def jwt_scanner(self):
        """Create a JWT scanner instance."""
        return JWTScanner(headers={"User-Agent": "VulnRadar/1.0"}, timeout=10)

    def test_weak_algorithms_contain_none(self, jwt_scanner):
        """Test that weak algorithms list contains 'none'."""
        assert "none" in jwt_scanner.weak_algorithms or "None" in jwt_scanner.weak_algorithms

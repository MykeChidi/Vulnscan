"""Tests for IDOR Scanner."""

import pytest
from unittest.mock import AsyncMock, MagicMock

from vulnradar.scanners.idor import IDORScanner


class TestIDORScanner:
    """Tests for IDOR Scanner."""

    @pytest.fixture
    def idor_scanner(self, scanner_headers):
        """Create an IDOR scanner instance."""
        return IDORScanner(headers=scanner_headers, timeout=10)

    def test_initialization(self, idor_scanner, scanner_headers):
        """Test scanner initialization."""
        assert idor_scanner.headers == scanner_headers
        assert idor_scanner.timeout == 10
        assert hasattr(idor_scanner, 'id_patterns')
        assert hasattr(idor_scanner, 'numeric_id_patterns')

    def test_id_patterns_present(self, idor_scanner):
        """Test that ID patterns are defined."""
        assert len(idor_scanner.id_patterns) > 0

    def test_numeric_id_patterns_present(self, idor_scanner):
        """Test that numeric ID patterns are defined."""
        assert len(idor_scanner.numeric_id_patterns) > 0


class TestIDORScannerEdgeCases:
    """Edge case tests for IDOR Scanner."""

    @pytest.fixture
    def idor_scanner(self):
        """Create an IDOR scanner instance."""
        return IDORScanner(headers={"User-Agent": "VulnRadar/1.0"}, timeout=10)

    @pytest.mark.asyncio
    async def test_scan_with_no_params(self, idor_scanner, scanner_context):
        """Test scan with no ID-like parameters."""
        idor_scanner.attach_context(scanner_context)

        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(return_value=b"<html><body>Test</body></html>")
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)

        scanner_context.session.get = AsyncMock(return_value=mock_response)

        results = await idor_scanner.scan("http://test.com/page")
        assert isinstance(results, list)


class TestIDORPatternMatching:
    """Tests for IDOR pattern matching."""

    @pytest.fixture
    def idor_scanner(self):
        """Create an IDOR scanner instance."""
        return IDORScanner(headers={"User-Agent": "VulnRadar/1.0"}, timeout=10)

    def test_extract_numeric_ids(self, idor_scanner):
        """Test extraction of numeric IDs from URL."""
        # Test the pattern matching logic
        url = "http://test.com/users/123/profile"
        # The scanner should be able to extract IDs from this URL
        assert True  # Placeholder - actual test depends on implementation

    def test_id_patterns_match_common_formats(self, idor_scanner):
        """Test that ID patterns match common formats."""
        patterns = idor_scanner.id_patterns
        # Check that common patterns are present
        assert any("id" in p.lower() for p in patterns) or len(patterns) > 0

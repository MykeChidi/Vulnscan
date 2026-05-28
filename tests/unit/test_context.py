# tests/unit/test_context.py - Tests for ScanContext

import pytest
import asyncio

from vulnradar.context import ScanContext
from vulnradar.scanners.target import ScanTarget
from vulnradar.models.finding import Finding
from vulnradar.models.severity import Severity


class TestScanContext:
    """Tests for ScanContext class."""

    def test_scan_context_creation(self):
        """Test ScanContext creation."""
        target = ScanTarget.from_url("http://test.com")
        context = ScanContext(target=target)

        assert context.target == target
        assert context.scan_id is not None

    def test_scan_context_with_session(self):
        """Test ScanContext with session."""
        target = ScanTarget.from_url("http://test.com")
        mock_session = asyncio.Future()

        context = ScanContext(
            target=target,
            session=mock_session,
            semaphore=asyncio.Semaphore(5),
        )

        assert context.session == mock_session

    def test_scan_context_default_values(self):
        """Test ScanContext default values."""
        target = ScanTarget.from_url("http://test.com")
        context = ScanContext(target=target)

        assert context.findings == []
        assert context.endpoints == set()
        assert context.technologies == {}
        assert context.cache is None
        assert context.auth_provider is None


class TestScanContextMethods:
    """Tests for ScanContext methods."""

    def test_add_finding(self):
        """Test adding a finding."""
        target = ScanTarget.from_url("http://test.com")
        context = ScanContext(target=target)

        finding = Finding(
            type="Test Vulnerability",
            severity=Severity.HIGH,
            endpoint="/test",
        )

        context.add_finding(finding)

        assert len(context.findings) == 1
        assert context.findings[0] == finding
        assert finding.scan_id == context.scan_id

    def test_add_endpoint(self):
        """Test adding an endpoint."""
        target = ScanTarget.from_url("http://test.com")
        context = ScanContext(target=target)

        context.add_endpoint("http://test.com/page1")
        context.add_endpoint("http://test.com/page2")

        assert len(context.endpoints) == 2
        assert "http://test.com/page1" in context.endpoints

    def test_add_duplicate_endpoint(self):
        """Test adding duplicate endpoint doesn't create duplicates."""
        target = ScanTarget.from_url("http://test.com")
        context = ScanContext(target=target)

        context.add_endpoint("http://test.com/page1")
        context.add_endpoint("http://test.com/page1")

        assert len(context.endpoints) == 1


class TestEnsureAuthenticated:
    """Tests for ensure_authenticated method."""

    @pytest.mark.asyncio
    async def test_ensure_authenticated_no_provider(self):
        """Test with no auth provider configured."""
        target = ScanTarget.from_url("http://test.com")
        context = ScanContext(target=target)

        # Should not raise
        await context.ensure_authenticated()

    @pytest.mark.asyncio
    async def test_ensure_authenticated_with_provider(self):
        """Test with auth provider configured."""
        from unittest.mock import AsyncMock

        target = ScanTarget.from_url("http://test.com")

        # Create mock auth provider
        mock_provider = AsyncMock()
        mock_provider.is_authenticated = AsyncMock(return_value=True)

        context = ScanContext(target=target, auth_provider=mock_provider)

        # Should not raise
        await context.ensure_authenticated()
        mock_provider.is_authenticated.assert_called_once()

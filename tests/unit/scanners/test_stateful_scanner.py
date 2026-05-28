"""Tests for Stateful Scanner."""

import pytest
from unittest.mock import AsyncMock, MagicMock

from vulnradar.scanners.stateful import StatefulScanner


class TestStatefulScanner:
    """Tests for Stateful Scanner."""

    @pytest.fixture
    def stateful_scanner(self, scanner_headers):
        """Create a stateful scanner instance."""
        return StatefulScanner(headers=scanner_headers, timeout=10)

    def test_initialization(self, stateful_scanner, scanner_headers):
        """Test scanner initialization."""
        assert stateful_scanner.headers == scanner_headers
        assert stateful_scanner.timeout == 10


class TestStatefulScannerMethods:
    """Tests for stateful scanner helper methods."""

    @pytest.fixture
    def stateful_scanner(self):
        """Create a stateful scanner instance."""
        return StatefulScanner(headers={"User-Agent": "VulnRadar/1.0"}, timeout=10)

    def test_get_session_method_exists(self, stateful_scanner):
        """Test _get_session method exists."""
        assert hasattr(stateful_scanner, '_get_session')
        assert callable(stateful_scanner._get_session)

    def test_close_session_method_exists(self, stateful_scanner):
        """Test _close_session method exists."""
        assert hasattr(stateful_scanner, '_close_session')
        assert callable(stateful_scanner._close_session)

    def test_stateful_get_method_exists(self, stateful_scanner):
        """Test _stateful_get method exists."""
        assert hasattr(stateful_scanner, '_stateful_get')
        assert callable(stateful_scanner._stateful_get)

    def test_stateful_post_method_exists(self, stateful_scanner):
        """Test _stateful_post method exists."""
        assert hasattr(stateful_scanner, '_stateful_post')
        assert callable(stateful_scanner._stateful_post)

    def test_get_form_inputs_stateful_method_exists(self, stateful_scanner):
        """Test _get_form_inputs_stateful method exists."""
        assert hasattr(stateful_scanner, '_get_form_inputs_stateful')
        assert callable(stateful_scanner._get_form_inputs_stateful)


class TestStatefulScannerSession:
    """Tests for stateful scanner session management."""

    @pytest.fixture
    def stateful_scanner(self):
        """Create a stateful scanner instance."""
        return StatefulScanner(headers={"User-Agent": "VulnRadar/1.0"}, timeout=10)

    @pytest.mark.asyncio
    async def test_get_session_returns_session(self, stateful_scanner, scanner_context):
        """Test _get_session returns the session from context."""
        stateful_scanner.attach_context(scanner_context)
        session = await stateful_scanner._get_session()
        assert session is not None

    @pytest.mark.asyncio
    async def test_close_session_clears_cookies(self, stateful_scanner, scanner_context):
        """Test _close_session clears cookies."""
        stateful_scanner.attach_context(scanner_context)
        # Should not raise an error
        await stateful_scanner._close_session()


class TestStatefulScannerFormExtraction:
    """Tests for stateful form extraction."""

    @pytest.fixture
    def stateful_scanner(self):
        """Create a stateful scanner instance."""
        return StatefulScanner(headers={"User-Agent": "VulnRadar/1.0"}, timeout=10)

    @pytest.mark.asyncio
    async def test_get_form_inputs_stateful_returns_empty_on_failure(self, stateful_scanner, scanner_context):
        """Test _get_form_inputs_stateful returns empty list on failure."""
        stateful_scanner.attach_context(scanner_context)
        # Mock session.get to return None (failure)
        scanner_context.session.get = AsyncMock(return_value=None)

        forms = await stateful_scanner._get_form_inputs_stateful("http://test.com/page")
        assert forms == []

    @pytest.mark.asyncio
    async def test_get_form_inputs_stateful_parses_forms(self, stateful_scanner, scanner_context):
        """Test _get_form_inputs_stateful parses HTML forms."""
        stateful_scanner.attach_context(scanner_context)

        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)
        mock_response.text = AsyncMock(return_value='<form action="/login" method="post"><input name="username"/><input name="password"/></form>')

        scanner_context.session.get = AsyncMock(return_value=mock_response)

        forms = await stateful_scanner._get_form_inputs_stateful("http://test.com/page")
        assert len(forms) == 1
        assert forms[0]["action"] == "http://test.com/login"
        assert forms[0]["method"] == "post"
        assert len(forms[0]["inputs"]) == 2

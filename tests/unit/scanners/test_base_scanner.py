# tests/unit/scanners/test_base_scanner.py - Tests for BaseScanner

import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from vulnradar.scanners.base import BaseScanner, MAX_RESPONSE_BYTES
from vulnradar.models.finding import Finding


# ============================================================================
# Concrete Scanner for Testing
# ============================================================================

class DummyScanner(BaseScanner):
    """Concrete implementation of BaseScanner for testing."""

    async def scan(self, url: str):
        return []

    async def validate(self, url: str, payload: str, evidence: str) -> bool:
        return True


# ============================================================================
# BaseScanner Tests
# ============================================================================

class TestBaseScanner:
    """Tests for BaseScanner class."""

    def test_scanner_initialization(self):
        """Test scanner initialization with default values."""
        scanner = DummyScanner()

        assert scanner.headers == {}
        assert scanner.timeout is not None

    def test_scanner_initialization_with_headers(self):
        """Test scanner initialization with custom headers."""
        headers = {"User-Agent": "DummyScanner/1.0", "Accept": "application/json"}
        scanner = DummyScanner(headers=headers)

        assert scanner.headers == headers

    def test_scanner_initialization_with_timeout(self):
        """Test scanner initialization with custom timeout."""
        scanner = DummyScanner(timeout=30)

        assert scanner.timeout.total == 30

    def test_attach_context(self, scanner_context):
        """Test attaching scan context to scanner."""
        scanner = DummyScanner()
        scanner.attach_context(scanner_context)

        assert scanner._context is scanner_context

    def test_session_property_without_context(self):
        """Test that session property raises error without context."""
        scanner = DummyScanner()

        with pytest.raises(RuntimeError) as exc_info:
            _ = scanner.session

        assert "ScanContext not attached" in str(exc_info.value)

    def test_session_property_with_context(self, scanner_context):
        """Test session property returns context session."""
        scanner = DummyScanner()
        scanner.attach_context(scanner_context)

        assert scanner.session is scanner_context.session

    def test_session_property_raises_on_none_session(self):
        """Test session property raises when session is None."""
        from vulnradar.context import ScanContext
        from vulnradar.scanners.target import ScanTarget

        scanner = DummyScanner()
        context = ScanContext(
            target=ScanTarget.from_url("http://test.com"),
            session=None,
        )
        scanner.attach_context(context)

        with pytest.raises(RuntimeError):
            _ = scanner.session


# ============================================================================
# Safe Read Tests
# ============================================================================

class TestBaseScannerSafeRead:
    """Tests for _safe_read method."""

    @pytest.mark.asyncio
    async def test_safe_read_normal(self):
        """Test reading normal response."""
        scanner = DummyScanner()
        response = MagicMock()
        response.content.read = AsyncMock(return_value=b"Hello, World!")

        result = await scanner._safe_read(response)

        assert result == "Hello, World!"

    @pytest.mark.asyncio
    async def test_safe_read_with_errors(self):
        """Test reading response with decode errors."""
        scanner = DummyScanner()
        response = MagicMock()
        response.content.read = AsyncMock(return_value=b"\xff\xfe Invalid")

        result = await scanner._safe_read(response)

        # Should replace invalid characters
        assert isinstance(result, str)

    @pytest.mark.asyncio
    async def test_safe_read_limit(self):
        """Test reading with size limit."""
        scanner = DummyScanner()

        # Create large response
        large_content = b"x" * (MAX_RESPONSE_BYTES + 1000)
        response = MagicMock()
        async def mock_read(limit=-1):
            if limit == -1:
                return large_content
            return large_content[:limit]
        response.content.read = AsyncMock(side_effect=mock_read)

        result = await scanner._safe_read(response, limit=MAX_RESPONSE_BYTES)

        # Should be limited
        assert len(result) <= MAX_RESPONSE_BYTES


# ============================================================================
# Form Input Extraction Tests
# ============================================================================

class TestBaseScannerFormExtraction:
    """Tests for form input extraction."""

    @pytest.mark.asyncio
    async def test_extract_parameters_from_url(self):
        """Test extracting parameters from URL query string."""
        scanner = DummyScanner()

        params = await scanner._extract_parameters("http://test.com/search?q=test&page=1")

        assert params == {"q": "test", "page": "1"}

    @pytest.mark.asyncio
    async def test_extract_parameters_none(self):
        """Test extracting parameters from URL without query string."""
        scanner = DummyScanner()

        params = await scanner._extract_parameters("http://test.com/page")

        assert params == {}

    @pytest.mark.asyncio
    async def test_extract_parameters_invalid_url(self):
        """Test extracting parameters from invalid URL."""
        scanner = DummyScanner()

        params = await scanner._extract_parameters("not a valid url")

        assert params == {}


# ============================================================================
# Get Form Inputs Tests
# ============================================================================

class TestBaseScannerFormInputs:
    """Tests for _get_form_inputs method."""

    @pytest.mark.asyncio
    async def test_get_form_inputs_simple_form(self, scanner_context, scanner_headers):
        """Test extracting simple form inputs."""
        scanner = DummyScanner(headers=scanner_headers)
        scanner.attach_context(scanner_context)

        # Mock the session to return HTML with form
        html = """
        <html>
        <body>
            <form action="/login" method="post">
                <input type="text" name="username" />
                <input type="password" name="password" />
                <button type="submit">Login</button>
            </form>
        </body>
        </html>
        """

        mock_response = AsyncMock()
        mock_response.status = 200
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(return_value=html.encode())
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)

        scanner_context.session.get = MagicMock(return_value=mock_response)

        forms = await scanner._get_form_inputs("http://test.com")

        assert len(forms) == 1
        assert forms[0]["action"] == "http://test.com/login"
        assert forms[0]["method"] == "post"
        assert len(forms[0]["inputs"]) == 2
        assert forms[0]["inputs"][0]["name"] == "username"
        assert forms[0]["inputs"][1]["name"] == "password"

    @pytest.mark.asyncio
    async def test_get_form_inputs_no_forms(self, scanner_context, scanner_headers):
        """Test extracting inputs when no forms exist."""
        scanner = DummyScanner(headers=scanner_headers)
        scanner.attach_context(scanner_context)

        html = "<html><body><p>No forms here</p></body></html>"

        mock_response = AsyncMock()
        mock_response.status = 200
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(return_value=html.encode())
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)

        scanner_context.session.get = MagicMock(return_value=mock_response)

        forms = await scanner._get_form_inputs("http://test.com")

        assert forms == []

    @pytest.mark.asyncio
    async def test_get_form_inputs_skips_submit_buttons(self, scanner_context, scanner_headers):
        """Test that submit/button/reset inputs are skipped."""
        scanner = DummyScanner(headers=scanner_headers)
        scanner.attach_context(scanner_context)

        html = """
        <html>
        <body>
            <form>
                <input type="text" name="search" />
                <input type="submit" value="Search" />
                <button type="button">Click</button>
                <input type="reset" value="Reset" />
            </form>
        </body>
        </html>
        """

        mock_response = AsyncMock()
        mock_response.status = 200
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(return_value=html.encode())
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)

        scanner_context.session.get = MagicMock(return_value=mock_response)

        forms = await scanner._get_form_inputs("http://test.com")

        # Should only have the search input
        assert len(forms[0]["inputs"]) == 1
        assert forms[0]["inputs"][0]["name"] == "search"

    @pytest.mark.asyncio
    async def test_get_form_inputs_skips_unnamed(self, scanner_context, scanner_headers):
        """Test that unnamed inputs are skipped."""
        scanner = DummyScanner(headers=scanner_headers)
        scanner.attach_context(scanner_context)

        html = """
        <html>
        <body>
            <form>
                <input type="text" name="named" />
                <input type="text" />
            </form>
        </body>
        </html>
        """

        mock_response = AsyncMock()
        mock_response.status = 200
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(return_value=html.encode())
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)

        scanner_context.session.get = MagicMock(return_value=mock_response)

        forms = await scanner._get_form_inputs("http://test.com")

        # Should only have the named input
        assert len(forms[0]["inputs"]) == 1
        assert forms[0]["inputs"][0]["name"] == "named"

    @pytest.mark.asyncio
    async def test_get_form_inputs_get_method(self, scanner_context, scanner_headers):
        """Test form with GET method."""
        scanner = DummyScanner(headers=scanner_headers)
        scanner.attach_context(scanner_context)

        html = """
        <html>
        <body>
            <form method="get" action="/search">
                <input type="text" name="q" />
            </form>
        </body>
        </html>
        """

        mock_response = AsyncMock()
        mock_response.status = 200
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(return_value=html.encode())
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)

        scanner_context.session.get = MagicMock(return_value=mock_response)

        forms = await scanner._get_form_inputs("http://test.com")

        assert forms[0]["method"] == "get"

    @pytest.mark.asyncio
    async def test_get_form_inputs_non_200_response(self, scanner_context, scanner_headers):
        """Test handling of non-200 responses."""
        scanner = DummyScanner(headers=scanner_headers)
        scanner.attach_context(scanner_context)

        mock_response = AsyncMock()
        mock_response.status = 404
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(return_value=b"")
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)

        scanner_context.session.get = MagicMock(return_value=mock_response)

        forms = await scanner._get_form_inputs("http://test.com")

        assert forms == []

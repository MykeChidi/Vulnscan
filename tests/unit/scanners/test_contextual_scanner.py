"""Tests for Contextual Scanner base class."""

import pytest
from unittest.mock import AsyncMock, MagicMock

from vulnradar.scanners.contextual import ContextualScanner, EndpointContext


class TestContextualScanner:
    """Tests for Contextual Scanner base class."""

    @pytest.fixture
    def contextual_scanner(self, scanner_headers):
        """Create a contextual scanner instance."""
        return ContextualScanner(headers=scanner_headers, timeout=10)

    def test_initialization(self, contextual_scanner, scanner_headers):
        """Test scanner initialization."""
        assert contextual_scanner.headers == scanner_headers
        assert contextual_scanner.timeout == 10

    def test_context_initially_none(self, contextual_scanner):
        """Test that context is initially None."""
        assert contextual_scanner.context is None

    @pytest.mark.asyncio
    async def test_discover_returns_context(self, contextual_scanner):
        """Test that discover returns EndpointContext."""
        # Default discover returns empty context
        result = await contextual_scanner.discover([])
        assert isinstance(result, EndpointContext)
        assert contextual_scanner.context is not None


class TestEndpointContext:
    """Tests for EndpointContext dataclass."""

    def test_default_values(self):
        """Test EndpointContext default values."""
        context = EndpointContext()
        assert context.id_endpoints == {}
        assert context.schemas == {}
        assert context.methods == {}
        assert context.api_endpoints == {}
        assert context.non_production_endpoints == []

    def test_custom_values(self):
        """Test EndpointContext with custom values."""
        context = EndpointContext(
            id_endpoints={"users/{id}": {"id_type": "int"}},
            schemas={"https://api.example.com/users": ["id", "name"]},
            methods={"https://api.example.com/users": ["GET", "POST"]},
            api_endpoints={"https://api.example.com/users": {}},
            non_production_endpoints=["https://api.example.com/dev/users"],
        )
        assert context.id_endpoints == {"users/{id}": {"id_type": "int"}}
        assert context.schemas == {"https://api.example.com/users": ["id", "name"]}
        assert context.methods == {"https://api.example.com/users": ["GET", "POST"]}


class TestEndpointClassification:
    """Tests for endpoint classification."""

    @pytest.fixture
    def contextual_scanner(self):
        """Create a contextual scanner instance."""
        return ContextualScanner(headers={"User-Agent": "VulnRadar/1.0"}, timeout=10)

    def test_classify_endpoints_with_int_ids(self, contextual_scanner):
        """Test classification of URLs with integer IDs."""
        endpoints = [
            "https://api.example.com/users/1",
            "https://api.example.com/users/42",
            "https://api.example.com/posts/100",
        ]
        result = contextual_scanner._classify_endpoints(endpoints)

        # Should find users pattern
        assert any("users/{id}" in p for p in result.keys())
        # Should find posts pattern
        assert any("posts/{id}" in p for p in result.keys())

    def test_classify_endpoints_with_uuid_ids(self, contextual_scanner):
        """Test classification of URLs with UUID IDs."""
        endpoints = [
            "https://api.example.com/items/550e8400-e29b-41d4-a716-446655440000",
            "https://api.example.com/items/6ba7b810-9dad-11d1-80b4-00c04fd430c8",
        ]
        result = contextual_scanner._classify_endpoints(endpoints)

        # Should find items pattern with UUID
        assert any("items/{id}" in p for p in result.keys())

    def test_classify_endpoints_with_slug_ids(self, contextual_scanner):
        """Test classification of URLs with slug IDs."""
        endpoints = [
            "https://blog.example.com/posts/my-first-post",
            "https://blog.example.com/posts/hello-world",
        ]
        result = contextual_scanner._classify_endpoints(endpoints)

        # Should find posts pattern with slug
        assert any("posts/{id}" in p for p in result.keys())

    def test_classify_endpoints_mixed(self, contextual_scanner):
        """Test classification with mixed ID types."""
        endpoints = [
            "https://api.example.com/users/1",
            "https://api.example.com/posts/my-slug-post",
            "https://api.example.com/items/550e8400-e29b-41d4-a716-446655440000",
        ]
        result = contextual_scanner._classify_endpoints(endpoints)

        assert len(result) >= 3  # Three different patterns

    def test_classify_endpoints_no_id(self, contextual_scanner):
        """Test classification with no ID patterns."""
        endpoints = [
            "https://api.example.com/about",
            "https://api.example.com/contact",
        ]
        result = contextual_scanner._classify_endpoints(endpoints)

        # Should return empty dict for non-ID URLs
        assert result == {}


class TestNormalizeIdUrl:
    """Tests for URL normalization."""

    @pytest.fixture
    def contextual_scanner(self):
        """Create a contextual scanner instance."""
        return ContextualScanner(headers={"User-Agent": "VulnRadar/1.0"}, timeout=10)

    def test_normalise_int_id(self, contextual_scanner):
        """Test normalization of integer ID."""
        url = "https://api.example.com/users/42/details"
        match = contextual_scanner._INT_ID_RE.search(url)
        result = contextual_scanner._normalise_id_url(url, match)
        assert "{id}" in result

    def test_normalise_uuid(self, contextual_scanner):
        """Test normalization of UUID."""
        url = "https://api.example.com/items/550e8400-e29b-41d4-a716-446655440000"
        match = contextual_scanner._UUID_ID_RE.search(url)
        result = contextual_scanner._normalise_id_url(url, match)
        assert "{id}" in result


class TestProbeMethods:
    """Tests for probing methods."""

    @pytest.fixture
    def contextual_scanner(self):
        """Create a contextual scanner instance."""
        return ContextualScanner(headers={"User-Agent": "VulnRadar/1.0"}, timeout=10)

    def test_probe_response_schema_method_exists(self, contextual_scanner):
        """Test _probe_response_schema method exists."""
        assert hasattr(contextual_scanner, '_probe_response_schema')
        assert callable(contextual_scanner._probe_response_schema)

    def test_probe_allowed_methods_method_exists(self, contextual_scanner):
        """Test _probe_allowed_methods method exists."""
        assert hasattr(contextual_scanner, '_probe_allowed_methods')
        assert callable(contextual_scanner._probe_allowed_methods)

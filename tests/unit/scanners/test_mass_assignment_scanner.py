"""Tests for Mass Assignment Scanner."""

import pytest
from unittest.mock import AsyncMock, MagicMock

from vulnradar.scanners.mass_assignment import MassAssignmentScanner
from vulnradar.scanners.contextual import EndpointContext


class TestMassAssignmentScanner:
    """Tests for Mass Assignment Scanner."""

    @pytest.fixture
    def mass_scanner(self, scanner_headers):
        """Create a mass assignment scanner instance."""
        return MassAssignmentScanner(headers=scanner_headers, timeout=10)

    def test_initialization(self, mass_scanner, scanner_headers):
        """Test scanner initialization."""
        assert mass_scanner.headers == scanner_headers
        assert mass_scanner.timeout == 10

    def test_looks_like_api(self, mass_scanner):
        """Test API endpoint detection heuristic."""
        assert mass_scanner._looks_like_api("https://api.example.com/v1/users")
        assert mass_scanner._looks_like_api("https://example.com/rest/data")
        assert mass_scanner._looks_like_api("https://example.com/json/endpoint")
        assert mass_scanner._looks_like_api("https://example.com/resources")
        assert not mass_scanner._looks_like_api("https://example.com/page.html")
        assert not mass_scanner._looks_like_api("https://example.com/a")

    def test_pick_write_method(self, mass_scanner):
        """Test write method selection."""
        assert mass_scanner._pick_write_method({"PATCH"}) == "PATCH"
        assert mass_scanner._pick_write_method({"PUT", "PATCH"}) == "PATCH"
        assert mass_scanner._pick_write_method({"POST", "PUT", "PATCH"}) == "PATCH"
        assert mass_scanner._pick_write_method({"POST", "PUT"}) == "PUT"
        assert mass_scanner._pick_write_method({"POST"}) == "POST"

    def test_build_baseline_body(self, mass_scanner):
        """Test baseline body construction."""
        schema = ["id", "name", "email"]
        body = mass_scanner._build_baseline_body(schema)
        assert body["id"] == "vulnradar_test"
        assert body["name"] == "vulnradar_test"
        assert body["email"] == "vulnradar_test"

    def test_extract_fields(self, mass_scanner):
        """Test JSON field extraction."""
        # Test with dict
        body = '{"id": 1, "name": "test"}'
        fields = mass_scanner._extract_fields(body)
        assert fields == {"id": 1, "name": "test"}

        # Test with array
        body = '[{"id": 1}, {"id": 2}]'
        fields = mass_scanner._extract_fields(body)
        assert fields == {"id": 1}

        # Test with invalid JSON
        fields = mass_scanner._extract_fields("not json")
        assert fields == {}

    def test_resolve_schema(self, mass_scanner):
        """Test schema resolution for URLs."""
        context = EndpointContext(
            schemas={
                "https://api.example.com/users": ["id", "name"],
                "https://api.example.com/users/42": ["id", "name", "email"],
            }
        )
        mass_scanner.context = context

        # Exact match
        url, schema = mass_scanner._resolve_schema("https://api.example.com/users")
        assert schema == ["id", "name"]

        # Base URL match
        url, schema = mass_scanner._resolve_schema("https://api.example.com/users/42")
        assert schema == ["id", "name"]

        # No match
        url, schema = mass_scanner._resolve_schema("https://api.example.com/unknown")
        assert schema is None


class TestMassAssignmentDetection:
    """Tests for mass assignment vulnerability detection."""

    @pytest.fixture
    def mass_scanner(self):
        """Create a mass assignment scanner instance."""
        return MassAssignmentScanner(headers={"User-Agent": "VulnRadar/1.0"}, timeout=10)

    def test_field_accepted_signal_a(self, mass_scanner):
        """Test field echo detection (Signal A)."""
        # Field appears in inject but not baseline
        result = mass_scanner._field_was_accepted(
            field_name="role",
            injected_value="admin",
            baseline_status=200,
            baseline_body='{"id": 1}',
            baseline_fields={"id": 1},
            inject_status=200,
            inject_body='{"id": 1, "role": "admin"}',
            inject_fields={"id": 1, "role": "admin"},
        )
        assert result is True

    def test_field_accepted_signal_b(self, mass_scanner):
        """Test status change detection (Signal B)."""
        # Status changed from baseline and inject returns success
        result = mass_scanner._field_was_accepted(
            field_name="role",
            injected_value="admin",
            baseline_status=200,
            baseline_body='{"id": 1}',
            baseline_fields={"id": 1},
            inject_status=201,
            inject_body='{"id": 1, "role": "admin"}',
            inject_fields={"id": 1, "role": "admin"},
        )
        assert result is True

    def test_field_accepted_signal_c(self, mass_scanner):
        """Test value change detection (Signal C)."""
        # Shared field changed value
        result = mass_scanner._field_was_accepted(
            field_name="extra",
            injected_value="test",
            baseline_status=200,
            baseline_body='{"role": "user"}',
            baseline_fields={"role": "user"},
            inject_status=200,
            inject_body='{"role": "admin", "extra": "test"}',
            inject_fields={"role": "admin", "extra": "test"},
        )
        assert result is True

    def test_field_not_accepted(self, mass_scanner):
        """Test when field is not accepted."""
        # No field echo, no status change, no value change
        result = mass_scanner._field_was_accepted(
            field_name="role",
            injected_value="admin",
            baseline_status=400,
            baseline_body='{"error": "unknown field"}',
            baseline_fields={},
            inject_status=400,
            inject_body='{"error": "unknown field"}',
            inject_fields={},
        )
        assert result is False

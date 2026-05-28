# tests/unit/test_scan_target.py - Tests for ScanTarget

import pytest

from vulnradar.scanners.target import ScanTarget


class TestScanTarget:
    """Tests for ScanTarget class."""

    def test_from_url_http(self):
        """Test creating ScanTarget from HTTP URL."""
        target = ScanTarget.from_url("http://test.com")

        assert target.url == "http://test.com"
        assert target.hostname == "test.com"
        assert target.scheme == "http"
        assert target.port == 80
        assert target.is_https is False

    def test_from_url_https(self):
        """Test creating ScanTarget from HTTPS URL."""
        target = ScanTarget.from_url("https://example.com")

        assert target.url == "https://example.com"
        assert target.hostname == "example.com"
        assert target.scheme == "https"
        assert target.port == 443
        assert target.is_https is True

    def test_from_url_with_port(self):
        """Test creating ScanTarget with explicit port."""
        target = ScanTarget.from_url("http://test.com:8080")

        assert target.port == 8080

    def test_from_url_https_with_port(self):
        """Test HTTPS with explicit port."""
        target = ScanTarget.from_url("https://test.com:8443")

        assert target.port == 8443
        assert target.is_https is True

    def test_from_url_with_path(self):
        """Test URL with path."""
        target = ScanTarget.from_url("http://test.com/path/to/resource")

        assert target.hostname == "test.com"
        assert target.scheme == "http"

    def test_from_url_with_query(self):
        """Test URL with query string."""
        target = ScanTarget.from_url("http://test.com/search?q=test")

        assert target.hostname == "test.com"

    def test_from_url_defaults_scheme(self):
        """Test that missing scheme defaults to https."""
        target = ScanTarget.from_url("test.com")

        assert target.scheme == "https"
        assert target.is_https is True


class TestScanTargetBaseUrl:
    """Tests for base_url property."""

    def test_base_url_http(self):
        """Test base_url for HTTP."""
        target = ScanTarget.from_url("http://test.com")

        assert target.base_url == "http://test.com:80"

    def test_base_url_https(self):
        """Test base_url for HTTPS."""
        target = ScanTarget.from_url("https://test.com")

        assert target.base_url == "https://test.com:443"

    def test_base_url_with_port(self):
        """Test base_url with explicit port."""
        target = ScanTarget.from_url("http://test.com:8080")

        assert target.base_url == "http://test.com:8080"


class TestScanTargetEdgeCases:
    """Edge case tests for ScanTarget."""

    def test_localhost(self):
        """Test localhost URL."""
        target = ScanTarget.from_url("http://localhost:3000")

        assert target.hostname == "localhost"
        assert target.port == 3000

    def test_ip_address(self):
        """Test IP address URL."""
        target = ScanTarget.from_url("http://192.168.1.1")

        assert target.hostname == "192.168.1.1"

    def test_subdomain(self):
        """Test subdomain URL."""
        target = ScanTarget.from_url("https://api.example.com/v1")

        assert target.hostname == "api.example.com"

    def test_base_url_no_path(self):
        """Test base_url excludes path."""
        target = ScanTarget.from_url("http://test.com/path/to/resource")

        assert "/path" not in target.base_url

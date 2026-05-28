# tests/integration/test_scanner_registry.py - Integration tests for scanner registry

import pytest

from vulnradar.scanners.registry import SCANNER_REGISTRY, FINDING_TYPE_REGISTRY
from vulnradar.scanners.sqli import SQLInjectionScanner
from vulnradar.scanners.xss import XSSScanner
from vulnradar.scanners.csrf import CSRFScanner
from vulnradar.scanners.ssrf import SSRFScanner


class TestScannerRegistry:
    """Tests for scanner registry."""

    def test_registry_not_empty(self):
        """Test that scanner registry is not empty."""
        assert len(SCANNER_REGISTRY) > 0

    def test_registry_contains_sql_scanner(self):
        """Test SQL scanner is registered."""
        assert "scan_sqli" in SCANNER_REGISTRY

    def test_registry_contains_xss_scanner(self):
        """Test XSS scanner is registered."""
        assert "scan_xss" in SCANNER_REGISTRY

    def test_registry_values_are_classes(self):
        """Test registry values are scanner classes."""
        for key, scanner_class in SCANNER_REGISTRY.items():
            assert isinstance(scanner_class, type)
            assert hasattr(scanner_class, 'scan')

    def test_finding_type_registry_not_empty(self):
        """Test finding type registry is not empty."""
        assert len(FINDING_TYPE_REGISTRY) > 0


class TestScannerDiscovery:
    """Tests for scanner discovery and registration."""

    def test_scanners_have_scan_method(self):
        """Test all scanners have scan method."""
        for key, scanner_class in SCANNER_REGISTRY.items():
            assert hasattr(scanner_class, 'scan')

    def test_scanners_have_validate_method(self):
        """Test all scanners have validate method."""
        for key, scanner_class in SCANNER_REGISTRY.items():
            assert hasattr(scanner_class, 'validate')

    def test_scanners_instantiable(self):
        """Test scanners can be instantiated."""
        for key, scanner_class in SCANNER_REGISTRY.items():
            try:
                scanner = scanner_class()
                assert scanner is not None
            except Exception:
                pytest.fail(f"Failed to instantiate {key}")

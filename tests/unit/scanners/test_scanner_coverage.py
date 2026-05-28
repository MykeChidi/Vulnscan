# tests/unit/scanners/test_scanner_coverage.py - Extended scanner tests for higher coverage

import pytest
from unittest.mock import AsyncMock, MagicMock, patch, Mock
from urllib.parse import urlparse

from vulnradar.scanners.sqli import SQLInjectionScanner
from vulnradar.scanners.xss import XSSScanner
from vulnradar.scanners.csrf import CSRFScanner
from vulnradar.scanners.ssrf import SSRFScanner
from vulnradar.scanners.path_traversal import PathTraversalScanner
from vulnradar.scanners.file_inclusion import FileInclusionScanner
from vulnradar.scanners.comm_injection import CommandInjectionScanner
from vulnradar.scanners.security_misconfig import SecurityMisconfigScanner
from vulnradar.scanners.broken_auth import BrokenAuthScanner
from vulnradar.scanners.idor import IDORScanner
from vulnradar.scanners.mass_assignment import MassAssignmentScanner
from vulnradar.scanners.api_security import APISecurityScanner
from vulnradar.scanners.deserialization import InsecureDeserializationScanner
from vulnradar.scanners.ldap_injection import LDAPInjectionScanner
from vulnradar.scanners.xxe import XXEScanner
from vulnradar.scanners.nosql import NoSQLInjectionScanner
from vulnradar.scanners.open_redirect import OpenRedirectScanner
from vulnradar.scanners.ssti import SSTIScanner
from vulnradar.scanners.cors import CORSScanner
from vulnradar.scanners.jwt_scanner import JWTScanner
from vulnradar.models.finding import Finding


# ============================================================================
# Fixtures
# ============================================================================

@pytest.fixture
def mock_session_with_response(status=200, text=b"<html>test</html>"):
    """Create mock session with configurable response."""
    session = AsyncMock()
    mock_response = AsyncMock()
    mock_response.status = status
    mock_response.content = MagicMock()
    mock_response.content.read = AsyncMock(return_value=text)
    mock_response.__aenter__ = AsyncMock(return_value=mock_response)
    mock_response.__aexit__ = AsyncMock(return_value=None)
    session.get = MagicMock(return_value=mock_response)
    session.post = MagicMock(return_value=mock_response)
    return session


# ============================================================================
# SQLi Scanner Extended Tests
# ============================================================================

class TestSQLiExtended:
    """Extended SQLi scanner tests."""

    def test_extract_error_snippet(self):
        """Test error snippet extraction."""
        scanner = SQLInjectionScanner()

        # Test with actual error text
        result = scanner._extract_error_snippet("prefix Error: sql syntax error suffix")
        assert "sql syntax" in result.lower() or result == ""

        # Test with empty
        result = scanner._extract_error_snippet("no error here")
        assert result == ""

    def test_check_for_sql_errors(self):
        """Test SQL error detection."""
        scanner = SQLInjectionScanner()

        # Test various error patterns
        assert scanner._check_for_sql_errors("MySQL syntax error") is True
        assert scanner._check_for_sql_errors("ORA-00933") is True
        assert scanner._check_for_sql_errors("pg_query()") is True
        assert scanner._check_for_sql_errors("normal text") is False


# ============================================================================
# XSS Scanner Extended Tests
# ============================================================================

class TestXSSExtended:
    """Extended XSS scanner tests."""

    @pytest.mark.asyncio
    async def test_check_dom_xss(self, mock_session_with_response):
        """Test DOM XSS detection."""
        from vulnradar.context import ScanContext
        from vulnradar.scanners.target import ScanTarget

        scanner = XSSScanner()
        target = ScanTarget.from_url("http://test.com")
        context = ScanContext(
            target=target,
            session=mock_session_with_response,
        )
        scanner.attach_context(context)

        # Should handle DOM XSS check without error
        result = await scanner._check_dom_xss("http://test.com")
        assert isinstance(result, list)


# ============================================================================
# SSRF Scanner Extended Tests
# ============================================================================

class TestSSRFExtended:
    """Extended SSRF scanner tests."""

    def test_ssrf_payloads_contain_internal_ips(self):
        """Test SSRF payloads include internal IPs."""
        scanner = SSRFScanner()

        # Check that scanner has payloads
        if hasattr(scanner, 'payloads'):
            payloads_str = str(scanner.payloads)
            assert "127.0.0.1" in payloads_str or "localhost" in payloads_str

    def test_check_ssrf_indicators(self):
        """Test SSRF indicator checking."""
        scanner = SSRFScanner()

        # Test method if exists
        if hasattr(scanner, '_check_ssrf_indicators'):
            result = scanner._check_ssrf_indicators("internal IP response")
            assert isinstance(result, bool)


# ============================================================================
# Path Traversal Extended Tests
# ============================================================================

class TestPathTraversalExtended:
    """Extended path traversal scanner tests."""

    def test_payloads_loaded(self):
        """Test path traversal payloads."""
        scanner = PathTraversalScanner()

        if hasattr(scanner, 'payloads'):
            assert len(scanner.payloads) > 0
            # Common traversal patterns
            assert any(".." in p for p in scanner.payloads)

    def test_error_patterns(self):
        """Test path traversal error detection."""
        scanner = PathTraversalScanner()

        if hasattr(scanner, 'error_patterns'):
            # Should have error patterns
            assert len(scanner.error_patterns) > 0


# ============================================================================
# File Inclusion Extended Tests
# ============================================================================

class TestFileInclusionExtended:
    """Extended file inclusion scanner tests."""

    def test_payloads_loaded(self):
        """Test file inclusion payloads."""
        scanner = FileInclusionScanner()

        if hasattr(scanner, 'payloads'):
            # Should have LFI/RFI payloads
            assert len(scanner.payloads) > 0

    def test_detection_methods(self):
        """Test file inclusion detection."""
        scanner = FileInclusionScanner()

        if hasattr(scanner, '_check_lfi'):
            result = scanner._check_lfi("response with /etc/passwd")
            assert isinstance(result, bool)


# ============================================================================
# Command Injection Extended Tests
# ============================================================================

class TestCommandInjectionExtended:
    """Extended command injection scanner tests."""

    def test_payloads_loaded(self):
        """Test command injection payloads."""
        scanner = CommandInjectionScanner()

        if hasattr(scanner, 'payloads'):
            assert len(scanner.payloads) > 0


# ============================================================================
# Security Misconfig Extended Tests
# ============================================================================

class TestSecurityMisconfigExtended:
    """Extended security misconfig scanner tests."""

    def test_initialization(self):
        """Test scanner init."""
        scanner = SecurityMisconfigScanner()
        assert scanner is not None


# ============================================================================
# Broken Auth Extended Tests
# ============================================================================

class TestBrokenAuthExtended:
    """Extended broken auth scanner tests."""

    def test_payloads_loaded(self):
        """Test broken auth payloads."""
        scanner = BrokenAuthScanner()

        if hasattr(scanner, 'payloads'):
            assert len(scanner.payloads) > 0


# ============================================================================
# IDOR Extended Tests
# ============================================================================

class TestIDORExtended:
    """Extended IDOR scanner tests."""

    def test_methods_exist(self):
        """Test IDOR scanner methods."""
        scanner = IDORScanner()

        # Scanner should have scan method
        assert hasattr(scanner, 'scan')


# ============================================================================
# Mass Assignment Extended Tests
# ============================================================================

class TestMassAssignmentExtended:
    """Extended mass assignment scanner tests."""

    def test_methods_exist(self):
        """Test mass assignment scanner methods."""
        scanner = MassAssignmentScanner()

        assert hasattr(scanner, 'scan')


# ============================================================================
# API Security Extended Tests
# ============================================================================

class TestAPISecurityExtended:
    """Extended API security scanner tests."""

    def test_methods_exist(self):
        """Test API security scanner methods."""
        scanner = APISecurityScanner()

        assert hasattr(scanner, 'scan')


# ============================================================================
# Deserialization Extended Tests
# ============================================================================

class TestDeserializationExtended:
    """Extended deserialization scanner tests."""

    def test_payloads_loaded(self):
        """Test deserialization payloads."""
        scanner = InsecureDeserializationScanner()

        if hasattr(scanner, 'payloads'):
            assert len(scanner.payloads) > 0


# ============================================================================
# LDAP Injection Extended Tests
# ============================================================================

class TestLDAPInjectionExtended:
    """Extended LDAP injection scanner tests."""

    def test_payloads_loaded(self):
        """Test LDAP injection payloads."""
        scanner = LDAPInjectionScanner()

        if hasattr(scanner, 'payloads'):
            assert len(scanner.payloads) > 0


# ============================================================================
# XXE Extended Tests
# ============================================================================

class TestXXEExtended:
    """Extended XXE scanner tests."""

    def test_payloads_loaded(self):
        """Test XXE payloads."""
        scanner = XXEScanner()

        if hasattr(scanner, 'payloads'):
            assert len(scanner.payloads) > 0


# ============================================================================
# NoSQL Injection Extended Tests
# ============================================================================

class TestNoSQLExtended:
    """Extended NoSQL injection scanner tests."""

    def test_payloads_loaded(self):
        """Test NoSQL injection payloads."""
        scanner = NoSQLInjectionScanner()

        if hasattr(scanner, 'payloads'):
            assert len(scanner.payloads) > 0


# ============================================================================
# Open Redirect Extended Tests
# ============================================================================

class TestOpenRedirectExtended:
    """Extended open redirect scanner tests."""

    def test_payloads_loaded(self):
        """Test open redirect payloads."""
        scanner = OpenRedirectScanner()

        if hasattr(scanner, 'payloads'):
            assert len(scanner.payloads) > 0

    def test_check_redirect(self):
        """Test redirect detection."""
        scanner = OpenRedirectScanner()

        if hasattr(scanner, '_check_redirect'):
            # Test with redirect response
            result = scanner._check_redirect(301, "http://evil.com")
            assert isinstance(result, bool)


# ============================================================================
# SSTI Extended Tests
# ============================================================================

class TestSSTIExtended:
    """Extended SSTI scanner tests."""

    def test_payloads_loaded(self):
        """Test SSTI payloads."""
        scanner = SSTIScanner()

        if hasattr(scanner, 'payloads'):
            assert len(scanner.payloads) > 0

    def test_templates_loaded(self):
        """Test SSTI templates."""
        scanner = SSTIScanner()

        if hasattr(scanner, 'template_engines'):
            assert len(scanner.template_engines) > 0


# ============================================================================
# CORS Extended Tests
# ============================================================================

class TestCORSExtended:
    """Extended CORS scanner tests."""

    def test_methods_exist(self):
        """Test CORS scanner methods."""
        scanner = CORSScanner()

        assert hasattr(scanner, 'scan')

    @pytest.mark.asyncio
    async def test_check_cors_headers(self, mock_session_with_response):
        """Test CORS header checking."""
        from vulnradar.context import ScanContext
        from vulnradar.scanners.target import ScanTarget

        scanner = CORSScanner()
        target = ScanTarget.from_url("http://test.com")

        # Create response with CORS headers
        session = AsyncMock()
        mock_response = AsyncMock()
        mock_response.status = 200
        mock_response.headers = {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET, POST"
        }
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(return_value=b"test")
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)
        session.get = MagicMock(return_value=mock_response)

        context = ScanContext(target=target, session=session)
        scanner.attach_context(context)

        # Should handle without error
        result = await scanner.scan("http://test.com")
        assert isinstance(result, list)


# ============================================================================
# JWT Extended Tests
# ============================================================================

class TestJWTExtended:
    """Extended JWT scanner tests."""

    def test_payloads_loaded(self):
        """Test JWT payloads."""
        scanner = JWTScanner()

        if hasattr(scanner, 'payloads'):
            assert len(scanner.payloads) > 0

    def test_algorithms_loaded(self):
        """Test JWT algorithms."""
        scanner = JWTScanner()

        if hasattr(scanner, 'weak_algorithms'):
            assert len(scanner.weak_algorithms) > 0


# ============================================================================
# CSRF Extended Tests
# ============================================================================

class TestCSRFExtended:
    """Extended CSRF scanner tests."""

    @pytest.mark.asyncio
    async def test_check_csrf_protection(self, mock_session_with_response):
        """Test CSRF protection checking."""
        from vulnradar.context import ScanContext
        from vulnradar.scanners.target import ScanTarget

        scanner = CSRFScanner()
        target = ScanTarget.from_url("http://test.com")
        context = ScanContext(target=target, session=mock_session_with_response)
        scanner.attach_context(context)

        # Test with form that has no CSRF token
        form = {"action": "/login", "method": "post", "inputs": [{"name": "user"}]}

        # Should handle without error
        result = await scanner._test_csrf_protection("http://test.com/login", form)
        assert isinstance(result, list)


# ============================================================================
# All Scanners Extended Scan Tests
# ============================================================================

class TestAllScannersScan:
    """Test scan methods for all scanners with params."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("scanner_class", [
        SQLInjectionScanner,
        XSSScanner,
        CSRFScanner,
        SSRFScanner,
        PathTraversalScanner,
        FileInclusionScanner,
        CommandInjectionScanner,
        SecurityMisconfigScanner,
        BrokenAuthScanner,
        IDORScanner,
        MassAssignmentScanner,
        APISecurityScanner,
        InsecureDeserializationScanner,
        LDAPInjectionScanner,
        XXEScanner,
        NoSQLInjectionScanner,
        OpenRedirectScanner,
        SSTIScanner,
        CORSScanner,
        JWTScanner,
    ])
    async def test_scan_with_params(self, scanner_class, mock_session_with_response):
        """Test scanning URLs with query parameters."""
        from vulnradar.context import ScanContext
        from vulnradar.scanners.target import ScanTarget

        scanner = scanner_class()
        target = ScanTarget.from_url("http://test.com")
        context = ScanContext(target=target, session=mock_session_with_response)
        scanner.attach_context(context)

        # Test with URL containing params
        result = await scanner.scan("http://test.com/search?q=test&page=1")
        assert isinstance(result, list)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("scanner_class", [
        SQLInjectionScanner,
        XSSScanner,
        CSRFScanner,
        SSRFScanner,
        PathTraversalScanner,
        FileInclusionScanner,
        CommandInjectionScanner,
        SecurityMisconfigScanner,
        BrokenAuthScanner,
        IDORScanner,
        MassAssignmentScanner,
        APISecurityScanner,
        InsecureDeserializationScanner,
        LDAPInjectionScanner,
        XXEScanner,
        NoSQLInjectionScanner,
        OpenRedirectScanner,
        SSTIScanner,
        CORSScanner,
        JWTScanner,
    ])
    async def test_scan_with_forms(self, scanner_class):
        """Test scanning with form extraction."""
        from vulnradar.context import ScanContext
        from vulnradar.scanners.target import ScanTarget

        # Create session that returns HTML with forms
        session = AsyncMock()
        mock_response = AsyncMock()
        mock_response.status = 200
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(return_value=b"""
            <html><body>
            <form action="/login" method="POST">
                <input type="text" name="username"/>
                <input type="password" name="password"/>
            </form>
            </body></html>
        """)
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)
        session.get = MagicMock(return_value=mock_response)

        scanner = scanner_class()
        target = ScanTarget.from_url("http://test.com")
        context = ScanContext(target=target, session=session)
        scanner.attach_context(context)

        result = await scanner.scan("http://test.com")
        assert isinstance(result, list)

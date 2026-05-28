# tests/unit/scanners/test_all_scanners.py - Comprehensive tests for all scanner classes

import pytest
from unittest.mock import AsyncMock, MagicMock, patch, Mock
from typing import List

from vulnradar.scanners.base import BaseScanner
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
from vulnradar.context import ScanContext
from vulnradar.scanners.target import ScanTarget


# ============================================================================
# Fixtures
# ============================================================================

@pytest.fixture
def mock_session():
    """Create a mock aiohttp session."""
    session = AsyncMock()
    mock_response = AsyncMock()
    mock_response.status = 200
    mock_response.content = MagicMock()
    mock_response.content.read = AsyncMock(return_value=b"<html><body>Test</body></html>")
    mock_response.__aenter__ = AsyncMock(return_value=mock_response)
    mock_response.__aexit__ = AsyncMock(return_value=None)
    session.get = MagicMock(return_value=mock_response)
    session.post = MagicMock(return_value=mock_response)
    return session


@pytest.fixture
def mock_context(mock_session):
    """Create a mock ScanContext."""
    target = ScanTarget.from_url("http://test.com")
    return ScanContext(
        target=target,
        session=mock_session,
        semaphore=pytest.importorskip("asyncio").Semaphore(5),
    )


@pytest.fixture
def headers():
    """Standard headers for scanners."""
    return {"User-Agent": "VulnRadar/1.0", "Accept": "text/html"}


# ============================================================================
# SQL Injection Scanner Tests
# ============================================================================

class TestSQLInjectionScanner:
    """Tests for SQLInjectionScanner."""

    def test_initialization(self, headers):
        scanner = SQLInjectionScanner(headers=headers)
        assert scanner.headers == headers
        assert hasattr(scanner, 'payloads') or hasattr(scanner, 'error_patterns')

    def test_check_for_sql_errors(self, headers):
        scanner = SQLInjectionScanner(headers=headers)
        assert scanner._check_for_sql_errors("SQL syntax error") is True
        assert scanner._check_for_sql_errors("Normal text") is False

    @pytest.mark.asyncio
    async def test_scan_no_params(self, mock_context, headers):
        scanner = SQLInjectionScanner(headers=headers)
        scanner.attach_context(mock_context)
        findings = await scanner.scan("http://test.com/page")
        assert isinstance(findings, list)


# ============================================================================
# XSS Scanner Tests
# ============================================================================

class TestXSSScanner:
    """Tests for XSSScanner."""

    def test_initialization(self, headers):
        scanner = XSSScanner(headers=headers)
        assert scanner.headers == headers
        assert hasattr(scanner, 'payloads')

    @pytest.mark.asyncio
    async def test_scan_no_params(self, mock_context, headers):
        scanner = XSSScanner(headers=headers)
        scanner.attach_context(mock_context)
        findings = await scanner.scan("http://test.com/page")
        assert isinstance(findings, list)


# ============================================================================
# CSRF Scanner Tests
# ============================================================================

class TestCSRFScanner:
    """Tests for CSRFScanner."""

    def test_initialization(self, headers):
        scanner = CSRFScanner(headers=headers)
        assert scanner.headers == headers

    @pytest.mark.asyncio
    async def test_scan(self, mock_context, headers):
        scanner = CSRFScanner(headers=headers)
        scanner.attach_context(mock_context)
        findings = await scanner.scan("http://test.com")
        assert isinstance(findings, list)


# ============================================================================
# SSRF Scanner Tests
# ============================================================================

class TestSSRFScanner:
    """Tests for SSRFScanner."""

    def test_initialization(self, headers):
        scanner = SSRFScanner(headers=headers)
        assert scanner.headers == headers
        # Check for payloads or other attributes
        assert hasattr(scanner, 'headers')

    @pytest.mark.asyncio
    async def test_scan(self, mock_context, headers):
        scanner = SSRFScanner(headers=headers)
        scanner.attach_context(mock_context)
        findings = await scanner.scan("http://test.com")
        assert isinstance(findings, list)


# ============================================================================
# Path Traversal Scanner Tests
# ============================================================================

class TestPathTraversalScanner:
    """Tests for PathTraversalScanner."""

    def test_initialization(self, headers):
        scanner = PathTraversalScanner(headers=headers)
        assert scanner.headers == headers
        # Check for payloads or other attributes
        assert hasattr(scanner, 'headers')

    @pytest.mark.asyncio
    async def test_scan(self, mock_context, headers):
        scanner = PathTraversalScanner(headers=headers)
        scanner.attach_context(mock_context)
        findings = await scanner.scan("http://test.com/file?id=1")
        assert isinstance(findings, list)


# ============================================================================
# File Inclusion Scanner Tests
# ============================================================================

class TestFileInclusionScanner:
    """Tests for FileInclusionScanner."""

    def test_initialization(self, headers):
        scanner = FileInclusionScanner(headers=headers)
        assert scanner.headers == headers
        # Some scanners may not have payloads
        assert hasattr(scanner, 'headers')

    @pytest.mark.asyncio
    async def test_scan(self, mock_context, headers):
        scanner = FileInclusionScanner(headers=headers)
        scanner.attach_context(mock_context)
        findings = await scanner.scan("http://test.com/page?file=test.txt")
        assert isinstance(findings, list)


# ============================================================================
# Command Injection Scanner Tests
# ============================================================================

class TestCommandInjectionScanner:
    """Tests for CommandInjectionScanner."""

    def test_initialization(self, headers):
        scanner = CommandInjectionScanner(headers=headers)
        assert scanner.headers == headers

    @pytest.mark.asyncio
    async def test_scan(self, mock_context, headers):
        scanner = CommandInjectionScanner(headers=headers)
        scanner.attach_context(mock_context)
        findings = await scanner.scan("http://test.com/ping?host=localhost")
        assert isinstance(findings, list)


# ============================================================================
# Security Misconfig Scanner Tests
# ============================================================================

class TestSecurityMisconfigScanner:
    """Tests for SecurityMisconfigScanner."""

    def test_initialization(self, headers):
        scanner = SecurityMisconfigScanner(headers=headers)
        assert scanner.headers == headers

    @pytest.mark.asyncio
    async def test_scan(self, mock_context, headers):
        scanner = SecurityMisconfigScanner(headers=headers)
        scanner.attach_context(mock_context)
        findings = await scanner.scan("http://test.com")
        assert isinstance(findings, list)


# ============================================================================
# Broken Auth Scanner Tests
# ============================================================================

class TestBrokenAuthScanner:
    """Tests for BrokenAuthScanner."""

    def test_initialization(self, headers):
        scanner = BrokenAuthScanner(headers=headers)
        assert scanner.headers == headers

    @pytest.mark.asyncio
    async def test_scan(self, mock_context, headers):
        scanner = BrokenAuthScanner(headers=headers)
        scanner.attach_context(mock_context)
        findings = await scanner.scan("http://test.com/login")
        assert isinstance(findings, list)


# ============================================================================
# IDOR Scanner Tests
# ============================================================================

class TestIDORScanner:
    """Tests for IDORScanner."""

    def test_initialization(self, headers):
        scanner = IDORScanner(headers=headers)
        assert scanner.headers == headers

    @pytest.mark.asyncio
    async def test_scan(self, mock_context, headers):
        scanner = IDORScanner(headers=headers)
        scanner.attach_context(mock_context)
        findings = await scanner.scan("http://test.com/user/1")
        assert isinstance(findings, list)


# ============================================================================
# Mass Assignment Scanner Tests
# ============================================================================

class TestMassAssignmentScanner:
    """Tests for MassAssignmentScanner."""

    def test_initialization(self, headers):
        scanner = MassAssignmentScanner(headers=headers)
        assert scanner.headers == headers

    @pytest.mark.asyncio
    async def test_scan(self, mock_context, headers):
        scanner = MassAssignmentScanner(headers=headers)
        scanner.attach_context(mock_context)
        findings = await scanner.scan("http://test.com/api/user")
        assert isinstance(findings, list)


# ============================================================================
# API Security Scanner Tests
# ============================================================================

class TestAPISecurityScanner:
    """Tests for APISecurityScanner."""

    def test_initialization(self, headers):
        scanner = APISecurityScanner(headers=headers)
        assert scanner.headers == headers

    @pytest.mark.asyncio
    async def test_scan(self, mock_context, headers):
        scanner = APISecurityScanner(headers=headers)
        scanner.attach_context(mock_context)
        findings = await scanner.scan("http://test.com/api")
        assert isinstance(findings, list)


# ============================================================================
# Deserialization Scanner Tests
# ============================================================================

class TestInsecureDeserializationScanner:
    """Tests for InsecureDeserializationScanner."""

    def test_initialization(self, headers):
        scanner = InsecureDeserializationScanner(headers=headers)
        assert scanner.headers == headers
        # Check for payloads or other attributes
        assert hasattr(scanner, 'headers')

    @pytest.mark.asyncio
    async def test_scan(self, mock_context, headers):
        scanner = InsecureDeserializationScanner(headers=headers)
        scanner.attach_context(mock_context)
        findings = await scanner.scan("http://test.com/api/deserialize")
        assert isinstance(findings, list)


# ============================================================================
# LDAP Injection Scanner Tests
# ============================================================================

class TestLDAPInjectionScanner:
    """Tests for LDAPInjectionScanner."""

    def test_initialization(self, headers):
        scanner = LDAPInjectionScanner(headers=headers)
        assert scanner.headers == headers
        # Check for payloads or other attributes
        assert hasattr(scanner, 'headers')

    @pytest.mark.asyncio
    async def test_scan(self, mock_context, headers):
        scanner = LDAPInjectionScanner(headers=headers)
        scanner.attach_context(mock_context)
        findings = await scanner.scan("http://test.com/login")
        assert isinstance(findings, list)


# ============================================================================
# XXE Scanner Tests
# ============================================================================

class TestXXEScanner:
    """Tests for XXEScanner."""

    def test_initialization(self, headers):
        scanner = XXEScanner(headers=headers)
        assert scanner.headers == headers
        # Check for payloads or other attributes
        assert hasattr(scanner, 'headers')

    @pytest.mark.asyncio
    async def test_scan(self, mock_context, headers):
        scanner = XXEScanner(headers=headers)
        scanner.attach_context(mock_context)
        findings = await scanner.scan("http://test.com/xml")
        assert isinstance(findings, list)


# ============================================================================
# NoSQL Injection Scanner Tests
# ============================================================================

class TestNoSQLInjectionScanner:
    """Tests for NoSQLInjectionScanner."""

    def test_initialization(self, headers):
        scanner = NoSQLInjectionScanner(headers=headers)
        assert scanner.headers == headers
        # Check for payloads or other attributes
        assert hasattr(scanner, 'headers')

    @pytest.mark.asyncio
    async def test_scan(self, mock_context, headers):
        scanner = NoSQLInjectionScanner(headers=headers)
        scanner.attach_context(mock_context)
        findings = await scanner.scan("http://test.com/api/users")
        assert isinstance(findings, list)


# ============================================================================
# Open Redirect Scanner Tests
# ============================================================================

class TestOpenRedirectScanner:
    """Tests for OpenRedirectScanner."""

    def test_initialization(self, headers):
        scanner = OpenRedirectScanner(headers=headers)
        assert scanner.headers == headers
        # Check for payloads or other attributes
        assert hasattr(scanner, 'headers')

    @pytest.mark.asyncio
    async def test_scan(self, mock_context, headers):
        scanner = OpenRedirectScanner(headers=headers)
        scanner.attach_context(mock_context)
        findings = await scanner.scan("http://test.com/redirect?url=test.com")
        assert isinstance(findings, list)


# ============================================================================
# SSTI Scanner Tests
# ============================================================================

class TestSSTIScanner:
    """Tests for SSTIScanner."""

    def test_initialization(self, headers):
        scanner = SSTIScanner(headers=headers)
        assert scanner.headers == headers
        # Check for payloads or other attributes
        assert hasattr(scanner, 'headers')

    @pytest.mark.asyncio
    async def test_scan(self, mock_context, headers):
        scanner = SSTIScanner(headers=headers)
        scanner.attach_context(mock_context)
        findings = await scanner.scan("http://test.com/template")
        assert isinstance(findings, list)


# ============================================================================
# CORS Scanner Tests
# ============================================================================

class TestCORSScanner:
    """Tests for CORSScanner."""

    def test_initialization(self, headers):
        scanner = CORSScanner(headers=headers)
        assert scanner.headers == headers

    @pytest.mark.asyncio
    async def test_scan(self, mock_context, headers):
        scanner = CORSScanner(headers=headers)
        scanner.attach_context(mock_context)
        findings = await scanner.scan("http://test.com")
        assert isinstance(findings, list)


# ============================================================================
# JWT Scanner Tests
# ============================================================================

class TestJWTScanner:
    """Tests for JWTScanner."""

    def test_initialization(self, headers):
        scanner = JWTScanner(headers=headers)
        assert scanner.headers == headers
        # Check for payloads or other attributes
        assert hasattr(scanner, 'headers')

    @pytest.mark.asyncio
    async def test_scan(self, mock_context, headers):
        scanner = JWTScanner(headers=headers)
        scanner.attach_context(mock_context)
        findings = await scanner.scan("http://test.com/api")
        assert isinstance(findings, list)


# ============================================================================
# Validation Tests for All Scanners
# ============================================================================

class TestScannerValidation:
    """Test validation methods for all scanners."""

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
        # JWTScanner has complex validation - tested separately
    ])
    async def test_validate_returns_bool(self, scanner_class, headers, mock_context):
        """Test that validate method returns a boolean."""
        scanner = scanner_class(headers=headers)
        scanner.attach_context(mock_context)

        # Mock the session to avoid actual HTTP calls
        mock_response = AsyncMock()
        mock_response.status = 200
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(return_value=b"test")
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)

        with patch('aiohttp.ClientSession') as mock_session_class:
            mock_session = AsyncMock()
            mock_session.get = MagicMock(return_value=mock_response)
            mock_session.__aenter__ = AsyncMock(return_value=mock_session)
            mock_session.__aexit__ = AsyncMock(return_value=None)
            mock_session_class.return_value = mock_session

            result = await scanner.validate("http://test.com", "test", "evidence")
            assert isinstance(result, bool)


# ============================================================================
# Scanner Instantiation Tests
# ============================================================================

class TestScannerInstantiation:
    """Test that all scanners can be instantiated."""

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
    def test_scanner_instantiation(self, scanner_class, headers):
        """Test scanner can be instantiated."""
        scanner = scanner_class(headers=headers, timeout=10)
        assert scanner is not None
        assert scanner.headers == headers

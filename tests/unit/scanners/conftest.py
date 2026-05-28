# tests/unit/scanners/conftest.py - Scanner test fixtures

import asyncio
from typing import Any, Dict
from unittest.mock import AsyncMock, MagicMock

import pytest

from vulnradar.context import ScanContext
from vulnradar.scanners.target import ScanTarget


# ============================================================================
# Scanner Fixtures
# ============================================================================

@pytest.fixture
def scanner_headers():
    """Standard headers for scanner tests."""
    return {"User-Agent": "VulnRadar/1.0", "Accept": "text/html"}


@pytest.fixture
def mock_scanner_session():
    """Create a mock aiohttp session for scanner tests."""
    session = AsyncMock()

    # Mock response for context manager
    mock_response = AsyncMock()
    mock_response.status = 200
    mock_response.headers = {"Content-Type": "text/html"}
    mock_response.content = MagicMock()
    mock_response.content.read = AsyncMock(return_value=b"<html><body>Test</body></html>")
    mock_response.__aenter__ = AsyncMock(return_value=mock_response)
    mock_response.__aexit__ = AsyncMock(return_value=None)

    session.get = MagicMock(return_value=mock_response)
    session.post = MagicMock(return_value=mock_response)
    session.close = AsyncMock()

    return session


@pytest.fixture
async def scanner_context(mock_scanner_session):
    """Create a ScanContext for scanner tests."""
    target = ScanTarget.from_url("http://test.com")
    context = ScanContext(
        target=target,
        session=mock_scanner_session,
        semaphore=asyncio.Semaphore(5),
    )
    return context


@pytest.fixture
def sql_scanner(scanner_headers):
    """Create a SQL injection scanner instance."""
    from vulnradar.scanners.sqli import SQLInjectionScanner
    return SQLInjectionScanner(headers=scanner_headers, timeout=10)


@pytest.fixture
def xss_scanner(scanner_headers):
    """Create an XSS scanner instance."""
    from vulnradar.scanners.xss import XSSScanner
    return XSSScanner(headers=scanner_headers, timeout=10)


@pytest.fixture
def ssrf_scanner(scanner_headers):
    """Create an SSRF scanner instance."""
    from vulnradar.scanners.ssrf import SSRFScanner
    return SSRFScanner(headers=scanner_headers, timeout=10)


@pytest.fixture
def csrf_scanner(scanner_headers):
    """Create a CSRF scanner instance."""
    from vulnradar.scanners.csrf import CSRFScanner
    return CSRFScanner(headers=scanner_headers, timeout=10)


@pytest.fixture
def path_traversal_scanner(scanner_headers):
    """Create a path traversal scanner instance."""
    from vulnradar.scanners.path_traversal import PathTraversalScanner
    return PathTraversalScanner(headers=scanner_headers, timeout=10)


@pytest.fixture
def file_inclusion_scanner(scanner_headers):
    """Create a file inclusion scanner instance."""
    from vulnradar.scanners.file_inclusion import FileInclusionScanner
    return FileInclusionScanner(headers=scanner_headers, timeout=10)


@pytest.fixture
def broken_auth_scanner(scanner_headers):
    """Create a broken authentication scanner instance."""
    from vulnradar.scanners.broken_auth import BrokenAuthScanner
    return BrokenAuthScanner(headers=scanner_headers, timeout=10)


@pytest.fixture
def idor_scanner(scanner_headers):
    """Create an IDOR scanner instance."""
    from vulnradar.scanners.idor import IDORScanner
    return IDORScanner(headers=scanner_headers, timeout=10)


@pytest.fixture
def comm_injection_scanner(scanner_headers):
    """Create a command injection scanner instance."""
    from vulnradar.scanners.comm_injection import CommandInjectionScanner
    return CommandInjectionScanner(headers=scanner_headers, timeout=10)


@pytest.fixture
def jwt_scanner(scanner_headers):
    """Create a JWT scanner instance."""
    from vulnradar.scanners.jwt_scanner import JWTScanner
    return JWTScanner(headers=scanner_headers, timeout=10)


@pytest.fixture
def cors_scanner(scanner_headers):
    """Create a CORS scanner instance."""
    from vulnradar.scanners.cors import CORSScanner
    return CORSScanner(headers=scanner_headers, timeout=10)


@pytest.fixture
def ssti_scanner(scanner_headers):
    """Create an SSTI scanner instance."""
    from vulnradar.scanners.ssti import SSTIScanner
    return SSTIScanner(headers=scanner_headers, timeout=10)


@pytest.fixture
def xxe_scanner(scanner_headers):
    """Create an XXE scanner instance."""
    from vulnradar.scanners.xxe import XXEScanner
    return XXEScanner(headers=scanner_headers, timeout=10)


@pytest.fixture
def nosql_scanner(scanner_headers):
    """Create a NoSQL injection scanner instance."""
    from vulnradar.scanners.nosql import NoSQLInjectionScanner
    return NoSQLInjectionScanner(headers=scanner_headers, timeout=10)


@pytest.fixture
def ldap_injection_scanner(scanner_headers):
    """Create a LDAP injection scanner instance."""
    from vulnradar.scanners.ldap_injection import LDAPInjectionScanner
    return LDAPInjectionScanner(headers=scanner_headers, timeout=10)


@pytest.fixture
def open_redirect_scanner(scanner_headers):
    """Create an open redirect scanner instance."""
    from vulnradar.scanners.open_redirect import OpenRedirectScanner
    return OpenRedirectScanner(headers=scanner_headers, timeout=10)


@pytest.fixture
def mass_assignment_scanner(scanner_headers):
    """Create a mass assignment scanner instance."""
    from vulnradar.scanners.mass_assignment import MassAssignmentScanner
    return MassAssignmentScanner(headers=scanner_headers, timeout=10)


@pytest.fixture
def api_security_scanner(scanner_headers):
    """Create an API security scanner instance."""
    from vulnradar.scanners.api_security import APISecurityScanner
    return APISecurityScanner(headers=scanner_headers, timeout=10)


@pytest.fixture
def deserialization_scanner(scanner_headers):
    """Create an insecure deserialization scanner instance."""
    from vulnradar.scanners.deserialization import InsecureDeserializationScanner
    return InsecureDeserializationScanner(headers=scanner_headers, timeout=10)


@pytest.fixture
def security_misconfig_scanner(scanner_headers):
    """Create a security misconfiguration scanner instance."""
    from vulnradar.scanners.security_misconfig import SecurityMisconfigScanner
    return SecurityMisconfigScanner(headers=scanner_headers, timeout=10)


@pytest.fixture
def stateful_scanner(scanner_headers):
    """Create a stateful vulnerability scanner instance."""
    from vulnradar.scanners.stateful import StatefulScanner
    return StatefulScanner(headers=scanner_headers, timeout=10)


@pytest.fixture
def contextual_scanner(scanner_headers):
    """Create a contextual vulnerability scanner instance."""
    from vulnradar.scanners.contextual import ContextualScanner
    return ContextualScanner(headers=scanner_headers, timeout=10)


# ============================================================================
# Mock Responses
# ============================================================================

@pytest.fixture
def mock_vulnerable_response():
    """Mock response indicating vulnerability."""
    response = AsyncMock()
    response.status = 500
    response.content = MagicMock()
    response.content.read = AsyncMock(
        return_value=b"Error: SQL syntax error near 'OR 1=1'"
    )
    response.__aenter__ = AsyncMock(return_value=response)
    response.__aexit__ = AsyncMock(return_value=None)
    return response


@pytest.fixture
def mock_safe_response():
    """Mock response indicating no vulnerability."""
    response = AsyncMock()
    response.status = 200
    response.content = MagicMock()
    response.content.read = AsyncMock(return_value=b"<html><body>Normal page</body></html>")
    response.__aenter__ = AsyncMock(return_value=response)
    response.__aexit__ = AsyncMock(return_value=None)
    return response


# ============================================================================
# Mock URL/Form Data
# ============================================================================

@pytest.fixture
def test_url_with_params():
    """Test URL with query parameters."""
    return "http://test.com/search?q=test"


@pytest.fixture
def test_form_data():
    """Mock form data for testing."""
    return {
        "action": "http://test.com/login",
        "method": "post",
        "inputs": [
            {"name": "username", "type": "text", "value": ""},
            {"name": "password", "type": "password", "value": ""},
        ],
    }

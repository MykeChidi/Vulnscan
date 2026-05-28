# tests/conftest.py - Global fixtures for VulnRadar test suite

import asyncio
from pathlib import Path
from typing import Any, Dict, Optional
from unittest.mock import AsyncMock, MagicMock

import pytest

# Import vulnradar modules
from vulnradar.context import ScanContext
from vulnradar.models.finding import Finding
from vulnradar.models.severity import Severity
from vulnradar.scanners.target import ScanTarget


# ============================================================================
# Constants & Test Data
# ============================================================================

TEST_URL = "http://test.com"
TEST_HTTPS_URL = "https://example.com"
TEST_HOSTNAME = "test.com"
TEST_HEADERS = {"User-Agent": "VulnRadar/1.0", "Accept": "text/html"}
TEST_OPTIONS = {
    "timeout": 10,
    "user_agent": "VulnRadar/1.0",
    "use_db": False,
    "max_workers": 5,
}


# ============================================================================
# Reusable Mocks
# ============================================================================

@pytest.fixture
def mock_headers():
    """Standard HTTP headers for testing."""
    return TEST_HEADERS.copy()


@pytest.fixture
def mock_response_text():
    """Mock HTML response body."""
    return "<html><body>Test</body></html>"


@pytest.fixture
def mock_aiohttp_response():
    """Mock aiohttp response with common attributes."""
    response = MagicMock()
    response.status = 200
    response.headers = {"Content-Type": "text/html"}
    response.text = AsyncMock(return_value="<html><body>Test</body></html>")
    response.json = AsyncMock(return_value={})
    response.content = MagicMock()
    response.content.read = AsyncMock(return_value=b"<html><body>Test</body></html>")
    response.__aenter__ = AsyncMock(return_value=response)
    response.__aexit__ = AsyncMock(return_value=None)
    return response


# ============================================================================
# Scan Options
# ============================================================================

@pytest.fixture
def scan_options():
    """Standard scan options dict."""
    return TEST_OPTIONS.copy()


@pytest.fixture
def scan_options_with_db():
    """Scan options with database enabled."""
    options = TEST_OPTIONS.copy()
    options["use_db"] = True
    options["db_path"] = "test_vulnradar.db"
    return options


# ============================================================================
# ScanContext
# ============================================================================

@pytest.fixture
def scan_target():
    """Create a test ScanTarget."""
    return ScanTarget.from_url(TEST_URL)


@pytest.fixture
def mock_aiohttp_session():
    """Create a mock aiohttp ClientSession."""
    session = AsyncMock()
    session.get = AsyncMock()
    session.post = AsyncMock()
    session.close = AsyncMock()
    return session


@pytest.fixture
async def scan_context(mock_aiohttp_session, scan_target):
    """Fully initialized ScanContext for scanner tests."""
    context = ScanContext(
        target=scan_target,
        session=mock_aiohttp_session,
        semaphore=asyncio.Semaphore(5),
    )
    yield context


@pytest.fixture
async def scan_context_with_cache(mock_aiohttp_session, scan_target):
    """ScanContext with cache initialized."""
    from vulnradar.utils.cache import ScanCache
    import tempfile

    with tempfile.TemporaryDirectory() as tmpdir:
        cache = ScanCache(Path(tmpdir), default_ttl=3600)
        context = ScanContext(
            target=scan_target,
            session=mock_aiohttp_session,
            semaphore=asyncio.Semaphore(5),
            cache=cache,
        )
        yield context


# ============================================================================
# Finding Fixtures
# ============================================================================

@pytest.fixture
def sample_finding():
    """Create a sample Finding for testing."""
    return Finding(
        type="SQL Injection",
        severity=Severity.HIGH,
        endpoint="/api/users",
        parameter="id",
        method="GET",
        payload="' OR '1'='1",
        evidence="Error: SQL syntax error near 'OR 1=1'",
        description="SQL Injection vulnerability detected",
        remediation="Use parameterized queries",
    )


@pytest.fixture
def sample_findings_list():
    """Create a list of sample findings."""
    return [
        Finding(
            type="SQL Injection",
            severity=Severity.HIGH,
            endpoint="/api/users",
            payload="' OR '1'='1",
        ),
        Finding(
            type="XSS",
            severity=Severity.MEDIUM,
            endpoint="/search",
            parameter="q",
            payload="<script>alert(1)</script>",
        ),
        Finding(
            type="Information Disclosure",
            severity=Severity.LOW,
            endpoint="/debug",
            evidence="Stack trace exposed",
        ),
    ]


# ============================================================================
# Scanner Fixtures
# ============================================================================

@pytest.fixture
def base_scanner_config():
    """Base configuration for scanners."""
    return {
        "headers": TEST_HEADERS,
        "timeout": 10,
    }


# ============================================================================
# Async Fixtures
# ============================================================================

@pytest.fixture
def event_loop():
    """Create an event loop for async tests."""
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


# ============================================================================
# Database Fixtures
# ============================================================================

@pytest.fixture
def temp_cache_dir(tmp_path):
    """Create a temporary cache directory."""
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    return cache_dir


# ============================================================================
# Error Handler Fixtures
# ============================================================================

@pytest.fixture
def error_handler_config():
    """Configuration for error handler."""
    return {
        "debug_mode": False,
        "log_file": None,
        "rate_limited": True,
    }

"""Tests for Command Injection Scanner."""

import pytest
from unittest.mock import AsyncMock, MagicMock

from vulnradar.scanners.comm_injection import CommandInjectionScanner


class TestCommandInjectionScanner:
    """Tests for Command Injection Scanner."""

    @pytest.fixture
    def comm_injection_scanner(self, scanner_headers):
        """Create a command injection scanner instance."""
        return CommandInjectionScanner(headers=scanner_headers, timeout=10)

    def test_initialization(self, comm_injection_scanner, scanner_headers):
        """Test scanner initialization."""
        assert comm_injection_scanner.headers == scanner_headers
        assert comm_injection_scanner.timeout == 10

    def test_payloads_present(self, comm_injection_scanner):
        """Test that payloads are defined."""
        assert hasattr(comm_injection_scanner, 'payloads')
        assert len(comm_injection_scanner.payloads) > 0

    def test_evidence_patterns_present(self, comm_injection_scanner):
        """Test that evidence patterns are defined."""
        assert hasattr(comm_injection_scanner, 'evidence_patterns')
        assert len(comm_injection_scanner.evidence_patterns) > 0

    @pytest.mark.asyncio
    async def test_scan_with_no_params(self, comm_injection_scanner, scanner_context):
        """Test scan with no parameters."""
        comm_injection_scanner.attach_context(scanner_context)

        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(return_value=b"<html><body>Test</body></html>")
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)

        scanner_context.session.get = AsyncMock(return_value=mock_response)

        results = await comm_injection_scanner.scan("http://test.com/page")
        assert isinstance(results, list)


class TestCommandInjectionDetection:
    """Tests for command injection detection."""

    @pytest.fixture
    def comm_injection_scanner(self):
        """Create a command injection scanner instance."""
        return CommandInjectionScanner(headers={"User-Agent": "VulnRadar/1.0"}, timeout=10)

    @pytest.mark.asyncio
    async def test_detect_command_output(self, comm_injection_scanner):
        """Test detection of command output in response."""
        response_text = "root:x:0:0:root:/root:/bin/bash"
        result = comm_injection_scanner._detect_command_execution(response_text)
        assert result is True

    @pytest.mark.asyncio
    async def test_detect_windows_command(self, comm_injection_scanner):
        """Test detection of Windows command output."""
        response_text = "Volume in drive C is OS"
        result = comm_injection_scanner._detect_command_execution(response_text)
        assert result is True

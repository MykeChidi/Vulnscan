"""Tests for Path Traversal Scanner."""

import pytest
from unittest.mock import AsyncMock, MagicMock

from vulnradar.scanners.path_traversal import PathTraversalScanner


class TestPathTraversalScanner:
    """Tests for Path Traversal Scanner."""

    @pytest.fixture
    def path_traversal_scanner(self, scanner_headers):
        """Create a path traversal scanner instance."""
        return PathTraversalScanner(headers=scanner_headers, timeout=10)

    def test_initialization(self, path_traversal_scanner, scanner_headers):
        """Test scanner initialization."""
        assert path_traversal_scanner.headers == scanner_headers
        assert path_traversal_scanner.timeout == 10
        assert len(path_traversal_scanner.payloads) > 0
        assert len(path_traversal_scanner.detection_patterns) > 0
        assert len(path_traversal_scanner.vulnerable_params) > 0

    def test_path_traversal_payloads_include_basic_traversal(self, path_traversal_scanner):
        """Test that basic path traversal payloads are present."""
        payloads_str = " ".join(path_traversal_scanner.payloads)
        assert "../" in payloads_str
        assert ".." in payloads_str

    def test_path_traversal_payloads_include_windows(self, path_traversal_scanner):
        """Test that Windows path traversal payloads are present."""
        payloads_str = " ".join(path_traversal_scanner.payloads)
        assert "windows" in payloads_str.lower()

    def test_path_traversal_payloads_include_encoded(self, path_traversal_scanner):
        """Test that encoded path traversal payloads are present."""
        payloads_str = " ".join(path_traversal_scanner.payloads)
        assert "%2e" in payloads_str.lower()

    def test_detection_patterns_include_passwd(self, path_traversal_scanner):
        """Test that detection patterns include /etc/passwd."""
        patterns_str = " ".join(path_traversal_scanner.detection_patterns)
        assert "root:" in patterns_str

    def test_vulnerable_params_include_file_params(self, path_traversal_scanner):
        """Test that vulnerable params include file-related names."""
        assert "file" in path_traversal_scanner.vulnerable_params
        assert "path" in path_traversal_scanner.vulnerable_params
        assert "filename" in path_traversal_scanner.vulnerable_params

    @pytest.mark.asyncio
    async def test_scan_with_no_params(self, path_traversal_scanner, scanner_context):
        """Test scan with no URL parameters."""
        path_traversal_scanner.attach_context(scanner_context)

        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(return_value=b"<html><body>Test</body></html>")
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)

        scanner_context.session.get = AsyncMock(return_value=mock_response)

        results = await path_traversal_scanner.scan("http://test.com/page")
        assert isinstance(results, list)

    @pytest.mark.asyncio
    async def test_detect_etc_passwd(self, path_traversal_scanner):
        """Test detection of /etc/passwd content."""
        response_text = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"
        result = await path_traversal_scanner._detect_path_traversal(response_text, "../../../etc/passwd")
        assert result is True

    @pytest.mark.asyncio
    async def test_detect_hosts_file(self, path_traversal_scanner):
        """Test detection of hosts file content."""
        response_text = "127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback"
        result = await path_traversal_scanner._detect_path_traversal(response_text, "../../../windows/system32/drivers/etc/hosts")
        assert result is True

    @pytest.mark.asyncio
    async def test_detect_linux_version(self, path_traversal_scanner):
        """Test detection of Linux version."""
        response_text = "Linux version 5.4.0-123-generic"
        result = await path_traversal_scanner._detect_path_traversal(response_text, "../../../proc/version")
        assert result is True

    @pytest.mark.asyncio
    async def test_detect_windows_ini(self, path_traversal_scanner):
        """Test detection of Windows INI file."""
        response_text = "[boot loader]\ntimeout=30"
        result = await path_traversal_scanner._detect_path_traversal(response_text, "../../../windows/win.ini")
        assert result is True

    @pytest.mark.asyncio
    async def test_detect_error_messages(self, path_traversal_scanner):
        """Test detection of error messages indicating traversal."""
        response_text = "Error: No such file or directory"
        result = await path_traversal_scanner._detect_path_traversal(response_text, "../../../etc/passwd")
        assert result is True

    @pytest.mark.asyncio
    async def test_detect_directory_listing(self, path_traversal_scanner):
        """Test detection of directory listing."""
        response_text = "Index of /private\ndrwxr-xr-x  20 owner  group  4096 May 10 12:00 ."
        result = await path_traversal_scanner._detect_path_traversal(response_text, "../../../")
        assert result is True

    @pytest.mark.asyncio
    async def test_validate_with_evidence(self, path_traversal_scanner, scanner_context):
        """Test validate method."""
        path_traversal_scanner.attach_context(scanner_context)

        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.content = MagicMock()
        mock_response.content.read = AsyncMock(return_value=b"root:x:0:0:root:/root:/bin/bash")
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)

        scanner_context.session.get = AsyncMock(return_value=mock_response)

        result = await path_traversal_scanner.validate(
            "http://test.com?file=../../../etc/passwd",
            "../../../etc/passwd",
            "root:x:0:0:root:/root:/bin/bash"
        )
        assert result is True


class TestPathTraversalScannerEdgeCases:
    """Edge case tests for Path Traversal Scanner."""

    @pytest.fixture
    def path_traversal_scanner(self):
        """Create a path traversal scanner instance."""
        return PathTraversalScanner(headers={"User-Agent": "VulnRadar/1.0"}, timeout=10)

    @pytest.mark.asyncio
    async def test_scan_handles_exception(self, path_traversal_scanner, scanner_context):
        """Test scan handles exceptions gracefully."""
        path_traversal_scanner.attach_context(scanner_context)

        scanner_context.session.get = AsyncMock(side_effect=Exception("Network error"))

        results = await path_traversal_scanner.scan("http://test.com?file=test.txt")
        assert results == []

    @pytest.mark.asyncio
    async def test_extract_evidence_with_passwd(self, path_traversal_scanner):
        """Test evidence extraction with passwd content."""
        response_text = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"
        evidence = await path_traversal_scanner._extract_evidence(response_text)
        assert "root:x:0:0" in evidence

    @pytest.mark.asyncio
    async def test_extract_evidence_with_long_response(self, path_traversal_scanner):
        """Test evidence extraction with long response."""
        long_response = "x" * 1000
        evidence = await path_traversal_scanner._extract_evidence(long_response)
        assert len(evidence) <= 503  # 500 + "..."

    @pytest.mark.asyncio
    async def test_detect_no_traversal(self, path_traversal_scanner):
        """Test detection returns False for normal content."""
        response_text = "<html><body>Welcome to our website</body></html>"
        result = await path_traversal_scanner._detect_path_traversal(response_text, "../../../etc/passwd")
        assert result is False

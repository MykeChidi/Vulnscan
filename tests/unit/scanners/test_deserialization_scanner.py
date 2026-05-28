"""Tests for Insecure Deserialization Scanner."""

import pytest
from unittest.mock import AsyncMock, MagicMock

from vulnradar.scanners.deserialization import (
    InsecureDeserializationScanner,
    _JavaEngine,
    _PythonEngine,
    _PHPEngine,
    _NodeEngine,
    _ENGINES,
)


class TestInsecureDeserializationScanner:
    """Tests for Insecure Deserialization Scanner."""

    @pytest.fixture
    def deser_scanner(self, scanner_headers):
        """Create an insecure deserialization scanner instance."""
        return InsecureDeserializationScanner(headers=scanner_headers, timeout=10)

    def test_initialization(self, deser_scanner, scanner_headers):
        """Test scanner initialization."""
        assert deser_scanner.headers == scanner_headers
        assert deser_scanner.timeout == 10

    def test_engines_registered(self):
        """Test that all format engines are registered."""
        engine_names = [e.FORMAT_NAME for e in _ENGINES]
        assert "java" in engine_names
        assert "python" in engine_names
        assert "php" in engine_names
        assert "nodejs" in engine_names


class TestJavaEngine:
    """Tests for Java deserialization engine."""

    @pytest.fixture
    def java_engine(self):
        return _JavaEngine()

    def test_format_name(self, java_engine):
        """Test engine format name."""
        assert java_engine.FORMAT_NAME == "java"

    def test_score_headers_java(self, java_engine):
        """Test header scoring for Java."""
        headers = {"X-Powered-By": "Java", "Server": "Tomcat"}
        score = java_engine.score_headers(headers)
        assert score > 0

    def test_score_headers_explicit_content_type(self, java_engine):
        """Test explicit content-type scoring."""
        headers = {"Content-Type": "application/x-java-serialized-object"}
        score = java_engine.score_headers(headers)
        assert score == 1.0

    def test_score_url(self, java_engine):
        """Test URL scoring."""
        assert java_engine.score_url("https://example.com/data.ser") == 0.8
        assert java_engine.score_url("https://example.com/deserialize") == 0.6
        assert java_engine.score_url("https://example.com/normal") == 0.0

    def test_score_body(self, java_engine):
        """Test body scoring."""
        body = "java.io.ObjectInputStream exception"
        score = java_engine.score_body(body, "text/html")
        assert score > 0

    def test_build_payloads(self, java_engine):
        """Test payload generation."""
        payloads = java_engine.build_payloads()
        assert len(payloads) > 0
        assert any(p["submit_as"] == "body" for p in payloads)
        assert any(p["submit_as"] == "cookie" for p in payloads)

    def test_indicates_deserialization(self, java_engine):
        """Test deserialization detection."""
        # Probe class name echoed back
        assert java_engine.indicates_deserialization(500, "vulnradar.deserprobe error", {}) is True
        # ObjectInputStream in error
        assert java_engine.indicates_deserialization(500, "java.io.ObjectInputStream exception", {}) is True
        # Not deserialization
        assert java_engine.indicates_deserialization(200, "Normal response", {}) is False


class TestPythonEngine:
    """Tests for Python deserialization engine."""

    @pytest.fixture
    def python_engine(self):
        return _PythonEngine()

    def test_format_name(self, python_engine):
        """Test engine format name."""
        assert python_engine.FORMAT_NAME == "python"

    def test_score_headers_python(self, python_engine):
        """Test header scoring for Python."""
        headers = {"X-Powered-By": "Flask", "Server": "Gunicorn"}
        score = python_engine.score_headers(headers)
        assert score > 0

    def test_score_url(self, python_engine):
        """Test URL scoring."""
        assert python_engine.score_url("https://example.com/data.pickle") == 0.8
        assert python_engine.score_url("https://example.com/data.pkl") == 0.8
        assert python_engine.score_url("https://example.com/unpickle") == 0.5

    def test_score_body(self, python_engine):
        """Test body scoring."""
        body = "Unpickler error: could not find module"
        score = python_engine.score_body(body, "text/html")
        assert score > 0

    def test_build_payloads(self, python_engine):
        """Test payload generation."""
        payloads = python_engine.build_payloads()
        assert len(payloads) > 0

    def test_indicates_deserialization(self, python_engine):
        """Test deserialization detection."""
        # Bogus module echoed back
        assert python_engine.indicates_deserialization(500, "vulnradar_probe_module not found", {}) is True
        # Pickle error
        assert python_engine.indicates_deserialization(500, "Unpickling error: traceback", {}) is True


class TestPHPEngine:
    """Tests for PHP deserialization engine."""

    @pytest.fixture
    def php_engine(self):
        return _PHPEngine()

    def test_format_name(self, php_engine):
        """Test engine format name."""
        assert php_engine.FORMAT_NAME == "php"

    def test_score_headers_php(self, php_engine):
        """Test header scoring for PHP."""
        headers = {"X-Powered-By": "PHP/7.4", "Server": "Apache"}
        score = php_engine.score_headers(headers)
        assert score > 0

    def test_score_url(self, php_engine):
        """Test URL scoring."""
        assert php_engine.score_url("https://example.com/unserialize") == 0.7
        assert php_engine.score_url("https://example.com/page.php") == 0.3

    def test_score_body(self, php_engine):
        """Test body scoring."""
        body = 'class "vulnradarprobe" not found'
        score = php_engine.score_body(body, "text/html")
        assert score == 1.0

    def test_build_payloads(self, php_engine):
        """Test payload generation."""
        payloads = php_engine.build_payloads()
        assert len(payloads) > 0
        assert any(p["submit_as"] == "parameter" for p in payloads)
        assert any(p["submit_as"] == "cookie" for p in payloads)

    def test_indicates_deserialization(self, php_engine):
        """Test deserialization detection."""
        # Bogus class echoed back
        assert php_engine.indicates_deserialization(500, "vulnradarprobe class not found", {}) is True
        # PHP magic methods
        assert php_engine.indicates_deserialization(500, "__wakeup() called", {}) is True


class TestNodeEngine:
    """Tests for Node.js deserialization engine."""

    @pytest.fixture
    def node_engine(self):
        return _NodeEngine()

    def test_format_name(self, node_engine):
        """Test engine format name."""
        assert node_engine.FORMAT_NAME == "nodejs"

    def test_score_headers_nodejs(self, node_engine):
        """Test header scoring for Node.js."""
        headers = {"X-Powered-By": "Express", "Server": "Node.js"}
        score = node_engine.score_headers(headers)
        assert score > 0

    def test_score_url(self, node_engine):
        """Test URL scoring."""
        assert node_engine.score_url("https://example.com/serialize") == 0.5

    def test_build_payloads(self, node_engine):
        """Test payload generation."""
        payloads = node_engine.build_payloads()
        assert len(payloads) > 0

    def test_indicates_deserialization(self, node_engine):
        """Test deserialization detection."""
        # Probe property echoed back
        assert node_engine.indicates_deserialization(500, "vulnradar_nodejs_probe error", {}) is True
        # node-serialize error
        assert node_engine.indicates_deserialization(500, "node-serialize error", {}) is True


class TestFingerprinting:
    """Tests for fingerprinting logic."""

    @pytest.fixture
    def deser_scanner(self):
        return InsecureDeserializationScanner(headers={"User-Agent": "VulnRadar/1.0"}, timeout=10)

    def test_fingerprint_returns_confidence_map(self, deser_scanner):
        """Test fingerprint returns confidence scores."""
        headers = {"Server": "Apache", "X-Powered-By": "PHP/7.4"}
        cookies = []
        url = "https://example.com/api"
        body = ""
        content_type = "application/json"

        confidence = deser_scanner._fingerprint(headers, cookies, url, body, content_type)
        assert isinstance(confidence, dict)
        assert "java" in confidence
        assert "python" in confidence
        assert "php" in confidence
        assert "nodejs" in confidence

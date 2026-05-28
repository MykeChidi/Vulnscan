# tests/unit/utils/test_logger.py - Tests for logger module

import pytest
from pathlib import Path

from vulnradar.utils.logger import setup_logger


class TestLogger:
    """Tests for logger setup."""

    def test_setup_logger_default(self):
        """Test logger setup with defaults."""
        logger = setup_logger("test")

        assert logger is not None
        assert logger.name == "test"

    def test_setup_logger_custom(self):
        """Test logger with custom name."""
        logger = setup_logger("custom_logger")

        assert logger.name == "custom_logger"

    def test_setup_logger_returns_logger(self):
        """Test setup_logger returns a logger object."""
        logger = setup_logger("test")

        # Should have standard logger methods
        assert hasattr(logger, 'debug')
        assert hasattr(logger, 'info')
        assert hasattr(logger, 'warning')
        assert hasattr(logger, 'error')
        assert hasattr(logger, 'critical')

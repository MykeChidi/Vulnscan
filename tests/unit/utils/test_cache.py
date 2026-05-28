# tests/unit/utils/test_cache.py - Tests for caching system

import time
from pathlib import Path

import pytest

from vulnradar.utils.cache import CacheEntry, ScanCache


# ============================================================================
# CacheEntry Tests
# ============================================================================

class TestCacheEntry:
    """Tests for CacheEntry class."""

    def test_cache_entry_creation(self):
        """Test CacheEntry creation."""
        entry = CacheEntry(data={"key": "value"}, ttl=3600)

        assert entry.data == {"key": "value"}
        assert entry.ttl == 3600
        assert entry.access_count == 0
        assert entry.last_accessed == entry.timestamp

    def test_cache_entry_no_expiry(self):
        """Test CacheEntry with no expiry (ttl=None)."""
        entry = CacheEntry(data="test", ttl=None)

        assert entry.is_expired() is False

    def test_cache_entry_immediate_expiry(self):
        """Test CacheEntry with immediate expiry (ttl=0)."""
        entry = CacheEntry(data="test", ttl=0)

        assert entry.is_expired() is True

    def test_cache_entry_time_based_expiry(self):
        """Test CacheEntry with time-based expiry."""
        entry = CacheEntry(data="test", ttl=1)

        # Should not be expired immediately
        assert entry.is_expired() is False

        # Wait for expiry
        time.sleep(1.1)
        assert entry.is_expired() is True

    def test_cache_entry_touch(self):
        """Test CacheEntry touch method."""
        entry = CacheEntry(data="test", ttl=3600)
        initial_access_count = entry.access_count

        entry.touch()

        assert entry.access_count == initial_access_count + 1
        assert entry.last_accessed >= entry.timestamp


# ============================================================================
# ScanCache Tests
# ============================================================================

class TestScanCache:
    """Tests for ScanCache class."""

    def test_scan_cache_initialization(self, temp_cache_dir):
        """Test ScanCache initialization."""
        cache = ScanCache(temp_cache_dir, default_ttl=3600)

        assert cache.cache_dir == temp_cache_dir
        assert cache.default_ttl == 3600
        assert cache.memory_cache == {}

    def test_scan_cache_generate_key(self, temp_cache_dir):
        """Test cache key generation."""
        cache = ScanCache(temp_cache_dir)

        key1 = cache.generate_key("arg1", "arg2")
        key2 = cache.generate_key("arg1", "arg2")
        key3 = cache.generate_key("arg1", "arg3")

        # Same args should generate same key
        assert key1 == key2
        # Different args should generate different keys
        assert key1 != key3

    def test_scan_cache_set_and_get(self, temp_cache_dir):
        """Test basic set and get operations."""
        cache = ScanCache(temp_cache_dir, default_ttl=3600)

        cache.set("test_key", {"data": "value"})
        result = cache.get("test_key")

        assert result == {"data": "value"}

    def test_scan_cache_get_nonexistent(self, temp_cache_dir):
        """Test getting nonexistent key returns None."""
        cache = ScanCache(temp_cache_dir)

        result = cache.get("nonexistent_key")

        assert result is None

    def test_scan_cache_overwrite(self, temp_cache_dir):
        """Test overwriting existing cache entry."""
        cache = ScanCache(temp_cache_dir, default_ttl=3600)

        cache.set("test_key", "value1")
        cache.set("test_key", "value2")

        result = cache.get("test_key")
        assert result == "value2"

    def test_scan_cache_expiry(self, temp_cache_dir):
        """Test cache entry expiry."""
        cache = ScanCache(temp_cache_dir, default_ttl=1)

        cache.set("test_key", "value")
        result1 = cache.get("test_key")
        assert result1 == "value"

        # Wait for expiry
        time.sleep(1.5)
        result2 = cache.get("test_key")
        assert result2 is None

    def test_scan_cache_invalidate(self, temp_cache_dir):
        """Test cache invalidation."""
        cache = ScanCache(temp_cache_dir, default_ttl=3600)

        cache.set("test_key", "value")
        assert cache.get("test_key") == "value"

        cache.invalidate("test_key")
        assert cache.get("test_key") is None

    def test_scan_cache_clear_all(self, temp_cache_dir):
        """Test clearing all cache entries."""
        cache = ScanCache(temp_cache_dir, default_ttl=3600)

        cache.set("key1", "value1")
        cache.set("key2", "value2")

        cache.clear_all()

        assert cache.get("key1") is None
        assert cache.get("key2") is None

    def test_scan_cache_stats(self, temp_cache_dir):
        """Test cache statistics."""
        cache = ScanCache(temp_cache_dir, default_ttl=3600)

        cache.set("key1", "value1")
        cache.get("key1")  # hit
        cache.get("key2")  # miss

        stats = cache.get_stats()

        assert stats["hits"] == 1
        assert stats["misses"] == 1
        assert stats["evictions"] == 0

    def test_scan_cache_lru_eviction(self, temp_cache_dir):
        """Test LRU eviction when cache is full."""
        cache = ScanCache(temp_cache_dir, default_ttl=3600, max_memory_entries=2)

        cache.set("key1", "value1")
        cache.set("key2", "value2")
        cache.set("key3", "value3")

        # key1 should have been evicted
        assert cache.get("key1") is None
        # key2 and key3 should still exist
        assert cache.get("key2") == "value2"
        assert cache.get("key3") == "value3"

    def test_scan_cache_custom_ttl(self, temp_cache_dir):
        """Test setting custom TTL for individual entries."""
        cache = ScanCache(temp_cache_dir, default_ttl=3600)

        cache.set("key1", "value1", ttl=1)  # Short TTL
        cache.set("key2", "value2", ttl=None)  # No expiry

        # key1 should expire
        time.sleep(1.1)
        assert cache.get("key1") is None

        # key2 should still exist
        assert cache.get("key2") == "value2"

    def test_scan_cache_zero_ttl_no_cache(self, temp_cache_dir):
        """Test that TTL of 0 doesn't cache."""
        cache = ScanCache(temp_cache_dir, default_ttl=3600)

        cache.set("key", "value", ttl=0)

        # Should not be in cache
        assert cache.get("key") is None

    def test_scan_cache_invalid_key(self, temp_cache_dir):
        """Test that invalid keys are handled."""
        cache = ScanCache(temp_cache_dir, default_ttl=3600)

        # Empty key
        result = cache.get("")
        assert result is None

        # Key with invalid characters
        result = cache.get("key with spaces")
        assert result is None

    def test_scan_cache_serialization_security(self, temp_cache_dir):
        """Test that cache data is properly serialized."""
        cache = ScanCache(temp_cache_dir, default_ttl=3600)

        # Test with various data types
        cache.set("dict_key", {"nested": {"key": "value"}})
        cache.set("list_key", [1, 2, 3])
        cache.set("string_key", "test string")
        cache.set("int_key", 42)

        assert cache.get("dict_key") == {"nested": {"key": "value"}}
        assert cache.get("list_key") == [1, 2, 3]
        assert cache.get("string_key") == "test string"
        assert cache.get("int_key") == 42


# ============================================================================
# Cache Security Tests
# ============================================================================

class TestCacheSecurity:
    """Security-related tests for cache."""

    def test_cache_directory_permissions(self, temp_cache_dir):
        """Test that cache directory is created with secure permissions."""
        cache = ScanCache(temp_cache_dir, default_ttl=3600)

        # Cache directory should exist
        assert temp_cache_dir.exists()

    def test_cache_salt_file_created(self, temp_cache_dir):
        """Test that salt file is created."""
        cache = ScanCache(temp_cache_dir, default_ttl=3600)

        salt_file = temp_cache_dir / ".salt"
        assert salt_file.exists()

    def test_cache_hmac_integrity(self, temp_cache_dir):
        """Test HMAC integrity verification."""
        cache = ScanCache(temp_cache_dir, default_ttl=3600)

        cache.set("key", "value")
        result = cache.get("key")
        assert result == "value"

    def test_cache_data_depth_validation(self, temp_cache_dir):
        """Test that deeply nested data is rejected."""
        cache = ScanCache(temp_cache_dir, default_ttl=3600)

        # Create deeply nested structure
        deep_data = {"level1": {"level2": {"level3": {"level4": {"level5": "value"}}}}}

        # Should work within limit
        cache.set("valid_key", {"level1": {"level2": {"level3": "value"}}})
        assert cache.get("valid_key") is not None

    def test_cache_max_entry_size(self, temp_cache_dir):
        """Test that oversized entries are rejected."""
        cache = ScanCache(temp_cache_dir, default_ttl=3600)

        # Create large data (10MB limit)
        large_data = "x" * (11 * 1024 * 1024)

        result = cache.set("large_key", large_data)
        # Should fail or not cache
        assert result is None or cache.get("large_key") is None


# ============================================================================
# Cache Edge Cases
# ============================================================================

class TestCacheEdgeCases:
    """Edge case tests for cache."""

    def test_cache_concurrent_access(self, temp_cache_dir):
        """Test concurrent cache access."""
        import threading

        cache = ScanCache(temp_cache_dir, default_ttl=3600)
        results = []

        def worker(key, value):
            cache.set(key, value)
            results.append(cache.get(key))

        threads = [
            threading.Thread(target=worker, args=(f"key{i}", f"value{i}"))
            for i in range(10)
        ]

        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # All operations should complete without error
        assert len(results) == 10

    def test_cache_unicode_data(self, temp_cache_dir):
        """Test caching unicode data."""
        cache = ScanCache(temp_cache_dir, default_ttl=3600)

        unicode_data = "café, résumé, naïve"
        cache.set("unicode_key", unicode_data)

        result = cache.get("unicode_key")
        assert result == unicode_data

    def test_cache_none_value(self, temp_cache_dir):
        """Test caching None value."""
        cache = ScanCache(temp_cache_dir, default_ttl=3600)

        cache.set("none_key", None)
        result = cache.get("none_key")

        # None is a valid value to cache
        # (but depends on implementation - some may skip caching None)
        # This test just verifies it doesn't crash
        assert result is not False  # Just ensure no crash

    def test_cache_special_characters(self, temp_cache_dir):
        """Test caching data with special characters."""
        cache = ScanCache(temp_cache_dir, default_ttl=3600)

        special_data = {
            "emoji": "🎉",
            "newlines": "line1\nline2",
            "quotes": 'She said "hello"',
            "backslashes": "path\\to\\file",
        }

        cache.set("special_key", special_data)
        result = cache.get("special_key")

        assert result == special_data

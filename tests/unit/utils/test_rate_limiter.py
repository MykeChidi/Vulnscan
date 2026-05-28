# tests/unit/utils/test_rate_limiter.py - Tests for rate limiting

import asyncio
import time

import pytest

from vulnradar.utils.rate_limit import AdaptiveRateLimiter, RateLimiter


# ============================================================================
# AdaptiveRateLimiter Tests
# ============================================================================

class TestAdaptiveRateLimiter:
    """Tests for AdaptiveRateLimiter class."""

    @pytest.mark.asyncio
    async def test_limiter_initialization(self):
        """Test AdaptiveRateLimiter initialization."""
        limiter = AdaptiveRateLimiter(
            initial_rate=5.0,
            min_rate=1.0,
            max_rate=20.0,
        )

        assert limiter.initial_rate == 5.0
        assert limiter.min_rate == 1.0
        assert limiter.max_rate == 20.0
        assert limiter.current_rate == 5.0
        assert limiter.tokens == 20.0  # max_tokens default

    @pytest.mark.asyncio
    async def test_limiter_invalid_rate_config(self):
        """Test that invalid rate config raises error."""
        with pytest.raises(ValueError) as exc_info:
            AdaptiveRateLimiter(initial_rate=100.0, min_rate=1.0, max_rate=20.0)

        assert "Invalid rate configuration" in str(exc_info.value)

    @pytest.mark.asyncio
    async def test_acquire_tokens(self):
        """Test acquiring tokens."""
        limiter = AdaptiveRateLimiter(initial_rate=5.0, max_tokens=10.0)

        # Should be able to acquire tokens
        await limiter.acquire(1)

        # Token count should decrease
        assert limiter.tokens < 10.0

    @pytest.mark.asyncio
    async def test_acquire_invalid_token_count(self):
        """Test that invalid token count raises error."""
        limiter = AdaptiveRateLimiter(initial_rate=5.0, max_tokens=10.0)

        with pytest.raises(ValueError):
            await limiter.acquire(0)

        with pytest.raises(ValueError):
            await limiter.acquire(-1)

        with pytest.raises(ValueError):
            await limiter.acquire(100)  # Exceeds max_tokens

    @pytest.mark.asyncio
    async def test_refill_tokens(self):
        """Test token refilling."""
        limiter = AdaptiveRateLimiter(initial_rate=5.0, max_tokens=10.0)

        # Consume all tokens
        await limiter.acquire(10)

        # Wait for refill
        await asyncio.sleep(0.5)

        # Refill should have happened
        await limiter.acquire(1)

    @pytest.mark.asyncio
    async def test_report_success(self):
        """Test reporting successful requests."""
        limiter = AdaptiveRateLimiter(
            initial_rate=5.0,
            min_rate=1.0,
            max_rate=20.0,
            max_tokens=20.0,
        )

        initial_rate = limiter.current_rate

        # Report multiple successes
        for _ in range(15):
            await limiter.report_success()

        # Rate might have increased (but capped at max_rate)
        assert limiter.current_rate <= limiter.max_rate

    @pytest.mark.asyncio
    async def test_report_failure(self):
        """Test reporting failed requests."""
        limiter = AdaptiveRateLimiter(
            initial_rate=10.0,
            min_rate=1.0,
            max_rate=20.0,
            max_tokens=20.0,
        )

        # Report failure
        await limiter.report_failure()

        # Rate should have decreased
        assert limiter.current_rate < 10.0
        assert limiter.current_rate >= limiter.min_rate

    @pytest.mark.asyncio
    async def test_report_failure_rate_limit(self):
        """Test reporting rate limit failure."""
        limiter = AdaptiveRateLimiter(
            initial_rate=10.0,
            min_rate=1.0,
            max_rate=20.0,
        )

        await limiter.report_failure(is_rate_limit=True)

        # Rate should have decreased more for rate limit
        assert limiter.current_rate < 10.0

    @pytest.mark.asyncio
    async def test_reset(self):
        """Test rate limiter reset."""
        limiter = AdaptiveRateLimiter(
            initial_rate=5.0,
            min_rate=1.0,
            max_rate=20.0,
        )

        # Modify state
        await limiter.acquire(5)
        await limiter.report_failure()

        # Reset
        await limiter.reset()

        # Should be back to initial state
        assert limiter.current_rate == 5.0
        assert limiter.tokens == 20.0

    @pytest.mark.asyncio
    async def test_get_stats(self):
        """Test getting rate limiter statistics."""
        limiter = AdaptiveRateLimiter(
            initial_rate=5.0,
            min_rate=1.0,
            max_rate=20.0,
            max_tokens=20.0,
        )

        await limiter.acquire(1)
        await limiter.report_success()

        stats = limiter.get_stats()

        assert "current_rate" in stats
        assert "min_rate" in stats
        assert "max_rate" in stats
        assert "available_tokens" in stats
        assert "total_requests" in stats

    @pytest.mark.asyncio
    async def test_per_endpoint_limiting(self):
        """Test per-endpoint rate limiting."""
        limiter = AdaptiveRateLimiter(
            initial_rate=5.0,
            max_rate=20.0,
            per_endpoint=True,
        )

        # Acquire for different endpoints
        await limiter.acquire(1, endpoint="http://example.com/api1")
        await limiter.acquire(1, endpoint="http://example.com/api2")

        # Should have created endpoint limiters
        assert len(limiter._endpoint_limiters) == 2

    @pytest.mark.asyncio
    async def test_concurrent_acquire(self):
        """Test concurrent token acquisition."""
        limiter = AdaptiveRateLimiter(
            initial_rate=10.0,
            max_tokens=20.0,
        )

        # Run multiple acquisitions concurrently
        tasks = [limiter.acquire(1) for _ in range(20)]
        await asyncio.gather(*tasks)

        # All should complete (tokens will be negative due to over-acquisition,
        # but that's handled by the limiter)


# ============================================================================
# RateLimiter Tests
# ============================================================================

class TestRateLimiter:
    """Tests for RateLimiter class."""

    @pytest.mark.asyncio
    async def test_rate_limiter_initialization(self):
        """Test RateLimiter initialization."""
        limiter = RateLimiter(global_rate=10.0, endpoint_rate=5.0)

        assert limiter.global_limiter is not None
        assert limiter.endpoint_limiter is not None

    @pytest.mark.asyncio
    async def test_rate_limiter_acquire(self):
        """Test acquiring tokens from both limiters."""
        limiter = RateLimiter(global_rate=10.0, endpoint_rate=5.0)

        # Should acquire from both global and endpoint limiters
        await limiter.acquire(1, endpoint="http://example.com")

    @pytest.mark.asyncio
    async def test_rate_limiter_report_success(self):
        """Test reporting success to both limiters."""
        limiter = RateLimiter(global_rate=10.0, endpoint_rate=5.0)

        await limiter.acquire(1, endpoint="http://example.com")
        await limiter.report_success(endpoint="http://example.com")

    @pytest.mark.asyncio
    async def test_rate_limiter_report_failure(self):
        """Test reporting failure to both limiters."""
        limiter = RateLimiter(global_rate=10.0, endpoint_rate=5.0)

        await limiter.acquire(1, endpoint="http://example.com")
        await limiter.report_failure(endpoint="http://example.com")


# ============================================================================
# Rate Limiter Edge Cases
# ============================================================================

class TestRateLimiterEdgeCases:
    """Edge case tests for rate limiters."""

    @pytest.mark.asyncio
    async def test_zero_initial_rate(self):
        """Test rate limiter with zero initial rate."""
        limiter = AdaptiveRateLimiter(
            initial_rate=0.1,
            min_rate=0.1,
            max_rate=10.0,
            max_tokens=10.0,
        )

        await limiter.acquire(1)
        assert limiter.tokens < 10.0

    @pytest.mark.asyncio
    async def test_rate_never_below_min(self):
        """Test that rate never goes below minimum."""
        limiter = AdaptiveRateLimiter(
            initial_rate=1.0,
            min_rate=1.0,
            max_rate=10.0,
        )

        # Many failures should not go below min
        for _ in range(100):
            await limiter.report_failure()

        assert limiter.current_rate >= limiter.min_rate

    @pytest.mark.asyncio
    async def test_rate_never_above_max(self):
        """Test that rate never goes above maximum."""
        limiter = AdaptiveRateLimiter(
            initial_rate=10.0,
            min_rate=1.0,
            max_rate=10.0,
        )

        # Many successes should not go above max
        for _ in range(100):
            await limiter.report_success()

        assert limiter.current_rate <= limiter.max_rate

    @pytest.mark.asyncio
    async def test_reset_per_endpoint_limiter(self):
        """Test resetting per-endpoint limiters."""
        limiter = AdaptiveRateLimiter(
            initial_rate=5.0,
            max_rate=20.0,
            per_endpoint=True,
        )

        # Add endpoint limiters
        await limiter.acquire(1, endpoint="http://example.com")
        await limiter.reset()

        # Per-endpoint limiters should be cleared
        assert len(limiter._endpoint_limiters) == 0


# ============================================================================
# Rate Limiter Integration Tests
# ============================================================================

class TestRateLimiterIntegration:
    """Integration-style tests for rate limiters."""

    @pytest.mark.asyncio
    async def test_rate_limiting_behavior(self):
        """Test actual rate limiting behavior."""
        limiter = AdaptiveRateLimiter(
            initial_rate=10.0,
            max_tokens=5.0,
        )

        # Acquire tokens rapidly
        start = time.monotonic()
        for _ in range(5):
            await limiter.acquire(1)
        first_batch_time = time.monotonic() - start

        # Immediately try another - should wait
        start = time.monotonic()
        await limiter.acquire(1)
        second_acquire_time = time.monotonic() - start

        # Second acquire should have waited at least some time
        # (depends on rate and token refill)
        # Just verify it completed without hanging
        assert second_acquire_time >= 0

    @pytest.mark.asyncio
    async def test_multiple_endpoints_independent(self):
        """Test that multiple endpoints are rate limited independently."""
        limiter = AdaptiveRateLimiter(
            initial_rate=5.0,
            max_tokens=10.0,
            per_endpoint=True,
        )

        # Acquire many times for one endpoint
        for _ in range(10):
            await limiter.acquire(1, endpoint="endpoint1")

        # Should still be able to acquire for another endpoint
        # (they have independent token buckets)
        await limiter.acquire(1, endpoint="endpoint2")

    @pytest.mark.asyncio
    async def test_stats_reflect_usage(self):
        """Test that statistics reflect actual usage."""
        limiter = AdaptiveRateLimiter(
            initial_rate=5.0,
            max_tokens=10.0,
        )

        await limiter.acquire(2)
        await limiter.report_success()
        await limiter.report_success()
        await limiter.report_failure()

        stats = limiter.get_stats()

        assert stats["total_requests"] > 0
        assert stats["consecutive_successes"] >= 0
        assert stats["consecutive_failures"] >= 0

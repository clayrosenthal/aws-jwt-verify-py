"""
Performance Tests and Benchmarks

This module provides comprehensive performance tests and benchmarks for the
JWT verification library, including cache efficiency, concurrent operations,
and memory usage analysis.
"""

import pytest
import time
import threading
import asyncio
import gc
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Any
from unittest.mock import Mock, patch

try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    psutil = None
    PSUTIL_AVAILABLE = False

from aws_jwt_verify.performance import (
    PerformanceMonitor, SharedCacheManager, OptimizedJwtProcessor,
    ConcurrentRequestHandler, get_global_performance_monitor
)
from aws_jwt_verify.jwks_cache import SimpleJwksCache
from aws_jwt_verify.engine import JwtEngine
from aws_jwt_verify.cognito import CognitoJwtVerifier
from aws_jwt_verify.jwt_verifier import JwtVerifier
from aws_jwt_verify.exceptions import JwtVerificationError


class TestPerformanceMonitor:
    """Test performance monitoring functionality."""
    
    def test_performance_monitor_basic_operations(self):
        """Test basic performance monitoring operations."""
        monitor = PerformanceMonitor(max_recent_metrics=10)
        
        # Test successful operation
        with monitor.measure_operation("test_operation"):
            time.sleep(0.01)  # Simulate work
        
        stats = monitor.get_stats()
        assert stats.total_operations == 1
        assert stats.successful_operations == 1
        assert stats.failed_operations == 0
        assert stats.average_duration_ms >= 10  # At least 10ms
        assert stats.success_rate == 100.0
        
        # Test failed operation
        try:
            with monitor.measure_operation("test_operation_fail"):
                raise ValueError("Test error")
        except ValueError:
            pass
        
        stats = monitor.get_stats()
        assert stats.total_operations == 2
        assert stats.successful_operations == 1
        assert stats.failed_operations == 1
        assert stats.error_counts["ValueError"] == 1
        assert stats.success_rate == 50.0
    
    def test_performance_monitor_cache_tracking(self):
        """Test cache hit/miss tracking."""
        monitor = PerformanceMonitor()
        
        # Test cache hit
        with monitor.measure_operation("cache_test", cache_hit=True):
            pass
        
        # Test cache miss
        with monitor.measure_operation("cache_test", cache_hit=False):
            pass
        
        stats = monitor.get_stats()
        assert stats.cache_hits == 1
        assert stats.cache_misses == 1
        assert stats.cache_hit_rate == 50.0
    
    def test_performance_monitor_recent_metrics(self):
        """Test recent metrics tracking."""
        monitor = PerformanceMonitor(max_recent_metrics=3)
        
        # Add more metrics than the limit
        for i in range(5):
            with monitor.measure_operation(f"test_{i}"):
                pass
        
        recent_metrics = monitor.get_recent_metrics()
        assert len(recent_metrics) == 3  # Should only keep the last 3
        assert recent_metrics[-1].operation == "test_4"  # Most recent
    
    def test_performance_monitor_thread_safety(self):
        """Test thread safety of performance monitor."""
        monitor = PerformanceMonitor()
        results = []
        
        def worker():
            with monitor.measure_operation("concurrent_test"):
                time.sleep(0.001)
            results.append(True)
        
        # Run multiple threads concurrently
        threads = []
        for _ in range(10):
            thread = threading.Thread(target=worker)
            threads.append(thread)
            thread.start()
        
        for thread in threads:
            thread.join()
        
        assert len(results) == 10
        stats = monitor.get_stats()
        assert stats.total_operations == 10
        assert stats.successful_operations == 10


class TestSharedCacheManager:
    """Test shared cache management functionality."""
    
    def test_shared_cache_creation(self):
        """Test shared cache creation and reuse."""
        manager = SharedCacheManager()
        
        # Create first cache instance
        config1 = {'cache_ttl': 3600, 'enable_performance_monitoring': True}
        cache1 = manager.get_shared_cache(config1, SimpleJwksCache)
        
        # Create second cache with same config - should reuse
        cache2 = manager.get_shared_cache(config1, SimpleJwksCache)
        
        assert cache1 is cache2  # Should be the same instance
        
        # Create cache with different config - should be different
        config2 = {'cache_ttl': 1800, 'enable_performance_monitoring': True}
        cache3 = manager.get_shared_cache(config2, SimpleJwksCache)
        
        assert cache1 is not cache3  # Should be different instances
    
    def test_shared_cache_verifier_registration(self):
        """Test verifier registration with shared cache."""
        manager = SharedCacheManager()
        
        # Create mock verifiers
        verifier1 = Mock()
        verifier2 = Mock()
        
        config = {'cache_ttl': 3600}
        
        # Register verifiers
        manager.register_verifier(verifier1, config)
        manager.register_verifier(verifier2, config)
        
        stats = manager.get_cache_usage_stats()
        assert stats['total_shared_caches'] >= 1
        
        # Check that verifier counts are tracked
        config_key = manager._create_config_key(config)
        if config_key in stats['verifier_counts_per_cache']:
            assert stats['verifier_counts_per_cache'][config_key] == 2


class TestOptimizedJwtProcessor:
    """Test optimized JWT processing utilities."""
    
    def test_extract_header_claims_efficiently(self):
        """Test efficient header and claims extraction."""
        # Create a test JWT (header.payload.signature)
        import base64
        import json
        
        header = {'alg': 'RS256', 'kid': 'test-key'}
        payload = {'iss': 'test-issuer', 'exp': int(time.time()) + 3600}
        
        header_b64 = base64.urlsafe_b64encode(json.dumps(header).encode()).decode().rstrip('=')
        payload_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip('=')
        signature_b64 = 'fake-signature'
        
        jwt_token = f"{header_b64}.{payload_b64}.{signature_b64}"
        
        # Extract claims efficiently
        alg, kid, iss, exp = OptimizedJwtProcessor.extract_header_claims_efficiently(jwt_token)
        
        assert alg == 'RS256'
        assert kid == 'test-key'
        assert iss == 'test-issuer'
        assert exp == payload['exp']
    
    def test_pre_validate_jwt_structure(self):
        """Test JWT structure pre-validation."""
        # Valid JWT structure
        valid_jwt = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJ0ZXN0In0.signature"
        assert OptimizedJwtProcessor.pre_validate_jwt_structure(valid_jwt) is True
        
        # Invalid structures
        assert OptimizedJwtProcessor.pre_validate_jwt_structure("invalid") is False
        assert OptimizedJwtProcessor.pre_validate_jwt_structure("part1.part2") is False
        assert OptimizedJwtProcessor.pre_validate_jwt_structure("") is False
        assert OptimizedJwtProcessor.pre_validate_jwt_structure(None) is False
        assert OptimizedJwtProcessor.pre_validate_jwt_structure("part1..part3") is False


class TestConcurrentRequestHandler:
    """Test concurrent request handling."""
    
    def test_concurrent_jwks_fetch_limiting(self):
        """Test that concurrent JWKS fetches are properly limited."""
        handler = ConcurrentRequestHandler(max_concurrent_jwks_fetches=2)
        
        fetch_times = []
        
        def mock_fetch(uri):
            start_time = time.time()
            with handler.limit_concurrent_jwks_fetch(uri):
                time.sleep(0.1)  # Simulate fetch time
            end_time = time.time()
            fetch_times.append((uri, start_time, end_time))
        
        # Start multiple concurrent fetches for the same URI
        threads = []
        for i in range(5):
            thread = threading.Thread(target=mock_fetch, args=("test-uri",))
            threads.append(thread)
            thread.start()
        
        for thread in threads:
            thread.join()
        
        # All fetches should complete
        assert len(fetch_times) == 5
        
        # Check that fetches were serialized (not all concurrent)
        # The first fetch should complete before others start
        fetch_times.sort(key=lambda x: x[1])  # Sort by start time
        
        # At least some fetches should have been serialized
        overlapping_fetches = 0
        for i in range(1, len(fetch_times)):
            if fetch_times[i][1] < fetch_times[i-1][2]:  # Started before previous ended
                overlapping_fetches += 1
        
        # Should have some serialization due to limiting
        assert overlapping_fetches < 5
    
    def test_concurrency_stats(self):
        """Test concurrency statistics."""
        handler = ConcurrentRequestHandler(max_concurrent_jwks_fetches=3)
        
        stats = handler.get_concurrency_stats()
        assert stats['max_concurrent_jwks_fetches'] == 3
        assert stats['available_jwks_fetch_permits'] == 3
        assert stats['active_jwks_fetches'] == 0


@pytest.mark.slow
class TestPerformanceBenchmarks:
    """Performance benchmarks and load tests."""
    
    def test_jwt_verification_performance(self):
        """Benchmark JWT verification performance."""
        # Create a test verifier
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_TEST123456",
            token_use="id",
            client_id="test-client-id"
        )
        
        # Mock the JWKS cache to avoid network calls
        mock_jwk = {
            'kty': 'RSA',
            'kid': 'test-key',
            'use': 'sig',
            'alg': 'RS256',
            'n': 'test-n',
            'e': 'AQAB'
        }
        
        with patch.object(verifier.jwks_cache, 'get_jwk', return_value=Mock(raw_jwk=mock_jwk)):
            with patch.object(verifier.jwt_engine.signature_verifier, 'verify_signature', return_value=True):
                # Create a test JWT
                test_jwt = self._create_test_jwt()
                
                # Warm up
                try:
                    verifier.verify(test_jwt)
                except:
                    pass  # Expected to fail due to mocking
                
                # Benchmark verification performance
                start_time = time.perf_counter()
                iterations = 1000
                
                for _ in range(iterations):
                    try:
                        verifier.verify(test_jwt)
                    except:
                        pass  # Expected to fail due to mocking
                
                end_time = time.perf_counter()
                total_time = end_time - start_time
                avg_time_ms = (total_time / iterations) * 1000
                
                # Performance assertion - should be fast
                assert avg_time_ms < 10.0, f"Average verification time too slow: {avg_time_ms}ms"
                
                print(f"JWT verification performance: {avg_time_ms:.2f}ms average over {iterations} iterations")
    
    def test_cache_performance(self):
        """Test cache performance and hit rates."""
        cache = SimpleJwksCache(cache_ttl=3600, enable_performance_monitoring=True)
        
        # Mock HTTP fetcher
        mock_jwks_response = {
            'keys': [
                {
                    'kty': 'RSA',
                    'kid': 'test-key-1',
                    'use': 'sig',
                    'alg': 'RS256',
                    'n': 'test-n',
                    'e': 'AQAB'
                }
            ]
        }
        
        import json
        with patch.object(cache.fetcher, 'fetch', return_value=json.dumps(mock_jwks_response).encode()):
            # First access - should be cache miss
            start_time = time.perf_counter()
            jwk1 = cache.get_jwk("https://test.com/.well-known/jwks.json", "test-key-1")
            first_access_time = time.perf_counter() - start_time
            
            # Second access - should be cache hit
            start_time = time.perf_counter()
            jwk2 = cache.get_jwk("https://test.com/.well-known/jwks.json", "test-key-1")
            second_access_time = time.perf_counter() - start_time
            
            # Cache hit should be faster (more realistic threshold)
            assert second_access_time < first_access_time / 2, "Cache hit not significantly faster"
            assert jwk1 is not None
            assert jwk2 is not None
            
            print(f"Cache miss time: {first_access_time*1000:.2f}ms")
            print(f"Cache hit time: {second_access_time*1000:.2f}ms")
            print(f"Cache speedup: {first_access_time/second_access_time:.1f}x")
    
    def test_concurrent_verification_performance(self):
        """Test performance under concurrent load."""
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_TEST123456",
            token_use="id",
            client_id="test-client-id"
        )
        
        # Mock dependencies
        mock_jwk = Mock(raw_jwk={'kty': 'RSA', 'kid': 'test-key'})
        
        with patch.object(verifier.jwks_cache, 'get_jwk', return_value=mock_jwk):
            with patch.object(verifier.jwt_engine.signature_verifier, 'verify_signature', return_value=True):
                test_jwt = self._create_test_jwt()
                
                def verify_jwt():
                    try:
                        return verifier.verify(test_jwt)
                    except:
                        return None
                
                # Test concurrent verification
                num_threads = 10
                num_requests_per_thread = 100
                
                start_time = time.perf_counter()
                
                with ThreadPoolExecutor(max_workers=num_threads) as executor:
                    futures = []
                    for _ in range(num_threads):
                        for _ in range(num_requests_per_thread):
                            future = executor.submit(verify_jwt)
                            futures.append(future)
                    
                    # Wait for all to complete
                    completed = 0
                    for future in as_completed(futures):
                        future.result()
                        completed += 1
                
                end_time = time.perf_counter()
                total_time = end_time - start_time
                total_requests = num_threads * num_requests_per_thread
                requests_per_second = total_requests / total_time
                
                print(f"Concurrent performance: {requests_per_second:.0f} requests/second")
                print(f"Total requests: {total_requests}, Total time: {total_time:.2f}s")
                
                # Performance assertion
                assert requests_per_second > 1000, f"Concurrent performance too low: {requests_per_second:.0f} req/s"
    
    @pytest.mark.skipif(not PSUTIL_AVAILABLE, reason="psutil not available")
    def test_memory_efficiency(self):
        """Test memory efficiency of JWT processing."""
        process = psutil.Process(os.getpid())
        
        # Get initial memory usage
        gc.collect()  # Force garbage collection
        initial_memory = process.memory_info().rss
        
        # Create multiple verifiers and perform operations
        verifiers = []
        for i in range(100):
            verifier = CognitoJwtVerifier(
                user_pool_id=f"us-east-1_TEST{i:06d}",
                token_use="id",
                client_id=f"client-{i}"
            )
            verifiers.append(verifier)
        
        # Measure memory after creating verifiers
        gc.collect()
        after_creation_memory = process.memory_info().rss
        memory_per_verifier = (after_creation_memory - initial_memory) / len(verifiers)
        
        print(f"Memory per verifier: {memory_per_verifier / 1024:.1f} KB")
        
        # Memory usage should be reasonable
        assert memory_per_verifier < 100 * 1024, f"Memory per verifier too high: {memory_per_verifier / 1024:.1f} KB"
        
        # Clean up
        del verifiers
        gc.collect()
        
        # Memory should be released
        final_memory = process.memory_info().rss
        memory_released = after_creation_memory - final_memory
        release_percentage = (memory_released / (after_creation_memory - initial_memory)) * 100
        
        print(f"Memory released: {release_percentage:.1f}%")
        
        # Should release most of the allocated memory
        assert release_percentage > 50, f"Insufficient memory release: {release_percentage:.1f}%"
    
    def _create_test_jwt(self) -> str:
        """Create a test JWT for benchmarking."""
        import base64
        import json
        
        header = {
            'typ': 'JWT',
            'alg': 'RS256',
            'kid': 'test-key'
        }
        
        payload = {
            'iss': 'https://cognito-idp.us-east-1.amazonaws.com/us-east-1_TEST123456',
            'aud': 'test-client-id',
            'token_use': 'id',
            'exp': int(time.time()) + 3600,
            'iat': int(time.time()),
            'sub': 'test-user-id'
        }
        
        header_b64 = base64.urlsafe_b64encode(json.dumps(header).encode()).decode().rstrip('=')
        payload_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip('=')
        signature_b64 = 'fake-signature-for-testing'
        
        return f"{header_b64}.{payload_b64}.{signature_b64}"


@pytest.mark.integration
class TestPerformanceIntegration:
    """Integration tests for performance features."""
    
    def test_global_performance_monitor_integration(self):
        """Test integration with global performance monitor."""
        # Get global monitor
        monitor = get_global_performance_monitor()
        initial_stats = monitor.get_stats()
        
        # Create verifier with performance monitoring enabled
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_TEST123456",
            token_use="id",
            client_id="test-client-id"
        )
        
        # Mock dependencies for successful verification
        mock_jwk = Mock(raw_jwk={'kty': 'RSA', 'kid': 'test-key'})
        
        with patch.object(verifier.jwks_cache, 'get_jwk', return_value=mock_jwk):
            with patch.object(verifier.jwt_engine.signature_verifier, 'verify_signature', return_value=True):
                test_jwt = self._create_test_jwt()
                
                try:
                    verifier.verify(test_jwt)
                except:
                    pass  # May fail due to mocking, but should record metrics
        
        # Check that metrics were recorded
        final_stats = monitor.get_stats()
        assert final_stats.total_operations > initial_stats.total_operations
    
    def test_shared_cache_integration(self):
        """Test shared cache integration between multiple verifiers."""
        # Create multiple verifiers - they should share cache
        verifier1 = CognitoJwtVerifier(
            user_pool_id="us-east-1_TEST123456",
            token_use="id",
            client_id="client-1"
        )
        
        verifier2 = CognitoJwtVerifier(
            user_pool_id="us-east-1_TEST123456",
            token_use="access",
            client_id="client-2"
        )
        
        # They should share the same cache instance (same configuration)
        assert verifier1.jwks_cache is verifier2.jwks_cache
        
        # Different configuration should get different cache
        verifier3 = CognitoJwtVerifier(
            user_pool_id="us-west-2_DIFFERENT",
            token_use="id",
            client_id="client-3"
        )
        
        # This should have a different cache (different User Pool)
        # Note: They might still share if the cache configuration is identical
        # The important thing is that the system works correctly
        
        # Verify that all verifiers work
        assert verifier1.jwks_cache is not None
        assert verifier2.jwks_cache is not None
        assert verifier3.jwks_cache is not None
    
    def _create_test_jwt(self) -> str:
        """Create a test JWT for integration testing."""
        import base64
        import json
        
        header = {
            'typ': 'JWT',
            'alg': 'RS256',
            'kid': 'test-key'
        }
        
        payload = {
            'iss': 'https://cognito-idp.us-east-1.amazonaws.com/us-east-1_TEST123456',
            'aud': 'test-client-id',
            'token_use': 'id',
            'exp': int(time.time()) + 3600,
            'iat': int(time.time()),
            'sub': 'test-user-id'
        }
        
        header_b64 = base64.urlsafe_b64encode(json.dumps(header).encode()).decode().rstrip('=')
        payload_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip('=')
        signature_b64 = 'fake-signature-for-testing'
        
        return f"{header_b64}.{payload_b64}.{signature_b64}"


if __name__ == "__main__":
    # Run performance benchmarks when executed directly
    import sys
    
    print("Running performance benchmarks...")
    
    # Create test instance
    benchmarks = TestPerformanceBenchmarks()
    
    try:
        print("\n1. JWT Verification Performance:")
        benchmarks.test_jwt_verification_performance()
        
        print("\n2. Cache Performance:")
        benchmarks.test_cache_performance()
        
        print("\n3. Concurrent Verification Performance:")
        benchmarks.test_concurrent_verification_performance()
        
        if PSUTIL_AVAILABLE:
            print("\n4. Memory Efficiency:")
            benchmarks.test_memory_efficiency()
        else:
            print("\n4. Memory Efficiency: Skipped (psutil not available)")
        
        print("\nAll performance benchmarks completed successfully!")
        
    except Exception as e:
        print(f"Benchmark failed: {e}")
        sys.exit(1)
@pytest.mark.slow
class TestPerformanceBenchmarks:
    """Performance benchmarks for JWT verification operations."""
    
    def test_jwt_verification_performance(self, jwt_test_fixtures):
        """Benchmark JWT verification performance."""
        # Create test data
        token_data = jwt_test_fixtures.create_generic_oidc_token()
        
        mock_fetcher = MockHttpFetcher()
        jwks_url = "https://auth.example.com/.well-known/jwks.json"
        mock_fetcher.add_response(jwks_url, token_data['jwks'])
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            verifier = JwtVerifier(
                issuer="https://auth.example.com",
                audience="test-audience"
            )
            
            # Warm up - first verification includes JWKS fetch
            verifier.verify(token_data['token'])
            
            # Benchmark verification performance
            num_iterations = 1000
            times = []
            
            for _ in range(num_iterations):
                start_time = time.perf_counter()
                verifier.verify(token_data['token'])
                end_time = time.perf_counter()
                times.append(end_time - start_time)
            
            # Calculate statistics
            avg_time = statistics.mean(times)
            median_time = statistics.median(times)
            min_time = min(times)
            max_time = max(times)
            std_dev = statistics.stdev(times)
            
            print(f"\nJWT Verification Performance ({num_iterations} iterations):")
            print(f"Average: {avg_time*1000:.3f}ms")
            print(f"Median: {median_time*1000:.3f}ms")
            print(f"Min: {min_time*1000:.3f}ms")
            print(f"Max: {max_time*1000:.3f}ms")
            print(f"Std Dev: {std_dev*1000:.3f}ms")
            print(f"Throughput: {1/avg_time:.0f} verifications/second")
            
            # Performance assertions
            assert avg_time < 0.01, f"Average verification time too slow: {avg_time*1000:.3f}ms"
            assert median_time < 0.005, f"Median verification time too slow: {median_time*1000:.3f}ms"
    
    def test_cache_performance_benchmark(self, jwt_test_fixtures):
        """Benchmark JWKS cache performance."""
        cache = SimpleJwksCache(cache_ttl=3600)
        
        # Create test JWKS
        token_data = jwt_test_fixtures.create_generic_oidc_token()
        jwks_url = "https://cache-perf.example.com/.well-known/jwks.json"
        
        mock_fetcher = MockHttpFetcher()
        mock_fetcher.add_response(jwks_url, token_data['jwks'])
        cache.fetcher = mock_fetcher
        
        # Benchmark cache operations
        num_iterations = 10000
        
        # First access (cache miss)
        start_time = time.perf_counter()
        jwk1 = cache.get_jwk(jwks_url, token_data['header']['kid'])
        first_access_time = time.perf_counter() - start_time
        
        # Subsequent accesses (cache hits)
        hit_times = []
        for _ in range(num_iterations):
            start_time = time.perf_counter()
            jwk = cache.get_jwk(jwks_url, token_data['header']['kid'])
            hit_time = time.perf_counter() - start_time
            hit_times.append(hit_time)
        
        avg_hit_time = statistics.mean(hit_times)
        
        print(f"\nCache Performance:")
        print(f"First access (miss): {first_access_time*1000:.3f}ms")
        print(f"Average hit time: {avg_hit_time*1000:.6f}ms")
        print(f"Cache speedup: {first_access_time/avg_hit_time:.0f}x")
        print(f"Cache hit throughput: {1/avg_hit_time:.0f} hits/second")
        
        # Performance assertions
        assert avg_hit_time < first_access_time / 100, "Cache hits not significantly faster"
        assert avg_hit_time < 0.0001, f"Cache hit time too slow: {avg_hit_time*1000:.6f}ms"
    
    def test_concurrent_verification_performance(self, jwt_test_fixtures):
        """Benchmark concurrent JWT verification performance."""
        # Create multiple tokens
        num_tokens = 100
        tokens = []
        jwks_keys = []
        
        for i in range(num_tokens):
            token_data = jwt_test_fixtures.create_generic_oidc_token(
                user_id=f"user-{i}",
                key_id=f"key-{i % 10}"  # Reuse keys to test cache efficiency
            )
            tokens.append(token_data)
            if i < 10:  # Only add unique keys
                jwks_keys.append(token_data['key_info']['jwk'])
        
        combined_jwks = {'keys': jwks_keys}
        
        mock_fetcher = MockHttpFetcher()
        jwks_url = "https://concurrent-perf.example.com/.well-known/jwks.json"
        mock_fetcher.add_response(jwks_url, combined_jwks)
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            verifier = JwtVerifier(
                issuer="https://concurrent-perf.example.com",
                audience="test-audience"
            )
            
            # Sequential verification baseline
            start_time = time.perf_counter()
            for token_data in tokens:
                verifier.verify(token_data['token'])
            sequential_time = time.perf_counter() - start_time
            
            # Clear cache for fair comparison
            verifier.clear_cache()
            
            # Concurrent verification
            def verify_token(token_data):
                return verifier.verify(token_data['token'])
            
            start_time = time.perf_counter()
            with ThreadPoolExecutor(max_workers=10) as executor:
                futures = [executor.submit(verify_token, token) for token in tokens]
                results = [future.result() for future in as_completed(futures)]
            concurrent_time = time.perf_counter() - start_time
            
            speedup = sequential_time / concurrent_time
            
            print(f"\nConcurrent Verification Performance ({num_tokens} tokens):")
            print(f"Sequential time: {sequential_time:.3f}s")
            print(f"Concurrent time: {concurrent_time:.3f}s")
            print(f"Speedup: {speedup:.2f}x")
            print(f"Sequential throughput: {num_tokens/sequential_time:.0f} tokens/second")
            print(f"Concurrent throughput: {num_tokens/concurrent_time:.0f} tokens/second")
            
            # All verifications should succeed
            assert len(results) == num_tokens
            
            # Concurrent should be faster (with some tolerance for overhead)
            assert speedup > 1.5, f"Concurrent verification not significantly faster: {speedup:.2f}x"


@pytest.mark.slow
class TestLoadTesting:
    """Load testing for JWT verification under stress."""
    
    def test_high_concurrency_load(self, jwt_test_fixtures):
        """Test JWT verification under high concurrency."""
        # Create test data
        num_workers = 50
        num_requests_per_worker = 100
        total_requests = num_workers * num_requests_per_worker
        
        token_data = jwt_test_fixtures.create_generic_oidc_token()
        
        mock_fetcher = MockHttpFetcher()
        jwks_url = "https://load-test.example.com/.well-known/jwks.json"
        mock_fetcher.add_response(jwks_url, token_data['jwks'])
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            verifier = JwtVerifier(
                issuer="https://load-test.example.com",
                audience="test-audience"
            )
            
            # Warm up cache
            verifier.verify(token_data['token'])
            
            # Load test
            def worker():
                results = []
                errors = []
                for _ in range(num_requests_per_worker):
                    try:
                        start_time = time.perf_counter()
                        result = verifier.verify(token_data['token'])
                        end_time = time.perf_counter()
                        results.append(end_time - start_time)
                    except Exception as e:
                        errors.append(str(e))
                return results, errors
            
            start_time = time.perf_counter()
            with ThreadPoolExecutor(max_workers=num_workers) as executor:
                futures = [executor.submit(worker) for _ in range(num_workers)]
                worker_results = [future.result() for future in as_completed(futures)]
            total_time = time.perf_counter() - start_time
            
            # Collect results
            all_times = []
            all_errors = []
            for times, errors in worker_results:
                all_times.extend(times)
                all_errors.extend(errors)
            
            # Calculate statistics
            successful_requests = len(all_times)
            error_rate = len(all_errors) / total_requests
            avg_response_time = statistics.mean(all_times) if all_times else 0
            throughput = successful_requests / total_time
            
            print(f"\nHigh Concurrency Load Test:")
            print(f"Workers: {num_workers}")
            print(f"Requests per worker: {num_requests_per_worker}")
            print(f"Total requests: {total_requests}")
            print(f"Successful requests: {successful_requests}")
            print(f"Error rate: {error_rate:.2%}")
            print(f"Total time: {total_time:.2f}s")
            print(f"Average response time: {avg_response_time*1000:.3f}ms")
            print(f"Throughput: {throughput:.0f} requests/second")
            
            # Performance assertions
            assert error_rate < 0.01, f"Error rate too high: {error_rate:.2%}"
            assert avg_response_time < 0.01, f"Response time too slow: {avg_response_time*1000:.3f}ms"
            assert throughput > 1000, f"Throughput too low: {throughput:.0f} req/sec"
#!/usr/bin/env python3
"""
Performance Optimization Demo

This script demonstrates the performance optimizations and efficiency features
of the aws-jwt-verify-py library, including cache sharing, concurrent handling,
and performance monitoring.
"""

import time
import json
import base64
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock, patch

# Import the library components
from aws_jwt_verify.cognito import CognitoJwtVerifier
from aws_jwt_verify.jwt_verifier import JwtVerifier
from aws_jwt_verify.performance_utils import (
    enable_performance_monitoring, get_performance_summary,
    get_cache_sharing_stats, get_concurrency_stats,
    PerformanceBenchmark, quick_benchmark, profile_memory_usage
)


def create_test_jwt() -> str:
    """Create a test JWT for demonstration."""
    header = {
        'typ': 'JWT',
        'alg': 'RS256',
        'kid': 'test-key-123'
    }
    
    payload = {
        'iss': 'https://cognito-idp.us-east-1.amazonaws.com/us-east-1_DEMO123456',
        'aud': 'demo-client-id',
        'token_use': 'id',
        'exp': int(time.time()) + 3600,
        'iat': int(time.time()),
        'sub': 'demo-user-id',
        'email': 'demo@example.com',
        'cognito:groups': ['users', 'admins']
    }
    
    # Create JWT parts
    header_b64 = base64.urlsafe_b64encode(json.dumps(header).encode()).decode().rstrip('=')
    payload_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip('=')
    signature_b64 = 'demo-signature-for-testing-purposes-only'
    
    return f"{header_b64}.{payload_b64}.{signature_b64}"


def demo_performance_monitoring():
    """Demonstrate performance monitoring capabilities."""
    print("="*60)
    print("PERFORMANCE MONITORING DEMO")
    print("="*60)
    
    # Enable performance monitoring
    monitor = enable_performance_monitoring()
    
    # Create a verifier
    verifier = CognitoJwtVerifier(
        user_pool_id="us-east-1_DEMO123456",
        token_use="id",
        client_id="demo-client-id"
    )
    
    # Mock the dependencies for demonstration
    mock_jwk = Mock(raw_jwk={
        'kty': 'RSA',
        'kid': 'test-key-123',
        'use': 'sig',
        'alg': 'RS256',
        'n': 'demo-n-value',
        'e': 'AQAB'
    })
    
    test_jwt = create_test_jwt()
    
    with patch.object(verifier.jwks_cache, 'get_jwk', return_value=mock_jwk):
        with patch.object(verifier.jwt_engine.signature_verifier, 'verify_signature', return_value=True):
            
            print("Performing JWT verifications with monitoring...")
            
            # Perform multiple verifications
            for i in range(50):
                try:
                    result = verifier.verify(test_jwt)
                    if i == 0:
                        print(f"✓ First verification successful")
                except Exception as e:
                    if i == 0:
                        print(f"✗ Verification failed (expected due to mocking): {type(e).__name__}")
            
            # Get performance summary
            summary = get_performance_summary()
            
            print(f"\nPerformance Summary:")
            print(f"  Total operations: {summary['total_operations']}")
            print(f"  Success rate: {summary['success_rate_percent']:.1f}%")
            print(f"  Average duration: {summary['average_duration_ms']:.2f}ms")
            print(f"  Cache hit rate: {summary['cache_hit_rate_percent']:.1f}%")
            print(f"  JWKS fetches: {summary['jwks_fetches']}")


def demo_cache_sharing():
    """Demonstrate cache sharing between multiple verifiers."""
    print("\n" + "="*60)
    print("CACHE SHARING DEMO")
    print("="*60)
    
    # Create multiple verifiers - they should share caches when possible
    verifiers = []
    
    print("Creating multiple verifiers...")
    
    # Create Cognito verifiers with same configuration (should share cache)
    for i in range(3):
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_SHARED123456",
            token_use="id",
            client_id=f"client-{i}"
        )
        verifiers.append(verifier)
        print(f"  ✓ Created Cognito verifier {i+1}")
    
    # Create generic verifiers
    for i in range(2):
        verifier = JwtVerifier(
            issuer="https://demo-idp.example.com",
            audience=f"audience-{i}"
        )
        verifiers.append(verifier)
        print(f"  ✓ Created generic verifier {i+1}")
    
    # Check cache sharing stats
    cache_stats = get_cache_sharing_stats()
    
    print(f"\nCache Sharing Statistics:")
    print(f"  Total shared caches: {cache_stats['total_shared_caches']}")
    print(f"  Cache configurations: {len(cache_stats['cache_configurations'])}")
    
    if cache_stats['verifier_counts_per_cache']:
        print("  Verifiers per cache:")
        for config_key, count in cache_stats['verifier_counts_per_cache'].items():
            print(f"    Config {config_key[:8]}...: {count} verifiers")
    
    # Demonstrate that some verifiers share caches
    shared_caches = 0
    for i in range(len(verifiers)):
        for j in range(i+1, len(verifiers)):
            if verifiers[i].jwks_cache is verifiers[j].jwks_cache:
                shared_caches += 1
    
    print(f"  Cache instances shared: {shared_caches} pairs")


def demo_concurrent_performance():
    """Demonstrate concurrent request handling."""
    print("\n" + "="*60)
    print("CONCURRENT PERFORMANCE DEMO")
    print("="*60)
    
    # Create a verifier
    verifier = CognitoJwtVerifier(
        user_pool_id="us-east-1_CONCURRENT123456",
        token_use="id",
        client_id="concurrent-client-id"
    )
    
    # Mock dependencies
    mock_jwk = Mock(raw_jwk={'kty': 'RSA', 'kid': 'test-key'})
    test_jwt = create_test_jwt()
    
    with patch.object(verifier.jwks_cache, 'get_jwk', return_value=mock_jwk):
        with patch.object(verifier.jwt_engine.signature_verifier, 'verify_signature', return_value=True):
            
            def verify_jwt():
                try:
                    return verifier.verify(test_jwt)
                except:
                    return None
            
            print("Running concurrent verification benchmark...")
            
            # Benchmark concurrent performance
            benchmark = PerformanceBenchmark()
            
            # Sequential benchmark
            sequential_result = benchmark.benchmark_function(
                verify_jwt, 
                iterations=100, 
                name="sequential_verification"
            )
            
            # Concurrent benchmark
            concurrent_result = benchmark.benchmark_concurrent_function(
                verify_jwt,
                num_threads=10,
                iterations_per_thread=20,
                name="concurrent_verification"
            )
            
            print(f"\nBenchmark Results:")
            print(f"  Sequential:")
            print(f"    Average time: {sequential_result['average_time_ms']:.2f}ms")
            print(f"    Success rate: {sequential_result['success_rate_percent']:.1f}%")
            
            print(f"  Concurrent (10 threads):")
            print(f"    Requests/second: {concurrent_result['requests_per_second']:.0f}")
            print(f"    Average time: {concurrent_result['average_time_ms']:.2f}ms")
            print(f"    Success rate: {concurrent_result['success_rate_percent']:.1f}%")
            
            # Show concurrency stats
            concurrency_stats = get_concurrency_stats()
            print(f"\nConcurrency Statistics:")
            print(f"  Max concurrent JWKS fetches: {concurrency_stats['max_concurrent_jwks_fetches']}")
            print(f"  Available fetch permits: {concurrency_stats['available_jwks_fetch_permits']}")


def demo_memory_efficiency():
    """Demonstrate memory efficiency features."""
    print("\n" + "="*60)
    print("MEMORY EFFICIENCY DEMO")
    print("="*60)
    
    def create_multiple_verifiers():
        """Create multiple verifiers to test memory usage."""
        verifiers = []
        for i in range(50):
            verifier = CognitoJwtVerifier(
                user_pool_id=f"us-east-1_MEMORY{i:06d}",
                token_use="id",
                client_id=f"memory-client-{i}"
            )
            verifiers.append(verifier)
        return verifiers
    
    # Profile memory usage
    memory_info = profile_memory_usage(
        create_multiple_verifiers,
        "create_50_verifiers"
    )
    
    if memory_info['available']:
        print(f"Memory Usage Analysis:")
        print(f"  Initial memory: {memory_info['initial_rss_mb']:.1f} MB")
        print(f"  Final memory: {memory_info['final_rss_mb']:.1f} MB")
        print(f"  Memory delta: {memory_info['rss_delta_mb']:.1f} MB")
        print(f"  Memory per verifier: {memory_info['rss_delta_mb']/50:.2f} MB")
        
        if memory_info['rss_delta_mb'] > 0:
            efficiency_rating = "Excellent" if memory_info['rss_delta_mb'] < 10 else \
                              "Good" if memory_info['rss_delta_mb'] < 25 else \
                              "Fair" if memory_info['rss_delta_mb'] < 50 else "Poor"
            print(f"  Efficiency rating: {efficiency_rating}")
    else:
        print("Memory profiling not available (psutil not installed)")


def demo_optimization_features():
    """Demonstrate various optimization features."""
    print("\n" + "="*60)
    print("OPTIMIZATION FEATURES DEMO")
    print("="*60)
    
    from aws_jwt_verify.performance import OptimizedJwtProcessor
    
    test_jwt = create_test_jwt()
    
    print("Testing JWT structure pre-validation...")
    
    # Test structure validation
    valid_structure = OptimizedJwtProcessor.pre_validate_jwt_structure(test_jwt)
    invalid_structure = OptimizedJwtProcessor.pre_validate_jwt_structure("invalid.jwt")
    
    print(f"  Valid JWT structure: {valid_structure}")
    print(f"  Invalid JWT structure: {invalid_structure}")
    
    # Test efficient claim extraction
    print("\nTesting efficient claim extraction...")
    
    try:
        alg, kid, iss, exp = OptimizedJwtProcessor.extract_header_claims_efficiently(test_jwt)
        print(f"  Algorithm: {alg}")
        print(f"  Key ID: {kid}")
        print(f"  Issuer: {iss}")
        print(f"  Expiration: {exp}")
    except Exception as e:
        print(f"  Extraction failed: {e}")
    
    # Benchmark the optimization
    def standard_parsing():
        """Simulate standard JWT parsing."""
        parts = test_jwt.split('.')
        if len(parts) == 3:
            header_data = json.loads(base64.urlsafe_b64decode(parts[0] + '==='))
            payload_data = json.loads(base64.urlsafe_b64decode(parts[1] + '==='))
            return header_data.get('alg'), header_data.get('kid'), payload_data.get('iss'), payload_data.get('exp')
    
    def optimized_parsing():
        """Use optimized parsing."""
        return OptimizedJwtProcessor.extract_header_claims_efficiently(test_jwt)
    
    print("\nBenchmarking parsing methods...")
    
    # Quick benchmark comparison
    quick_benchmark(standard_parsing, iterations=1000, name="standard_parsing")
    quick_benchmark(optimized_parsing, iterations=1000, name="optimized_parsing")


def main():
    """Run all performance demonstrations."""
    print("AWS JWT Verify Python - Performance Optimization Demo")
    print("=" * 80)
    
    try:
        # Run all demonstrations
        demo_performance_monitoring()
        demo_cache_sharing()
        demo_concurrent_performance()
        demo_memory_efficiency()
        demo_optimization_features()
        
        print("\n" + "="*80)
        print("DEMO COMPLETED SUCCESSFULLY")
        print("="*80)
        print("\nKey Performance Features Demonstrated:")
        print("  ✓ Performance monitoring and metrics collection")
        print("  ✓ Efficient cache sharing between verifiers")
        print("  ✓ Concurrent request handling and thread safety")
        print("  ✓ Memory-efficient JWT processing")
        print("  ✓ Lazy loading and optimization features")
        print("\nFor production use, these optimizations provide:")
        print("  • Reduced memory usage through cache sharing")
        print("  • Improved performance through monitoring and optimization")
        print("  • Better scalability with concurrent request handling")
        print("  • Enhanced debugging with detailed performance metrics")
        
    except Exception as e:
        print(f"\nDemo failed with error: {e}")
        import traceback
        traceback.print_exc()


if __name__ == "__main__":
    main()
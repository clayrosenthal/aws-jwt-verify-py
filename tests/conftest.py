"""
Pytest configuration and shared fixtures for comprehensive test suite.

This module provides shared test configuration, fixtures, and utilities
used across all test modules in the comprehensive test suite.
"""

import pytest
import asyncio
import threading
import time
from typing import Generator, Any
from unittest.mock import Mock, patch

from aws_jwt_verify.jwks_cache import SimpleJwksCache
from aws_jwt_verify.http_fetcher import HttpFetcher

from tests.fixtures import JwtTestFixtures
from tests.mock_jwks_server import MockJwksServer, MockHttpFetcher


# Configure pytest markers
def pytest_configure(config):
    """Configure pytest markers."""
    config.addinivalue_line(
        "markers", "slow: marks tests as slow (deselect with '-m \"not slow\"')"
    )
    config.addinivalue_line(
        "markers", "integration: marks tests as integration tests"
    )
    config.addinivalue_line(
        "markers", "security: marks tests as security-focused tests"
    )
    config.addinivalue_line(
        "markers", "performance: marks tests as performance benchmarks"
    )
    config.addinivalue_line(
        "markers", "load: marks tests as load/stress tests"
    )


# Shared fixtures
@pytest.fixture(scope="session")
def jwt_test_fixtures() -> JwtTestFixtures:
    """Provide shared JWT test fixtures for the session."""
    jwt_fixtures = JwtTestFixtures()

    yield jwt_fixtures
    # Cleanup any persistent test data
    jwt_fixtures._rsa_keys.clear()
    jwt_fixtures._ec_keys.clear()
    jwt_fixtures._ed_keys.clear()
    jwt_fixtures._jwks_cache.clear()


@pytest.fixture
def mock_http_fetcher() -> MockHttpFetcher:
    """Provide a fresh mock HTTP fetcher for each test."""
    return MockHttpFetcher()


@pytest.fixture
def mock_jwks_server() -> Generator[MockJwksServer, None, None]:
    """Provide a mock JWKS server for testing."""
    server = MockJwksServer()
    server.start()
    try:
        yield server
    finally:
        server.stop()


@pytest.fixture
def cognito_test_data(jwt_test_fixtures):
    """Provide Cognito test data."""
    return jwt_test_fixtures.create_cognito_id_token(
        user_pool_id="us-east-1_TEST123",
        client_id="test-client-id",
        groups=["admin", "users"]
    )


@pytest.fixture
def alb_test_data(jwt_test_fixtures):
    """Provide ALB test data."""
    return jwt_test_fixtures.create_alb_token(
        alb_arn="arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/test-alb/1234567890123456",
        issuer="https://auth.example.com",
        client_id="alb-client-id"
    )


@pytest.fixture
def generic_oidc_test_data(jwt_test_fixtures):
    """Provide generic OIDC test data."""
    return jwt_test_fixtures.create_generic_oidc_token(
        issuer="https://auth.example.com",
        audience="test-audience",
        scope="read write"
    )


@pytest.fixture
def multi_algorithm_test_data(jwt_test_fixtures):
    """Provide test data for multiple algorithms."""
    return {
        'rsa': jwt_test_fixtures.create_generic_oidc_token(
            algorithm="RS256",
            key_id="rsa-key",
            issuer="https://multi-alg.example.com"
        ),
        'ec': jwt_test_fixtures.create_generic_oidc_token(
            algorithm="ES256",
            key_id="ec-key",
            issuer="https://multi-alg.example.com"
        ),
        'ed': jwt_test_fixtures.create_generic_oidc_token(
            algorithm="Ed25519",
            key_id="ed-key",
            issuer="https://multi-alg.example.com"
        )
    }


@pytest.fixture
def malformed_tokens(jwt_test_fixtures):
    """Provide malformed tokens for security testing."""
    return jwt_test_fixtures.create_malformed_tokens()


@pytest.fixture
def shared_cache():
    """Provide a shared JWKS cache for testing."""
    return SimpleJwksCache(cache_ttl=3600)


@pytest.fixture
def performance_test_tokens(jwt_test_fixtures):
    """Provide tokens for performance testing."""
    tokens = []
    jwks_keys = []
    
    for i in range(10):
        token_data = jwt_test_fixtures.create_generic_oidc_token(
            user_id=f"perf-user-{i}",
            key_id=f"perf-key-{i}",
            issuer="https://perf-test.example.com"
        )
        tokens.append(token_data)
        jwks_keys.append(token_data['key_info']['jwk'])
    
    combined_jwks = {'keys': jwks_keys}
    
    return {
        'tokens': tokens,
        'jwks': combined_jwks,
        'issuer': "https://perf-test.example.com"
    }


# Async test utilities
@pytest.fixture(scope="session")
def event_loop():
    """Create an event loop for async tests."""
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


# Test timing utilities
@pytest.fixture
def timer():
    """Provide a timer utility for performance testing."""
    class Timer:
        def __init__(self):
            self.start_time = None
            self.end_time = None
        
        def start(self):
            self.start_time = time.perf_counter()
        
        def stop(self):
            self.end_time = time.perf_counter()
        
        @property
        def elapsed(self):
            if self.start_time is None or self.end_time is None:
                return None
            return self.end_time - self.start_time
        
        def __enter__(self):
            self.start()
            return self
        
        def __exit__(self, *args):
            self.stop()
    
    return Timer()


# Thread safety testing utilities
@pytest.fixture
def thread_barrier():
    """Provide a thread barrier for concurrency testing."""
    def create_barrier(num_threads):
        return threading.Barrier(num_threads)
    return create_barrier


# Mock patching utilities
@pytest.fixture
def patch_http_fetcher():
    """Provide a context manager for patching HTTP fetcher."""
    def _patch_fetcher(mock_fetcher):
        return patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher)
    return _patch_fetcher


@pytest.fixture
def patch_time():
    """Provide a context manager for patching time functions."""
    def _patch_time(mock_time):
        return patch('time.time', return_value=mock_time)
    return _patch_time


# Test data validation utilities
@pytest.fixture
def validate_jwt_structure():
    """Provide JWT structure validation utility."""
    def _validate(token):
        parts = token.split('.')
        assert len(parts) == 3, f"JWT should have 3 parts, got {len(parts)}"
        
        # Validate base64url encoding
        import base64
        for i, part in enumerate(parts[:2]):  # Header and payload
            try:
                # Add padding if needed
                padded = part + '=' * (4 - len(part) % 4)
                base64.urlsafe_b64decode(padded)
            except Exception as e:
                raise AssertionError(f"Invalid base64url in part {i}: {e}")
        
        return True
    
    return _validate


# Error collection utilities
@pytest.fixture
def error_collector():
    """Provide error collection utility for batch testing."""
    class ErrorCollector:
        def __init__(self):
            self.errors = []
        
        def add_error(self, test_name, error):
            self.errors.append((test_name, error))
        
        def assert_no_errors(self):
            if self.errors:
                error_messages = [f"{name}: {error}" for name, error in self.errors]
                raise AssertionError(f"Collected errors:\n" + "\n".join(error_messages))
        
        @property
        def has_errors(self):
            return len(self.errors) > 0
        
        @property
        def error_count(self):
            return len(self.errors)
    
    return ErrorCollector()


# Performance measurement utilities
@pytest.fixture
def performance_tracker():
    """Provide performance tracking utility."""
    class PerformanceTracker:
        def __init__(self):
            self.measurements = {}
        
        def measure(self, name, func, *args, **kwargs):
            start_time = time.perf_counter()
            try:
                result = func(*args, **kwargs)
                success = True
                error = None
            except Exception as e:
                result = None
                success = False
                error = str(e)
            end_time = time.perf_counter()
            
            self.measurements[name] = {
                'duration': end_time - start_time,
                'success': success,
                'error': error,
                'result': result
            }
            
            if not success:
                raise Exception(error)
            
            return result
        
        def get_measurement(self, name):
            return self.measurements.get(name)
        
        def get_duration(self, name):
            measurement = self.measurements.get(name)
            return measurement['duration'] if measurement else None
        
        def print_summary(self):
            print("\nPerformance Summary:")
            for name, measurement in self.measurements.items():
                status = "SUCCESS" if measurement['success'] else "FAILED"
                duration_ms = measurement['duration'] * 1000
                print(f"  {name}: {duration_ms:.3f}ms ({status})")
    
    return PerformanceTracker()


# Test environment utilities
@pytest.fixture
def test_environment():
    """Provide test environment information."""
    import sys
    import platform
    
    return {
        'python_version': sys.version,
        'platform': platform.platform(),
        'architecture': platform.architecture(),
        'processor': platform.processor(),
        'python_implementation': platform.python_implementation()
    }


# Cleanup utilities
@pytest.fixture(autouse=True)
def cleanup_after_test():
    """Automatic cleanup after each test."""
    yield
    # Cleanup code here if needed
    import gc
    gc.collect()


# Test reporting utilities
def pytest_runtest_makereport(item, call):
    """Custom test reporting."""
    if "incremental" in item.keywords:
        if call.excinfo is not None:
            parent = item.parent
            parent._previousfailed = item


def pytest_runtest_setup(item):
    """Custom test setup."""
    if "incremental" in item.keywords:
        previousfailed = getattr(item.parent, "_previousfailed", None)
        if previousfailed is not None:
            pytest.xfail(f"previous test failed ({previousfailed.name})")


# Custom test collection
def pytest_collection_modifyitems(config, items):
    """Modify test collection."""
    # Add markers based on test names/paths
    for item in items:
        # Mark slow tests
        if "performance" in item.nodeid or "load" in item.nodeid:
            item.add_marker(pytest.mark.slow)
        
        # Mark integration tests
        if "integration" in item.nodeid or "end_to_end" in item.nodeid:
            item.add_marker(pytest.mark.integration)
        
        # Mark security tests
        if "security" in item.nodeid or "attack" in item.nodeid:
            item.add_marker(pytest.mark.security)

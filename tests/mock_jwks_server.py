"""
Mock JWKS server for testing network scenarios.

This module provides mock HTTP servers and responses for testing
JWKS fetching, caching, error handling, and network failure scenarios.
"""

import json
import time
import threading
from typing import Dict, Any, Optional, Callable
from unittest.mock import Mock, patch
from http.server import HTTPServer, BaseHTTPRequestHandler
import urllib.parse


class MockJwksHandler(BaseHTTPRequestHandler):
    """HTTP request handler for mock JWKS server."""
    
    def __init__(self, *args, jwks_responses=None, delay=0, error_rate=0, **kwargs):
        self.jwks_responses = jwks_responses or {}
        self.delay = delay
        self.error_rate = error_rate
        self.request_count = 0
        super().__init__(*args, **kwargs)
    
    def do_GET(self):
        """Handle GET requests for JWKS endpoints."""
        self.request_count += 1
        
        # Add artificial delay if configured
        if self.delay > 0:
            time.sleep(self.delay)
        
        # Simulate error rate
        if self.error_rate > 0 and (self.request_count % int(1/self.error_rate)) == 0:
            self.send_error(500, "Simulated server error")
            return
        
        # Parse URL path
        parsed_path = urllib.parse.urlparse(self.path)
        path = parsed_path.path
        
        # Check if we have a response for this path
        if path in self.jwks_responses:
            response_data = self.jwks_responses[path]
            
            # Handle callable responses (for dynamic behavior)
            if callable(response_data):
                response_data = response_data(self.request_count)
            
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Cache-Control', 'public, max-age=3600')
            self.end_headers()
            
            if isinstance(response_data, dict):
                response_json = json.dumps(response_data)
            else:
                response_json = response_data
            
            self.wfile.write(response_json.encode())
        else:
            self.send_error(404, "JWKS not found")
    
    def log_message(self, format, *args):
        """Suppress log messages during testing."""
        pass


class MockJwksServer:
    """Mock JWKS server for testing network scenarios."""
    
    def __init__(self, port: int = 0):
        self.port = port
        self.server = None
        self.thread = None
        self.jwks_responses = {}
        self.request_count = 0
        self.delay = 0
        self.error_rate = 0
    
    def add_jwks_response(self, path: str, jwks_data: Dict[str, Any]):
        """Add a JWKS response for a specific path."""
        self.jwks_responses[path] = jwks_data
    
    def add_dynamic_response(self, path: str, response_func: Callable):
        """Add a dynamic response function for a path."""
        self.jwks_responses[path] = response_func
    
    def set_delay(self, delay: float):
        """Set artificial delay for responses."""
        self.delay = delay
    
    def set_error_rate(self, error_rate: float):
        """Set error rate (0.0 to 1.0) for simulating failures."""
        self.error_rate = error_rate
    
    def start(self):
        """Start the mock server."""
        def create_handler(*args, **kwargs):
            return MockJwksHandler(
                *args,
                jwks_responses=self.jwks_responses,
                delay=self.delay,
                error_rate=self.error_rate,
                **kwargs
            )
        
        self.server = HTTPServer(('localhost', self.port), create_handler)
        self.port = self.server.server_port  # Get actual port if 0 was specified
        
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.daemon = True
        self.thread.start()
    
    def stop(self):
        """Stop the mock server."""
        if self.server:
            self.server.shutdown()
            self.server.server_close()
        if self.thread:
            self.thread.join(timeout=1)
    
    def get_base_url(self) -> str:
        """Get the base URL of the mock server."""
        return f"http://localhost:{self.port}"
    
    def get_jwks_url(self, path: str = "/.well-known/jwks.json") -> str:
        """Get the full JWKS URL for a path."""
        return f"{self.get_base_url()}{path}"
    
    def reset_request_count(self):
        """Reset the request counter."""
        self.request_count = 0


class MockHttpFetcher:
    """Mock HTTP fetcher for controlled testing scenarios."""
    
    def __init__(self):
        self.responses = {}
        self.call_count = 0
        self.delay = 0
        self.error_rate = 0
        self.call_history = []
    
    def add_response(self, url: str, response_data: Any):
        """Add a mock response for a URL."""
        if isinstance(response_data, dict):
            response_data = json.dumps(response_data).encode()
        elif isinstance(response_data, str):
            response_data = response_data.encode()
        
        self.responses[url] = response_data
    
    def set_delay(self, delay: float):
        """Set artificial delay for responses."""
        self.delay = delay
    
    def set_error_rate(self, error_rate: float):
        """Set error rate for simulating failures."""
        self.error_rate = error_rate
    
    def fetch(self, url: str) -> bytes:
        """Mock synchronous fetch."""
        self.call_count += 1
        self.call_history.append(('sync', url, time.time()))
        
        if self.delay > 0:
            time.sleep(self.delay)
        
        if self.error_rate > 0 and (self.call_count % int(1/self.error_rate)) == 0:
            raise Exception("Simulated network error")
        
        if url in self.responses:
            return self.responses[url]
        else:
            raise Exception(f"No mock response for URL: {url}")
    
    async def fetch_async(self, url: str) -> bytes:
        """Mock asynchronous fetch."""
        self.call_count += 1
        self.call_history.append(('async', url, time.time()))
        
        if self.delay > 0:
            import asyncio
            await asyncio.sleep(self.delay)
        
        if self.error_rate > 0 and (self.call_count % int(1/self.error_rate)) == 0:
            raise Exception("Simulated network error")
        
        if url in self.responses:
            return self.responses[url]
        else:
            raise Exception(f"No mock response for URL: {url}")
    
    def reset(self):
        """Reset the mock fetcher state."""
        self.call_count = 0
        self.call_history = []


class NetworkScenarios:
    """Pre-configured network scenarios for testing."""
    
    @staticmethod
    def slow_server(delay: float = 2.0) -> MockJwksServer:
        """Create a slow-responding server."""
        server = MockJwksServer()
        server.set_delay(delay)
        return server
    
    @staticmethod
    def unreliable_server(error_rate: float = 0.5) -> MockJwksServer:
        """Create an unreliable server that fails randomly."""
        server = MockJwksServer()
        server.set_error_rate(error_rate)
        return server
    
    @staticmethod
    def key_rotation_server(jwks_list: list) -> MockJwksServer:
        """Create a server that rotates keys on each request."""
        server = MockJwksServer()
        
        def rotating_response(request_count):
            return jwks_list[(request_count - 1) % len(jwks_list)]
        
        server.add_dynamic_response("/.well-known/jwks.json", rotating_response)
        return server
    
    @staticmethod
    def rate_limited_server(rate_limit: int = 5) -> MockJwksServer:
        """Create a server that rate limits after N requests."""
        server = MockJwksServer()
        
        def rate_limited_response(request_count):
            if request_count > rate_limit:
                raise Exception("Rate limited")
            return {"keys": []}
        
        server.add_dynamic_response("/.well-known/jwks.json", rate_limited_response)
        return server
    
    @staticmethod
    def timeout_server() -> MockJwksServer:
        """Create a server that never responds (timeout scenario)."""
        server = MockJwksServer()
        server.set_delay(float('inf'))  # Never respond
        return server


class JwksTestScenarios:
    """Common JWKS testing scenarios."""
    
    @staticmethod
    def create_cognito_jwks_scenario(user_pool_id: str = "us-east-1_TEST123"):
        """Create a Cognito JWKS testing scenario."""
        from tests.fixtures import jwt_fixtures
        
        # Create Cognito-style keys
        key1 = jwt_fixtures.get_rsa_key_pair("cognito-key-1")
        key2 = jwt_fixtures.get_rsa_key_pair("cognito-key-2")
        
        jwks = {
            "keys": [
                {**key1['jwk'], "alg": "RS256"},
                {**key2['jwk'], "alg": "RS256"}
            ]
        }
        
        server = MockJwksServer()
        cognito_path = f"/{user_pool_id}/.well-known/jwks_uri"
        server.add_jwks_response(cognito_path, jwks)
        
        return server, jwks
    
    @staticmethod
    def create_alb_jwks_scenario(region: str = "us-east-1"):
        """Create an ALB JWKS testing scenario."""
        from tests.fixtures import jwt_fixtures
        
        # Create ALB-style keys
        key1 = jwt_fixtures.get_rsa_key_pair("alb-key-1")
        
        jwks = {
            "keys": [
                {**key1['jwk'], "alg": "RS256"}
            ]
        }
        
        server = MockJwksServer()
        alb_path = f"/{region}/jwks"
        server.add_jwks_response(alb_path, jwks)
        
        return server, jwks
    
    @staticmethod
    def create_multi_algorithm_scenario():
        """Create a scenario with multiple key algorithms."""
        from tests.fixtures import jwt_fixtures
        
        rsa_key = jwt_fixtures.get_rsa_key_pair("multi-rsa")
        ec_key = jwt_fixtures.get_ec_key_pair("multi-ec", "P-256")
        ed_key = jwt_fixtures.get_ed_key_pair("multi-ed", "Ed25519")
        
        jwks = {
            "keys": [
                rsa_key['jwk'],
                ec_key['jwk'],
                ed_key['jwk']
            ]
        }
        
        server = MockJwksServer()
        server.add_jwks_response("/.well-known/jwks.json", jwks)
        
        return server, jwks, {
            'rsa': rsa_key,
            'ec': ec_key,
            'ed': ed_key
        }


def patch_http_fetcher_with_mock(mock_fetcher: MockHttpFetcher):
    """Context manager to patch HttpFetcher with mock implementation."""
    return patch('aws_jwt_verify.http_fetcher.HttpFetcher', return_value=mock_fetcher)


def patch_jwks_cache_with_mock_fetcher(mock_fetcher: MockHttpFetcher):
    """Context manager to patch JWKS cache with mock fetcher."""
    return patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher)
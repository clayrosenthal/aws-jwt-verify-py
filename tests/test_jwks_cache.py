"""
Unit tests for JWKS caching system.

Tests cover cache behavior, TTL expiration, penalty box logic,
and both synchronous and asynchronous operations.
"""

import json
import time
import threading
from unittest.mock import Mock, patch, AsyncMock
import pytest

from aws_jwt_verify.jwks_cache import JwksCache, SimpleJwksCache, PenaltyBox
from aws_jwt_verify.models import JwkKey, JwksResponse
from aws_jwt_verify.http_fetcher import HttpFetcher
from aws_jwt_verify.exceptions import JwksFetchError


class TestPenaltyBox:
    """Test cases for PenaltyBox class."""
    
    def test_init_default_penalty_duration(self):
        """Test PenaltyBox initialization with default penalty duration."""
        penalty_box = PenaltyBox()
        assert penalty_box.penalty_duration == 300
        assert penalty_box._penalties == {}
    
    def test_init_custom_penalty_duration(self):
        """Test PenaltyBox initialization with custom penalty duration."""
        penalty_box = PenaltyBox(penalty_duration=600)
        assert penalty_box.penalty_duration == 600
    
    def test_is_penalized_empty(self):
        """Test is_penalized returns False for non-penalized URI."""
        penalty_box = PenaltyBox()
        assert not penalty_box.is_penalized("https://example.com/jwks")
    
    def test_penalize_and_is_penalized(self):
        """Test penalizing a URI and checking penalty status."""
        penalty_box = PenaltyBox()
        uri = "https://example.com/jwks"
        
        # Initially not penalized
        assert not penalty_box.is_penalized(uri)
        
        # Penalize the URI
        penalty_box.penalize(uri)
        assert penalty_box.is_penalized(uri)
    
    def test_penalty_expiration(self):
        """Test that penalties expire after the penalty duration."""
        penalty_box = PenaltyBox(penalty_duration=1)  # 1 second
        uri = "https://example.com/jwks"
        
        # Penalize the URI
        penalty_box.penalize(uri)
        assert penalty_box.is_penalized(uri)
        
        # Wait for penalty to expire
        time.sleep(1.1)
        assert not penalty_box.is_penalized(uri)
    
    def test_clear_penalty(self):
        """Test clearing a specific penalty."""
        penalty_box = PenaltyBox()
        uri = "https://example.com/jwks"
        
        # Penalize and verify
        penalty_box.penalize(uri)
        assert penalty_box.is_penalized(uri)
        
        # Clear penalty
        penalty_box.clear_penalty(uri)
        assert not penalty_box.is_penalized(uri)
    
    def test_clear_penalty_nonexistent(self):
        """Test clearing penalty for non-penalized URI doesn't raise error."""
        penalty_box = PenaltyBox()
        penalty_box.clear_penalty("https://example.com/jwks")  # Should not raise
    
    def test_clear_all_penalties(self):
        """Test clearing all penalties."""
        penalty_box = PenaltyBox()
        uri1 = "https://example1.com/jwks"
        uri2 = "https://example2.com/jwks"
        
        # Penalize multiple URIs
        penalty_box.penalize(uri1)
        penalty_box.penalize(uri2)
        assert penalty_box.is_penalized(uri1)
        assert penalty_box.is_penalized(uri2)
        
        # Clear all penalties
        penalty_box.clear_all_penalties()
        assert not penalty_box.is_penalized(uri1)
        assert not penalty_box.is_penalized(uri2)
    
    def test_thread_safety(self):
        """Test that PenaltyBox is thread-safe."""
        penalty_box = PenaltyBox()
        uri = "https://example.com/jwks"
        results = []
        
        def penalize_and_check():
            penalty_box.penalize(uri)
            results.append(penalty_box.is_penalized(uri))
        
        # Run multiple threads
        threads = [threading.Thread(target=penalize_and_check) for _ in range(10)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        
        # All threads should have seen the URI as penalized
        assert all(results)
        assert penalty_box.is_penalized(uri)


class TestSimpleJwksCache:
    """Test cases for SimpleJwksCache class."""
    
    @pytest.fixture
    def mock_fetcher(self):
        """Create a mock HTTP fetcher."""
        return Mock(spec=HttpFetcher)
    
    @pytest.fixture
    def mock_penalty_box(self):
        """Create a mock penalty box."""
        return Mock(spec=PenaltyBox)
    
    @pytest.fixture
    def sample_jwks_response(self):
        """Sample JWKS response data."""
        return {
            "keys": [
                {
                    "kty": "RSA",
                    "kid": "test-key-1",
                    "use": "sig",
                    "alg": "RS256",
                    "n": "test-modulus",
                    "e": "AQAB"
                },
                {
                    "kty": "EC",
                    "kid": "test-key-2",
                    "use": "sig",
                    "alg": "ES256",
                    "x": "test-x",
                    "y": "test-y",
                    "crv": "P-256"
                }
            ]
        }
    
    def test_init_default_parameters(self):
        """Test SimpleJwksCache initialization with default parameters."""
        cache = SimpleJwksCache()
        assert isinstance(cache.fetcher, HttpFetcher)
        assert isinstance(cache.penalty_box, PenaltyBox)
        assert cache.cache_ttl == 3600
        assert cache._cache == {}
    
    def test_init_custom_parameters(self, mock_fetcher, mock_penalty_box):
        """Test SimpleJwksCache initialization with custom parameters."""
        cache = SimpleJwksCache(
            fetcher=mock_fetcher,
            penalty_box=mock_penalty_box,
            cache_ttl=7200
        )
        assert cache.fetcher is mock_fetcher
        assert cache.penalty_box is mock_penalty_box
        assert cache.cache_ttl == 7200
    
    def test_validate_inputs_invalid_uri(self):
        """Test input validation for invalid JWKS URI."""
        cache = SimpleJwksCache()
        
        with pytest.raises(ValueError, match="JWKS URI must be a non-empty string"):
            cache._validate_inputs("", "test-kid")
        
        with pytest.raises(ValueError, match="JWKS URI must be a non-empty string"):
            cache._validate_inputs(None, "test-kid")
    
    def test_validate_inputs_invalid_kid(self):
        """Test input validation for invalid key ID."""
        cache = SimpleJwksCache()
        
        with pytest.raises(ValueError, match="Key ID \\(kid\\) must be a non-empty string"):
            cache._validate_inputs("https://example.com/jwks", "")
        
        with pytest.raises(ValueError, match="Key ID \\(kid\\) must be a non-empty string"):
            cache._validate_inputs("https://example.com/jwks", None)
    
    def test_validate_uri_invalid_format(self):
        """Test URI validation for invalid formats."""
        cache = SimpleJwksCache()
        
        with pytest.raises(ValueError, match="Invalid JWKS URI format"):
            cache._validate_uri("not-a-url")
        
        with pytest.raises(ValueError, match="Invalid JWKS URI format"):
            cache._validate_uri("://missing-scheme")
    
    def test_parse_jwks_response_valid(self, sample_jwks_response):
        """Test parsing valid JWKS response."""
        cache = SimpleJwksCache()
        jwks_response = cache._parse_jwks_response(sample_jwks_response)
        
        assert isinstance(jwks_response, JwksResponse)
        assert len(jwks_response.keys) == 2
        assert jwks_response.keys[0].kid == "test-key-1"
        assert jwks_response.keys[1].kid == "test-key-2"
        assert jwks_response.ttl == 3600
    
    def test_parse_jwks_response_invalid_format(self):
        """Test parsing invalid JWKS response formats."""
        cache = SimpleJwksCache()
        
        # Not a dict
        with pytest.raises(ValueError, match="JWKS response must be a JSON object"):
            cache._parse_jwks_response("not-a-dict")
        
        # Missing keys field
        with pytest.raises(ValueError, match="JWKS response must contain 'keys' field"):
            cache._parse_jwks_response({})
        
        # Keys field not an array
        with pytest.raises(ValueError, match="JWKS 'keys' field must be an array"):
            cache._parse_jwks_response({"keys": "not-an-array"})
        
        # No valid keys
        with pytest.raises(ValueError, match="JWKS response contains no valid keys"):
            cache._parse_jwks_response({"keys": [{"invalid": "key"}]})
    
    def test_get_jwk_from_cache_hit(self, sample_jwks_response):
        """Test getting JWK from cache when key exists."""
        cache = SimpleJwksCache()
        jwks_uri = "https://example.com/jwks"
        
        # Manually add to cache
        jwks_response = cache._parse_jwks_response(sample_jwks_response)
        cache._cache[jwks_uri] = jwks_response
        
        # Get JWK from cache
        jwk = cache._get_jwk_from_cache(jwks_uri, "test-key-1")
        assert jwk is not None
        assert jwk.kid == "test-key-1"
        assert jwk.kty == "RSA"
    
    def test_get_jwk_from_cache_miss(self):
        """Test getting JWK from cache when key doesn't exist."""
        cache = SimpleJwksCache()
        jwks_uri = "https://example.com/jwks"
        
        # Cache is empty
        jwk = cache._get_jwk_from_cache(jwks_uri, "nonexistent-key")
        assert jwk is None
    
    def test_get_jwk_from_cache_expired(self, sample_jwks_response):
        """Test getting JWK from cache when cache entry has expired."""
        cache = SimpleJwksCache(cache_ttl=1)  # 1 second TTL
        jwks_uri = "https://example.com/jwks"
        
        # Add to cache
        jwks_response = cache._parse_jwks_response(sample_jwks_response)
        jwks_response.cache_time = time.time() - 2  # 2 seconds ago
        cache._cache[jwks_uri] = jwks_response
        
        # Should return None and remove from cache
        jwk = cache._get_jwk_from_cache(jwks_uri, "test-key-1")
        assert jwk is None
        assert jwks_uri not in cache._cache
    
    def test_clear_cache_all(self, sample_jwks_response):
        """Test clearing all cache entries."""
        cache = SimpleJwksCache()
        
        # Add multiple entries to cache
        jwks_response = cache._parse_jwks_response(sample_jwks_response)
        cache._cache["https://example1.com/jwks"] = jwks_response
        cache._cache["https://example2.com/jwks"] = jwks_response
        
        # Clear all
        cache.clear_cache()
        assert len(cache._cache) == 0
    
    def test_clear_cache_specific(self, sample_jwks_response):
        """Test clearing specific cache entry."""
        cache = SimpleJwksCache()
        
        # Add multiple entries to cache
        jwks_response = cache._parse_jwks_response(sample_jwks_response)
        uri1 = "https://example1.com/jwks"
        uri2 = "https://example2.com/jwks"
        cache._cache[uri1] = jwks_response
        cache._cache[uri2] = jwks_response
        
        # Clear specific entry
        cache.clear_cache(uri1)
        assert uri1 not in cache._cache
        assert uri2 in cache._cache
    
    def test_fetch_and_cache_jwks_success(self, mock_fetcher, mock_penalty_box, sample_jwks_response):
        """Test successful JWKS fetching and caching."""
        # Setup mocks
        mock_fetcher.fetch.return_value = json.dumps(sample_jwks_response).encode('utf-8')
        mock_penalty_box.is_penalized.return_value = False
        
        cache = SimpleJwksCache(fetcher=mock_fetcher, penalty_box=mock_penalty_box)
        jwks_uri = "https://example.com/jwks"
        
        # Fetch and cache
        cache._fetch_and_cache_jwks(jwks_uri)
        
        # Verify cache was populated
        assert jwks_uri in cache._cache
        jwks_response = cache._cache[jwks_uri]
        assert len(jwks_response.keys) == 2
        
        # Verify penalty was cleared
        mock_penalty_box.clear_penalty.assert_called_once_with(jwks_uri)
    
    def test_fetch_and_cache_jwks_penalized(self, mock_fetcher, mock_penalty_box):
        """Test JWKS fetching when URI is penalized."""
        mock_penalty_box.is_penalized.return_value = True
        
        cache = SimpleJwksCache(fetcher=mock_fetcher, penalty_box=mock_penalty_box)
        jwks_uri = "https://example.com/jwks"
        
        with pytest.raises(JwksFetchError, match="JWKS URI is temporarily penalized"):
            cache._fetch_and_cache_jwks(jwks_uri)
        
        # Fetcher should not be called
        mock_fetcher.fetch.assert_not_called()
    
    def test_fetch_and_cache_jwks_fetch_error(self, mock_fetcher, mock_penalty_box):
        """Test JWKS fetching when HTTP fetch fails."""
        mock_fetcher.fetch.side_effect = JwksFetchError("Network error", "https://example.com/jwks")
        mock_penalty_box.is_penalized.return_value = False
        
        cache = SimpleJwksCache(fetcher=mock_fetcher, penalty_box=mock_penalty_box)
        jwks_uri = "https://example.com/jwks"
        
        with pytest.raises(JwksFetchError, match="Network error"):
            cache._fetch_and_cache_jwks(jwks_uri)
        
        # URI should be penalized
        mock_penalty_box.penalize.assert_called_once_with(jwks_uri)
    
    def test_fetch_and_cache_jwks_json_error(self, mock_fetcher, mock_penalty_box):
        """Test JWKS fetching when JSON parsing fails."""
        mock_fetcher.fetch.return_value = b"invalid-json"
        mock_penalty_box.is_penalized.return_value = False
        
        cache = SimpleJwksCache(fetcher=mock_fetcher, penalty_box=mock_penalty_box)
        jwks_uri = "https://example.com/jwks"
        
        with pytest.raises(JwksFetchError, match="Invalid JWKS response format"):
            cache._fetch_and_cache_jwks(jwks_uri)
        
        # URI should be penalized
        mock_penalty_box.penalize.assert_called_once_with(jwks_uri)
    
    @pytest.mark.asyncio
    async def test_fetch_and_cache_jwks_async_success(self, mock_fetcher, mock_penalty_box, sample_jwks_response):
        """Test successful async JWKS fetching and caching."""
        # Setup mocks
        mock_fetcher.fetch_async = AsyncMock(return_value=json.dumps(sample_jwks_response).encode('utf-8'))
        mock_penalty_box.is_penalized.return_value = False
        
        cache = SimpleJwksCache(fetcher=mock_fetcher, penalty_box=mock_penalty_box)
        jwks_uri = "https://example.com/jwks"
        
        # Fetch and cache
        await cache._fetch_and_cache_jwks_async(jwks_uri)
        
        # Verify cache was populated
        assert jwks_uri in cache._cache
        jwks_response = cache._cache[jwks_uri]
        assert len(jwks_response.keys) == 2
        
        # Verify penalty was cleared
        mock_penalty_box.clear_penalty.assert_called_once_with(jwks_uri)
    
    def test_get_jwk_cache_hit(self, mock_fetcher, sample_jwks_response):
        """Test get_jwk when key is found in cache."""
        cache = SimpleJwksCache(fetcher=mock_fetcher)
        jwks_uri = "https://example.com/jwks"
        
        # Pre-populate cache
        jwks_response = cache._parse_jwks_response(sample_jwks_response)
        cache._cache[jwks_uri] = jwks_response
        
        # Get JWK
        jwk = cache.get_jwk(jwks_uri, "test-key-1")
        assert jwk is not None
        assert jwk.kid == "test-key-1"
        
        # Fetcher should not be called
        mock_fetcher.fetch.assert_not_called()
    
    def test_get_jwk_cache_miss_then_hit(self, mock_fetcher, mock_penalty_box, sample_jwks_response):
        """Test get_jwk when key is not in cache, then found after fetch."""
        # Setup mocks
        mock_fetcher.fetch.return_value = json.dumps(sample_jwks_response).encode('utf-8')
        mock_penalty_box.is_penalized.return_value = False
        
        cache = SimpleJwksCache(fetcher=mock_fetcher, penalty_box=mock_penalty_box)
        jwks_uri = "https://example.com/jwks"
        
        # Get JWK (should trigger fetch)
        jwk = cache.get_jwk(jwks_uri, "test-key-1")
        assert jwk is not None
        assert jwk.kid == "test-key-1"
        
        # Fetcher should be called once
        mock_fetcher.fetch.assert_called_once_with(jwks_uri)
    
    def test_get_jwk_not_found(self, mock_fetcher, mock_penalty_box, sample_jwks_response):
        """Test get_jwk when key is not found even after fetch."""
        # Setup mocks
        mock_fetcher.fetch.return_value = json.dumps(sample_jwks_response).encode('utf-8')
        mock_penalty_box.is_penalized.return_value = False
        
        cache = SimpleJwksCache(fetcher=mock_fetcher, penalty_box=mock_penalty_box)
        jwks_uri = "https://example.com/jwks"
        
        # Get non-existent JWK
        jwk = cache.get_jwk(jwks_uri, "nonexistent-key")
        assert jwk is None
        
        # Fetcher should be called
        mock_fetcher.fetch.assert_called_once_with(jwks_uri)
    
    @pytest.mark.asyncio
    async def test_get_jwk_async_cache_hit(self, mock_fetcher, sample_jwks_response):
        """Test get_jwk_async when key is found in cache."""
        cache = SimpleJwksCache(fetcher=mock_fetcher)
        jwks_uri = "https://example.com/jwks"
        
        # Pre-populate cache
        jwks_response = cache._parse_jwks_response(sample_jwks_response)
        cache._cache[jwks_uri] = jwks_response
        
        # Get JWK
        jwk = await cache.get_jwk_async(jwks_uri, "test-key-1")
        assert jwk is not None
        assert jwk.kid == "test-key-1"
    
    @pytest.mark.asyncio
    async def test_get_jwk_async_cache_miss_then_hit(self, mock_fetcher, mock_penalty_box, sample_jwks_response):
        """Test get_jwk_async when key is not in cache, then found after fetch."""
        # Setup mocks
        mock_fetcher.fetch_async = AsyncMock(return_value=json.dumps(sample_jwks_response).encode('utf-8'))
        mock_penalty_box.is_penalized.return_value = False
        
        cache = SimpleJwksCache(fetcher=mock_fetcher, penalty_box=mock_penalty_box)
        jwks_uri = "https://example.com/jwks"
        
        # Get JWK (should trigger fetch)
        jwk = await cache.get_jwk_async(jwks_uri, "test-key-1")
        assert jwk is not None
        assert jwk.kid == "test-key-1"
        
        # Async fetcher should be called once
        mock_fetcher.fetch_async.assert_called_once_with(jwks_uri)
    
    def test_hydrate_cache(self, mock_fetcher, mock_penalty_box, sample_jwks_response):
        """Test cache hydration (pre-fetching)."""
        # Setup mocks
        mock_fetcher.fetch.return_value = json.dumps(sample_jwks_response).encode('utf-8')
        mock_penalty_box.is_penalized.return_value = False
        
        cache = SimpleJwksCache(fetcher=mock_fetcher, penalty_box=mock_penalty_box)
        jwks_uri = "https://example.com/jwks"
        
        # Hydrate cache
        cache.hydrate_cache(jwks_uri)
        
        # Verify cache was populated
        assert jwks_uri in cache._cache
        jwks_response = cache._cache[jwks_uri]
        assert len(jwks_response.keys) == 2
    
    @pytest.mark.asyncio
    async def test_hydrate_cache_async(self, mock_fetcher, mock_penalty_box, sample_jwks_response):
        """Test async cache hydration (pre-fetching)."""
        # Setup mocks
        mock_fetcher.fetch_async = AsyncMock(return_value=json.dumps(sample_jwks_response).encode('utf-8'))
        mock_penalty_box.is_penalized.return_value = False
        
        cache = SimpleJwksCache(fetcher=mock_fetcher, penalty_box=mock_penalty_box)
        jwks_uri = "https://example.com/jwks"
        
        # Hydrate cache
        await cache.hydrate_cache_async(jwks_uri)
        
        # Verify cache was populated
        assert jwks_uri in cache._cache
        jwks_response = cache._cache[jwks_uri]
        assert len(jwks_response.keys) == 2
    
    def test_thread_safety(self, mock_fetcher, mock_penalty_box, sample_jwks_response):
        """Test that SimpleJwksCache is thread-safe."""
        # Setup mocks
        mock_fetcher.fetch.return_value = json.dumps(sample_jwks_response).encode('utf-8')
        mock_penalty_box.is_penalized.return_value = False
        
        cache = SimpleJwksCache(fetcher=mock_fetcher, penalty_box=mock_penalty_box)
        jwks_uri = "https://example.com/jwks"
        results = []
        
        def get_jwk_worker():
            try:
                jwk = cache.get_jwk(jwks_uri, "test-key-1")
                results.append(jwk is not None)
            except Exception as e:
                results.append(False)
        
        # Run multiple threads
        threads = [threading.Thread(target=get_jwk_worker) for _ in range(10)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        
        # All threads should have succeeded
        assert all(results)
        assert len(results) == 10


class TestJwksCacheInterface:
    """Test cases for JwksCache abstract interface."""
    
    def test_abstract_methods(self):
        """Test that JwksCache cannot be instantiated directly."""
        with pytest.raises(TypeError):
            JwksCache()
    
    def test_simple_cache_implements_interface(self):
        """Test that SimpleJwksCache properly implements JwksCache interface."""
        cache = SimpleJwksCache()
        assert isinstance(cache, JwksCache)
        
        # Check that all abstract methods are implemented
        assert hasattr(cache, 'get_jwk')
        assert hasattr(cache, 'get_jwk_async')
        assert hasattr(cache, 'clear_cache')
        assert hasattr(cache, 'hydrate_cache')
        assert hasattr(cache, 'hydrate_cache_async')


@pytest.mark.integration
class TestJwksCacheIntegration:
    """Integration tests for JWKS cache with real HTTP fetcher."""
    
    def test_real_fetcher_integration(self):
        """Test SimpleJwksCache with real HttpFetcher (mocked network)."""
        with patch('aws_jwt_verify.http_fetcher.urlopen') as mock_urlopen:
            # Mock HTTP response
            mock_response = Mock()
            mock_response.read.return_value = json.dumps({
                "keys": [{
                    "kty": "RSA",
                    "kid": "integration-test-key",
                    "use": "sig",
                    "alg": "RS256",
                    "n": "test-modulus",
                    "e": "AQAB"
                }]
            }).encode('utf-8')
            mock_response.__enter__ = Mock(return_value=mock_response)
            mock_response.__exit__ = Mock(return_value=None)
            mock_urlopen.return_value = mock_response
            
            # Test with real fetcher
            cache = SimpleJwksCache()
            jwks_uri = "https://example.com/.well-known/jwks.json"
            
            jwk = cache.get_jwk(jwks_uri, "integration-test-key")
            assert jwk is not None
            assert jwk.kid == "integration-test-key"
            assert jwk.kty == "RSA"
    
    @pytest.mark.slow
    def test_ttl_expiration_integration(self):
        """Test TTL expiration with real timing."""
        cache = SimpleJwksCache(cache_ttl=1)  # 1 second TTL
        jwks_uri = "https://example.com/jwks"
        
        # Create sample JWKS response
        sample_jwks = {
            "keys": [{
                "kty": "RSA",
                "kid": "test-key",
                "use": "sig",
                "alg": "RS256",
                "n": "test-modulus",
                "e": "AQAB"
            }]
        }
        
        # Mock successful fetch that actually populates cache
        def mock_fetch_side_effect(uri):
            jwks_response = cache._parse_jwks_response(sample_jwks)
            cache._cache[uri] = jwks_response
        
        with patch.object(cache, '_fetch_and_cache_jwks', side_effect=mock_fetch_side_effect) as mock_fetch:
            # First call should trigger fetch
            jwk = cache.get_jwk(jwks_uri, "test-key")
            assert jwk is not None
            assert mock_fetch.call_count == 1
            
            # Second call within TTL should not trigger fetch
            jwk = cache.get_jwk(jwks_uri, "test-key")
            assert jwk is not None
            assert mock_fetch.call_count == 1
            
            # Wait for TTL to expire
            time.sleep(1.1)
            
            # Third call after TTL should trigger fetch again
            jwk = cache.get_jwk(jwks_uri, "test-key")
            assert jwk is not None
            assert mock_fetch.call_count == 2
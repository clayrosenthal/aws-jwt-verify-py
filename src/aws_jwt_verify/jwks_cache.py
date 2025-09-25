"""
JWKS Caching System

This module provides JWKS (JSON Web Key Set) caching capabilities with TTL management,
penalty box for rate limiting, and both synchronous and asynchronous support.
"""

import json
import time
import threading
from abc import ABC, abstractmethod
from typing import Dict, Optional, Any
from urllib.parse import urlparse

from .models import JwkKey, JwksResponse
from .http_fetcher import HttpFetcher
from .exceptions import JwksFetchError, JwkNotFoundError
from .performance import get_global_performance_monitor, get_global_concurrent_handler


class JwksCache(ABC):
    """
    Abstract base class for JWKS caching implementations.
    
    Provides interface for both synchronous and asynchronous JWKS operations
    with support for caching, cache invalidation, and cache pre-loading.
    """
    
    @abstractmethod
    def get_jwk(self, jwks_uri: str, kid: str) -> Optional[JwkKey]:
        """
        Get JWK by key ID from the specified JWKS URI.
        
        Args:
            jwks_uri: The JWKS endpoint URI
            kid: The key ID to retrieve
            
        Returns:
            JwkKey if found, None if not found
            
        Raises:
            JwksFetchError: If JWKS fetching fails
        """
        pass
    
    @abstractmethod
    async def get_jwk_async(self, jwks_uri: str, kid: str) -> Optional[JwkKey]:
        """
        Asynchronously get JWK by key ID from the specified JWKS URI.
        
        Args:
            jwks_uri: The JWKS endpoint URI
            kid: The key ID to retrieve
            
        Returns:
            JwkKey if found, None if not found
            
        Raises:
            JwksFetchError: If JWKS fetching fails
        """
        pass
    
    @abstractmethod
    def clear_cache(self, jwks_uri: Optional[str] = None) -> None:
        """
        Clear cached JWKS data.
        
        Args:
            jwks_uri: Specific URI to clear, or None to clear all cached data
        """
        pass
    
    @abstractmethod
    def hydrate_cache(self, jwks_uri: str) -> None:
        """
        Pre-fetch and cache JWKS from the specified URI.
        
        Args:
            jwks_uri: The JWKS endpoint URI to pre-fetch
            
        Raises:
            JwksFetchError: If JWKS fetching fails
        """
        pass
    
    @abstractmethod
    async def hydrate_cache_async(self, jwks_uri: str) -> None:
        """
        Asynchronously pre-fetch and cache JWKS from the specified URI.
        
        Args:
            jwks_uri: The JWKS endpoint URI to pre-fetch
            
        Raises:
            JwksFetchError: If JWKS fetching fails
        """
        pass


class PenaltyBox:
    """
    Rate limiting mechanism to prevent excessive JWKS fetching after failures.
    
    Implements a penalty system where URIs that fail to fetch are temporarily
    blocked from further attempts to prevent cascading failures and reduce load.
    """
    
    def __init__(self, penalty_duration: int = 300):
        """
        Initialize penalty box.
        
        Args:
            penalty_duration: Duration in seconds to penalize failed URIs (default: 5 minutes)
        """
        self.penalty_duration = penalty_duration
        self._penalties: Dict[str, float] = {}
        self._lock = threading.Lock()
    
    def is_penalized(self, uri: str) -> bool:
        """
        Check if a URI is currently penalized.
        
        Args:
            uri: The URI to check
            
        Returns:
            True if the URI is penalized, False otherwise
        """
        with self._lock:
            penalty_time = self._penalties.get(uri)
            if penalty_time is None:
                return False
            
            # Check if penalty has expired
            if time.time() - penalty_time >= self.penalty_duration:
                del self._penalties[uri]
                return False
            
            return True
    
    def penalize(self, uri: str) -> None:
        """
        Add a URI to the penalty box.
        
        Args:
            uri: The URI to penalize
        """
        with self._lock:
            self._penalties[uri] = time.time()
    
    def clear_penalty(self, uri: str) -> None:
        """
        Remove a URI from the penalty box.
        
        Args:
            uri: The URI to clear from penalties
        """
        with self._lock:
            self._penalties.pop(uri, None)
    
    def clear_all_penalties(self) -> None:
        """Clear all penalties."""
        with self._lock:
            self._penalties.clear()


class SimpleJwksCache(JwksCache):
    """
    Simple in-memory JWKS cache implementation with TTL management.
    
    Provides thread-safe caching of JWKS with automatic expiration,
    penalty box integration, and support for cache refresh on key miss.
    Enhanced with performance monitoring and concurrent request handling.
    """
    
    def __init__(self, 
                 fetcher: Optional[HttpFetcher] = None,
                 penalty_box: Optional[PenaltyBox] = None,
                 cache_ttl: int = 3600,
                 enable_performance_monitoring: bool = True):
        """
        Initialize simple JWKS cache.
        
        Args:
            fetcher: HTTP fetcher instance (creates default if None)
            penalty_box: Penalty box instance (creates default if None)
            cache_ttl: Cache TTL in seconds (default: 1 hour)
            enable_performance_monitoring: Enable performance monitoring
        """
        self.fetcher = fetcher or HttpFetcher()
        self.penalty_box = penalty_box or PenaltyBox()
        self.cache_ttl = cache_ttl
        self.enable_performance_monitoring = enable_performance_monitoring
        self._cache: Dict[str, JwksResponse] = {}
        self._lock = threading.RLock()  # Reentrant lock for nested calls
        
        # Performance monitoring
        if self.enable_performance_monitoring:
            self._performance_monitor = get_global_performance_monitor()
            self._concurrent_handler = get_global_concurrent_handler()
        else:
            self._performance_monitor = None
            self._concurrent_handler = None
    
    def get_jwk(self, jwks_uri: str, kid: str) -> Optional[JwkKey]:
        """
        Get JWK by key ID, fetching JWKS if not cached or expired.
        
        Args:
            jwks_uri: The JWKS endpoint URI
            kid: The key ID to retrieve
            
        Returns:
            JwkKey if found, None if not found
            
        Raises:
            JwksFetchError: If JWKS fetching fails
        """
        self._validate_inputs(jwks_uri, kid)
        
        # Performance monitoring context
        if self._performance_monitor:
            with self._performance_monitor.measure_operation("jwks_cache_get"):
                return self._get_jwk_internal(jwks_uri, kid)
        else:
            return self._get_jwk_internal(jwks_uri, kid)
    
    def _get_jwk_internal(self, jwks_uri: str, kid: str) -> Optional[JwkKey]:
        """Internal JWK retrieval with performance tracking."""
        # First, try to get from cache
        jwk = self._get_jwk_from_cache(jwks_uri, kid)
        if jwk is not None:
            # Cache hit - update performance metrics
            if self._performance_monitor:
                from .performance import PerformanceMetrics
                self._performance_monitor._record_metric(
                    PerformanceMetrics(
                        operation="jwks_cache_hit",
                        duration_ms=0.0,  # Minimal duration for cache hit
                        success=True,
                        cache_hit=True
                    )
                )
            return jwk
        
        # Not in cache or expired, try to fetch
        fetch_required = True
        if self._performance_monitor:
            with self._performance_monitor.measure_operation("jwks_fetch", jwks_fetch=True):
                self._fetch_and_cache_jwks(jwks_uri)
        else:
            self._fetch_and_cache_jwks(jwks_uri)
        
        # Try again from cache after fetch
        return self._get_jwk_from_cache(jwks_uri, kid)
    
    async def get_jwk_async(self, jwks_uri: str, kid: str) -> Optional[JwkKey]:
        """
        Asynchronously get JWK by key ID, fetching JWKS if not cached or expired.
        
        Args:
            jwks_uri: The JWKS endpoint URI
            kid: The key ID to retrieve
            
        Returns:
            JwkKey if found, None if not found
            
        Raises:
            JwksFetchError: If JWKS fetching fails
        """
        self._validate_inputs(jwks_uri, kid)
        
        # First, try to get from cache
        jwk = self._get_jwk_from_cache(jwks_uri, kid)
        if jwk is not None:
            return jwk
        
        # Not in cache or expired, try to fetch
        await self._fetch_and_cache_jwks_async(jwks_uri)
        
        # Try again from cache after fetch
        return self._get_jwk_from_cache(jwks_uri, kid)
    
    def clear_cache(self, jwks_uri: Optional[str] = None) -> None:
        """
        Clear cached JWKS data.
        
        Args:
            jwks_uri: Specific URI to clear, or None to clear all cached data
        """
        with self._lock:
            if jwks_uri is None:
                self._cache.clear()
            else:
                self._cache.pop(jwks_uri, None)
    
    def hydrate_cache(self, jwks_uri: str) -> None:
        """
        Pre-fetch and cache JWKS from the specified URI.
        
        Args:
            jwks_uri: The JWKS endpoint URI to pre-fetch
            
        Raises:
            JwksFetchError: If JWKS fetching fails
        """
        self._validate_uri(jwks_uri)
        self._fetch_and_cache_jwks(jwks_uri)
    
    async def hydrate_cache_async(self, jwks_uri: str) -> None:
        """
        Asynchronously pre-fetch and cache JWKS from the specified URI.
        
        Args:
            jwks_uri: The JWKS endpoint URI to pre-fetch
            
        Raises:
            JwksFetchError: If JWKS fetching fails
        """
        self._validate_uri(jwks_uri)
        await self._fetch_and_cache_jwks_async(jwks_uri)
    
    def _validate_inputs(self, jwks_uri: str, kid: str) -> None:
        """Validate input parameters."""
        self._validate_uri(jwks_uri)
        if not kid or not isinstance(kid, str):
            raise ValueError("Key ID (kid) must be a non-empty string")
    
    def _validate_uri(self, jwks_uri: str) -> None:
        """Validate JWKS URI."""
        if not jwks_uri or not isinstance(jwks_uri, str):
            raise ValueError("JWKS URI must be a non-empty string")
        
        try:
            parsed = urlparse(jwks_uri)
            if not parsed.scheme or not parsed.netloc:
                raise ValueError("Invalid JWKS URI format")
        except Exception as e:
            raise ValueError(f"Invalid JWKS URI: {e}")
    
    def _get_jwk_from_cache(self, jwks_uri: str, kid: str) -> Optional[JwkKey]:
        """
        Get JWK from cache if available and not expired.
        
        Args:
            jwks_uri: The JWKS endpoint URI
            kid: The key ID to retrieve
            
        Returns:
            JwkKey if found and not expired, None otherwise
        """
        with self._lock:
            jwks_response = self._cache.get(jwks_uri)
            if jwks_response is None:
                return None
            
            # Check if cache entry has expired
            if time.time() - jwks_response.cache_time > jwks_response.ttl:
                del self._cache[jwks_uri]
                return None
            
            # Find the key with matching kid
            for jwk in jwks_response.keys:
                if jwk.kid == kid:
                    return jwk
            
            return None
    
    def _fetch_and_cache_jwks(self, jwks_uri: str) -> None:
        """
        Fetch JWKS from URI and cache the result with concurrent request handling.
        
        Args:
            jwks_uri: The JWKS endpoint URI
            
        Raises:
            JwksFetchError: If fetching fails or URI is penalized
        """
        # Check penalty box
        if self.penalty_box.is_penalized(jwks_uri):
            raise JwksFetchError(f"JWKS URI is temporarily penalized: {jwks_uri}", jwks_uri)
        
        # Use concurrent request handler to prevent duplicate fetches
        if self._concurrent_handler:
            with self._concurrent_handler.limit_concurrent_jwks_fetch(jwks_uri):
                self._perform_jwks_fetch(jwks_uri)
        else:
            self._perform_jwks_fetch(jwks_uri)
    
    def _perform_jwks_fetch(self, jwks_uri: str) -> None:
        """Perform the actual JWKS fetch operation."""
        try:
            # Check cache again in case another thread fetched it
            with self._lock:
                cached_response = self._cache.get(jwks_uri)
                if cached_response and time.time() - cached_response.cache_time <= cached_response.ttl:
                    # Another thread already fetched fresh data
                    return
            
            # Fetch JWKS data
            response_data = self.fetcher.fetch(jwks_uri)
            jwks_data = json.loads(response_data.decode('utf-8'))
            
            # Parse and validate JWKS
            jwks_response = self._parse_jwks_response(jwks_data)
            
            # Cache the result
            with self._lock:
                self._cache[jwks_uri] = jwks_response
            
            # Clear penalty on successful fetch
            self.penalty_box.clear_penalty(jwks_uri)
            
        except Exception as e:
            # Add to penalty box on failure
            self.penalty_box.penalize(jwks_uri)
            
            if isinstance(e, JwksFetchError):
                raise
            elif isinstance(e, json.JSONDecodeError):
                raise JwksFetchError(
                    f"Invalid JWKS response format - not valid JSON: {str(e)}. "
                    f"Response may be HTML error page or malformed JSON. "
                    f"Check if the JWKS URI is correct and accessible: {jwks_uri}",
                    jwks_uri
                )
            elif isinstance(e, ValueError):
                raise JwksFetchError(
                    f"Invalid JWKS response content: {str(e)}. "
                    f"The response was valid JSON but does not contain expected JWKS structure. "
                    f"Expected 'keys' array with JWK objects. URI: {jwks_uri}",
                    jwks_uri
                )
            else:
                # Include more context for debugging network/HTTP errors
                error_type = type(e).__name__
                raise JwksFetchError(
                    f"Failed to fetch JWKS from {jwks_uri}: {error_type}: {str(e)}. "
                    f"This could be due to network connectivity issues, DNS resolution problems, "
                    f"SSL/TLS certificate issues, or the JWKS endpoint being unavailable. "
                    f"Verify the URI is correct and accessible.",
                    jwks_uri
                )
    
    async def _fetch_and_cache_jwks_async(self, jwks_uri: str) -> None:
        """
        Asynchronously fetch JWKS from URI and cache the result.
        
        Args:
            jwks_uri: The JWKS endpoint URI
            
        Raises:
            JwksFetchError: If fetching fails or URI is penalized
        """
        # Check penalty box
        if self.penalty_box.is_penalized(jwks_uri):
            raise JwksFetchError(f"JWKS URI is temporarily penalized: {jwks_uri}", jwks_uri)
        
        try:
            # Fetch JWKS data
            response_data = await self.fetcher.fetch_async(jwks_uri)
            jwks_data = json.loads(response_data.decode('utf-8'))
            
            # Parse and validate JWKS
            jwks_response = self._parse_jwks_response(jwks_data)
            
            # Cache the result
            with self._lock:
                self._cache[jwks_uri] = jwks_response
            
            # Clear penalty on successful fetch
            self.penalty_box.clear_penalty(jwks_uri)
            
        except Exception as e:
            # Add to penalty box on failure
            self.penalty_box.penalize(jwks_uri)
            
            if isinstance(e, JwksFetchError):
                raise
            elif isinstance(e, json.JSONDecodeError):
                raise JwksFetchError(
                    f"Invalid JWKS response format - not valid JSON: {str(e)}. "
                    f"Response may be HTML error page or malformed JSON. "
                    f"Check if the JWKS URI is correct and accessible: {jwks_uri}",
                    jwks_uri
                )
            elif isinstance(e, ValueError):
                raise JwksFetchError(
                    f"Invalid JWKS response content: {str(e)}. "
                    f"The response was valid JSON but does not contain expected JWKS structure. "
                    f"Expected 'keys' array with JWK objects. URI: {jwks_uri}",
                    jwks_uri
                )
            else:
                # Include more context for debugging network/HTTP errors
                error_type = type(e).__name__
                raise JwksFetchError(
                    f"Failed to fetch JWKS from {jwks_uri}: {error_type}: {str(e)}. "
                    f"This could be due to network connectivity issues, DNS resolution problems, "
                    f"SSL/TLS certificate issues, or the JWKS endpoint being unavailable. "
                    f"Verify the URI is correct and accessible.",
                    jwks_uri
                )
    
    def _parse_jwks_response(self, jwks_data: Dict[str, Any]) -> JwksResponse:
        """
        Parse JWKS response data into JwksResponse object.
        
        Args:
            jwks_data: Raw JWKS data from JSON response
            
        Returns:
            JwksResponse object with parsed keys
            
        Raises:
            ValueError: If JWKS format is invalid
        """
        if not isinstance(jwks_data, dict):
            raise ValueError("JWKS response must be a JSON object")
        
        if 'keys' not in jwks_data:
            raise ValueError("JWKS response must contain 'keys' field")
        
        keys_data = jwks_data['keys']
        if not isinstance(keys_data, list):
            raise ValueError("JWKS 'keys' field must be an array")
        
        # Parse each key
        keys = []
        for key_data in keys_data:
            if not isinstance(key_data, dict):
                raise ValueError("Each JWKS key must be a JSON object")
            
            try:
                jwk = JwkKey(
                    kty=key_data.get('kty', ''),
                    kid=key_data.get('kid', ''),
                    use=key_data.get('use'),
                    alg=key_data.get('alg'),
                    n=key_data.get('n'),
                    e=key_data.get('e'),
                    x=key_data.get('x'),
                    y=key_data.get('y'),
                    crv=key_data.get('crv'),
                    raw_jwk=key_data
                )
                keys.append(jwk)
            except ValueError as e:
                # Skip invalid keys but log the issue
                continue
        
        if not keys:
            raise ValueError("JWKS response contains no valid keys")
        
        return JwksResponse(
            keys=keys,
            cache_time=time.time(),
            ttl=self.cache_ttl
        )
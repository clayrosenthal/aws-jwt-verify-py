"""
HTTP Fetcher for JWKS Retrieval

This module provides HTTP fetching capabilities for retrieving JWKS from remote endpoints.
It supports both synchronous and asynchronous operations with proper error handling,
timeout, and retry logic.
"""

import json
import time
from typing import Optional
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError
from urllib.parse import urlparse

from .exceptions import JwksFetchError


class HttpFetcher:
    """
    HTTP fetcher for JWKS retrieval with timeout and retry logic.
    
    Provides both synchronous and asynchronous methods for fetching JWKS
    from remote endpoints with proper error handling and network failure recovery.
    """
    
    def __init__(self, timeout: int = 30, max_retries: int = 3):
        """
        Initialize HTTP fetcher.
        
        Args:
            timeout: Request timeout in seconds (default: 30)
            max_retries: Maximum number of retry attempts (default: 3)
        """
        self.timeout = timeout
        self.max_retries = max_retries
        self._user_agent = "aws-jwt-verify-py/0.1.0"
    
    def fetch(self, url: str) -> bytes:
        """
        Synchronous HTTP fetch using urllib.
        
        Args:
            url: The URL to fetch
            
        Returns:
            Response body as bytes
            
        Raises:
            JwksFetchError: If the request fails after all retries
        """
        self._validate_url(url)
        
        last_error = None
        
        for attempt in range(self.max_retries + 1):
            try:
                return self._make_request(url)
            except Exception as e:
                last_error = e
                
                # Don't retry on certain errors
                if isinstance(e, HTTPError) and e.code in (400, 401, 403, 404):
                    break
                
                # Don't retry on the last attempt
                if attempt == self.max_retries:
                    break
                
                # Wait before retrying (exponential backoff)
                if attempt < self.max_retries:
                    wait_time = 2 ** attempt  # 1s, 2s, 4s
                    time.sleep(wait_time)
        
        # Convert the last error to JwksFetchError
        self._handle_error(url, last_error)
    
    async def fetch_async(self, url: str) -> bytes:
        """
        Asynchronous HTTP fetch using aiohttp (optional dependency).
        
        Args:
            url: The URL to fetch
            
        Returns:
            Response body as bytes
            
        Raises:
            JwksFetchError: If the request fails after all retries
            ImportError: If aiohttp is not available
        """
        try:
            import aiohttp
            import asyncio
        except ImportError:
            raise ImportError(
                "aiohttp is required for async HTTP fetching. "
                "Install it with: pip install aiohttp"
            )
        
        self._validate_url(url)
        
        last_error = None
        
        for attempt in range(self.max_retries + 1):
            try:
                return await self._make_request_async(url, aiohttp)
            except Exception as e:
                last_error = e
                
                # Don't retry on certain errors
                if hasattr(e, 'status') and e.status in (400, 401, 403, 404):
                    break
                
                # Don't retry on the last attempt
                if attempt == self.max_retries:
                    break
                
                # Wait before retrying (exponential backoff)
                if attempt < self.max_retries:
                    wait_time = 2 ** attempt  # 1s, 2s, 4s
                    await asyncio.sleep(wait_time)
        
        # Convert the last error to JwksFetchError
        self._handle_error(url, last_error)
    
    def _validate_url(self, url: str) -> None:
        """
        Validate URL format and scheme.
        
        Args:
            url: URL to validate
            
        Raises:
            JwksFetchError: If URL is invalid
        """
        if not url or not isinstance(url, str):
            raise JwksFetchError("Invalid URL: URL must be a non-empty string", url)
        
        try:
            parsed = urlparse(url)
            if not parsed.scheme or not parsed.netloc:
                raise JwksFetchError("Invalid URL: Missing scheme or netloc", url)
            
            if parsed.scheme not in ('http', 'https'):
                raise JwksFetchError(f"Invalid URL scheme: {parsed.scheme}. Only http and https are supported", url)
                
        except Exception as e:
            if isinstance(e, JwksFetchError):
                raise
            raise JwksFetchError(f"Invalid URL format: {e}", url)
    
    def _make_request(self, url: str) -> bytes:
        """
        Make synchronous HTTP request.
        
        Args:
            url: URL to fetch
            
        Returns:
            Response body as bytes
            
        Raises:
            HTTPError, URLError: Network or HTTP errors
        """
        request = Request(url)
        request.add_header('User-Agent', self._user_agent)
        request.add_header('Accept', 'application/json')
        
        with urlopen(request, timeout=self.timeout) as response:
            return response.read()
    
    async def _make_request_async(self, url: str, aiohttp) -> bytes:
        """
        Make asynchronous HTTP request.
        
        Args:
            url: URL to fetch
            aiohttp: aiohttp module
            
        Returns:
            Response body as bytes
            
        Raises:
            aiohttp.ClientError: Network or HTTP errors
        """
        headers = {
            'User-Agent': self._user_agent,
            'Accept': 'application/json'
        }
        
        timeout = aiohttp.ClientTimeout(total=self.timeout)
        
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(url, headers=headers) as response:
                response.raise_for_status()
                return await response.read()
    
    def _handle_error(self, url: str, error: Exception) -> None:
        """
        Convert various errors to JwksFetchError.
        
        Args:
            url: The URL that failed
            error: The original error
            
        Raises:
            JwksFetchError: Always raises with appropriate error message
        """
        if isinstance(error, HTTPError):
            raise JwksFetchError(
                f"HTTP error {error.code}: {error.reason}",
                url,
                error.code
            )
        elif isinstance(error, URLError):
            if hasattr(error, 'reason'):
                raise JwksFetchError(f"Network error: {error.reason}", url)
            else:
                raise JwksFetchError(f"Network error: {error}", url)
        elif isinstance(error, OSError):
            # Covers socket errors, timeout errors, etc.
            raise JwksFetchError(f"Network error: {error}", url)
        else:
            # Handle aiohttp errors and other exceptions
            error_name = type(error).__name__
            raise JwksFetchError(f"{error_name}: {error}", url)
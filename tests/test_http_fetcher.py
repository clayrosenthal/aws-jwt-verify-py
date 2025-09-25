"""
Tests for HTTP Fetcher functionality.

This module tests the HttpFetcher class with various scenarios including
successful requests, network failures, HTTP errors, and retry logic.
"""

import json
import pytest
from unittest.mock import Mock, patch, MagicMock, AsyncMock
from urllib.error import HTTPError, URLError
import socket
import time

from aws_jwt_verify.http_fetcher import HttpFetcher
from aws_jwt_verify.exceptions import JwksFetchError


class TestHttpFetcher:
    """Test cases for HttpFetcher class."""
    
    def test_init_default_values(self):
        """Test HttpFetcher initialization with default values."""
        fetcher = HttpFetcher()
        assert fetcher.timeout == 30
        assert fetcher.max_retries == 3
        assert fetcher._user_agent == "aws-jwt-verify-py/0.1.0"
    
    def test_init_custom_values(self):
        """Test HttpFetcher initialization with custom values."""
        fetcher = HttpFetcher(timeout=60, max_retries=5)
        assert fetcher.timeout == 60
        assert fetcher.max_retries == 5
    
    def test_validate_url_valid_https(self):
        """Test URL validation with valid HTTPS URL."""
        fetcher = HttpFetcher()
        # Should not raise any exception
        fetcher._validate_url("https://example.com/jwks.json")
    
    def test_validate_url_valid_http(self):
        """Test URL validation with valid HTTP URL."""
        fetcher = HttpFetcher()
        # Should not raise any exception
        fetcher._validate_url("http://example.com/jwks.json")
    
    def test_validate_url_empty_string(self):
        """Test URL validation with empty string."""
        fetcher = HttpFetcher()
        with pytest.raises(JwksFetchError) as exc_info:
            fetcher._validate_url("")
        assert "Invalid URL: URL must be a non-empty string" in str(exc_info.value)
    
    def test_validate_url_none(self):
        """Test URL validation with None."""
        fetcher = HttpFetcher()
        with pytest.raises(JwksFetchError) as exc_info:
            fetcher._validate_url(None)
        assert "Invalid URL: URL must be a non-empty string" in str(exc_info.value)
    
    def test_validate_url_invalid_scheme(self):
        """Test URL validation with invalid scheme."""
        fetcher = HttpFetcher()
        with pytest.raises(JwksFetchError) as exc_info:
            fetcher._validate_url("ftp://example.com/jwks.json")
        assert "Invalid URL scheme: ftp" in str(exc_info.value)
    
    def test_validate_url_no_scheme(self):
        """Test URL validation with missing scheme."""
        fetcher = HttpFetcher()
        with pytest.raises(JwksFetchError) as exc_info:
            fetcher._validate_url("example.com/jwks.json")
        assert "Invalid URL: Missing scheme or netloc" in str(exc_info.value)
    
    def test_validate_url_no_netloc(self):
        """Test URL validation with missing netloc."""
        fetcher = HttpFetcher()
        with pytest.raises(JwksFetchError) as exc_info:
            fetcher._validate_url("https:///jwks.json")
        assert "Invalid URL: Missing scheme or netloc" in str(exc_info.value)


class TestHttpFetcherSyncRequests:
    """Test cases for synchronous HTTP requests."""
    
    @patch('aws_jwt_verify.http_fetcher.urlopen')
    def test_fetch_success(self, mock_urlopen):
        """Test successful HTTP fetch."""
        # Mock response
        mock_response = Mock()
        mock_response.read.return_value = b'{"keys": []}'
        mock_response.__enter__ = Mock(return_value=mock_response)
        mock_response.__exit__ = Mock(return_value=None)
        mock_urlopen.return_value = mock_response
        
        fetcher = HttpFetcher()
        result = fetcher.fetch("https://example.com/jwks.json")
        
        assert result == b'{"keys": []}'
        mock_urlopen.assert_called_once()
        
        # Verify request headers
        call_args = mock_urlopen.call_args
        request = call_args[0][0]
        assert request.get_header('User-agent') == "aws-jwt-verify-py/0.1.0"
        assert request.get_header('Accept') == "application/json"
    
    @patch('aws_jwt_verify.http_fetcher.urlopen')
    def test_fetch_http_error_404(self, mock_urlopen):
        """Test HTTP 404 error (should not retry)."""
        mock_urlopen.side_effect = HTTPError(
            url="https://example.com/jwks.json",
            code=404,
            msg="Not Found",
            hdrs=None,
            fp=None
        )
        
        fetcher = HttpFetcher()
        with pytest.raises(JwksFetchError) as exc_info:
            fetcher.fetch("https://example.com/jwks.json")
        
        assert "HTTP error 404: Not Found" in str(exc_info.value)
        assert exc_info.value.status_code == 404
        # Should only be called once (no retries for 404)
        mock_urlopen.assert_called_once()
    
    @patch('aws_jwt_verify.http_fetcher.urlopen')
    def test_fetch_http_error_500_with_retries(self, mock_urlopen):
        """Test HTTP 500 error with retries."""
        mock_urlopen.side_effect = HTTPError(
            url="https://example.com/jwks.json",
            code=500,
            msg="Internal Server Error",
            hdrs=None,
            fp=None
        )
        
        fetcher = HttpFetcher(max_retries=2)
        
        with patch('time.sleep') as mock_sleep:
            with pytest.raises(JwksFetchError) as exc_info:
                fetcher.fetch("https://example.com/jwks.json")
        
        assert "HTTP error 500: Internal Server Error" in str(exc_info.value)
        assert exc_info.value.status_code == 500
        # Should be called 3 times (initial + 2 retries)
        assert mock_urlopen.call_count == 3
        # Should sleep twice (between retries)
        assert mock_sleep.call_count == 2
        mock_sleep.assert_any_call(1)  # First retry: 2^0 = 1
        mock_sleep.assert_any_call(2)  # Second retry: 2^1 = 2
    
    @patch('aws_jwt_verify.http_fetcher.urlopen')
    def test_fetch_url_error(self, mock_urlopen):
        """Test URLError (network error)."""
        mock_urlopen.side_effect = URLError("Connection refused")
        
        fetcher = HttpFetcher(max_retries=1)
        
        with patch('time.sleep'):
            with pytest.raises(JwksFetchError) as exc_info:
                fetcher.fetch("https://example.com/jwks.json")
        
        assert "Network error: Connection refused" in str(exc_info.value)
        # Should be called 2 times (initial + 1 retry)
        assert mock_urlopen.call_count == 2
    
    @patch('aws_jwt_verify.http_fetcher.urlopen')
    def test_fetch_socket_error(self, mock_urlopen):
        """Test socket error (OSError)."""
        mock_urlopen.side_effect = socket.timeout("Socket timeout")
        
        fetcher = HttpFetcher(max_retries=1)
        
        with patch('time.sleep'):
            with pytest.raises(JwksFetchError) as exc_info:
                fetcher.fetch("https://example.com/jwks.json")
        
        assert "Network error: Socket timeout" in str(exc_info.value)
        # Should be called 2 times (initial + 1 retry)
        assert mock_urlopen.call_count == 2
    
    @patch('aws_jwt_verify.http_fetcher.urlopen')
    def test_fetch_success_after_retry(self, mock_urlopen):
        """Test successful fetch after initial failure."""
        # First call fails, second succeeds
        mock_response = Mock()
        mock_response.read.return_value = b'{"keys": []}'
        mock_response.__enter__ = Mock(return_value=mock_response)
        mock_response.__exit__ = Mock(return_value=None)
        
        mock_urlopen.side_effect = [
            URLError("Temporary failure"),
            mock_response
        ]
        
        fetcher = HttpFetcher(max_retries=2)
        
        with patch('time.sleep') as mock_sleep:
            result = fetcher.fetch("https://example.com/jwks.json")
        
        assert result == b'{"keys": []}'
        assert mock_urlopen.call_count == 2
        mock_sleep.assert_called_once_with(1)  # 2^0 = 1
    
    def test_fetch_invalid_url(self):
        """Test fetch with invalid URL."""
        fetcher = HttpFetcher()
        
        with pytest.raises(JwksFetchError) as exc_info:
            fetcher.fetch("invalid-url")
        
        assert "Invalid URL: Missing scheme or netloc" in str(exc_info.value)


class TestHttpFetcherAsyncRequests:
    """Test cases for asynchronous HTTP requests."""
    
    @pytest.mark.asyncio
    async def test_fetch_async_aiohttp_not_available(self):
        """Test async fetch when aiohttp is not available."""
        fetcher = HttpFetcher()
        
        with patch('builtins.__import__', side_effect=ImportError("No module named 'aiohttp'")):
            with pytest.raises(ImportError) as exc_info:
                await fetcher.fetch_async("https://example.com/jwks.json")
        
        assert "aiohttp is required for async HTTP fetching" in str(exc_info.value)
    
    @pytest.mark.asyncio
    async def test_fetch_async_success(self):
        """Test successful async HTTP fetch."""
        # Create a simple mock that works with async context managers
        mock_aiohttp = Mock()
        
        # Mock the response
        mock_response = Mock()
        mock_response.read = AsyncMock(return_value=b'{"keys": []}')
        mock_response.raise_for_status = Mock()
        
        # Mock the session
        mock_session = Mock()
        mock_session.get = Mock(return_value=mock_response)
        
        # Set up the context managers to return the mocked objects
        mock_aiohttp.ClientSession = Mock(return_value=mock_session)
        mock_aiohttp.ClientTimeout = Mock()
        
        fetcher = HttpFetcher()
        
        # Patch the _make_request_async method directly to avoid complex mocking
        async def mock_make_request_async(url, aiohttp_module):
            # Verify the method is called with correct parameters
            assert url == "https://example.com/jwks.json"
            return b'{"keys": []}'
        
        with patch.dict('sys.modules', {'aiohttp': mock_aiohttp}):
            with patch.object(fetcher, '_make_request_async', side_effect=mock_make_request_async):
                result = await fetcher.fetch_async("https://example.com/jwks.json")
        
        assert result == b'{"keys": []}'
    
    @pytest.mark.asyncio
    async def test_fetch_async_http_error_with_retries(self):
        """Test async HTTP error with retries."""
        mock_aiohttp = Mock()
        
        # Create an exception with status attribute
        http_error = Exception("HTTP 500")
        http_error.status = 500
        
        fetcher = HttpFetcher(max_retries=1)
        
        # Mock _make_request_async to always raise the error
        async def mock_make_request_async(url, aiohttp_module):
            raise http_error
        
        with patch.dict('sys.modules', {'aiohttp': mock_aiohttp}):
            with patch.object(fetcher, '_make_request_async', side_effect=mock_make_request_async):
                with patch('asyncio.sleep') as mock_sleep:
                    with pytest.raises(JwksFetchError) as exc_info:
                        await fetcher.fetch_async("https://example.com/jwks.json")
        
        assert "Exception: HTTP 500" in str(exc_info.value)
        # Should sleep once between retries
        mock_sleep.assert_called_once_with(1)  # 2^0 = 1
    
    @pytest.mark.asyncio
    async def test_fetch_async_no_retry_on_404(self):
        """Test async fetch doesn't retry on 404."""
        mock_aiohttp = Mock()
        
        # Create an exception with status attribute
        http_error = Exception("HTTP 404")
        http_error.status = 404
        
        fetcher = HttpFetcher(max_retries=2)
        
        call_count = 0
        async def mock_make_request_async(url, aiohttp_module):
            nonlocal call_count
            call_count += 1
            raise http_error
        
        with patch.dict('sys.modules', {'aiohttp': mock_aiohttp}):
            with patch.object(fetcher, '_make_request_async', side_effect=mock_make_request_async):
                with pytest.raises(JwksFetchError):
                    await fetcher.fetch_async("https://example.com/jwks.json")
        
        # Should only be called once (no retries for 404)
        assert call_count == 1
    
    @pytest.mark.asyncio
    async def test_fetch_async_invalid_url(self):
        """Test async fetch with invalid URL."""
        fetcher = HttpFetcher()
        
        # Mock aiohttp to be available but not used due to invalid URL
        mock_aiohttp = Mock()
        
        with patch.dict('sys.modules', {'aiohttp': mock_aiohttp}):
            with pytest.raises(JwksFetchError) as exc_info:
                await fetcher.fetch_async("invalid-url")
        
        assert "Invalid URL: Missing scheme or netloc" in str(exc_info.value)


class TestHttpFetcherErrorHandling:
    """Test cases for error handling and edge cases."""
    
    def test_handle_error_http_error(self):
        """Test error handling for HTTPError."""
        fetcher = HttpFetcher()
        error = HTTPError(
            url="https://example.com/jwks.json",
            code=403,
            msg="Forbidden",
            hdrs=None,
            fp=None
        )
        
        with pytest.raises(JwksFetchError) as exc_info:
            fetcher._handle_error("https://example.com/jwks.json", error)
        
        assert "HTTP error 403: Forbidden" in str(exc_info.value)
        assert exc_info.value.status_code == 403
        assert exc_info.value.jwks_uri == "https://example.com/jwks.json"
    
    def test_handle_error_url_error(self):
        """Test error handling for URLError."""
        fetcher = HttpFetcher()
        error = URLError("Connection refused")
        
        with pytest.raises(JwksFetchError) as exc_info:
            fetcher._handle_error("https://example.com/jwks.json", error)
        
        assert "Network error: Connection refused" in str(exc_info.value)
        assert exc_info.value.jwks_uri == "https://example.com/jwks.json"
    
    def test_handle_error_socket_error(self):
        """Test error handling for socket error (OSError)."""
        fetcher = HttpFetcher()
        error = socket.timeout("Socket timeout")
        
        with pytest.raises(JwksFetchError) as exc_info:
            fetcher._handle_error("https://example.com/jwks.json", error)
        
        assert "Network error: Socket timeout" in str(exc_info.value)
        assert exc_info.value.jwks_uri == "https://example.com/jwks.json"
    
    def test_handle_error_generic_exception(self):
        """Test error handling for generic exception."""
        fetcher = HttpFetcher()
        error = ValueError("Some error")
        
        with pytest.raises(JwksFetchError) as exc_info:
            fetcher._handle_error("https://example.com/jwks.json", error)
        
        assert "ValueError: Some error" in str(exc_info.value)
        assert exc_info.value.jwks_uri == "https://example.com/jwks.json"


class TestHttpFetcherIntegration:
    """Integration tests for HttpFetcher."""
    
    @patch('aws_jwt_verify.http_fetcher.urlopen')
    def test_fetch_with_custom_timeout_and_retries(self, mock_urlopen):
        """Test fetch with custom timeout and retry settings."""
        mock_urlopen.side_effect = URLError("Connection refused")
        
        fetcher = HttpFetcher(timeout=10, max_retries=1)
        
        with patch('time.sleep') as mock_sleep:
            with pytest.raises(JwksFetchError):
                fetcher.fetch("https://example.com/jwks.json")
        
        # Verify timeout was passed to urlopen
        call_args = mock_urlopen.call_args
        assert call_args[1]['timeout'] == 10
        
        # Should be called 2 times (initial + 1 retry)
        assert mock_urlopen.call_count == 2
        mock_sleep.assert_called_once_with(1)
    
    @patch('aws_jwt_verify.http_fetcher.urlopen')
    def test_exponential_backoff_timing(self, mock_urlopen):
        """Test exponential backoff timing."""
        mock_urlopen.side_effect = URLError("Connection refused")
        
        fetcher = HttpFetcher(max_retries=3)
        
        with patch('time.sleep') as mock_sleep:
            with pytest.raises(JwksFetchError):
                fetcher.fetch("https://example.com/jwks.json")
        
        # Should sleep 3 times with exponential backoff
        assert mock_sleep.call_count == 3
        mock_sleep.assert_any_call(1)  # 2^0 = 1
        mock_sleep.assert_any_call(2)  # 2^1 = 2
        mock_sleep.assert_any_call(4)  # 2^2 = 4
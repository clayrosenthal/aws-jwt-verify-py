"""
Tests for JWT utility functions.

This module tests the utility functions that provide JWT inspection
and convenience operations without verification.
"""

import pytest
import time
from datetime import datetime, timezone
from unittest.mock import patch, Mock, AsyncMock

from aws_jwt_verify.utils import (
    inspect_jwt,
    get_jwt_header,
    get_jwt_payload,
    is_jwt_expired,
    get_jwt_expiration_datetime,
    get_jwt_issued_datetime,
    get_jwt_algorithm,
    get_jwt_key_id,
    format_jwt_claims,
    validate_jwt_structure,
    extract_cognito_user_pool_id,
    extract_cognito_region,
    is_cognito_jwt,
    get_cognito_token_use,
    get_cognito_groups,
    get_jwt_scopes,
)
from aws_jwt_verify.exceptions import JwtParseError


class TestInspectJwt:
    """Test JWT inspection functionality."""
    
    def test_inspect_valid_jwt(self):
        """Test inspecting a valid JWT token."""
        # Create a test JWT with known values (empty signature for testing)
        jwt_token = "eyJhbGciOiJSUzI1NiIsImtpZCI6InRlc3Qta2V5LWlkIiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tIiwiYXVkIjoidGVzdC1hdWRpZW5jZSIsInN1YiI6InRlc3QtdXNlciIsImV4cCI6MTcwMDAwMDAwMCwiaWF0IjoxNjAwMDAwMDAwLCJuYmYiOjE2MDAwMDAwMDB9."
        
        result = inspect_jwt(jwt_token)
        
        assert result['algorithm'] == 'RS256'
        assert result['key_id'] == 'test-key-id'
        assert result['issuer'] == 'https://example.com'
        assert result['audience'] == 'test-audience'
        assert result['subject'] == 'test-user'
        assert result['expires_at'] == 1700000000
        assert result['issued_at'] == 1600000000
        assert result['not_before'] == 1600000000
        assert 'header' in result
        assert 'payload' in result
    
    def test_inspect_jwt_with_missing_claims(self):
        """Test inspecting JWT with missing optional claims."""
        # JWT with minimal claims (empty signature)
        jwt_token = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tIn0."
        
        result = inspect_jwt(jwt_token)
        
        assert result['algorithm'] == 'RS256'
        assert result['key_id'] is None
        assert result['issuer'] == 'https://example.com'
        assert result['audience'] is None
        assert result['subject'] is None
        assert result['expires_at'] is None
        assert result['issued_at'] is None
        assert result['not_before'] is None
    
    def test_inspect_invalid_jwt(self):
        """Test inspecting invalid JWT raises error."""
        with pytest.raises(JwtParseError):
            inspect_jwt("invalid.jwt")


class TestGetJwtComponents:
    """Test functions for extracting JWT components."""
    
    def test_get_jwt_header(self):
        """Test extracting JWT header."""
        jwt_token = "eyJhbGciOiJSUzI1NiIsImtpZCI6InRlc3Qta2V5LWlkIn0.eyJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tIn0."
        
        header = get_jwt_header(jwt_token)
        
        assert header['alg'] == 'RS256'
        assert header['kid'] == 'test-key-id'
    
    def test_get_jwt_payload(self):
        """Test extracting JWT payload."""
        jwt_token = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tIiwiYXVkIjoidGVzdC1hdWRpZW5jZSJ9."
        
        payload = get_jwt_payload(jwt_token)
        
        assert payload['iss'] == 'https://example.com'
        assert payload['aud'] == 'test-audience'
    
    def test_get_jwt_algorithm(self):
        """Test extracting JWT algorithm."""
        jwt_token = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tIn0."
        
        algorithm = get_jwt_algorithm(jwt_token)
        
        assert algorithm == 'ES256'
    
    def test_get_jwt_key_id_present(self):
        """Test extracting JWT key ID when present."""
        jwt_token = "eyJhbGciOiJSUzI1NiIsImtpZCI6Im15LWtleS1pZCJ9.eyJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tIn0."
        
        key_id = get_jwt_key_id(jwt_token)
        
        assert key_id == 'my-key-id'
    
    def test_get_jwt_key_id_missing(self):
        """Test extracting JWT key ID when missing."""
        jwt_token = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tIn0."
        
        key_id = get_jwt_key_id(jwt_token)
        
        assert key_id is None


class TestJwtExpiration:
    """Test JWT expiration checking functions."""
    
    def test_is_jwt_expired_not_expired(self):
        """Test JWT that is not expired."""
        future_exp = int(time.time()) + 3600  # 1 hour in future
        jwt_token = f"eyJhbGciOiJSUzI1NiJ9.{self._encode_payload({'exp': future_exp})}."
        
        assert not is_jwt_expired(jwt_token)
    
    def test_is_jwt_expired_expired(self):
        """Test JWT that is expired."""
        past_exp = int(time.time()) - 3600  # 1 hour in past
        jwt_token = f"eyJhbGciOiJSUzI1NiJ9.{self._encode_payload({'exp': past_exp})}."
        
        assert is_jwt_expired(jwt_token)
    
    def test_is_jwt_expired_with_grace_period(self):
        """Test JWT expiration with grace period."""
        recent_exp = int(time.time()) - 30  # 30 seconds ago
        jwt_token = f"eyJhbGciOiJSUzI1NiJ9.{self._encode_payload({'exp': recent_exp})}."
        
        # Without grace period, should be expired
        assert is_jwt_expired(jwt_token, grace_seconds=0)
        
        # With 60 second grace period, should not be expired
        assert not is_jwt_expired(jwt_token, grace_seconds=60)
    
    def test_is_jwt_expired_no_exp_claim(self):
        """Test JWT without expiration claim."""
        jwt_token = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tIn0."
        
        assert not is_jwt_expired(jwt_token)
    
    def test_is_jwt_expired_invalid_exp_claim(self):
        """Test JWT with invalid expiration claim."""
        jwt_token = f"eyJhbGciOiJSUzI1NiJ9.{self._encode_payload({'exp': 'invalid'})}."
        
        assert is_jwt_expired(jwt_token)
    
    def test_is_jwt_expired_invalid_jwt(self):
        """Test invalid JWT returns expired."""
        assert is_jwt_expired("invalid.jwt")
    
    def test_get_jwt_expiration_datetime(self):
        """Test getting expiration as datetime."""
        exp_timestamp = 1700000000
        jwt_token = f"eyJhbGciOiJSUzI1NiJ9.{self._encode_payload({'exp': exp_timestamp})}."
        
        exp_dt = get_jwt_expiration_datetime(jwt_token)
        
        assert exp_dt is not None
        assert exp_dt.timestamp() == exp_timestamp
        assert exp_dt.tzinfo == timezone.utc
    
    def test_get_jwt_expiration_datetime_no_exp(self):
        """Test getting expiration datetime when no exp claim."""
        jwt_token = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tIn0."
        
        exp_dt = get_jwt_expiration_datetime(jwt_token)
        
        assert exp_dt is None
    
    def test_get_jwt_issued_datetime(self):
        """Test getting issued at as datetime."""
        iat_timestamp = 1600000000
        jwt_token = f"eyJhbGciOiJSUzI1NiJ9.{self._encode_payload({'iat': iat_timestamp})}."
        
        iat_dt = get_jwt_issued_datetime(jwt_token)
        
        assert iat_dt is not None
        assert iat_dt.timestamp() == iat_timestamp
        assert iat_dt.tzinfo == timezone.utc
    
    def test_get_jwt_issued_datetime_no_iat(self):
        """Test getting issued datetime when no iat claim."""
        jwt_token = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tIn0."
        
        iat_dt = get_jwt_issued_datetime(jwt_token)
        
        assert iat_dt is None
    
    def _encode_payload(self, payload):
        """Helper to encode payload for test JWTs."""
        import json
        import base64
        
        payload_json = json.dumps(payload)
        payload_bytes = payload_json.encode('utf-8')
        return base64.urlsafe_b64encode(payload_bytes).decode('utf-8').rstrip('=')


class TestJwtFormatting:
    """Test JWT formatting functions."""
    
    def test_format_jwt_claims_with_header(self):
        """Test formatting JWT claims including header."""
        jwt_token = "eyJhbGciOiJSUzI1NiIsImtpZCI6InRlc3Qta2V5In0.eyJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tIiwiZXhwIjoxNzAwMDAwMDAwfQ."
        
        formatted = format_jwt_claims(jwt_token, include_header=True)
        
        assert "=== JWT Header ===" in formatted
        assert "=== JWT Payload ===" in formatted
        assert "alg: RS256" in formatted
        assert "kid: test-key" in formatted
        assert "iss: https://example.com" in formatted
        assert "exp: 1700000000" in formatted
        assert "2023-11-14T22:13:20+00:00" in formatted  # Formatted timestamp
    
    def test_format_jwt_claims_without_header(self):
        """Test formatting JWT claims without header."""
        jwt_token = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tIn0."
        
        formatted = format_jwt_claims(jwt_token, include_header=False)
        
        assert "=== JWT Header ===" not in formatted
        assert "=== JWT Payload ===" in formatted
        assert "iss: https://example.com" in formatted
    
    def test_validate_jwt_structure_valid(self):
        """Test validating valid JWT structure."""
        jwt_token = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tIn0."
        
        assert validate_jwt_structure(jwt_token) is True
    
    def test_validate_jwt_structure_invalid(self):
        """Test validating invalid JWT structure."""
        assert validate_jwt_structure("invalid.jwt") is False
        assert validate_jwt_structure("too.many.parts.here") is False
        assert validate_jwt_structure("only-one-part") is False


class TestCognitoUtilities:
    """Test Cognito-specific utility functions."""
    
    def test_extract_cognito_user_pool_id(self):
        """Test extracting Cognito User Pool ID."""
        cognito_iss = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE123"
        jwt_token = f"eyJhbGciOiJSUzI1NiJ9.{self._encode_payload({'iss': cognito_iss})}."
        
        user_pool_id = extract_cognito_user_pool_id(jwt_token)
        
        assert user_pool_id == "us-east-1_EXAMPLE123"
    
    def test_extract_cognito_user_pool_id_non_cognito(self):
        """Test extracting User Pool ID from non-Cognito JWT."""
        jwt_token = f"eyJhbGciOiJSUzI1NiJ9.{self._encode_payload({'iss': 'https://example.com'})}."
        
        user_pool_id = extract_cognito_user_pool_id(jwt_token)
        
        assert user_pool_id is None
    
    def test_extract_cognito_region(self):
        """Test extracting AWS region from Cognito JWT."""
        cognito_iss = "https://cognito-idp.eu-west-1.amazonaws.com/eu-west-1_EXAMPLE123"
        jwt_token = f"eyJhbGciOiJSUzI1NiJ9.{self._encode_payload({'iss': cognito_iss})}."
        
        region = extract_cognito_region(jwt_token)
        
        assert region == "eu-west-1"
    
    def test_extract_cognito_region_non_cognito(self):
        """Test extracting region from non-Cognito JWT."""
        jwt_token = f"eyJhbGciOiJSUzI1NiJ9.{self._encode_payload({'iss': 'https://example.com'})}."
        
        region = extract_cognito_region(jwt_token)
        
        assert region is None
    
    def test_is_cognito_jwt_true(self):
        """Test identifying Cognito JWT."""
        cognito_iss = "https://cognito-idp.us-west-2.amazonaws.com/us-west-2_EXAMPLE123"
        jwt_token = f"eyJhbGciOiJSUzI1NiJ9.{self._encode_payload({'iss': cognito_iss})}."
        
        assert is_cognito_jwt(jwt_token) is True
    
    def test_is_cognito_jwt_false(self):
        """Test identifying non-Cognito JWT."""
        jwt_token = f"eyJhbGciOiJSUzI1NiJ9.{self._encode_payload({'iss': 'https://example.com'})}."
        
        assert is_cognito_jwt(jwt_token) is False
    
    def test_get_cognito_token_use(self):
        """Test getting Cognito token use."""
        jwt_token = f"eyJhbGciOiJSUzI1NiJ9.{self._encode_payload({'token_use': 'id'})}."
        
        token_use = get_cognito_token_use(jwt_token)
        
        assert token_use == 'id'
    
    def test_get_cognito_token_use_missing(self):
        """Test getting token use when missing."""
        jwt_token = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tIn0."
        
        token_use = get_cognito_token_use(jwt_token)
        
        assert token_use is None
    
    def test_get_cognito_groups(self):
        """Test getting Cognito groups."""
        groups = ["admin", "user", "editor"]
        jwt_token = f"eyJhbGciOiJSUzI1NiJ9.{self._encode_payload({'cognito:groups': groups})}."
        
        result_groups = get_cognito_groups(jwt_token)
        
        assert result_groups == groups
    
    def test_get_cognito_groups_empty(self):
        """Test getting Cognito groups when empty."""
        jwt_token = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tIn0."
        
        groups = get_cognito_groups(jwt_token)
        
        assert groups == []
    
    def test_get_cognito_groups_invalid_format(self):
        """Test getting Cognito groups with invalid format."""
        jwt_token = f"eyJhbGciOiJSUzI1NiJ9.{self._encode_payload({'cognito:groups': 'not-a-list'})}."
        
        groups = get_cognito_groups(jwt_token)
        
        assert groups == []
    
    def _encode_payload(self, payload):
        """Helper to encode payload for test JWTs."""
        import json
        import base64
        
        payload_json = json.dumps(payload)
        payload_bytes = payload_json.encode('utf-8')
        return base64.urlsafe_b64encode(payload_bytes).decode('utf-8').rstrip('=')


class TestScopeUtilities:
    """Test scope-related utility functions."""
    
    def test_get_jwt_scopes_string_format(self):
        """Test getting scopes from string format."""
        scopes_str = "read write admin"
        jwt_token = f"eyJhbGciOiJSUzI1NiJ9.{self._encode_payload({'scope': scopes_str})}."
        
        scopes = get_jwt_scopes(jwt_token)
        
        assert scopes == ["read", "write", "admin"]
    
    def test_get_jwt_scopes_array_format(self):
        """Test getting scopes from array format."""
        scopes_array = ["read", "write", "admin"]
        jwt_token = f"eyJhbGciOiJSUzI1NiJ9.{self._encode_payload({'scope': scopes_array})}."
        
        scopes = get_jwt_scopes(jwt_token)
        
        assert scopes == scopes_array
    
    def test_get_jwt_scopes_empty(self):
        """Test getting scopes when missing."""
        jwt_token = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tIn0."
        
        scopes = get_jwt_scopes(jwt_token)
        
        assert scopes == []
    
    def test_get_jwt_scopes_invalid_format(self):
        """Test getting scopes with invalid format."""
        jwt_token = f"eyJhbGciOiJSUzI1NiJ9.{self._encode_payload({'scope': 123})}."
        
        scopes = get_jwt_scopes(jwt_token)
        
        assert scopes == []
    
    def _encode_payload(self, payload):
        """Helper to encode payload for test JWTs."""
        import json
        import base64
        
        payload_json = json.dumps(payload)
        payload_bytes = payload_json.encode('utf-8')
        return base64.urlsafe_b64encode(payload_bytes).decode('utf-8').rstrip('=')


# Convenience Functions Tests
# (Merged from test_convenience_functions.py)

class TestSyncConvenienceFunctions:
    """Test synchronous convenience functions."""
    
    @patch('aws_jwt_verify.CognitoJwtVerifier')
    def test_verify_cognito_token(self, mock_verifier_class):
        """Test Cognito token verification convenience function."""
        from aws_jwt_verify import verify_cognito_token
        
        # Setup mock
        mock_verifier = Mock()
        mock_verifier.verify.return_value = {'sub': 'test-user', 'token_use': 'id'}
        mock_verifier_class.return_value = mock_verifier
        
        # Test the convenience function
        result = verify_cognito_token(
            jwt_token="test.jwt.token",
            user_pool_id="us-east-1_EXAMPLE",
            token_use="id",
            client_id="test-client-id"
        )
        
        # Verify verifier was created with correct parameters
        mock_verifier_class.assert_called_once_with(
            user_pool_id="us-east-1_EXAMPLE",
            token_use="id",
            client_id="test-client-id"
        )
        
        # Verify verify method was called
        mock_verifier.verify.assert_called_once_with("test.jwt.token")
        
        # Verify result
        assert result == {'sub': 'test-user', 'token_use': 'id'}
    
    @patch('aws_jwt_verify.AlbJwtVerifier')
    def test_verify_alb_token(self, mock_verifier_class):
        """Test ALB token verification convenience function."""
        from aws_jwt_verify import verify_alb_token
        
        mock_verifier = Mock()
        mock_verifier.verify.return_value = {'sub': 'test-user', 'client_id': 'test-client'}
        mock_verifier_class.return_value = mock_verifier
        
        result = verify_alb_token(
            jwt_token="test.jwt.token",
            alb_arn="arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/1234567890123456",
            issuer="https://example.com",
            client_id="test-client-id"
        )
        
        mock_verifier_class.assert_called_once_with(
            alb_arn="arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/1234567890123456",
            issuer="https://example.com",
            client_id="test-client-id"
        )
        
        mock_verifier.verify.assert_called_once_with("test.jwt.token")
        assert result == {'sub': 'test-user', 'client_id': 'test-client'}
    
    @patch('aws_jwt_verify.JwtVerifier')
    def test_verify_jwt_token(self, mock_verifier_class):
        """Test generic JWT token verification convenience function."""
        from aws_jwt_verify import verify_jwt_token
        
        mock_verifier = Mock()
        mock_verifier.verify.return_value = {'sub': 'test-user', 'iss': 'https://example.com'}
        mock_verifier_class.return_value = mock_verifier
        
        result = verify_jwt_token(
            jwt_token="test.jwt.token",
            issuer="https://example.com",
            audience="test-audience"
        )
        
        mock_verifier_class.assert_called_once_with(
            issuer="https://example.com",
            audience="test-audience",
            jwks_uri=None
        )
        
        mock_verifier.verify.assert_called_once_with("test.jwt.token")
        assert result == {'sub': 'test-user', 'iss': 'https://example.com'}


class TestAsyncConvenienceFunctions:
    """Test asynchronous convenience functions."""
    
    @patch('aws_jwt_verify.CognitoJwtVerifier')
    @pytest.mark.asyncio
    async def test_verify_cognito_token_async(self, mock_verifier_class):
        """Test async Cognito token verification convenience function."""
        from aws_jwt_verify import verify_cognito_token_async
        from unittest.mock import AsyncMock
        
        mock_verifier = Mock()
        mock_verifier.verify_async = AsyncMock(return_value={'sub': 'test-user', 'token_use': 'access'})
        mock_verifier_class.return_value = mock_verifier
        
        result = await verify_cognito_token_async(
            jwt_token="test.jwt.token",
            user_pool_id="us-east-1_EXAMPLE",
            token_use="access",
            client_id="test-client-id"
        )
        
        mock_verifier_class.assert_called_once_with(
            user_pool_id="us-east-1_EXAMPLE",
            token_use="access",
            client_id="test-client-id"
        )
        
        mock_verifier.verify_async.assert_called_once_with("test.jwt.token")
        assert result == {'sub': 'test-user', 'token_use': 'access'}
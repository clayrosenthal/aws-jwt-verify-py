"""
Tests for JWT verification engine.
"""

import json
import time
import pytest
from unittest.mock import Mock, patch

from aws_jwt_verify.engine import JwtEngine
from aws_jwt_verify.models import VerificationConfig, JwkKey
from aws_jwt_verify.jwks_cache import SimpleJwksCache
from aws_jwt_verify.exceptions import (
    JwtVerificationError, JwtParseError, JwtSignatureError, JwkNotFoundError
)
from aws_jwt_verify.models import ParsedJwt


class TestJwtEngine:
    """Test cases for JwtEngine class."""
    
    def test_init_with_default_cache(self):
        """Test JwtEngine initialization with default cache."""
        engine = JwtEngine()
        assert engine.jwks_cache is not None
        assert isinstance(engine.jwks_cache, SimpleJwksCache)
        assert engine.parser is not None
        assert engine.signature_verifier is not None
        assert engine.claims_validator is not None
    
    def test_init_with_custom_cache(self):
        """Test JwtEngine initialization with custom cache."""
        mock_cache = Mock(spec=SimpleJwksCache)
        engine = JwtEngine(jwks_cache=mock_cache)
        assert engine.jwks_cache is mock_cache
    
    def test_parse_jwt_success(self):
        """Test successful JWT parsing."""
        engine = JwtEngine()
        
        # Create a valid JWT structure
        header = {"alg": "RS256", "kid": "test-key"}
        payload = {"sub": "user123", "exp": int(time.time()) + 3600}
        
        # Base64url encode parts
        import base64
        header_b64 = base64.urlsafe_b64encode(
            json.dumps(header).encode()
        ).decode().rstrip('=')
        payload_b64 = base64.urlsafe_b64encode(
            json.dumps(payload).encode()
        ).decode().rstrip('=')
        signature_b64 = "fake-signature"
        
        jwt_token = f"{header_b64}.{payload_b64}.{signature_b64}"
        
        parsed_jwt = engine._parse_jwt(jwt_token)
        
        assert parsed_jwt.header == header
        assert parsed_jwt.payload == payload
        assert parsed_jwt.raw_token == jwt_token
    
    def test_parse_jwt_invalid_structure(self):
        """Test JWT parsing with invalid structure."""
        engine = JwtEngine()
        
        with pytest.raises(JwtParseError, match="must have exactly 3 parts"):
            engine._parse_jwt("invalid.jwt")
    
    def test_get_jwk_for_verification_missing_kid(self):
        """Test JWK retrieval with missing kid."""
        engine = JwtEngine()
        
        parsed_jwt = Mock()
        parsed_jwt.header = {"alg": "RS256"}  # No kid
        
        with pytest.raises(JwkNotFoundError, match="missing required 'kid'"):
            engine._get_jwk_for_verification(parsed_jwt, "https://test.com/jwks")
    
    def test_jwk_key_to_dict_complete(self):
        """Test JwkKey to dict conversion with all fields."""
        engine = JwtEngine()
        
        jwk_key = JwkKey(
            kty="RSA",
            kid="test-key-id",
            use="sig",
            alg="RS256",
            n="test-modulus",
            e="AQAB"
        )
        
        result = engine._jwk_key_to_dict(jwk_key)
        
        expected = {
            "kty": "RSA",
            "kid": "test-key-id",
            "use": "sig",
            "alg": "RS256",
            "n": "test-modulus",
            "e": "AQAB"
        }
        assert result == expected
    
    def test_verify_signature_success(self):
        """Test successful signature verification."""
        engine = JwtEngine()
        parsed_jwt = Mock()
        sample_jwk = {"kty": "RSA", "kid": "test-key"}
        
        # Mock signature verifier to return True
        with patch.object(engine.signature_verifier, 'verify_signature', return_value=True):
            # Should not raise any exception
            engine._verify_signature(parsed_jwt, sample_jwk)
    
    def test_verify_signature_failure(self):
        """Test signature verification failure."""
        engine = JwtEngine()
        parsed_jwt = Mock()
        sample_jwk = {"kty": "RSA", "kid": "test-key"}
        
        # Mock signature verifier to return False
        with patch.object(engine.signature_verifier, 'verify_signature', return_value=False):
            with pytest.raises(JwtSignatureError, match="signature verification failed"):
                engine._verify_signature(parsed_jwt, sample_jwk)


class TestJwtEngineIntegration:
    """Integration tests for complete JWT verification flows."""
    
    def test_verify_jwt_complete_flow_success(self):
        """Test complete JWT verification flow with mocked components."""
        engine = JwtEngine()
        
        # Create a valid JWT
        header = {"alg": "RS256", "kid": "test-key-id", "typ": "JWT"}
        payload = {
            "sub": "user123",
            "iss": "https://test-issuer.com",
            "aud": "test-audience",
            "exp": int(time.time()) + 3600,
            "iat": int(time.time()),
            "nbf": int(time.time()) - 60
        }
        
        import base64
        header_b64 = base64.urlsafe_b64encode(
            json.dumps(header, separators=(',', ':')).encode()
        ).decode().rstrip('=')
        payload_b64 = base64.urlsafe_b64encode(
            json.dumps(payload, separators=(',', ':')).encode()
        ).decode().rstrip('=')
        signature_b64 = "fake-signature-data"
        
        jwt_token = f"{header_b64}.{payload_b64}.{signature_b64}"
        
        # Create verification config
        verification_config = VerificationConfig(
            issuer="https://test-issuer.com",
            audience="test-audience",
            jwks_uri="https://test-issuer.com/.well-known/jwks.json",
            grace_seconds=30,
            custom_jwt_check=None,
            include_raw_jwt_in_errors=False
        )
        
        # Mock JWK
        sample_jwk = {
            "kty": "RSA",
            "kid": "test-key-id",
            "use": "sig",
            "alg": "RS256",
            "n": "test-modulus",
            "e": "AQAB"
        }
        
        sample_jwk_key = JwkKey(
            kty="RSA",
            kid="test-key-id",
            use="sig",
            alg="RS256",
            n="test-modulus",
            e="AQAB",
            raw_jwk=sample_jwk
        )
        
        # Mock all the components
        with patch.object(engine.jwks_cache, 'get_jwk', return_value=sample_jwk_key), \
             patch.object(engine.signature_verifier, 'verify_signature', return_value=True):
            
            result = engine.verify_jwt(jwt_token, verification_config)
            
            assert result == payload
            assert result["sub"] == "user123"
            assert result["iss"] == "https://test-issuer.com"
    
    def test_verify_jwt_parse_error(self):
        """Test JWT verification with parse error."""
        engine = JwtEngine()
        
        verification_config = VerificationConfig(
            issuer="https://test-issuer.com",
            audience="test-audience",
            jwks_uri="https://test-issuer.com/.well-known/jwks.json"
        )
        
        invalid_jwt = "invalid.jwt.token"
        
        with pytest.raises(JwtParseError):
            engine.verify_jwt(invalid_jwt, verification_config)
    
    def test_verify_jwt_jwk_not_found(self):
        """Test JWT verification when JWK is not found."""
        engine = JwtEngine()
        
        # Create a valid JWT structure
        header = {"alg": "RS256", "kid": "missing-key-id", "typ": "JWT"}
        payload = {"sub": "user123", "exp": int(time.time()) + 3600}
        
        import base64
        header_b64 = base64.urlsafe_b64encode(
            json.dumps(header).encode()
        ).decode().rstrip('=')
        payload_b64 = base64.urlsafe_b64encode(
            json.dumps(payload).encode()
        ).decode().rstrip('=')
        signature_b64 = "fake-signature"
        
        jwt_token = f"{header_b64}.{payload_b64}.{signature_b64}"
        
        verification_config = VerificationConfig(
            issuer="https://test-issuer.com",
            audience="test-audience",
            jwks_uri="https://test-issuer.com/.well-known/jwks.json"
        )
        
        # Mock cache to return None (JWK not found)
        with patch.object(engine.jwks_cache, 'get_jwk', return_value=None):
            with pytest.raises(JwkNotFoundError, match="No JWK found for key ID"):
                engine.verify_jwt(jwt_token, verification_config)
# Custom Validation Tests
# (Merged from test_custom_validation.py)

class TestCustomValidationEngine:
    """Test custom validation functionality in the JWT engine."""
    
    def test_execute_custom_validation_sync_success(self):
        """Test successful synchronous custom validation."""
        engine = JwtEngine()
        
        # Create mock objects
        parsed_jwt = Mock(spec=ParsedJwt)
        parsed_jwt.header = {"alg": "RS256", "kid": "test-key"}
        parsed_jwt.payload = {"sub": "user123", "iss": "https://test.com"}
        
        jwk = {"kty": "RSA", "kid": "test-key", "n": "test-n", "e": "AQAB"}
        
        # Create custom validation function that succeeds
        def custom_check(header, payload, jwk_param):
            assert header["alg"] == "RS256"
            assert payload["sub"] == "user123"
            assert jwk_param["kty"] == "RSA"
            # Success - no exception raised
        
        # Should not raise any exception
        engine._execute_custom_validation(parsed_jwt, jwk, custom_check, is_async=False)
    
    def test_execute_custom_validation_sync_failure(self):
        """Test synchronous custom validation failure."""
        engine = JwtEngine()
        
        parsed_jwt = Mock(spec=ParsedJwt)
        parsed_jwt.header = {"alg": "RS256", "kid": "test-key"}
        parsed_jwt.payload = {"sub": "user123", "iss": "https://test.com"}
        
        jwk = {"kty": "RSA", "kid": "test-key"}
        
        # Create custom validation function that fails
        def custom_check(header, payload, jwk_param):
            raise ValueError("Custom validation failed")
        
        with pytest.raises(JwtVerificationError, match="Custom JWT validation failed"):
            engine._execute_custom_validation(parsed_jwt, jwk, custom_check, is_async=False)
    
    @pytest.mark.asyncio
    async def test_execute_custom_validation_async_success(self):
        """Test successful asynchronous custom validation."""
        engine = JwtEngine()
        
        parsed_jwt = Mock(spec=ParsedJwt)
        parsed_jwt.header = {"alg": "RS256", "kid": "test-key"}
        parsed_jwt.payload = {"sub": "user123", "iss": "https://test.com"}
        
        jwk = {"kty": "RSA", "kid": "test-key"}
        
        # Create async custom validation function that succeeds
        async def async_custom_check(header, payload, jwk_param):
            assert header["alg"] == "RS256"
            assert payload["sub"] == "user123"
            # Success - no exception raised
        
        # Should not raise any exception
        await engine._execute_custom_validation(parsed_jwt, jwk, async_custom_check, is_async=True)
"""
Tests for Amazon Cognito JWT Verification

This module contains comprehensive unit and integration tests for the CognitoJwtVerifier
class, covering all functionality including JWKS URI derivation, claims validation,
and multi-pool support.
"""

import pytest
import time
import json
from unittest.mock import Mock, patch, MagicMock
from typing import Dict, Any

from aws_jwt_verify.cognito import CognitoJwtVerifier
from aws_jwt_verify.models import JwkKey, CognitoConfig
from aws_jwt_verify.exceptions import (
    JwtVerificationError, JwtParseError, JwtSignatureError,
    JwtTokenUseError, JwtClientIdError, JwtGroupsError, JwtScopeError,
    JwtIssuerError, JwtExpiredError
)
from aws_jwt_verify.jwks_cache import JwksCache


class TestCognitoJwtVerifierInitialization:
    """Test CognitoJwtVerifier initialization and configuration."""
    
    def test_single_user_pool_initialization(self):
        """Test initialization with single User Pool ID."""
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_EXAMPLE",
            token_use="id",
            client_id="test-client-id"
        )
        
        assert verifier.user_pool_ids == ["us-east-1_EXAMPLE"]
        assert verifier.token_use == "id"
        assert verifier.client_id == "test-client-id"
        assert len(verifier.cognito_configs) == 1
        assert verifier.cognito_configs[0].user_pool_id == "us-east-1_EXAMPLE"
    
    def test_multiple_user_pools_initialization(self):
        """Test initialization with multiple User Pool IDs."""
        pool_ids = ["us-east-1_POOL1", "us-west-2_POOL2", "eu-west-1_POOL3"]
        verifier = CognitoJwtVerifier(
            user_pool_id=pool_ids,
            token_use="access"
        )
        
        assert verifier.user_pool_ids == pool_ids
        assert len(verifier.cognito_configs) == 3
        assert all(config.token_use == "access" for config in verifier.cognito_configs)
    
    def test_empty_user_pool_list_raises_error(self):
        """Test that empty User Pool list raises ValueError."""
        with pytest.raises(ValueError, match="At least one User Pool ID is required"):
            CognitoJwtVerifier(user_pool_id=[])
    
    def test_invalid_user_pool_id_raises_error(self):
        """Test that invalid User Pool ID format raises ValueError."""
        with pytest.raises(ValueError, match="Invalid User Pool ID format"):
            CognitoJwtVerifier(user_pool_id="invalid-pool-id")
    
    def test_all_configuration_parameters(self):
        """Test initialization with all configuration parameters."""
        custom_cache = Mock(spec=JwksCache)
        custom_check = Mock()
        
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_EXAMPLE",
            token_use="id",
            client_id=["client1", "client2"],
            groups=["admin", "user"],
            scope=["read", "write"],
            grace_seconds=30,
            custom_jwt_check=custom_check,
            include_raw_jwt_in_errors=True,
            jwks_cache=custom_cache
        )
        
        assert verifier.token_use == "id"
        assert verifier.client_id == ["client1", "client2"]
        assert verifier.groups == ["admin", "user"]
        assert verifier.scope == ["read", "write"]
        assert verifier.grace_seconds == 30
        assert verifier.custom_jwt_check == custom_check
        assert verifier.include_raw_jwt_in_errors is True
        assert verifier.jwks_cache == custom_cache


class TestJwksUriDerivation:
    """Test JWKS URI derivation from User Pool IDs."""
    
    def test_derive_jwks_uri_us_east_1(self):
        """Test JWKS URI derivation for us-east-1 region."""
        verifier = CognitoJwtVerifier(user_pool_id="us-east-1_EXAMPLE")
        expected_uri = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE/.well-known/jwks.json"
        assert verifier.get_jwks_uri("us-east-1_EXAMPLE") == expected_uri
    
    def test_derive_jwks_uri_eu_west_1(self):
        """Test JWKS URI derivation for eu-west-1 region."""
        verifier = CognitoJwtVerifier(user_pool_id="eu-west-1_EXAMPLE")
        expected_uri = "https://cognito-idp.eu-west-1.amazonaws.com/eu-west-1_EXAMPLE/.well-known/jwks.json"
        assert verifier.get_jwks_uri("eu-west-1_EXAMPLE") == expected_uri
    
    def test_derive_jwks_uri_ap_southeast_2(self):
        """Test JWKS URI derivation for ap-southeast-2 region."""
        verifier = CognitoJwtVerifier(user_pool_id="ap-southeast-2_EXAMPLE")
        expected_uri = "https://cognito-idp.ap-southeast-2.amazonaws.com/ap-southeast-2_EXAMPLE/.well-known/jwks.json"
        assert verifier.get_jwks_uri("ap-southeast-2_EXAMPLE") == expected_uri
    
    def test_get_jwks_uri_for_unconfigured_pool_raises_error(self):
        """Test that getting JWKS URI for unconfigured pool raises error."""
        verifier = CognitoJwtVerifier(user_pool_id="us-east-1_EXAMPLE")
        
        with pytest.raises(ValueError, match="User Pool ID not configured"):
            verifier.get_jwks_uri("us-west-2_OTHER")
    
    def test_multiple_pools_jwks_uris(self):
        """Test JWKS URI derivation for multiple User Pools."""
        pool_ids = ["us-east-1_POOL1", "eu-west-1_POOL2"]
        verifier = CognitoJwtVerifier(user_pool_id=pool_ids)
        
        expected_uris = {
            "us-east-1_POOL1": "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_POOL1/.well-known/jwks.json",
            "eu-west-1_POOL2": "https://cognito-idp.eu-west-1.amazonaws.com/eu-west-1_POOL2/.well-known/jwks.json"
        }
        
        for pool_id, expected_uri in expected_uris.items():
            assert verifier.get_jwks_uri(pool_id) == expected_uri


class TestCognitoJwtVerification:
    """Test JWT verification functionality."""
    
    @pytest.fixture
    def mock_jwt_engine(self):
        """Mock JWT engine for testing."""
        with patch('aws_jwt_verify.cognito.JwtEngine') as mock_engine_class:
            mock_engine = Mock()
            mock_engine_class.return_value = mock_engine
            yield mock_engine
    
    @pytest.fixture
    def sample_jwt_payload(self):
        """Sample JWT payload for testing."""
        return {
            "sub": "user-123",
            "iss": "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE",
            "aud": "test-client-id",
            "token_use": "id",
            "exp": int(time.time()) + 3600,
            "iat": int(time.time()),
            "cognito:groups": ["admin", "user"]
        }
    
    def test_verify_success_single_pool(self, mock_jwt_engine, sample_jwt_payload):
        """Test successful JWT verification with single User Pool."""
        mock_jwt_engine.verify_jwt.return_value = sample_jwt_payload
        
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_EXAMPLE",
            token_use="id",
            client_id="test-client-id"
        )
        
        result = verifier.verify("test.jwt.token")
        
        assert result == sample_jwt_payload
        mock_jwt_engine.verify_jwt.assert_called_once()
        
        # Verify the verification config
        call_args = mock_jwt_engine.verify_jwt.call_args
        verification_config = call_args[0][1]
        assert verification_config.issuer == "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE"
        assert verification_config.jwks_uri == "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE/.well-known/jwks.json"
        assert verification_config.additional_claims['cognito']['token_use'] == "id"
        assert verification_config.additional_claims['cognito']['client_id'] == "test-client-id"
    
    @pytest.mark.asyncio
    async def test_verify_async_success(self, mock_jwt_engine, sample_jwt_payload):
        """Test successful async JWT verification."""
        # Make the mock return a coroutine
        async def mock_verify_async(*args, **kwargs):
            return sample_jwt_payload
        
        mock_jwt_engine.verify_jwt_async = mock_verify_async
        
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_EXAMPLE",
            token_use="access"
        )
        
        result = await verifier.verify_async("test.jwt.token")
        
        assert result == sample_jwt_payload
    
    def test_verify_with_parameter_overrides(self, mock_jwt_engine, sample_jwt_payload):
        """Test JWT verification with parameter overrides."""
        mock_jwt_engine.verify_jwt.return_value = sample_jwt_payload
        
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_EXAMPLE",
            token_use="id",
            client_id="original-client"
        )
        
        # Override parameters in verify call
        result = verifier.verify(
            "test.jwt.token",
            token_use="access",
            client_id="override-client",
            groups=["admin"],
            scope=["read"],
            grace_seconds=60
        )
        
        assert result == sample_jwt_payload
        
        # Verify overrides were applied
        call_args = mock_jwt_engine.verify_jwt.call_args
        verification_config = call_args[0][1]
        assert verification_config.additional_claims['cognito']['token_use'] == "access"
        assert verification_config.additional_claims['cognito']['client_id'] == "override-client"
        assert verification_config.additional_claims['cognito']['groups'] == ["admin"]
        assert verification_config.additional_claims['cognito']['scope'] == ["read"]
        assert verification_config.grace_seconds == 60
    
    def test_verify_multiple_pools_first_succeeds(self, mock_jwt_engine, sample_jwt_payload):
        """Test verification with multiple pools where first pool succeeds."""
        mock_jwt_engine.verify_jwt.return_value = sample_jwt_payload
        
        verifier = CognitoJwtVerifier(
            user_pool_id=["us-east-1_POOL1", "us-west-2_POOL2"]
        )
        
        result = verifier.verify("test.jwt.token")
        
        assert result == sample_jwt_payload
        # Should only call verify_jwt once since first pool succeeded
        mock_jwt_engine.verify_jwt.assert_called_once()
    
    def test_verify_multiple_pools_second_succeeds(self, mock_jwt_engine, sample_jwt_payload):
        """Test verification with multiple pools where second pool succeeds."""
        # First call fails, second succeeds
        mock_jwt_engine.verify_jwt.side_effect = [
            JwtIssuerError("Issuer mismatch", "iss", "expected", "actual"),
            sample_jwt_payload
        ]
        
        verifier = CognitoJwtVerifier(
            user_pool_id=["us-east-1_POOL1", "us-west-2_POOL2"]
        )
        
        result = verifier.verify("test.jwt.token")
        
        assert result == sample_jwt_payload
        # Should call verify_jwt twice (first fails, second succeeds)
        assert mock_jwt_engine.verify_jwt.call_count == 2
    
    def test_verify_multiple_pools_all_fail(self, mock_jwt_engine):
        """Test verification with multiple pools where all pools fail."""
        mock_jwt_engine.verify_jwt.side_effect = [
            JwtIssuerError("Issuer mismatch", "iss", "expected1", "actual"),
            JwtIssuerError("Issuer mismatch", "iss", "expected2", "actual")
        ]
        
        verifier = CognitoJwtVerifier(
            user_pool_id=["us-east-1_POOL1", "us-west-2_POOL2"]
        )
        
        with pytest.raises(JwtIssuerError):
            verifier.verify("test.jwt.token")
        
        # Should call verify_jwt twice (both fail)
        assert mock_jwt_engine.verify_jwt.call_count == 2
    
    def test_verify_with_custom_jwt_check(self, mock_jwt_engine, sample_jwt_payload):
        """Test verification with custom JWT check function."""
        custom_check = Mock()
        mock_jwt_engine.verify_jwt.return_value = sample_jwt_payload
        
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_EXAMPLE",
            custom_jwt_check=custom_check
        )
        
        result = verifier.verify("test.jwt.token")
        
        assert result == sample_jwt_payload
        
        # Verify custom check was passed to verification config
        call_args = mock_jwt_engine.verify_jwt.call_args
        verification_config = call_args[0][1]
        assert verification_config.custom_jwt_check == custom_check


class TestCognitoClaimsValidation:
    """Test Cognito-specific claims validation."""
    
    @pytest.fixture
    def mock_jwt_engine(self):
        """Mock JWT engine for testing."""
        with patch('aws_jwt_verify.cognito.JwtEngine') as mock_engine_class:
            mock_engine = Mock()
            mock_engine_class.return_value = mock_engine
            yield mock_engine
    
    def test_token_use_validation_configuration(self, mock_jwt_engine):
        """Test that token_use validation is properly configured."""
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_EXAMPLE",
            token_use="id"
        )
        
        verifier.verify("test.jwt.token")
        
        call_args = mock_jwt_engine.verify_jwt.call_args
        verification_config = call_args[0][1]
        assert verification_config.additional_claims['cognito']['token_use'] == "id"
    
    def test_client_id_validation_configuration(self, mock_jwt_engine):
        """Test that client_id validation is properly configured."""
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_EXAMPLE",
            client_id=["client1", "client2"]
        )
        
        verifier.verify("test.jwt.token")
        
        call_args = mock_jwt_engine.verify_jwt.call_args
        verification_config = call_args[0][1]
        assert verification_config.additional_claims['cognito']['client_id'] == ["client1", "client2"]
    
    def test_groups_validation_configuration(self, mock_jwt_engine):
        """Test that groups validation is properly configured."""
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_EXAMPLE",
            groups=["admin", "user"]
        )
        
        verifier.verify("test.jwt.token")
        
        call_args = mock_jwt_engine.verify_jwt.call_args
        verification_config = call_args[0][1]
        assert verification_config.additional_claims['cognito']['groups'] == ["admin", "user"]
    
    def test_scope_validation_configuration(self, mock_jwt_engine):
        """Test that scope validation is properly configured."""
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_EXAMPLE",
            scope=["read", "write"]
        )
        
        verifier.verify("test.jwt.token")
        
        call_args = mock_jwt_engine.verify_jwt.call_args
        verification_config = call_args[0][1]
        assert verification_config.additional_claims['cognito']['scope'] == ["read", "write"]


class TestCacheManagement:
    """Test JWKS cache management functionality."""
    
    @pytest.fixture
    def mock_cache(self):
        """Mock JWKS cache for testing."""
        return Mock(spec=JwksCache)
    
    def test_clear_cache_single_pool(self, mock_cache):
        """Test clearing cache for single User Pool."""
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_EXAMPLE",
            jwks_cache=mock_cache
        )
        
        verifier.clear_cache("us-east-1_EXAMPLE")
        
        expected_uri = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE/.well-known/jwks.json"
        mock_cache.clear_cache.assert_called_once_with(expected_uri)
    
    def test_clear_cache_all_pools(self, mock_cache):
        """Test clearing cache for all User Pools."""
        verifier = CognitoJwtVerifier(
            user_pool_id=["us-east-1_POOL1", "us-west-2_POOL2"],
            jwks_cache=mock_cache
        )
        
        verifier.clear_cache()
        
        # Should call clear_cache for each pool
        assert mock_cache.clear_cache.call_count == 2
        
        # Verify URIs
        call_args_list = mock_cache.clear_cache.call_args_list
        uris = [call[0][0] for call in call_args_list]
        expected_uris = [
            "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_POOL1/.well-known/jwks.json",
            "https://cognito-idp.us-west-2.amazonaws.com/us-west-2_POOL2/.well-known/jwks.json"
        ]
        assert set(uris) == set(expected_uris)
    
    def test_clear_cache_unconfigured_pool_raises_error(self, mock_cache):
        """Test that clearing cache for unconfigured pool raises error."""
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_EXAMPLE",
            jwks_cache=mock_cache
        )
        
        with pytest.raises(ValueError, match="User Pool ID not configured"):
            verifier.clear_cache("us-west-2_OTHER")
    
    def test_hydrate_cache_single_pool(self, mock_cache):
        """Test hydrating cache for single User Pool."""
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_EXAMPLE",
            jwks_cache=mock_cache
        )
        
        verifier.hydrate_cache("us-east-1_EXAMPLE")
        
        expected_uri = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE/.well-known/jwks.json"
        mock_cache.hydrate_cache.assert_called_once_with(expected_uri)
    
    def test_hydrate_cache_all_pools(self, mock_cache):
        """Test hydrating cache for all User Pools."""
        verifier = CognitoJwtVerifier(
            user_pool_id=["us-east-1_POOL1", "us-west-2_POOL2"],
            jwks_cache=mock_cache
        )
        
        verifier.hydrate_cache()
        
        # Should call hydrate_cache for each pool
        assert mock_cache.hydrate_cache.call_count == 2
    
    @pytest.mark.asyncio
    async def test_hydrate_cache_async(self, mock_cache):
        """Test async cache hydration."""
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_EXAMPLE",
            jwks_cache=mock_cache
        )
        
        await verifier.hydrate_cache_async("us-east-1_EXAMPLE")
        
        expected_uri = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE/.well-known/jwks.json"
        mock_cache.hydrate_cache_async.assert_called_once_with(expected_uri)


class TestUtilityMethods:
    """Test utility methods and properties."""
    
    def test_configured_user_pools_property(self):
        """Test configured_user_pools property."""
        pool_ids = ["us-east-1_POOL1", "us-west-2_POOL2"]
        verifier = CognitoJwtVerifier(user_pool_id=pool_ids)
        
        configured_pools = verifier.configured_user_pools
        
        assert configured_pools == pool_ids
        # Verify it returns a copy (not the original list)
        assert configured_pools is not verifier.user_pool_ids
    
    def test_get_jwks_uri_method(self):
        """Test get_jwks_uri method."""
        verifier = CognitoJwtVerifier(user_pool_id="us-east-1_EXAMPLE")
        
        uri = verifier.get_jwks_uri("us-east-1_EXAMPLE")
        expected_uri = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE/.well-known/jwks.json"
        
        assert uri == expected_uri


class TestErrorHandling:
    """Test error handling scenarios."""
    
    @pytest.fixture
    def mock_jwt_engine(self):
        """Mock JWT engine for testing."""
        with patch('aws_jwt_verify.cognito.JwtEngine') as mock_engine_class:
            mock_engine = Mock()
            mock_engine_class.return_value = mock_engine
            yield mock_engine
    
    def test_verification_error_propagation(self, mock_jwt_engine):
        """Test that verification errors are properly propagated."""
        mock_jwt_engine.verify_jwt.side_effect = JwtExpiredError(
            "JWT has expired", "exp", "expected", "actual"
        )
        
        verifier = CognitoJwtVerifier(user_pool_id="us-east-1_EXAMPLE")
        
        with pytest.raises(JwtExpiredError):
            verifier.verify("test.jwt.token")
    
    def test_no_error_when_no_pools_configured_edge_case(self, mock_jwt_engine):
        """Test edge case where no pools are configured (shouldn't happen in practice)."""
        verifier = CognitoJwtVerifier(user_pool_id="us-east-1_EXAMPLE")
        # Artificially empty the pools list to test edge case
        verifier.user_pool_ids = []
        
        with pytest.raises(JwtVerificationError, match="JWT verification failed for all configured User Pools"):
            verifier.verify("test.jwt.token")


@pytest.mark.integration
class TestCognitoIntegration:
    """Integration tests for Cognito JWT verification with real JWT components."""
    
    @pytest.fixture
    def rsa_key_pair(self):
        """Generate RSA key pair for testing."""
        from cryptography.hazmat.primitives.asymmetric import rsa
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )
        public_key = private_key.public_key()
        return private_key, public_key
    
    @pytest.fixture
    def test_jwk(self, rsa_key_pair):
        """Create test JWK from RSA key pair."""
        import base64
        private_key, public_key = rsa_key_pair
        
        # Get public key numbers
        public_numbers = public_key.public_numbers()
        
        # Convert to base64url
        def int_to_base64url(value):
            # Convert integer to bytes
            byte_length = (value.bit_length() + 7) // 8
            value_bytes = value.to_bytes(byte_length, 'big')
            # Base64url encode
            return base64.urlsafe_b64encode(value_bytes).decode('ascii').rstrip('=')
        
        n = int_to_base64url(public_numbers.n)
        e = int_to_base64url(public_numbers.e)
        
        return JwkKey(
            kty="RSA",
            kid="test-key-id",
            use="sig",
            alg="RS256",
            n=n,
            e=e,
            raw_jwk={
                "kty": "RSA",
                "kid": "test-key-id",
                "use": "sig",
                "alg": "RS256",
                "n": n,
                "e": e
            }
        )
    
    @pytest.fixture
    def mock_jwks_cache(self, test_jwk):
        """Mock JWKS cache that returns test JWK."""
        cache = Mock()
        cache.get_jwk.return_value = test_jwk
        
        # Make async method return a coroutine
        async def async_get_jwk(*args, **kwargs):
            return test_jwk
        cache.get_jwk_async = async_get_jwk
        
        return cache
    
    def create_test_jwt(self, header, payload, private_key):
        """Create a test JWT with proper signature."""
        import json
        import base64
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        
        # Encode header and payload
        header_b64 = base64.urlsafe_b64encode(
            json.dumps(header).encode('utf-8')
        ).decode('ascii').rstrip('=')
        
        payload_b64 = base64.urlsafe_b64encode(
            json.dumps(payload).encode('utf-8')
        ).decode('ascii').rstrip('=')
        
        # Create signing input
        signing_input = f"{header_b64}.{payload_b64}".encode('utf-8')
        
        # Sign with private key using PKCS1v15 padding (standard for RS256)
        signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        
        # Encode signature
        signature_b64 = base64.urlsafe_b64encode(signature).decode('ascii').rstrip('=')
        
        return f"{header_b64}.{payload_b64}.{signature_b64}"
    
    def test_successful_id_token_verification(self, rsa_key_pair, mock_jwks_cache):
        """Test successful verification of Cognito ID token."""
        private_key, public_key = rsa_key_pair
        
        # Create test JWT
        header = {
            "alg": "RS256",
            "kid": "test-key-id",
            "typ": "JWT"
        }
        
        current_time = int(time.time())
        payload = {
            "sub": "user-123",
            "iss": "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE",
            "aud": "test-client-id",
            "token_use": "id",
            "exp": current_time + 3600,
            "iat": current_time,
            "email": "user@example.com",
            "cognito:groups": ["admin", "user"]
        }
        
        jwt_token = self.create_test_jwt(header, payload, private_key)
        
        # Create verifier
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_EXAMPLE",
            token_use="id",
            client_id="test-client-id",
            jwks_cache=mock_jwks_cache
        )
        
        # Verify JWT
        result = verifier.verify(jwt_token)
        
        # Verify result
        assert result["sub"] == "user-123"
        assert result["aud"] == "test-client-id"
        assert result["token_use"] == "id"
        assert result["email"] == "user@example.com"
        assert result["cognito:groups"] == ["admin", "user"]
    
    def test_successful_access_token_verification(self, rsa_key_pair, mock_jwks_cache):
        """Test successful verification of Cognito access token."""
        private_key, public_key = rsa_key_pair
        
        # Create test JWT
        header = {
            "alg": "RS256",
            "kid": "test-key-id",
            "typ": "JWT"
        }
        
        current_time = int(time.time())
        payload = {
            "sub": "user-123",
            "iss": "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE",
            "client_id": "test-client-id",
            "token_use": "access",
            "exp": current_time + 3600,
            "iat": current_time,
            "scope": "read write",
            "username": "testuser"
        }
        
        jwt_token = self.create_test_jwt(header, payload, private_key)
        
        # Create verifier
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_EXAMPLE",
            token_use="access",
            client_id="test-client-id",
            scope=["read"],
            jwks_cache=mock_jwks_cache
        )
        
        # Verify JWT
        result = verifier.verify(jwt_token)
        
        # Verify result
        assert result["sub"] == "user-123"
        assert result["client_id"] == "test-client-id"
        assert result["token_use"] == "access"
        assert result["scope"] == "read write"
        assert result["username"] == "testuser"
    
    def test_token_use_mismatch_error(self, rsa_key_pair, mock_jwks_cache):
        """Test that token_use mismatch raises appropriate error."""
        private_key, public_key = rsa_key_pair
        
        # Create ID token
        header = {
            "alg": "RS256",
            "kid": "test-key-id",
            "typ": "JWT"
        }
        
        current_time = int(time.time())
        payload = {
            "sub": "user-123",
            "iss": "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE",
            "aud": "test-client-id",
            "token_use": "id",  # ID token
            "exp": current_time + 3600,
            "iat": current_time
        }
        
        jwt_token = self.create_test_jwt(header, payload, private_key)
        
        # Create verifier expecting access token
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_EXAMPLE",
            token_use="access",  # Expecting access token
            jwks_cache=mock_jwks_cache
        )
        
        # Verify JWT should fail
        with pytest.raises(JwtTokenUseError, match="JWT token_use mismatch"):
            verifier.verify(jwt_token)
    
    def test_client_id_mismatch_error(self, rsa_key_pair, mock_jwks_cache):
        """Test that client_id mismatch raises appropriate error."""
        private_key, public_key = rsa_key_pair
        
        # Create test JWT
        header = {
            "alg": "RS256",
            "kid": "test-key-id",
            "typ": "JWT"
        }
        
        current_time = int(time.time())
        payload = {
            "sub": "user-123",
            "iss": "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE",
            "aud": "wrong-client-id",  # Wrong client ID
            "token_use": "id",
            "exp": current_time + 3600,
            "iat": current_time
        }
        
        jwt_token = self.create_test_jwt(header, payload, private_key)
        
        # Create verifier with different client ID
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_EXAMPLE",
            token_use="id",
            client_id="expected-client-id",
            jwks_cache=mock_jwks_cache
        )
        
        # Verify JWT should fail
        with pytest.raises(JwtClientIdError, match="JWT client_id mismatch"):
            verifier.verify(jwt_token)
    
    def test_multiple_user_pools_fallback(self, rsa_key_pair, mock_jwks_cache):
        """Test verification with multiple User Pools where second succeeds."""
        private_key, public_key = rsa_key_pair
        
        # Create test JWT for second pool
        header = {
            "alg": "RS256",
            "kid": "test-key-id",
            "typ": "JWT"
        }
        
        current_time = int(time.time())
        payload = {
            "sub": "user-123",
            "iss": "https://cognito-idp.us-west-2.amazonaws.com/us-west-2_POOL2",  # Second pool
            "aud": "test-client-id",
            "token_use": "id",
            "exp": current_time + 3600,
            "iat": current_time
        }
        
        jwt_token = self.create_test_jwt(header, payload, private_key)
        
        # Create verifier with multiple pools
        verifier = CognitoJwtVerifier(
            user_pool_id=["us-east-1_POOL1", "us-west-2_POOL2"],  # First will fail, second will succeed
            token_use="id",
            client_id="test-client-id",
            jwks_cache=mock_jwks_cache
        )
        
        # Verify JWT should succeed with second pool
        result = verifier.verify(jwt_token)
        
        # Verify result
        assert result["sub"] == "user-123"
        assert result["iss"] == "https://cognito-idp.us-west-2.amazonaws.com/us-west-2_POOL2"
    
    @pytest.mark.asyncio
    async def test_async_verification(self, rsa_key_pair, mock_jwks_cache):
        """Test async JWT verification."""
        private_key, public_key = rsa_key_pair
        
        # Create test JWT
        header = {
            "alg": "RS256",
            "kid": "test-key-id",
            "typ": "JWT"
        }
        
        current_time = int(time.time())
        payload = {
            "sub": "user-123",
            "iss": "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE",
            "aud": "test-client-id",
            "token_use": "id",
            "exp": current_time + 3600,
            "iat": current_time
        }
        
        jwt_token = self.create_test_jwt(header, payload, private_key)
        
        # Create verifier
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_EXAMPLE",
            token_use="id",
            client_id="test-client-id",
            jwks_cache=mock_jwks_cache
        )
        
        # Verify JWT asynchronously
        result = await verifier.verify_async(jwt_token)
        
        # Verify result
        assert result["sub"] == "user-123"
        assert result["aud"] == "test-client-id"
        assert result["token_use"] == "id"
    
    def test_parameter_overrides(self, rsa_key_pair, mock_jwks_cache):
        """Test parameter overrides in verify method."""
        private_key, public_key = rsa_key_pair
        
        # Create test JWT
        header = {
            "alg": "RS256",
            "kid": "test-key-id",
            "typ": "JWT"
        }
        
        current_time = int(time.time())
        payload = {
            "sub": "user-123",
            "iss": "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE",
            "client_id": "override-client-id",  # Different client ID
            "token_use": "access",  # Access token
            "exp": current_time + 3600,
            "iat": current_time,
            "scope": "admin"
        }
        
        jwt_token = self.create_test_jwt(header, payload, private_key)
        
        # Create verifier with different defaults
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_EXAMPLE",
            token_use="id",  # Default to ID token
            client_id="default-client-id",  # Default client ID
            jwks_cache=mock_jwks_cache
        )
        
        # Verify JWT with overrides
        result = verifier.verify(
            jwt_token,
            token_use="access",  # Override to access token
            client_id="override-client-id",  # Override client ID
            scope=["admin"]  # Add scope validation
        )
        
        # Verify result
        assert result["sub"] == "user-123"
        assert result["client_id"] == "override-client-id"
        assert result["token_use"] == "access"
        assert result["scope"] == "admin"
    
    def test_end_to_end_verification_flow(self):
        """Test complete end-to-end verification flow with mocked components."""
        # This test verifies the integration between all components
        # without making actual network requests
        
        # Create verifier
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_EXAMPLE",
            token_use="id",
            client_id="test-client-id"
        )
        
        # Mock successful verification
        test_payload = {
            "sub": "user-123",
            "iss": "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE",
            "aud": "test-client-id",
            "token_use": "id",
            "exp": int(time.time()) + 3600,
            "iat": int(time.time())
        }
        
        # Mock the JWT engine to return the test payload
        with patch.object(verifier.jwt_engine, 'verify_jwt', return_value=test_payload) as mock_verify:
            # Perform verification with a mock JWT token
            result = verifier.verify("mock.jwt.token")
            
            # Verify result
            assert result == test_payload
            
            # Verify engine was called with correct configuration
            mock_verify.assert_called_once()
            call_args = mock_verify.call_args
            verification_config = call_args[0][1]
            
            assert verification_config.issuer == "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE"
            assert verification_config.jwks_uri == "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE/.well-known/jwks.json"
            assert verification_config.additional_claims['cognito']['token_use'] == "id"
            assert verification_config.additional_claims['cognito']['client_id'] == "test-client-id"
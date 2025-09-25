"""
Tests for generic JWT verifier functionality.

This module tests the JwtVerifier class for OIDC-compatible Identity Providers,
including configuration validation, JWKS URI derivation, scope validation,
and multi-IDP support.
"""

import time
import base64
from unittest.mock import Mock, patch, AsyncMock

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from aws_jwt_verify.jwt_verifier import JwtVerifier
from aws_jwt_verify.exceptions import (
    JwtVerificationError, JwtScopeError, JwtIssuerError, JwtAudienceError
)
from aws_jwt_verify.models import VerificationConfig
from aws_jwt_verify.jwks_cache import SimpleJwksCache
from aws_jwt_verify.http_fetcher import HttpFetcher


class TestJwtVerifierInitialization:
    """Test JwtVerifier initialization and configuration."""
    
    def test_single_issuer_initialization(self):
        """Test initialization with single issuer."""
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-audience"
        )
        
        assert verifier.issuers == ["https://example.com"]
        assert verifier.audiences == ["test-audience"]
        assert verifier.scopes is None
        assert len(verifier.generic_configs) == 1
        assert verifier.generic_configs[0].issuer == "https://example.com"
        assert verifier.generic_configs[0].audience == ["test-audience"]
    
    def test_multiple_issuers_initialization(self):
        """Test initialization with multiple issuers."""
        verifier = JwtVerifier(
            issuer=["https://idp1.com", "https://idp2.com"],
            audience=["aud1", "aud2"]
        )
        
        assert verifier.issuers == ["https://idp1.com", "https://idp2.com"]
        assert verifier.audiences == ["aud1", "aud2"]
        assert len(verifier.generic_configs) == 2
        assert verifier.generic_configs[0].issuer == "https://idp1.com"
        assert verifier.generic_configs[1].issuer == "https://idp2.com"
    
    def test_explicit_null_issuer(self):
        """Test initialization with explicit null issuer."""
        verifier = JwtVerifier(
            issuer=None,
            audience="test-audience",
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
        
        assert verifier.issuers is None
        assert verifier.audiences == ["test-audience"]
        assert len(verifier.generic_configs) == 1
        assert verifier.generic_configs[0].issuer is None
    
    def test_explicit_null_audience(self):
        """Test initialization with explicit null audience."""
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience=None
        )
        
        assert verifier.issuers == ["https://example.com"]
        assert verifier.audiences is None
        assert verifier.generic_configs[0].audience is None
    
    def test_scope_configuration(self):
        """Test initialization with scope configuration."""
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-audience",
            scope=["read", "write"]
        )
        
        assert verifier.scopes == ["read", "write"]
        assert verifier.generic_configs[0].scope == ["read", "write"]
    
    def test_custom_jwks_uri(self):
        """Test initialization with custom JWKS URI."""
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-audience",
            jwks_uri="https://custom.com/jwks"
        )
        
        assert verifier.jwks_uris == ["https://custom.com/jwks"]
        assert verifier.effective_jwks_uris[0] == "https://custom.com/jwks"
    
    def test_custom_jwks_cache(self):
        """Test initialization with custom JWKS cache."""
        custom_cache = Mock(spec=SimpleJwksCache)
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-audience",
            jwks_cache=custom_cache
        )
        
        assert verifier.jwks_cache is custom_cache
    
    def test_invalid_empty_issuer_list(self):
        """Test that empty issuer list raises ValueError."""
        with pytest.raises(ValueError, match="at least one issuer is required"):
            JwtVerifier(
                issuer=[],
                audience="test-audience"
            )
    
    def test_invalid_empty_audience_list(self):
        """Test that empty audience list raises ValueError."""
        with pytest.raises(ValueError, match="at least one audience is required"):
            JwtVerifier(
                issuer="https://example.com",
                audience=[]
            )
    
    def test_invalid_empty_scope_list(self):
        """Test that empty scope list raises ValueError."""
        with pytest.raises(ValueError, match="at least one scope is required"):
            JwtVerifier(
                issuer="https://example.com",
                audience="test-audience",
                scope=[]
            )
    
    def test_missing_jwks_uri_and_issuer(self):
        """Test that missing both JWKS URI and issuer raises ValueError."""
        with pytest.raises(ValueError, match="JWKS URI cannot be determined"):
            JwtVerifier(
                issuer=None,
                audience="test-audience"
            )


class TestJwtVerifierJwksUriDerivation:
    """Test JWKS URI derivation functionality."""
    
    def test_derive_jwks_uri_from_issuer(self):
        """Test JWKS URI derivation from issuer."""
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-audience"
        )
        
        jwks_uri = verifier._derive_jwks_uri_from_issuer("https://example.com")
        assert jwks_uri == "https://example.com/.well-known/jwks.json"
    
    def test_derive_jwks_uri_with_trailing_slash(self):
        """Test JWKS URI derivation with trailing slash in issuer."""
        verifier = JwtVerifier(
            issuer="https://example.com/",
            audience="test-audience"
        )
        
        jwks_uri = verifier._derive_jwks_uri_from_issuer("https://example.com/")
        assert jwks_uri == "https://example.com/.well-known/jwks.json"
    
    def test_derive_jwks_uri_with_path(self):
        """Test JWKS URI derivation with path in issuer."""
        verifier = JwtVerifier(
            issuer="https://example.com/auth",
            audience="test-audience"
        )
        
        jwks_uri = verifier._derive_jwks_uri_from_issuer("https://example.com/auth")
        assert jwks_uri == "https://example.com/auth/.well-known/jwks.json"
    
    def test_automatic_jwks_uri_derivation(self):
        """Test automatic JWKS URI derivation during initialization."""
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-audience"
        )
        
        assert verifier.effective_jwks_uris[0] == "https://example.com/.well-known/jwks.json"


class TestJwtVerifierVerification:
    """Test JWT verification functionality."""
    
    @pytest.fixture
    def mock_jwt_engine(self):
        """Mock JWT engine for testing."""
        with patch('aws_jwt_verify.jwt_verifier.JwtEngine') as mock_engine_class:
            mock_engine = Mock()
            mock_engine_class.return_value = mock_engine
            yield mock_engine
    
    @pytest.fixture
    def sample_payload(self):
        """Sample JWT payload for testing."""
        return {
            "iss": "https://example.com",
            "aud": "test-audience",
            "sub": "user123",
            "exp": int(time.time()) + 3600,
            "iat": int(time.time()),
            "scope": "read write"
        }
    
    def test_successful_verification(self, mock_jwt_engine, sample_payload):
        """Test successful JWT verification."""
        mock_jwt_engine.verify_jwt.return_value = sample_payload
        
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-audience"
        )
        
        result = verifier.verify("test.jwt.token")
        
        assert result == sample_payload
        mock_jwt_engine.verify_jwt.assert_called_once()
        
        # Verify the configuration passed to engine
        call_args = mock_jwt_engine.verify_jwt.call_args
        config = call_args[0][1]  # Second argument is VerificationConfig
        assert isinstance(config, VerificationConfig)
        assert config.issuer == "https://example.com"
        assert config.audience == ["test-audience"]
        assert config.jwks_uri == "https://example.com/.well-known/jwks.json"
    
    def test_verification_with_overrides(self, mock_jwt_engine, sample_payload):
        """Test JWT verification with parameter overrides."""
        mock_jwt_engine.verify_jwt.return_value = sample_payload
        
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-audience"
        )
        
        result = verifier.verify(
            "test.jwt.token",
            issuer="https://override.com",
            audience="override-audience",
            jwks_uri="https://override.com/jwks",
            scope="admin"
        )
        
        assert result == sample_payload
        mock_jwt_engine.verify_jwt.assert_called_once()
        
        # Verify the overridden configuration
        call_args = mock_jwt_engine.verify_jwt.call_args
        config = call_args[0][1]
        assert config.issuer == "https://override.com"
        assert config.audience == "override-audience"
        assert config.jwks_uri == "https://override.com/jwks"
        assert config.additional_claims['generic']['scope'] == "admin"
    
    def test_multiple_idp_verification_success_first(self, mock_jwt_engine, sample_payload):
        """Test verification with multiple IDPs - first succeeds."""
        mock_jwt_engine.verify_jwt.return_value = sample_payload
        
        verifier = JwtVerifier(
            issuer=["https://idp1.com", "https://idp2.com"],
            audience="test-audience"
        )
        
        result = verifier.verify("test.jwt.token")
        
        assert result == sample_payload
        # Should only call once since first IDP succeeds
        mock_jwt_engine.verify_jwt.assert_called_once()
    
    def test_multiple_idp_verification_success_second(self, mock_jwt_engine, sample_payload):
        """Test verification with multiple IDPs - second succeeds."""
        # First call fails, second succeeds
        mock_jwt_engine.verify_jwt.side_effect = [
            JwtVerificationError("First IDP failed"),
            sample_payload
        ]
        
        verifier = JwtVerifier(
            issuer=["https://idp1.com", "https://idp2.com"],
            audience="test-audience"
        )
        
        result = verifier.verify("test.jwt.token")
        
        assert result == sample_payload
        # Should call twice - first fails, second succeeds
        assert mock_jwt_engine.verify_jwt.call_count == 2
    
    def test_multiple_idp_verification_all_fail(self, mock_jwt_engine):
        """Test verification with multiple IDPs - all fail."""
        mock_jwt_engine.verify_jwt.side_effect = [
            JwtVerificationError("First IDP failed"),
            JwtVerificationError("Second IDP failed")
        ]
        
        verifier = JwtVerifier(
            issuer=["https://idp1.com", "https://idp2.com"],
            audience="test-audience"
        )
        
        with pytest.raises(JwtVerificationError, match="Second IDP failed"):
            verifier.verify("test.jwt.token")
        
        # Should call twice - both fail
        assert mock_jwt_engine.verify_jwt.call_count == 2
    
    def test_verification_with_scope(self, mock_jwt_engine, sample_payload):
        """Test verification with scope validation."""
        mock_jwt_engine.verify_jwt.return_value = sample_payload
        
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-audience",
            scope=["read", "write"]
        )
        
        result = verifier.verify("test.jwt.token")
        
        assert result == sample_payload
        
        # Verify scope is included in additional claims
        call_args = mock_jwt_engine.verify_jwt.call_args
        config = call_args[0][1]
        assert config.additional_claims['generic']['scope'] == ["read", "write"]
    
    def test_verification_with_custom_jwt_check(self, mock_jwt_engine, sample_payload):
        """Test verification with custom JWT check function."""
        mock_jwt_engine.verify_jwt.return_value = sample_payload
        custom_check = Mock()
        
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-audience",
            custom_jwt_check=custom_check
        )
        
        result = verifier.verify("test.jwt.token")
        
        assert result == sample_payload
        
        # Verify custom check is passed to configuration
        call_args = mock_jwt_engine.verify_jwt.call_args
        config = call_args[0][1]
        assert config.custom_jwt_check is custom_check


class TestJwtVerifierAsyncVerification:
    """Test async JWT verification functionality."""
    
    @pytest.fixture
    def mock_jwt_engine(self):
        """Mock JWT engine for async testing."""
        with patch('aws_jwt_verify.jwt_verifier.JwtEngine') as mock_engine_class:
            mock_engine = Mock()
            mock_engine.verify_jwt_async = AsyncMock()
            mock_engine_class.return_value = mock_engine
            yield mock_engine
    
    @pytest.fixture
    def sample_payload(self):
        """Sample JWT payload for testing."""
        return {
            "iss": "https://example.com",
            "aud": "test-audience",
            "sub": "user123",
            "exp": int(time.time()) + 3600,
            "iat": int(time.time()),
            "scope": "read write"
        }
    
    @pytest.mark.asyncio
    async def test_successful_async_verification(self, mock_jwt_engine, sample_payload):
        """Test successful async JWT verification."""
        mock_jwt_engine.verify_jwt_async.return_value = sample_payload
        
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-audience"
        )
        
        result = await verifier.verify_async("test.jwt.token")
        
        assert result == sample_payload
        mock_jwt_engine.verify_jwt_async.assert_called_once()
    
    @pytest.mark.asyncio
    async def test_async_verification_with_overrides(self, mock_jwt_engine, sample_payload):
        """Test async JWT verification with parameter overrides."""
        mock_jwt_engine.verify_jwt_async.return_value = sample_payload
        
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-audience"
        )
        
        result = await verifier.verify_async(
            "test.jwt.token",
            issuer="https://override.com",
            jwks_uri="https://override.com/jwks"
        )
        
        assert result == sample_payload
        
        # Verify the overridden configuration
        call_args = mock_jwt_engine.verify_jwt_async.call_args
        config = call_args[0][1]
        assert config.issuer == "https://override.com"
        assert config.jwks_uri == "https://override.com/jwks"
    
    @pytest.mark.asyncio
    async def test_multiple_idp_async_verification_success_second(self, mock_jwt_engine, sample_payload):
        """Test async verification with multiple IDPs - second succeeds."""
        # First call fails, second succeeds
        mock_jwt_engine.verify_jwt_async.side_effect = [
            JwtVerificationError("First IDP failed"),
            sample_payload
        ]
        
        verifier = JwtVerifier(
            issuer=["https://idp1.com", "https://idp2.com"],
            audience="test-audience"
        )
        
        result = await verifier.verify_async("test.jwt.token")
        
        assert result == sample_payload
        assert mock_jwt_engine.verify_jwt_async.call_count == 2


class TestJwtVerifierCacheManagement:
    """Test JWKS cache management functionality."""
    
    @pytest.fixture
    def mock_jwks_cache(self):
        """Mock JWKS cache for testing."""
        return Mock(spec=SimpleJwksCache)
    
    def test_clear_cache_specific_issuer(self, mock_jwks_cache):
        """Test clearing cache for specific issuer."""
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-audience",
            jwks_cache=mock_jwks_cache
        )
        
        verifier.clear_cache("https://example.com")
        
        mock_jwks_cache.clear_cache.assert_called_once_with(
            "https://example.com/.well-known/jwks.json"
        )
    
    def test_clear_cache_all_issuers(self, mock_jwks_cache):
        """Test clearing cache for all issuers."""
        verifier = JwtVerifier(
            issuer=["https://idp1.com", "https://idp2.com"],
            audience="test-audience",
            jwks_cache=mock_jwks_cache
        )
        
        verifier.clear_cache()
        
        # Should clear cache for both IDPs
        assert mock_jwks_cache.clear_cache.call_count == 2
        expected_calls = [
            (("https://idp1.com/.well-known/jwks.json",),),
            (("https://idp2.com/.well-known/jwks.json",),)
        ]
        actual_calls = [call.args for call in mock_jwks_cache.clear_cache.call_args_list]
        assert actual_calls == [call[0] for call in expected_calls]
    
    def test_hydrate_cache_specific_issuer(self, mock_jwks_cache):
        """Test hydrating cache for specific issuer."""
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-audience",
            jwks_cache=mock_jwks_cache
        )
        
        verifier.hydrate_cache("https://example.com")
        
        mock_jwks_cache.hydrate_cache.assert_called_once_with(
            "https://example.com/.well-known/jwks.json"
        )
    
    def test_hydrate_cache_all_issuers(self, mock_jwks_cache):
        """Test hydrating cache for all issuers."""
        verifier = JwtVerifier(
            issuer=["https://idp1.com", "https://idp2.com"],
            audience="test-audience",
            jwks_cache=mock_jwks_cache
        )
        
        verifier.hydrate_cache()
        
        # Should hydrate cache for both IDPs
        assert mock_jwks_cache.hydrate_cache.call_count == 2
    
    @pytest.mark.asyncio
    async def test_hydrate_cache_async_specific_issuer(self, mock_jwks_cache):
        """Test async hydrating cache for specific issuer."""
        mock_jwks_cache.hydrate_cache_async = AsyncMock()
        
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-audience",
            jwks_cache=mock_jwks_cache
        )
        
        await verifier.hydrate_cache_async("https://example.com")
        
        mock_jwks_cache.hydrate_cache_async.assert_called_once_with(
            "https://example.com/.well-known/jwks.json"
        )
    
    @pytest.mark.asyncio
    async def test_hydrate_cache_async_all_issuers(self, mock_jwks_cache):
        """Test async hydrating cache for all issuers."""
        mock_jwks_cache.hydrate_cache_async = AsyncMock()
        
        verifier = JwtVerifier(
            issuer=["https://idp1.com", "https://idp2.com"],
            audience="test-audience",
            jwks_cache=mock_jwks_cache
        )
        
        await verifier.hydrate_cache_async()
        
        # Should hydrate cache for both IDPs
        assert mock_jwks_cache.hydrate_cache_async.call_count == 2


class TestJwtVerifierProperties:
    """Test JwtVerifier property methods."""
    
    def test_configured_issuers_property(self):
        """Test configured_issuers property."""
        verifier = JwtVerifier(
            issuer=["https://idp1.com", "https://idp2.com"],
            audience="test-audience"
        )
        
        issuers = verifier.configured_issuers
        assert issuers == ["https://idp1.com", "https://idp2.com"]
        
        # Verify it returns a copy (not the original list)
        issuers.append("https://idp3.com")
        assert len(verifier.configured_issuers) == 2
    
    def test_configured_issuers_property_null(self):
        """Test configured_issuers property with null issuer."""
        verifier = JwtVerifier(
            issuer=None,
            audience="test-audience",
            jwks_uri="https://example.com/jwks"
        )
        
        assert verifier.configured_issuers is None
    
    def test_configured_audiences_property(self):
        """Test configured_audiences property."""
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience=["aud1", "aud2"]
        )
        
        audiences = verifier.configured_audiences
        assert audiences == ["aud1", "aud2"]
        
        # Verify it returns a copy
        audiences.append("aud3")
        assert len(verifier.configured_audiences) == 2
    
    def test_configured_audiences_property_null(self):
        """Test configured_audiences property with null audience."""
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience=None
        )
        
        assert verifier.configured_audiences is None
    
    def test_get_jwks_uri_method(self):
        """Test get_jwks_uri method."""
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-audience"
        )
        
        jwks_uri = verifier.get_jwks_uri("https://example.com")
        assert jwks_uri == "https://example.com/.well-known/jwks.json"
    
    def test_get_jwks_uri_with_custom_path(self):
        """Test get_jwks_uri method with custom path."""
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-audience"
        )
        
        jwks_uri = verifier.get_jwks_uri("https://example.com/auth")
        assert jwks_uri == "https://example.com/auth/.well-known/jwks.json"


class TestJwtVerifierEdgeCases:
    """Test edge cases and error conditions."""
    
    def test_verification_with_null_issuer_no_jwks_uri(self):
        """Test verification fails when issuer is None and no JWKS URI provided."""
        verifier = JwtVerifier(
            issuer=None,
            audience="test-audience",
            jwks_uri="https://example.com/jwks"
        )
        
        # The error should occur during override verification, not JWT parsing
        # So we need to test the _verify_with_overrides method directly
        with pytest.raises(JwtVerificationError, match="JWKS URI is required when issuer is None"):
            verifier._verify_with_overrides(
                jwt_token="dummy.token.here",
                issuer=None,
                audience="test-audience", 
                jwks_uri=None,
                scope=None,
                grace_seconds=0,
                custom_jwt_check=None,
                include_raw_jwt_in_errors=False
            )
    
    def test_verification_config_creation(self):
        """Test verification configuration creation."""
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-audience",
            scope=["read", "write"],
            grace_seconds=30,
            include_raw_jwt_in_errors=True
        )
        
        config = verifier._create_verification_config(
            config_index=0,
            grace_seconds=60,
            include_raw_jwt_in_errors=False
        )
        
        assert isinstance(config, VerificationConfig)
        assert config.issuer == "https://example.com"
        assert config.audience == ["test-audience"]
        assert config.jwks_uri == "https://example.com/.well-known/jwks.json"
        assert config.grace_seconds == 60  # Override value
        assert config.include_raw_jwt_in_errors is False  # Override value
        assert config.additional_claims['generic']['scope'] == ["read", "write"]
    
    def test_single_string_parameters_normalized_to_lists(self):
        """Test that single string parameters are normalized to lists internally."""
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-audience",
            scope="read"
        )
        
        assert verifier.issuers == ["https://example.com"]
        assert verifier.audiences == ["test-audience"]
        assert verifier.scopes == ["read"]
        
        # Verify configuration reflects this
        config = verifier.generic_configs[0]
        assert config.audience == ["test-audience"]
        assert config.scope == ["read"]

@pytest.mark.integration
class TestJwtVerifierIntegration:
    """Integration tests for JwtVerifier with real JWT tokens."""
    
    @pytest.fixture
    def rsa_key_pair(self):
        """Generate RSA key pair for testing."""
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )
        public_key = private_key.public_key()
        
        # Get public key components
        public_numbers = public_key.public_numbers()
        n = public_numbers.n
        e = public_numbers.e
        
        # Convert to base64url encoding
        def int_to_base64url(value):
            byte_length = (value.bit_length() + 7) // 8
            value_bytes = value.to_bytes(byte_length, byteorder='big')
            return base64.urlsafe_b64encode(value_bytes).decode('ascii').rstrip('=')
        
        return {
            'private_key': private_key,
            'public_key': public_key,
            'n': int_to_base64url(n),
            'e': int_to_base64url(e)
        }
    
    @pytest.fixture
    def sample_jwks(self, rsa_key_pair):
        """Sample JWKS for testing."""
        return {
            "keys": [
                {
                    "kty": "RSA",
                    "kid": "test-key-1",
                    "use": "sig",
                    "alg": "RS256",
                    "n": rsa_key_pair['n'],
                    "e": rsa_key_pair['e']
                }
            ]
        }
    
    def create_test_jwt(self, header, payload, private_key):
        """Create a test JWT token."""
        # Encode header and payload
        header_b64 = base64.urlsafe_b64encode(
            json.dumps(header).encode('utf-8')
        ).decode('ascii').rstrip('=')
        
        payload_b64 = base64.urlsafe_b64encode(
            json.dumps(payload).encode('utf-8')
        ).decode('ascii').rstrip('=')
        
        # Create message to sign
        message = f"{header_b64}.{payload_b64}".encode('utf-8')
        
        # Sign with private key using PKCS1v15 padding for RS256
        signature = private_key.sign(
            message, 
            padding.PKCS1v15(), 
            hashes.SHA256()
        )
        signature_b64 = base64.urlsafe_b64encode(signature).decode('ascii').rstrip('=')
        
        return f"{header_b64}.{payload_b64}.{signature_b64}"
    
    @pytest.fixture
    def valid_jwt_token(self, rsa_key_pair):
        """Create a valid JWT token for testing."""
        current_time = int(time.time())
        
        header = {
            "alg": "RS256",
            "kid": "test-key-1",
            "typ": "JWT"
        }
        
        payload = {
            "iss": "https://example.com",
            "aud": "test-client",
            "sub": "user123",
            "exp": current_time + 3600,
            "iat": current_time,
            "nbf": current_time,
            "scope": "read write admin"
        }
        
        return self.create_test_jwt(header, payload, rsa_key_pair['private_key'])
    
    @pytest.fixture
    def expired_jwt_token(self, rsa_key_pair):
        """Create an expired JWT token for testing."""
        current_time = int(time.time())
        
        header = {
            "alg": "RS256",
            "kid": "test-key-1",
            "typ": "JWT"
        }
        
        payload = {
            "iss": "https://example.com",
            "aud": "test-client",
            "sub": "user123",
            "exp": current_time - 3600,  # Expired 1 hour ago
            "iat": current_time - 7200,
            "nbf": current_time - 7200,
            "scope": "read write"
        }
        
        return self.create_test_jwt(header, payload, rsa_key_pair['private_key'])
    
    @pytest.fixture
    def mock_http_fetcher(self, sample_jwks):
        """Mock HTTP fetcher that returns sample JWKS."""
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher') as mock_fetcher_class:
            mock_fetcher = Mock(spec=HttpFetcher)
            mock_fetcher.fetch.return_value = json.dumps(sample_jwks).encode('utf-8')
            mock_fetcher.fetch_async.return_value = json.dumps(sample_jwks).encode('utf-8')
            mock_fetcher_class.return_value = mock_fetcher
            yield mock_fetcher
    
    def test_successful_jwt_verification(self, valid_jwt_token, mock_http_fetcher):
        """Test successful JWT verification with valid token."""
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-client"
        )
        
        payload = verifier.verify(valid_jwt_token)
        
        assert payload["iss"] == "https://example.com"
        assert payload["aud"] == "test-client"
        assert payload["sub"] == "user123"
        assert payload["scope"] == "read write admin"
        
        # Verify JWKS was fetched
        mock_http_fetcher.fetch.assert_called_once_with(
            "https://example.com/.well-known/jwks.json"
        )
    
    @pytest.mark.asyncio
    async def test_successful_async_jwt_verification(self, valid_jwt_token, mock_http_fetcher):
        """Test successful async JWT verification with valid token."""
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-client"
        )
        
        payload = await verifier.verify_async(valid_jwt_token)
        
        assert payload["iss"] == "https://example.com"
        assert payload["aud"] == "test-client"
        assert payload["sub"] == "user123"
        assert payload["scope"] == "read write admin"
    
    def test_jwt_verification_with_scope_validation(self, valid_jwt_token, mock_http_fetcher):
        """Test JWT verification with scope validation."""
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-client",
            scope=["read", "admin"]
        )
        
        payload = verifier.verify(valid_jwt_token)
        
        assert payload["scope"] == "read write admin"
    
    def test_jwt_verification_scope_validation_failure(self, valid_jwt_token, mock_http_fetcher):
        """Test JWT verification fails when required scope is missing."""
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-client",
            scope=["delete"]  # Not present in token
        )
        
        with pytest.raises(JwtScopeError, match="scope validation failed"):
            verifier.verify(valid_jwt_token)
    
    def test_jwt_verification_with_multiple_audiences(self, rsa_key_pair, mock_http_fetcher):
        """Test JWT verification with multiple audiences."""
        current_time = int(time.time())
        
        header = {
            "alg": "RS256",
            "kid": "test-key-1",
            "typ": "JWT"
        }
        
        payload = {
            "iss": "https://example.com",
            "aud": ["client1", "client2", "client3"],
            "sub": "user123",
            "exp": current_time + 3600,
            "iat": current_time,
            "scope": "read"
        }
        
        jwt_token = self.create_test_jwt(header, payload, rsa_key_pair['private_key'])
        
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience=["client2", "client4"]  # client2 should match
        )
        
        result = verifier.verify(jwt_token)
        assert result["aud"] == ["client1", "client2", "client3"]
    
    def test_jwt_verification_audience_mismatch(self, valid_jwt_token, mock_http_fetcher):
        """Test JWT verification fails with audience mismatch."""
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="wrong-client"
        )
        
        with pytest.raises(JwtAudienceError, match="audience mismatch"):
            verifier.verify(valid_jwt_token)
    
    def test_jwt_verification_issuer_mismatch(self, valid_jwt_token, mock_http_fetcher):
        """Test JWT verification fails with issuer mismatch."""
        verifier = JwtVerifier(
            issuer="https://wrong-issuer.com",
            audience="test-client"
        )
        
        with pytest.raises(JwtIssuerError, match="issuer mismatch"):
            verifier.verify(valid_jwt_token)
    
    def test_jwt_verification_expired_token(self, expired_jwt_token, mock_http_fetcher):
        """Test JWT verification fails with expired token."""
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-client"
        )
        
        with pytest.raises(JwtExpiredError, match="JWT has expired"):
            verifier.verify(expired_jwt_token)
    
    def test_jwt_verification_with_grace_period(self, rsa_key_pair, mock_http_fetcher):
        """Test JWT verification with grace period for expired token."""
        current_time = int(time.time())
        
        header = {
            "alg": "RS256",
            "kid": "test-key-1",
            "typ": "JWT"
        }
        
        payload = {
            "iss": "https://example.com",
            "aud": "test-client",
            "sub": "user123",
            "exp": current_time - 30,  # Expired 30 seconds ago
            "iat": current_time - 3600,
            "scope": "read"
        }
        
        jwt_token = self.create_test_jwt(header, payload, rsa_key_pair['private_key'])
        
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-client",
            grace_seconds=60  # 60 second grace period
        )
        
        # Should succeed with grace period
        payload_result = verifier.verify(jwt_token)
        assert payload_result["sub"] == "user123"
    
    def test_jwt_verification_unknown_key_id(self, rsa_key_pair, mock_http_fetcher):
        """Test JWT verification fails with unknown key ID."""
        current_time = int(time.time())
        
        header = {
            "alg": "RS256",
            "kid": "unknown-key",  # Not in JWKS
            "typ": "JWT"
        }
        
        payload = {
            "iss": "https://example.com",
            "aud": "test-client",
            "sub": "user123",
            "exp": current_time + 3600,
            "iat": current_time,
            "scope": "read"
        }
        
        jwt_token = self.create_test_jwt(header, payload, rsa_key_pair['private_key'])
        
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-client"
        )
        
        with pytest.raises(JwkNotFoundError, match="No JWK found for key ID"):
            verifier.verify(jwt_token)
    
    def test_jwt_verification_with_custom_jwks_uri(self, valid_jwt_token, sample_jwks):
        """Test JWT verification with custom JWKS URI."""
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher') as mock_fetcher_class:
            mock_fetcher = Mock(spec=HttpFetcher)
            mock_fetcher.fetch.return_value = json.dumps(sample_jwks).encode('utf-8')
            mock_fetcher_class.return_value = mock_fetcher
            
            verifier = JwtVerifier(
                issuer="https://example.com",
                audience="test-client",
                jwks_uri="https://custom.com/keys"
            )
            
            payload = verifier.verify(valid_jwt_token)
            
            assert payload["sub"] == "user123"
            
            # Verify custom JWKS URI was used
            mock_fetcher.fetch.assert_called_once_with("https://custom.com/keys")
    
    def test_jwt_verification_with_parameter_overrides(self, rsa_key_pair, sample_jwks):
        """Test JWT verification with parameter overrides."""
        current_time = int(time.time())
        
        header = {
            "alg": "RS256",
            "kid": "test-key-1",
            "typ": "JWT"
        }
        
        payload = {
            "iss": "https://override-issuer.com",
            "aud": "override-client",
            "sub": "user123",
            "exp": current_time + 3600,
            "iat": current_time,
            "scope": "admin"
        }
        
        jwt_token = self.create_test_jwt(header, payload, rsa_key_pair['private_key'])
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher') as mock_fetcher_class:
            mock_fetcher = Mock(spec=HttpFetcher)
            mock_fetcher.fetch.return_value = json.dumps(sample_jwks).encode('utf-8')
            mock_fetcher_class.return_value = mock_fetcher
            
            verifier = JwtVerifier(
                issuer="https://example.com",
                audience="test-client"
            )
            
            # Verify with overrides
            result = verifier.verify(
                jwt_token,
                issuer="https://override-issuer.com",
                audience="override-client",
                jwks_uri="https://override.com/jwks",
                scope="admin"
            )
            
            assert result["iss"] == "https://override-issuer.com"
            assert result["aud"] == "override-client"
            
            # Verify override JWKS URI was used
            mock_fetcher.fetch.assert_called_once_with("https://override.com/jwks")
    
    def test_jwt_verification_multiple_idps_first_succeeds(self, valid_jwt_token, sample_jwks):
        """Test JWT verification with multiple IDPs - first succeeds."""
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher') as mock_fetcher_class:
            mock_fetcher = Mock(spec=HttpFetcher)
            mock_fetcher.fetch.return_value = json.dumps(sample_jwks).encode('utf-8')
            mock_fetcher_class.return_value = mock_fetcher
            
            verifier = JwtVerifier(
                issuer=["https://example.com", "https://other.com"],
                audience="test-client"
            )
            
            payload = verifier.verify(valid_jwt_token)
            
            assert payload["iss"] == "https://example.com"
            
            # Should only fetch JWKS for first IDP since it succeeds
            mock_fetcher.fetch.assert_called_once_with(
                "https://example.com/.well-known/jwks.json"
            )
    
    def test_jwt_verification_multiple_idps_second_succeeds(self, rsa_key_pair, sample_jwks):
        """Test JWT verification with multiple IDPs - second succeeds."""
        current_time = int(time.time())
        
        header = {
            "alg": "RS256",
            "kid": "test-key-1",
            "typ": "JWT"
        }
        
        payload = {
            "iss": "https://second-idp.com",  # Matches second IDP
            "aud": "test-client",
            "sub": "user123",
            "exp": current_time + 3600,
            "iat": current_time,
            "scope": "read"
        }
        
        jwt_token = self.create_test_jwt(header, payload, rsa_key_pair['private_key'])
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher') as mock_fetcher_class:
            mock_fetcher = Mock(spec=HttpFetcher)
            mock_fetcher.fetch.return_value = json.dumps(sample_jwks).encode('utf-8')
            mock_fetcher_class.return_value = mock_fetcher
            
            verifier = JwtVerifier(
                issuer=["https://first-idp.com", "https://second-idp.com"],
                audience="test-client"
            )
            
            result = verifier.verify(jwt_token)
            
            assert result["iss"] == "https://second-idp.com"
            
            # Should fetch JWKS for both IDPs (first fails, second succeeds)
            assert mock_fetcher.fetch.call_count == 2
            expected_calls = [
                "https://first-idp.com/.well-known/jwks.json",
                "https://second-idp.com/.well-known/jwks.json"
            ]
            actual_calls = [call[0][0] for call in mock_fetcher.fetch.call_args_list]
            assert actual_calls == expected_calls
    
    def test_jwt_verification_with_custom_validation(self, valid_jwt_token, mock_http_fetcher):
        """Test JWT verification with custom validation function."""
        custom_check_called = False
        
        def custom_jwt_check(header, payload, jwk):
            nonlocal custom_check_called
            custom_check_called = True
            
            # Custom validation: require specific subject
            if payload.get("sub") != "user123":
                raise JwtVerificationError("Custom validation failed: invalid subject")
        
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-client",
            custom_jwt_check=custom_jwt_check
        )
        
        payload = verifier.verify(valid_jwt_token)
        
        assert payload["sub"] == "user123"
        assert custom_check_called
    
    def test_jwt_verification_custom_validation_failure(self, valid_jwt_token, mock_http_fetcher):
        """Test JWT verification fails when custom validation fails."""
        def custom_jwt_check(header, payload, jwk):
            # Always fail
            raise JwtVerificationError("Custom validation failed")
        
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-client",
            custom_jwt_check=custom_jwt_check
        )
        
        with pytest.raises(JwtVerificationError, match="Custom validation failed"):
            verifier.verify(valid_jwt_token)
    
    def test_jwt_verification_with_null_issuer_validation(self, rsa_key_pair, sample_jwks):
        """Test JWT verification with explicit null issuer validation."""
        current_time = int(time.time())
        
        header = {
            "alg": "RS256",
            "kid": "test-key-1",
            "typ": "JWT"
        }
        
        payload = {
            # No issuer claim
            "aud": "test-client",
            "sub": "user123",
            "exp": current_time + 3600,
            "iat": current_time,
            "scope": "read"
        }
        
        jwt_token = self.create_test_jwt(header, payload, rsa_key_pair['private_key'])
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher') as mock_fetcher_class:
            mock_fetcher = Mock(spec=HttpFetcher)
            mock_fetcher.fetch.return_value = json.dumps(sample_jwks).encode('utf-8')
            mock_fetcher_class.return_value = mock_fetcher
            
            verifier = JwtVerifier(
                issuer=None,  # Explicit null - skip issuer validation
                audience="test-client",
                jwks_uri="https://example.com/jwks"
            )
            
            result = verifier.verify(jwt_token)
            
            assert result["sub"] == "user123"
            assert "iss" not in result
    
    def test_jwt_verification_with_null_audience_validation(self, rsa_key_pair, sample_jwks):
        """Test JWT verification with explicit null audience validation."""
        current_time = int(time.time())
        
        header = {
            "alg": "RS256",
            "kid": "test-key-1",
            "typ": "JWT"
        }
        
        payload = {
            "iss": "https://example.com",
            # No audience claim
            "sub": "user123",
            "exp": current_time + 3600,
            "iat": current_time,
            "scope": "read"
        }
        
        jwt_token = self.create_test_jwt(header, payload, rsa_key_pair['private_key'])
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher') as mock_fetcher_class:
            mock_fetcher = Mock(spec=HttpFetcher)
            mock_fetcher.fetch.return_value = json.dumps(sample_jwks).encode('utf-8')
            mock_fetcher_class.return_value = mock_fetcher
            
            verifier = JwtVerifier(
                issuer="https://example.com",
                audience=None  # Explicit null - skip audience validation
            )
            
            result = verifier.verify(jwt_token)
            
            assert result["iss"] == "https://example.com"
            assert "aud" not in result


class TestJwtVerifierCacheIntegration:
    """Integration tests for JWKS cache functionality."""
    
    @pytest.fixture
    def sample_jwks(self):
        """Sample JWKS for testing."""
        return {
            "keys": [
                {
                    "kty": "RSA",
                    "kid": "test-key-1",
                    "use": "sig",
                    "alg": "RS256",
                    "n": "test-modulus",
                    "e": "AQAB"
                }
            ]
        }
    
    def test_cache_hydration(self, sample_jwks):
        """Test JWKS cache hydration."""
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher') as mock_fetcher_class:
            mock_fetcher = Mock(spec=HttpFetcher)
            mock_fetcher.fetch.return_value = json.dumps(sample_jwks).encode('utf-8')
            mock_fetcher_class.return_value = mock_fetcher
            
            verifier = JwtVerifier(
                issuer="https://example.com",
                audience="test-client"
            )
            
            # Hydrate cache
            verifier.hydrate_cache()
            
            # Verify JWKS was fetched
            mock_fetcher.fetch.assert_called_once_with(
                "https://example.com/.well-known/jwks.json"
            )
    
    def test_cache_hydration_specific_issuer(self, sample_jwks):
        """Test JWKS cache hydration for specific issuer."""
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher') as mock_fetcher_class:
            mock_fetcher = Mock(spec=HttpFetcher)
            mock_fetcher.fetch.return_value = json.dumps(sample_jwks).encode('utf-8')
            mock_fetcher_class.return_value = mock_fetcher
            
            verifier = JwtVerifier(
                issuer=["https://idp1.com", "https://idp2.com"],
                audience="test-client"
            )
            
            # Hydrate cache for specific issuer
            verifier.hydrate_cache("https://idp1.com")
            
            # Verify only specific JWKS was fetched
            mock_fetcher.fetch.assert_called_once_with(
                "https://idp1.com/.well-known/jwks.json"
            )
    
    @pytest.mark.asyncio
    async def test_async_cache_hydration(self, sample_jwks):
        """Test async JWKS cache hydration."""
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher') as mock_fetcher_class:
            mock_fetcher = Mock(spec=HttpFetcher)
            mock_fetcher.fetch_async = AsyncMock()
            mock_fetcher.fetch_async.return_value = json.dumps(sample_jwks).encode('utf-8')
            mock_fetcher_class.return_value = mock_fetcher
            
            verifier = JwtVerifier(
                issuer="https://example.com",
                audience="test-client"
            )
            
            # Hydrate cache asynchronously
            await verifier.hydrate_cache_async()
            
            # Verify async JWKS fetch was called
            mock_fetcher.fetch_async.assert_called_once_with(
                "https://example.com/.well-known/jwks.json"
            )
    
    def test_cache_clearing(self):
        """Test JWKS cache clearing."""
        mock_cache = Mock(spec=SimpleJwksCache)
        
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-client",
            jwks_cache=mock_cache
        )
        
        # Clear cache
        verifier.clear_cache()
        
        # Verify cache was cleared
        mock_cache.clear_cache.assert_called_once_with(
            "https://example.com/.well-known/jwks.json"
        )
    
    def test_cache_clearing_specific_issuer(self):
        """Test JWKS cache clearing for specific issuer."""
        mock_cache = Mock(spec=SimpleJwksCache)
        
        verifier = JwtVerifier(
            issuer=["https://idp1.com", "https://idp2.com"],
            audience="test-client",
            jwks_cache=mock_cache
        )
        
        # Clear cache for specific issuer
        verifier.clear_cache("https://idp1.com")
        
        # Verify only specific cache was cleared
        mock_cache.clear_cache.assert_called_once_with(
            "https://idp1.com/.well-known/jwks.json"
        )
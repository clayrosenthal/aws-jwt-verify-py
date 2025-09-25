"""
Unit tests for data models and configuration classes.
"""

import pytest
import time
from typing import Any

from aws_jwt_verify.models import (
    ParsedJwt,
    JwkKey,
    JwksResponse,
    CognitoConfig,
    AlbConfig,
    GenericConfig,
    VerificationConfig,
)

class TestParsedJwt:
    """Test ParsedJwt dataclass functionality."""
    
    def test_parsed_jwt_creation(self):
        """Test ParsedJwt can be created with all required fields."""
        parsed_jwt = ParsedJwt(
            header={"alg": "RS256", "typ": "JWT"},
            payload={"sub": "user123", "exp": 1234567890},
            signature=b"signature_bytes",
            raw_token="header.payload.signature",
            header_b64="eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9",
            payload_b64="eyJzdWIiOiJ1c2VyMTIzIiwiZXhwIjoxMjM0NTY3ODkwfQ",
            signature_b64="signature_base64"
        )
        
        assert parsed_jwt.header == {"alg": "RS256", "typ": "JWT"}
        assert parsed_jwt.payload == {"sub": "user123", "exp": 1234567890}
        assert parsed_jwt.signature == b"signature_bytes"
        assert parsed_jwt.raw_token == "header.payload.signature"


class TestJwkKey:
    """Test cases for JwkKey dataclass."""
    
    def test_valid_rsa_key(self):
        """Test creating a valid RSA JWK key."""
        jwk = JwkKey(
            kty="RSA",
            kid="test-key-id",
            use="sig",
            alg="RS256",
            n="test-modulus",
            e="AQAB"
        )
        
        assert jwk.kty == "RSA"
        assert jwk.kid == "test-key-id"
        assert jwk.use == "sig"
        assert jwk.alg == "RS256"
        assert jwk.n == "test-modulus"
        assert jwk.e == "AQAB"
    
    def test_valid_ec_key(self):
        """Test creating a valid EC JWK key."""
        jwk = JwkKey(
            kty="EC",
            kid="test-ec-key",
            use="sig",
            alg="ES256",
            x="test-x-coordinate",
            y="test-y-coordinate",
            crv="P-256"
        )
        
        assert jwk.kty == "EC"
        assert jwk.kid == "test-ec-key"
        assert jwk.x == "test-x-coordinate"
        assert jwk.y == "test-y-coordinate"
        assert jwk.crv == "P-256"
    
    def test_valid_okp_ed25519_key(self):
        """Test creating a valid Ed25519 OKP JWK key."""
        jwk = JwkKey(
            kty="OKP",
            kid="test-ed25519-key",
            use="sig",
            alg="Ed25519",
            x="test-x-coordinate",
            crv="Ed25519"
        )
        
        assert jwk.kty == "OKP"
        assert jwk.kid == "test-ed25519-key"
        assert jwk.x == "test-x-coordinate"
        assert jwk.crv == "Ed25519"
    
    def test_valid_okp_ed448_key(self):
        """Test creating a valid Ed448 OKP JWK key."""
        jwk = JwkKey(
            kty="OKP",
            kid="test-ed448-key",
            use="sig",
            alg="Ed448",
            x="test-x-coordinate",
            crv="Ed448"
        )
        
        assert jwk.kty == "OKP"
        assert jwk.crv == "Ed448"
    
    def test_jwk_with_raw_data(self):
        """Test JWK key with raw JWK data preserved."""
        raw_data = {
            "kty": "RSA",
            "kid": "test-key",
            "n": "test-modulus",
            "e": "AQAB",
            "custom_field": "custom_value"
        }
        
        jwk = JwkKey(
            kty="RSA",
            kid="test-key",
            n="test-modulus",
            e="AQAB",
            raw_jwk=raw_data
        )
        
        assert jwk.raw_jwk == raw_data
        assert jwk.raw_jwk["custom_field"] == "custom_value"
    
    def test_missing_kty_raises_error(self):
        """Test that missing key type raises ValueError."""
        with pytest.raises(ValueError, match="JWK key type \\(kty\\) is required"):
            JwkKey(kty="", kid="test-key")
    
    def test_missing_kid_raises_error(self):
        """Test that missing key ID raises ValueError."""
        with pytest.raises(ValueError, match="JWK key ID \\(kid\\) is required"):
            JwkKey(kty="RSA", kid="")
    
    def test_rsa_missing_modulus_raises_error(self):
        """Test that RSA key without modulus raises ValueError."""
        with pytest.raises(ValueError, match="RSA keys must have both 'n' \\(modulus\\) and 'e' \\(exponent\\)"):
            JwkKey(kty="RSA", kid="test-key", e="AQAB")
    
    def test_rsa_missing_exponent_raises_error(self):
        """Test that RSA key without exponent raises ValueError."""
        with pytest.raises(ValueError, match="RSA keys must have both 'n' \\(modulus\\) and 'e' \\(exponent\\)"):
            JwkKey(kty="RSA", kid="test-key", n="test-modulus")
    
    def test_ec_missing_coordinates_raises_error(self):
        """Test that EC key without coordinates raises ValueError."""
        with pytest.raises(ValueError, match="EC keys must have 'x', 'y', and 'crv' parameters"):
            JwkKey(kty="EC", kid="test-key", x="test-x")
    
    def test_okp_missing_x_raises_error(self):
        """Test that OKP key without x coordinate raises ValueError."""
        with pytest.raises(ValueError, match="OKP keys must have 'x' and 'crv' parameters"):
            JwkKey(kty="OKP", kid="test-key", crv="Ed25519")
    
    def test_okp_missing_crv_raises_error(self):
        """Test that OKP key without curve raises ValueError."""
        with pytest.raises(ValueError, match="OKP keys must have 'x' and 'crv' parameters"):
            JwkKey(kty="OKP", kid="test-key", x="test-x")
    
    def test_okp_unsupported_curve_raises_error(self):
        """Test that OKP key with unsupported curve raises ValueError."""
        with pytest.raises(ValueError, match="Unsupported OKP curve: X25519"):
            JwkKey(kty="OKP", kid="test-key", x="test-x", crv="X25519")


class TestJwksResponse:
    """Test cases for JwksResponse dataclass."""
    
    def test_valid_jwks_response(self):
        """Test creating a valid JWKS response."""
        keys = [
            JwkKey(kty="RSA", kid="key1", n="mod1", e="AQAB"),
            JwkKey(kty="EC", kid="key2", x="x1", y="y1", crv="P-256")
        ]
        cache_time = time.time()
        
        jwks = JwksResponse(keys=keys, cache_time=cache_time, ttl=3600)
        
        assert jwks.keys == keys
        assert jwks.cache_time == cache_time
        assert jwks.ttl == 3600
    
    def test_empty_keys_list(self):
        """Test JWKS response with empty keys list."""
        jwks = JwksResponse(keys=[], cache_time=time.time())
        assert jwks.keys == []
        assert jwks.ttl == 3600  # Default TTL
    
    def test_custom_ttl(self):
        """Test JWKS response with custom TTL."""
        keys = [JwkKey(kty="RSA", kid="key1", n="mod1", e="AQAB")]
        jwks = JwksResponse(keys=keys, cache_time=time.time(), ttl=7200)
        assert jwks.ttl == 7200
    
    def test_invalid_keys_type_raises_error(self):
        """Test that non-list keys raises ValueError."""
        with pytest.raises(ValueError, match="JWKS keys must be a list"):
            JwksResponse(keys="not-a-list", cache_time=time.time())
    
    def test_negative_ttl_raises_error(self):
        """Test that negative TTL raises ValueError."""
        keys = [JwkKey(kty="RSA", kid="key1", n="mod1", e="AQAB")]
        with pytest.raises(ValueError, match="TTL must be non-negative"):
            JwksResponse(keys=keys, cache_time=time.time(), ttl=-1)


class TestCognitoConfig:
    """Test cases for CognitoConfig dataclass."""
    
    def test_valid_cognito_config_minimal(self):
        """Test creating minimal valid Cognito configuration."""
        config = CognitoConfig(user_pool_id="us-east-1_TestPool123")
        
        assert config.user_pool_id == "us-east-1_TestPool123"
        assert config.token_use is None
        assert config.client_id is None
        assert config.groups is None
        assert config.scope is None
    
    def test_valid_cognito_config_full(self):
        """Test creating full Cognito configuration."""
        config = CognitoConfig(
            user_pool_id="us-west-2_TestPool456",
            token_use="id",
            client_id="test-client-id",
            groups=["admin", "user"],
            scope=["openid", "profile"]
        )
        
        assert config.user_pool_id == "us-west-2_TestPool456"
        assert config.token_use == "id"
        assert config.client_id == "test-client-id"
        assert config.groups == ["admin", "user"]
        assert config.scope == ["openid", "profile"]
    
    def test_cognito_config_single_values(self):
        """Test Cognito configuration with single string values."""
        config = CognitoConfig(
            user_pool_id="eu-west-1_TestPool789",
            token_use="access",
            client_id="single-client",
            groups="admin",
            scope="read:users"
        )
        
        assert config.client_id == "single-client"
        assert config.groups == "admin"
        assert config.scope == "read:users"
    
    @pytest.mark.parametrize("region_prefix", [
        "us-east-1", "us-west-2", "eu-west-1", "eu-central-1",
        "ap-southeast-1", "ap-northeast-1", "ca-central-1",
        "sa-east-1", "af-south-1", "me-south-1"
    ])
    def test_valid_user_pool_id_regions(self, region_prefix):
        """Test valid User Pool ID formats for different regions."""
        user_pool_id = f"{region_prefix}_TestPool123"
        config = CognitoConfig(user_pool_id=user_pool_id)
        assert config.user_pool_id == user_pool_id
    
    def test_empty_user_pool_id_raises_error(self):
        """Test that empty User Pool ID raises ValueError."""
        with pytest.raises(ValueError, match="Cognito User Pool ID is required"):
            CognitoConfig(user_pool_id="")
    
    def test_invalid_user_pool_id_format_raises_error(self):
        """Test that invalid User Pool ID format raises ValueError."""
        with pytest.raises(ValueError, match="Invalid User Pool ID format"):
            CognitoConfig(user_pool_id="invalid-pool-id")
    
    def test_invalid_token_use_raises_error(self):
        """Test that invalid token_use raises ValueError."""
        with pytest.raises(ValueError, match="token_use must be 'id' or 'access'"):
            CognitoConfig(user_pool_id="us-east-1_TestPool", token_use="invalid")


class TestAlbConfig:
    """Test cases for AlbConfig dataclass."""
    
    def test_valid_alb_config_single_arn(self):
        """Test creating ALB configuration with single ARN."""
        config = AlbConfig(
            alb_arn="arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/test-alb/1234567890123456",
            issuer="https://example.com"
        )
        
        assert isinstance(config.alb_arn, str)
        assert config.issuer == "https://example.com"
        assert config.client_id is None
        assert config.jwks_uri is None
    
    def test_valid_alb_config_multiple_arns(self):
        """Test creating ALB configuration with multiple ARNs."""
        arns = [
            "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/alb1/1234567890123456",
            "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/alb2/6543210987654321"
        ]
        config = AlbConfig(alb_arn=arns, issuer="https://example.com")
        
        assert config.alb_arn == arns
        assert len(config.alb_arn) == 2
    
    def test_alb_config_with_optional_fields(self):
        """Test ALB configuration with optional fields."""
        config = AlbConfig(
            alb_arn="arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/test-alb/1234567890123456",
            issuer="https://example.com",
            client_id=["client1", "client2"],
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
        
        assert config.client_id == ["client1", "client2"]
        assert config.jwks_uri == "https://example.com/.well-known/jwks.json"
    
    def test_empty_alb_arn_raises_error(self):
        """Test that empty ALB ARN raises ValueError."""
        with pytest.raises(ValueError, match="ALB ARN is required"):
            AlbConfig(alb_arn="", issuer="https://example.com")
    
    def test_empty_issuer_raises_error(self):
        """Test that empty issuer raises ValueError."""
        with pytest.raises(ValueError, match="Issuer is required for ALB verification"):
            AlbConfig(
                alb_arn="arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/test-alb/1234567890123456",
                issuer=""
            )
    
    def test_invalid_arn_format_raises_error(self):
        """Test that invalid ARN format raises ValueError."""
        with pytest.raises(ValueError, match="Invalid ALB ARN format"):
            AlbConfig(alb_arn="invalid-arn-format", issuer="https://example.com")
    
    def test_invalid_arn_in_list_raises_error(self):
        """Test that invalid ARN in list raises ValueError."""
        arns = [
            "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/alb1/1234567890123456",
            "invalid-arn-format"
        ]
        with pytest.raises(ValueError, match="Invalid ALB ARN format"):
            AlbConfig(alb_arn=arns, issuer="https://example.com")


class TestGenericConfig:
    """Test cases for GenericConfig dataclass."""
    
    def test_valid_generic_config_full(self):
        """Test creating full generic JWT configuration."""
        config = GenericConfig(
            issuer="https://example.com",
            audience=["aud1", "aud2"],
            jwks_uri="https://example.com/.well-known/jwks.json",
            scope=["read", "write"]
        )
        
        assert config.issuer == "https://example.com"
        assert config.audience == ["aud1", "aud2"]
        assert config.jwks_uri == "https://example.com/.well-known/jwks.json"
        assert config.scope == ["read", "write"]
    
    def test_generic_config_with_none_values(self):
        """Test generic configuration with None values (explicit null validation)."""
        config = GenericConfig(
            issuer=None,
            audience=None,
            jwks_uri=None,
            scope=None
        )
        
        assert config.issuer is None
        assert config.audience is None
        assert config.jwks_uri is None
        assert config.scope is None
    
    def test_generic_config_single_values(self):
        """Test generic configuration with single string values."""
        config = GenericConfig(
            issuer="https://single-issuer.com",
            audience="single-audience",
            scope="read:users"
        )
        
        assert config.issuer == "https://single-issuer.com"
        assert config.audience == "single-audience"
        assert config.scope == "read:users"


class TestVerificationConfig:
    """Test cases for VerificationConfig dataclass."""
    
    def test_valid_verification_config_minimal(self):
        """Test creating minimal verification configuration."""
        config = VerificationConfig(
            issuer="https://example.com",
            audience="test-audience",
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
        
        assert config.issuer == "https://example.com"
        assert config.audience == "test-audience"
        assert config.jwks_uri == "https://example.com/.well-known/jwks.json"
        assert config.grace_seconds == 0
        assert config.custom_jwt_check is None
        assert config.include_raw_jwt_in_errors is False
        assert config.additional_claims == {}
    
    def test_valid_verification_config_full(self):
        """Test creating full verification configuration."""
        def custom_check(header, payload, jwk):
            return True
        
        additional_claims = {"token_use": "id", "client_id": "test-client"}
        
        config = VerificationConfig(
            issuer="https://example.com",
            audience=["aud1", "aud2"],
            jwks_uri="https://example.com/.well-known/jwks.json",
            grace_seconds=300,
            custom_jwt_check=custom_check,
            include_raw_jwt_in_errors=True,
            additional_claims=additional_claims
        )
        
        assert config.grace_seconds == 300
        assert config.custom_jwt_check == custom_check
        assert config.include_raw_jwt_in_errors is True
        assert config.additional_claims == additional_claims
    
    def test_verification_config_with_none_values(self):
        """Test verification configuration with None issuer/audience."""
        config = VerificationConfig(
            issuer=None,
            audience=None,
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
        
        assert config.issuer is None
        assert config.audience is None
    
    def test_empty_jwks_uri_raises_error(self):
        """Test that empty JWKS URI raises ValueError."""
        with pytest.raises(ValueError, match="JWKS URI is required for verification"):
            VerificationConfig(
                issuer="https://example.com",
                audience="test-audience",
                jwks_uri=""
            )
    
    def test_negative_grace_seconds_raises_error(self):
        """Test that negative grace seconds raises ValueError."""
        with pytest.raises(ValueError, match="Grace seconds must be non-negative"):
            VerificationConfig(
                issuer="https://example.com",
                audience="test-audience",
                jwks_uri="https://example.com/.well-known/jwks.json",
                grace_seconds=-1
            )
    
    def test_additional_claims_defaults_to_empty_dict(self):
        """Test that additional_claims defaults to empty dict when None."""
        config = VerificationConfig(
            issuer="https://example.com",
            audience="test-audience",
            jwks_uri="https://example.com/.well-known/jwks.json",
            additional_claims=None
        )
        
        assert config.additional_claims == {}
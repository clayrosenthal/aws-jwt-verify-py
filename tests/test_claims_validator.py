"""
Unit tests for JWT claims validation.

This module contains comprehensive tests for the ClaimsValidator class,
covering standard JWT claims and service-specific claims validation.
"""

import pytest
import time
from unittest.mock import patch

from aws_jwt_verify.claims_validator import ClaimsValidator
from aws_jwt_verify.models import VerificationConfig, ParsedJwt
from aws_jwt_verify.exceptions import (
    JwtExpiredError, JwtNotBeforeError, JwtIssuerError, JwtAudienceError,
    JwtTokenUseError, JwtClientIdError, JwtGroupsError, JwtScopeError,
    JwtInvalidClaimError
)


class TestClaimsValidator:
    """Test cases for ClaimsValidator class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.validator = ClaimsValidator()
        self.current_time = int(time.time())
        
        # Sample verification config
        self.config = VerificationConfig(
            issuer="https://example.com",
            audience="test-audience",
            jwks_uri="https://example.com/.well-known/jwks.json",
            grace_seconds=0
        )
        
        # Sample parsed JWT for error context
        self.parsed_jwt = ParsedJwt(
            header={"alg": "RS256", "kid": "test-key"},
            payload={"sub": "test-user"},
            signature=b"signature",
            raw_token="header.payload.signature",
            header_b64="header",
            payload_b64="payload",
            signature_b64="signature"
        )


class TestStandardClaimsValidation:
    """Test standard JWT claims validation."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.validator = ClaimsValidator()
        self.current_time = int(time.time())
        
        self.config = VerificationConfig(
            issuer="https://example.com",
            audience="test-audience",
            jwks_uri="https://example.com/.well-known/jwks.json",
            grace_seconds=0
        )
    
    def test_validate_standard_claims_success(self):
        """Test successful validation of all standard claims."""
        payload = {
            "exp": self.current_time + 3600,  # Expires in 1 hour
            "nbf": self.current_time - 60,    # Valid since 1 minute ago
            "iat": self.current_time - 60,    # Issued 1 minute ago
            "iss": "https://example.com",
            "aud": "test-audience"
        }
        
        # Should not raise any exceptions
        self.validator.validate_standard_claims(payload, self.config)
    
    def test_validate_standard_claims_minimal_success(self):
        """Test successful validation with only required claims."""
        payload = {
            "exp": self.current_time + 3600,  # Only exp is required
            "iss": "https://example.com",
            "aud": "test-audience"
        }
        
        # Should not raise any exceptions
        self.validator.validate_standard_claims(payload, self.config)
    
    def test_validate_standard_claims_with_grace_period(self):
        """Test validation with grace period for time-based claims."""
        config = VerificationConfig(
            issuer="https://example.com",
            audience="test-audience",
            jwks_uri="https://example.com/.well-known/jwks.json",
            grace_seconds=300  # 5 minutes grace
        )
        
        payload = {
            "exp": self.current_time - 60,    # Expired 1 minute ago (within grace)
            "nbf": self.current_time + 60,    # Valid in 1 minute (within grace)
            "iat": self.current_time + 60,    # Issued in 1 minute (within grace)
            "iss": "https://example.com",
            "aud": "test-audience"
        }
        
        # Should not raise any exceptions due to grace period
        self.validator.validate_standard_claims(payload, config)


class TestExpirationValidation:
    """Test JWT expiration (exp) claim validation."""

    
    def setup_method(self):
        """Set up test fixtures."""
        self.validator = ClaimsValidator()
        self.current_time = int(time.time())
        
        self.config = VerificationConfig(
            issuer=None,  # Skip issuer validation
            audience=None,  # Skip audience validation
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
    
    def test_missing_exp_claim(self):
        """Test validation fails when exp claim is missing."""
        payload = {"sub": "test-user"}
        
        with pytest.raises(JwtInvalidClaimError) as exc_info:
            self.validator.validate_standard_claims(payload, self.config)
        
        assert "missing required 'exp'" in str(exc_info.value)
        assert exc_info.value.claim_name == "exp"
    
    def test_invalid_exp_claim_type(self):
        """Test validation fails when exp claim is not a number."""
        payload = {"exp": "not-a-number"}
        
        with pytest.raises(JwtInvalidClaimError) as exc_info:
            self.validator.validate_standard_claims(payload, self.config)
        
        assert "must be a number" in str(exc_info.value)
        assert exc_info.value.claim_name == "exp"
    
    def test_expired_token(self):
        """Test validation fails for expired token."""
        payload = {"exp": self.current_time - 3600}  # Expired 1 hour ago
        
        with pytest.raises(JwtExpiredError) as exc_info:
            self.validator.validate_standard_claims(payload, self.config)
        
        assert "has expired" in str(exc_info.value)
        assert exc_info.value.claim_name == "exp"
    
    def test_expired_token_with_grace_period(self):
        """Test expired token validation with grace period."""
        config = VerificationConfig(
            issuer=None,
            audience=None,
            jwks_uri="https://example.com/.well-known/jwks.json",
            grace_seconds=300  # 5 minutes grace
        )
        
        # Token expired 2 minutes ago (within grace period)
        payload = {"exp": self.current_time - 120}
        
        # Should not raise exception
        self.validator.validate_standard_claims(payload, config)
        
        # Token expired 10 minutes ago (outside grace period)
        payload = {"exp": self.current_time - 600}
        
        with pytest.raises(JwtExpiredError):
            self.validator.validate_standard_claims(payload, config)
    
    def test_exp_claim_float_value(self):
        """Test exp claim with float value."""
        payload = {"exp": float(self.current_time + 3600)}
        
        # Should not raise exception
        self.validator.validate_standard_claims(payload, self.config)


class TestNotBeforeValidation:
    """Test JWT not before (nbf) claim validation."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.validator = ClaimsValidator()
        self.current_time = int(time.time())
        
        self.config = VerificationConfig(
            issuer=None,
            audience=None,
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
    
    def test_missing_nbf_claim(self):
        """Test validation succeeds when nbf claim is missing (optional)."""
        payload = {"exp": self.current_time + 3600}
        
        # Should not raise exception (nbf is optional)
        self.validator.validate_standard_claims(payload, self.config)
    
    def test_invalid_nbf_claim_type(self):
        """Test validation fails when nbf claim is not a number."""
        payload = {
            "exp": self.current_time + 3600,
            "nbf": "not-a-number"
        }
        
        with pytest.raises(JwtInvalidClaimError) as exc_info:
            self.validator.validate_standard_claims(payload, self.config)
        
        assert "must be a number" in str(exc_info.value)
        assert exc_info.value.claim_name == "nbf"
    
    def test_token_not_yet_valid(self):
        """Test validation fails for token not yet valid."""
        payload = {
            "exp": self.current_time + 7200,  # Expires in 2 hours
            "nbf": self.current_time + 3600   # Valid in 1 hour
        }
        
        with pytest.raises(JwtNotBeforeError) as exc_info:
            self.validator.validate_standard_claims(payload, self.config)
        
        assert "not yet valid" in str(exc_info.value)
        assert exc_info.value.claim_name == "nbf"
    
    def test_nbf_with_grace_period(self):
        """Test nbf validation with grace period."""
        config = VerificationConfig(
            issuer=None,
            audience=None,
            jwks_uri="https://example.com/.well-known/jwks.json",
            grace_seconds=300  # 5 minutes grace
        )
        
        # Token valid in 2 minutes (within grace period)
        payload = {
            "exp": self.current_time + 3600,
            "nbf": self.current_time + 120
        }
        
        # Should not raise exception
        self.validator.validate_standard_claims(payload, config)
        
        # Token valid in 10 minutes (outside grace period)
        payload = {
            "exp": self.current_time + 3600,
            "nbf": self.current_time + 600
        }
        
        with pytest.raises(JwtNotBeforeError):
            self.validator.validate_standard_claims(payload, config)


class TestIssuedAtValidation:
    """Test JWT issued at (iat) claim validation."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.validator = ClaimsValidator()
        self.current_time = int(time.time())
        
        self.config = VerificationConfig(
            issuer=None,
            audience=None,
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
    
    def test_missing_iat_claim(self):
        """Test validation succeeds when iat claim is missing (optional)."""
        payload = {"exp": self.current_time + 3600}
        
        # Should not raise exception (iat is optional)
        self.validator.validate_standard_claims(payload, self.config)
    
    def test_invalid_iat_claim_type(self):
        """Test validation fails when iat claim is not a number."""
        payload = {
            "exp": self.current_time + 3600,
            "iat": "not-a-number"
        }
        
        with pytest.raises(JwtInvalidClaimError) as exc_info:
            self.validator.validate_standard_claims(payload, self.config)
        
        assert "must be a number" in str(exc_info.value)
        assert exc_info.value.claim_name == "iat"
    
    def test_iat_in_future(self):
        """Test validation fails for iat in the future."""
        payload = {
            "exp": self.current_time + 7200,  # Expires in 2 hours
            "iat": self.current_time + 3600   # Issued in 1 hour (future)
        }
        
        with pytest.raises(JwtInvalidClaimError) as exc_info:
            self.validator.validate_standard_claims(payload, self.config)
        
        assert "in the future" in str(exc_info.value)
        assert exc_info.value.claim_name == "iat"
    
    def test_iat_with_grace_period(self):
        """Test iat validation with grace period."""
        config = VerificationConfig(
            issuer=None,
            audience=None,
            jwks_uri="https://example.com/.well-known/jwks.json",
            grace_seconds=300  # 5 minutes grace
        )
        
        # Token issued in 2 minutes (within grace period)
        payload = {
            "exp": self.current_time + 3600,
            "iat": self.current_time + 120
        }
        
        # Should not raise exception
        self.validator.validate_standard_claims(payload, config)
        
        # Token issued in 10 minutes (outside grace period)
        payload = {
            "exp": self.current_time + 3600,
            "iat": self.current_time + 600
        }
        
        with pytest.raises(JwtInvalidClaimError):
            self.validator.validate_standard_claims(payload, config)


class TestIssuerValidation:
    """Test JWT issuer (iss) claim validation."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.validator = ClaimsValidator()
        self.current_time = int(time.time())
    
    def test_issuer_validation_success(self):
        """Test successful issuer validation."""
        config = VerificationConfig(
            issuer="https://example.com",
            audience=None,
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
        
        payload = {
            "exp": self.current_time + 3600,
            "iss": "https://example.com"
        }
        
        # Should not raise exception
        self.validator.validate_standard_claims(payload, config)
    
    def test_issuer_validation_skipped_when_none(self):
        """Test issuer validation is skipped when config.issuer is None."""
        config = VerificationConfig(
            issuer=None,  # Explicit None to skip validation
            audience=None,
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
        
        payload = {
            "exp": self.current_time + 3600
            # No iss claim
        }
        
        # Should not raise exception
        self.validator.validate_standard_claims(payload, config)
    
    def test_missing_iss_claim(self):
        """Test validation fails when iss claim is missing but required."""
        config = VerificationConfig(
            issuer="https://example.com",
            audience=None,
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
        
        payload = {"exp": self.current_time + 3600}
        
        with pytest.raises(JwtIssuerError) as exc_info:
            self.validator.validate_standard_claims(payload, config)
        
        assert "missing required 'iss'" in str(exc_info.value)
        assert exc_info.value.claim_name == "iss"
    
    def test_invalid_iss_claim_type(self):
        """Test validation fails when iss claim is not a string."""
        config = VerificationConfig(
            issuer="https://example.com",
            audience=None,
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
        
        payload = {
            "exp": self.current_time + 3600,
            "iss": 123  # Not a string
        }
        
        with pytest.raises(JwtIssuerError) as exc_info:
            self.validator.validate_standard_claims(payload, config)
        
        assert "must be a string" in str(exc_info.value)
        assert exc_info.value.claim_name == "iss"
    
    def test_issuer_mismatch(self):
        """Test validation fails when issuer doesn't match."""
        config = VerificationConfig(
            issuer="https://example.com",
            audience=None,
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
        
        payload = {
            "exp": self.current_time + 3600,
            "iss": "https://different.com"
        }
        
        with pytest.raises(JwtIssuerError) as exc_info:
            self.validator.validate_standard_claims(payload, config)
        
        assert "issuer mismatch" in str(exc_info.value)
        assert exc_info.value.claim_name == "iss"
        assert exc_info.value.expected_value == "https://example.com"
        assert exc_info.value.actual_value == "https://different.com"


class TestAudienceValidation:
    """Test JWT audience (aud) claim validation."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.validator = ClaimsValidator()
        self.current_time = int(time.time())
    
    def test_audience_validation_success_string(self):
        """Test successful audience validation with string audience."""
        config = VerificationConfig(
            issuer=None,
            audience="test-audience",
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
        
        payload = {
            "exp": self.current_time + 3600,
            "aud": "test-audience"
        }
        
        # Should not raise exception
        self.validator.validate_standard_claims(payload, config)
    
    def test_audience_validation_success_array(self):
        """Test successful audience validation with array audience."""
        config = VerificationConfig(
            issuer=None,
            audience=["audience1", "audience2"],
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
        
        payload = {
            "exp": self.current_time + 3600,
            "aud": ["audience1", "audience3"]
        }
        
        # Should not raise exception (audience1 matches)
        self.validator.validate_standard_claims(payload, config)
    
    def test_audience_validation_skipped_when_none(self):
        """Test audience validation is skipped when config.audience is None."""
        config = VerificationConfig(
            issuer=None,
            audience=None,  # Explicit None to skip validation
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
        
        payload = {
            "exp": self.current_time + 3600
            # No aud claim
        }
        
        # Should not raise exception
        self.validator.validate_standard_claims(payload, config)
    
    def test_missing_aud_claim(self):
        """Test validation fails when aud claim is missing but required."""
        config = VerificationConfig(
            issuer=None,
            audience="test-audience",
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
        
        payload = {"exp": self.current_time + 3600}
        
        with pytest.raises(JwtAudienceError) as exc_info:
            self.validator.validate_standard_claims(payload, config)
        
        assert "missing required 'aud'" in str(exc_info.value)
        assert exc_info.value.claim_name == "aud"
    
    def test_invalid_aud_claim_type(self):
        """Test validation fails when aud claim is not string or array."""
        config = VerificationConfig(
            issuer=None,
            audience="test-audience",
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
        
        payload = {
            "exp": self.current_time + 3600,
            "aud": 123  # Not string or array
        }
        
        with pytest.raises(JwtAudienceError) as exc_info:
            self.validator.validate_standard_claims(payload, config)
        
        assert "must be a string or array" in str(exc_info.value)
        assert exc_info.value.claim_name == "aud"
    
    def test_audience_mismatch(self):
        """Test validation fails when no audience matches."""
        config = VerificationConfig(
            issuer=None,
            audience=["audience1", "audience2"],
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
        
        payload = {
            "exp": self.current_time + 3600,
            "aud": ["audience3", "audience4"]
        }
        
        with pytest.raises(JwtAudienceError) as exc_info:
            self.validator.validate_standard_claims(payload, config)
        
        assert "audience mismatch" in str(exc_info.value)
        assert exc_info.value.claim_name == "aud"


class TestCognitoClaimsValidation:
    """Test Cognito-specific claims validation."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.validator = ClaimsValidator()
    
    def test_cognito_claims_validation_success(self):
        """Test successful Cognito claims validation."""
        payload = {
            "token_use": "id",
            "aud": "test-client-id",
            "cognito:groups": ["admin", "user"],
            "scope": "openid profile"
        }
        
        self.validator.validate_cognito_claims(
            payload,
            token_use="id",
            client_id="test-client-id",
            groups=["admin"],
            scope="openid"
        )
    
    def test_token_use_validation_success(self):
        """Test successful token_use validation."""
        payload = {"token_use": "id"}
        
        self.validator.validate_cognito_claims(payload, token_use="id")
    
    def test_token_use_validation_missing(self):
        """Test token_use validation fails when claim is missing."""
        payload = {}
        
        with pytest.raises(JwtTokenUseError) as exc_info:
            self.validator.validate_cognito_claims(payload, token_use="id")
        
        assert "missing required 'token_use'" in str(exc_info.value)
    
    def test_token_use_validation_invalid_type(self):
        """Test token_use validation fails when claim is not string."""
        payload = {"token_use": 123}
        
        with pytest.raises(JwtTokenUseError) as exc_info:
            self.validator.validate_cognito_claims(payload, token_use="id")
        
        assert "must be a string" in str(exc_info.value)
    
    def test_token_use_validation_mismatch(self):
        """Test token_use validation fails when values don't match."""
        payload = {"token_use": "access"}
        
        with pytest.raises(JwtTokenUseError) as exc_info:
            self.validator.validate_cognito_claims(payload, token_use="id")
        
        assert "token_use mismatch" in str(exc_info.value)
        assert exc_info.value.expected_value == "id"
        assert exc_info.value.actual_value == "access"


class TestCognitoClientIdValidation:
    """Test Cognito client_id validation."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.validator = ClaimsValidator()
    
    def test_client_id_validation_id_token_success(self):
        """Test successful client_id validation for ID token."""
        payload = {
            "token_use": "id",
            "aud": "test-client-id"
        }
        
        self.validator.validate_cognito_claims(
            payload, 
            token_use="id", 
            client_id="test-client-id"
        )
    
    def test_client_id_validation_access_token_success(self):
        """Test successful client_id validation for access token."""
        payload = {
            "token_use": "access",
            "client_id": "test-client-id"
        }
        
        self.validator.validate_cognito_claims(
            payload, 
            token_use="access", 
            client_id="test-client-id"
        )
    
    def test_client_id_validation_multiple_success(self):
        """Test successful client_id validation with multiple allowed IDs."""
        payload = {
            "token_use": "id",
            "aud": "client-2"
        }
        
        self.validator.validate_cognito_claims(
            payload, 
            token_use="id", 
            client_id=["client-1", "client-2"]
        )
    
    def test_client_id_validation_missing_aud(self):
        """Test client_id validation fails when aud is missing for ID token."""
        payload = {"token_use": "id"}
        
        with pytest.raises(JwtClientIdError) as exc_info:
            self.validator.validate_cognito_claims(
                payload, 
                token_use="id", 
                client_id="test-client-id"
            )
        
        assert "missing required 'aud'" in str(exc_info.value)
    
    def test_client_id_validation_missing_client_id(self):
        """Test client_id validation fails when client_id is missing for access token."""
        payload = {"token_use": "access"}
        
        with pytest.raises(JwtClientIdError) as exc_info:
            self.validator.validate_cognito_claims(
                payload, 
                token_use="access", 
                client_id="test-client-id"
            )
        
        assert "missing required 'client_id'" in str(exc_info.value)
    
    def test_client_id_validation_mismatch(self):
        """Test client_id validation fails when values don't match."""
        payload = {
            "token_use": "id",
            "aud": "wrong-client-id"
        }
        
        with pytest.raises(JwtClientIdError) as exc_info:
            self.validator.validate_cognito_claims(
                payload, 
                token_use="id", 
                client_id="test-client-id"
            )
        
        assert "client_id mismatch" in str(exc_info.value)


class TestCognitoGroupsValidation:
    """Test Cognito groups validation."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.validator = ClaimsValidator()
    
    def test_groups_validation_success(self):
        """Test successful groups validation."""
        payload = {"cognito:groups": ["admin", "user"]}
        
        self.validator.validate_cognito_claims(payload, groups="admin")
    
    def test_groups_validation_multiple_success(self):
        """Test successful groups validation with multiple expected groups."""
        payload = {"cognito:groups": ["user", "editor"]}
        
        self.validator.validate_cognito_claims(
            payload, 
            groups=["admin", "editor"]
        )
    
    def test_groups_validation_missing(self):
        """Test groups validation fails when claim is missing."""
        payload = {}
        
        with pytest.raises(JwtGroupsError) as exc_info:
            self.validator.validate_cognito_claims(payload, groups="admin")
        
        assert "missing required 'cognito:groups'" in str(exc_info.value)
    
    def test_groups_validation_invalid_type(self):
        """Test groups validation fails when claim is not array."""
        payload = {"cognito:groups": "admin"}
        
        with pytest.raises(JwtGroupsError) as exc_info:
            self.validator.validate_cognito_claims(payload, groups="admin")
        
        assert "must be an array" in str(exc_info.value)
    
    def test_groups_validation_no_match(self):
        """Test groups validation fails when no groups match."""
        payload = {"cognito:groups": ["user", "editor"]}
        
        with pytest.raises(JwtGroupsError) as exc_info:
            self.validator.validate_cognito_claims(payload, groups="admin")
        
        assert "groups validation failed" in str(exc_info.value)


class TestCognitoScopeValidation:
    """Test Cognito scope validation."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.validator = ClaimsValidator()
    
    def test_scope_validation_success_string(self):
        """Test successful scope validation with string scope."""
        payload = {"scope": "openid profile email"}
        
        self.validator.validate_cognito_claims(payload, scope="profile")
    
    def test_scope_validation_success_array(self):
        """Test successful scope validation with array scope."""
        payload = {"scope": ["openid", "profile", "email"]}
        
        self.validator.validate_cognito_claims(payload, scope="profile")
    
    def test_scope_validation_multiple_success(self):
        """Test successful scope validation with multiple expected scopes."""
        payload = {"scope": "openid profile"}
        
        self.validator.validate_cognito_claims(
            payload, 
            scope=["email", "profile"]
        )
    
    def test_scope_validation_missing(self):
        """Test scope validation fails when claim is missing."""
        payload = {}
        
        with pytest.raises(JwtScopeError) as exc_info:
            self.validator.validate_cognito_claims(payload, scope="openid")
        
        assert "missing required 'scope'" in str(exc_info.value)
    
    def test_scope_validation_invalid_type(self):
        """Test scope validation fails when claim is not string or array."""
        payload = {"scope": 123}
        
        with pytest.raises(JwtScopeError) as exc_info:
            self.validator.validate_cognito_claims(payload, scope="openid")
        
        assert "must be string or array" in str(exc_info.value)
    
    def test_scope_validation_no_match(self):
        """Test scope validation fails when no scopes match."""
        payload = {"scope": "openid profile"}
        
        with pytest.raises(JwtScopeError) as exc_info:
            self.validator.validate_cognito_claims(payload, scope="email")
        
        assert "scope validation failed" in str(exc_info.value)


class TestAlbClaimsValidation:
    """Test ALB-specific claims validation."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.validator = ClaimsValidator()
    
    def test_alb_claims_validation_success(self):
        """Test successful ALB claims validation."""
        payload = {"client_id": "test-client-id"}
        
        self.validator.validate_alb_claims(payload, client_id="test-client-id")
    
    def test_alb_client_id_validation_success(self):
        """Test successful ALB client_id validation."""
        payload = {"client_id": "test-client-id"}
        
        self.validator.validate_alb_claims(payload, client_id="test-client-id")
    
    def test_alb_client_id_validation_multiple_success(self):
        """Test successful ALB client_id validation with multiple allowed IDs."""
        payload = {"client_id": "client-2"}
        
        self.validator.validate_alb_claims(
            payload, 
            client_id=["client-1", "client-2"]
        )
    
    def test_alb_client_id_validation_missing(self):
        """Test ALB client_id validation fails when claim is missing."""
        payload = {}
        
        with pytest.raises(JwtClientIdError) as exc_info:
            self.validator.validate_alb_claims(payload, client_id="test-client-id")
        
        assert "missing required 'client_id'" in str(exc_info.value)
    
    def test_alb_client_id_validation_invalid_type(self):
        """Test ALB client_id validation fails when claim is not string."""
        payload = {"client_id": 123}
        
        with pytest.raises(JwtClientIdError) as exc_info:
            self.validator.validate_alb_claims(payload, client_id="test-client-id")
        
        assert "must be a string" in str(exc_info.value)
    
    def test_alb_client_id_validation_mismatch(self):
        """Test ALB client_id validation fails when values don't match."""
        payload = {"client_id": "wrong-client-id"}
        
        with pytest.raises(JwtClientIdError) as exc_info:
            self.validator.validate_alb_claims(payload, client_id="test-client-id")
        
        assert "client_id mismatch" in str(exc_info.value)


class TestErrorContextWithParsedJwt:
    """Test error context inclusion with parsed JWT."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.validator = ClaimsValidator()
        self.current_time = int(time.time())
        
        self.parsed_jwt = ParsedJwt(
            header={"alg": "RS256", "kid": "test-key"},
            payload={"sub": "test-user"},
            signature=b"signature",
            raw_token="header.payload.signature",
            header_b64="header",
            payload_b64="payload",
            signature_b64="signature"
        )
        
        self.config = VerificationConfig(
            issuer="https://example.com",
            audience=None,
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
    
    def test_error_includes_parsed_jwt_context(self):
        """Test that errors include parsed JWT context when provided."""
        payload = {"exp": self.current_time - 3600}  # Expired
        
        with pytest.raises(JwtExpiredError) as exc_info:
            self.validator.validate_standard_claims(
                payload, 
                self.config, 
                self.parsed_jwt
            )
        
        assert exc_info.value.raw_jwt == self.parsed_jwt
    
    def test_cognito_error_includes_parsed_jwt_context(self):
        """Test that Cognito errors include parsed JWT context when provided."""
        payload = {"token_use": "access"}
        
        with pytest.raises(JwtTokenUseError) as exc_info:
            self.validator.validate_cognito_claims(
                payload, 
                token_use="id", 
                parsed_jwt=self.parsed_jwt
            )
        
        assert exc_info.value.raw_jwt == self.parsed_jwt
    
    def test_alb_error_includes_parsed_jwt_context(self):
        """Test that ALB errors include parsed JWT context when provided."""
        payload = {"client_id": "wrong-id"}
        
        with pytest.raises(JwtClientIdError) as exc_info:
            self.validator.validate_alb_claims(
                payload, 
                client_id="correct-id", 
                parsed_jwt=self.parsed_jwt
            )
        
        assert exc_info.value.raw_jwt == self.parsed_jwt


class TestEdgeCases:
    """Test edge cases and boundary conditions."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.validator = ClaimsValidator()
        self.current_time = int(time.time())
    
    def test_empty_payload(self):
        """Test validation with empty payload."""
        config = VerificationConfig(
            issuer=None,
            audience=None,
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
        
        payload = {}
        
        with pytest.raises(JwtInvalidClaimError) as exc_info:
            self.validator.validate_standard_claims(payload, config)
        
        assert "missing required 'exp'" in str(exc_info.value)
    
    def test_audience_empty_array(self):
        """Test audience validation with empty array."""
        config = VerificationConfig(
            issuer=None,
            audience="test-audience",
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
        
        payload = {
            "exp": self.current_time + 3600,
            "aud": []
        }
        
        with pytest.raises(JwtAudienceError) as exc_info:
            self.validator.validate_standard_claims(payload, config)
        
        assert "audience mismatch" in str(exc_info.value)
    
    def test_cognito_groups_empty_array(self):
        """Test Cognito groups validation with empty array."""
        payload = {"cognito:groups": []}
        
        with pytest.raises(JwtGroupsError) as exc_info:
            self.validator.validate_cognito_claims(payload, groups="admin")
        
        assert "groups validation failed" in str(exc_info.value)
    
    def test_scope_empty_string(self):
        """Test scope validation with empty string."""
        payload = {"scope": ""}
        
        with pytest.raises(JwtScopeError) as exc_info:
            self.validator.validate_cognito_claims(payload, scope="openid")
        
        assert "scope validation failed" in str(exc_info.value)
    
    @patch('aws_jwt_verify.claims_validator.time.time')
    def test_time_boundary_conditions(self, mock_time):
        """Test time-based validation at exact boundaries."""
        mock_time.return_value = 1000000000  # Fixed time
        
        config = VerificationConfig(
            issuer=None,
            audience=None,
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
        
        # Test exact expiration boundary - token expired 1 second ago
        payload = {"exp": 999999999}  # Expired 1 second ago
        
        with pytest.raises(JwtExpiredError):
            self.validator.validate_standard_claims(payload, config)
        
        # Test token expires exactly now (should still be valid)
        payload = {"exp": 1000000000}  # Expires exactly now
        
        # Should not raise exception (token is still valid at exact expiration time)
        self.validator.validate_standard_claims(payload, config)
        
        # Test one second before expiration
        payload = {"exp": 1000000001}  # Expires in 1 second
        
        # Should not raise exception
        self.validator.validate_standard_claims(payload, config)
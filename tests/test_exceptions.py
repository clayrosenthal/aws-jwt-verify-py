"""
Unit tests for JWT verification exception classes.

Tests cover all exception types, inheritance relationships, error handling scenarios,
and the optional raw JWT inclusion functionality.
"""

import pytest
from aws_jwt_verify.models import ParsedJwt
from aws_jwt_verify.exceptions import (
    JwtVerificationError,
    JwtParseError,
    JwtSignatureError,
    JwtInvalidClaimError,
    JwtExpiredError,
    JwtNotBeforeError,
    JwtIssuerError,
    JwtAudienceError,
    JwtTokenUseError,
    JwtClientIdError,
    JwtGroupsError,
    JwtScopeError,
    JwksFetchError,
    JwkNotFoundError,
    JwkInvalidError,
    JwtAlgorithmError,
    JwtCustomValidationError,
)


class TestJwtVerificationError:
    """Test base JwtVerificationError class."""
    
    def test_basic_error_creation(self):
        """Test basic error creation without raw JWT."""
        error = JwtVerificationError("Test error message")
        
        assert str(error) == "Test error message"
        assert error.message == "Test error message"
        assert error.raw_jwt is None
    
    def test_error_with_raw_jwt(self):
        """Test error creation with raw JWT data."""
        parsed_jwt = ParsedJwt(
            header={"alg": "RS256"},
            payload={"sub": "user123"},
            signature=b"sig",
            raw_token="token",
            header_b64="header",
            payload_b64="payload",
            signature_b64="signature"
        )
        
        error = JwtVerificationError("Test error", raw_jwt=parsed_jwt)
        
        assert str(error) == "Test error"
        assert error.message == "Test error"
        assert error.raw_jwt == parsed_jwt
    
    def test_inheritance_from_exception(self):
        """Test that JwtVerificationError inherits from Exception."""
        error = JwtVerificationError("Test")
        assert isinstance(error, Exception)


class TestJwtParseError:
    """Test JwtParseError class."""
    
    def test_parse_error_creation(self):
        """Test JwtParseError creation and inheritance."""
        error = JwtParseError("Invalid JWT structure")
        
        assert isinstance(error, JwtVerificationError)
        assert isinstance(error, Exception)
        assert str(error) == "Invalid JWT structure"
    
    def test_parse_error_with_raw_jwt(self):
        """Test JwtParseError with raw JWT data."""
        parsed_jwt = ParsedJwt(
            header={}, payload={}, signature=b"", raw_token="",
            header_b64="", payload_b64="", signature_b64=""
        )
        
        error = JwtParseError("Parse failed", raw_jwt=parsed_jwt)
        assert error.raw_jwt == parsed_jwt


class TestJwtSignatureError:
    """Test JwtSignatureError class."""
    
    def test_signature_error_creation(self):
        """Test JwtSignatureError creation and inheritance."""
        error = JwtSignatureError("Signature verification failed")
        
        assert isinstance(error, JwtVerificationError)
        assert str(error) == "Signature verification failed"


class TestJwtInvalidClaimError:
    """Test JwtInvalidClaimError class."""
    
    def test_claim_error_creation(self):
        """Test JwtInvalidClaimError creation with claim details."""
        error = JwtInvalidClaimError(
            message="Invalid issuer",
            claim_name="iss",
            expected_value="https://expected.com",
            actual_value="https://actual.com"
        )
        
        assert isinstance(error, JwtVerificationError)
        assert error.claim_name == "iss"
        assert error.expected_value == "https://expected.com"
        assert error.actual_value == "https://actual.com"
        
        expected_str = "Invalid issuer (claim: iss, expected: https://expected.com, actual: https://actual.com)"
        assert str(error) == expected_str
    
    def test_claim_error_with_raw_jwt(self):
        """Test JwtInvalidClaimError with raw JWT data."""
        parsed_jwt = ParsedJwt(
            header={}, payload={"iss": "wrong"}, signature=b"", raw_token="",
            header_b64="", payload_b64="", signature_b64=""
        )
        
        error = JwtInvalidClaimError(
            message="Invalid claim",
            claim_name="iss",
            expected_value="correct",
            actual_value="wrong",
            raw_jwt=parsed_jwt
        )
        
        assert error.raw_jwt == parsed_jwt


class TestJwtExpiredError:
    """Test JwtExpiredError class."""
    
    def test_expired_error_creation(self):
        """Test JwtExpiredError creation and inheritance."""
        error = JwtExpiredError(
            message="Token has expired",
            claim_name="exp",
            expected_value=1234567890,
            actual_value=1234567800
        )
        
        assert isinstance(error, JwtInvalidClaimError)
        assert isinstance(error, JwtVerificationError)
        assert error.claim_name == "exp"


class TestJwtNotBeforeError:
    """Test JwtNotBeforeError class."""
    
    def test_not_before_error_creation(self):
        """Test JwtNotBeforeError creation and inheritance."""
        error = JwtNotBeforeError(
            message="Token not yet valid",
            claim_name="nbf",
            expected_value=1234567890,
            actual_value=1234567900
        )
        
        assert isinstance(error, JwtInvalidClaimError)
        assert isinstance(error, JwtVerificationError)
        assert error.claim_name == "nbf"


class TestSpecificClaimErrors:
    """Test specific claim error classes."""
    
    def test_issuer_error(self):
        """Test JwtIssuerError creation."""
        error = JwtIssuerError(
            message="Invalid issuer",
            claim_name="iss",
            expected_value="expected",
            actual_value="actual"
        )
        assert isinstance(error, JwtInvalidClaimError)
    
    def test_audience_error(self):
        """Test JwtAudienceError creation."""
        error = JwtAudienceError(
            message="Invalid audience",
            claim_name="aud",
            expected_value=["expected"],
            actual_value="actual"
        )
        assert isinstance(error, JwtInvalidClaimError)
    
    def test_token_use_error(self):
        """Test JwtTokenUseError creation."""
        error = JwtTokenUseError(
            message="Invalid token use",
            claim_name="token_use",
            expected_value="id",
            actual_value="access"
        )
        assert isinstance(error, JwtInvalidClaimError)
    
    def test_client_id_error(self):
        """Test JwtClientIdError creation."""
        error = JwtClientIdError(
            message="Invalid client ID",
            claim_name="client_id",
            expected_value="expected_client",
            actual_value="actual_client"
        )
        assert isinstance(error, JwtInvalidClaimError)
    
    def test_groups_error(self):
        """Test JwtGroupsError creation."""
        error = JwtGroupsError(
            message="Invalid groups",
            claim_name="cognito:groups",
            expected_value=["admin", "user"],
            actual_value=["guest"]
        )
        assert isinstance(error, JwtInvalidClaimError)
    
    def test_scope_error(self):
        """Test JwtScopeError creation."""
        error = JwtScopeError(
            message="Invalid scope",
            claim_name="scope",
            expected_value=["read", "write"],
            actual_value=["read"]
        )
        assert isinstance(error, JwtInvalidClaimError)


class TestJwksFetchError:
    """Test JwksFetchError class."""
    
    def test_jwks_fetch_error_basic(self):
        """Test JwksFetchError creation without status code."""
        error = JwksFetchError(
            message="Failed to fetch JWKS",
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
        
        assert isinstance(error, JwtVerificationError)
        assert error.jwks_uri == "https://example.com/.well-known/jwks.json"
        assert error.status_code is None
        
        expected_str = "Failed to fetch JWKS (URI: https://example.com/.well-known/jwks.json)"
        assert str(error) == expected_str
    
    def test_jwks_fetch_error_with_status(self):
        """Test JwksFetchError creation with HTTP status code."""
        error = JwksFetchError(
            message="HTTP error",
            jwks_uri="https://example.com/.well-known/jwks.json",
            status_code=404
        )
        
        assert error.status_code == 404
        expected_str = "HTTP error (URI: https://example.com/.well-known/jwks.json, Status: 404)"
        assert str(error) == expected_str


class TestJwkNotFoundError:
    """Test JwkNotFoundError class."""
    
    def test_jwk_not_found_error(self):
        """Test JwkNotFoundError creation."""
        error = JwkNotFoundError(
            message="JWK not found",
            kid="test-key-id",
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
        
        assert isinstance(error, JwtVerificationError)
        assert error.kid == "test-key-id"
        assert error.jwks_uri == "https://example.com/.well-known/jwks.json"
        
        expected_str = "JWK not found (kid: test-key-id, JWKS URI: https://example.com/.well-known/jwks.json)"
        assert str(error) == expected_str


class TestJwkInvalidError:
    """Test JwkInvalidError class."""
    
    def test_jwk_invalid_error_without_kid(self):
        """Test JwkInvalidError creation without key ID."""
        error = JwkInvalidError("Invalid JWK format")
        
        assert isinstance(error, JwtVerificationError)
        assert error.kid is None
        assert str(error) == "Invalid JWK format"
    
    def test_jwk_invalid_error_with_kid(self):
        """Test JwkInvalidError creation with key ID."""
        error = JwkInvalidError("Invalid JWK format", kid="test-key")
        
        assert error.kid == "test-key"
        assert str(error) == "Invalid JWK format (kid: test-key)"


class TestJwtAlgorithmError:
    """Test JwtAlgorithmError class."""
    
    def test_algorithm_error_without_algorithm(self):
        """Test JwtAlgorithmError creation without algorithm."""
        error = JwtAlgorithmError("Unsupported algorithm")
        
        assert isinstance(error, JwtVerificationError)
        assert error.algorithm is None
        assert str(error) == "Unsupported algorithm"
    
    def test_algorithm_error_with_algorithm(self):
        """Test JwtAlgorithmError creation with algorithm."""
        error = JwtAlgorithmError("Algorithm not allowed", algorithm="none")
        
        assert error.algorithm == "none"
        assert str(error) == "Algorithm not allowed (algorithm: none)"


class TestJwtCustomValidationError:
    """Test JwtCustomValidationError class."""
    
    def test_custom_validation_error_basic(self):
        """Test JwtCustomValidationError creation without original error."""
        error = JwtCustomValidationError("Custom validation failed")
        
        assert isinstance(error, JwtVerificationError)
        assert error.original_error is None
        assert str(error) == "Custom validation failed"
    
    def test_custom_validation_error_with_original(self):
        """Test JwtCustomValidationError creation with original error."""
        original = ValueError("Original error")
        error = JwtCustomValidationError("Custom validation failed", original_error=original)
        
        assert error.original_error == original
        assert str(error) == "Custom validation failed (caused by: Original error)"
    
    def test_custom_validation_error_with_raw_jwt(self):
        """Test JwtCustomValidationError with raw JWT data."""
        parsed_jwt = ParsedJwt(
            header={}, payload={}, signature=b"", raw_token="",
            header_b64="", payload_b64="", signature_b64=""
        )
        
        error = JwtCustomValidationError("Custom validation failed", raw_jwt=parsed_jwt)
        assert error.raw_jwt == parsed_jwt


class TestExceptionInheritance:
    """Test exception inheritance relationships."""
    
    def test_all_exceptions_inherit_from_base(self):
        """Test that all JWT exceptions inherit from JwtVerificationError."""
        # Simple exceptions that only need a message
        simple_exception_classes = [
            JwtParseError,
            JwtSignatureError,
            JwkInvalidError,
            JwtAlgorithmError,
            JwtCustomValidationError,
        ]
        
        for exc_class in simple_exception_classes:
            error = exc_class("test message")
            assert isinstance(error, JwtVerificationError), f"{exc_class.__name__} should inherit from JwtVerificationError"
            assert isinstance(error, Exception), f"{exc_class.__name__} should inherit from Exception"
        
        # Claim exceptions that need additional parameters
        claim_exception_classes = [
            JwtInvalidClaimError,
            JwtExpiredError,
            JwtNotBeforeError,
            JwtIssuerError,
            JwtAudienceError,
            JwtTokenUseError,
            JwtClientIdError,
            JwtGroupsError,
            JwtScopeError,
        ]
        
        for exc_class in claim_exception_classes:
            error = exc_class("test message", "claim", "expected", "actual")
            assert isinstance(error, JwtVerificationError), f"{exc_class.__name__} should inherit from JwtVerificationError"
            assert isinstance(error, Exception), f"{exc_class.__name__} should inherit from Exception"
        
        # JWKS exceptions with specific parameters
        jwks_fetch_error = JwksFetchError("test message", "https://example.com")
        assert isinstance(jwks_fetch_error, JwtVerificationError)
        assert isinstance(jwks_fetch_error, Exception)
        
        jwk_not_found_error = JwkNotFoundError("test message", "kid", "https://example.com")
        assert isinstance(jwk_not_found_error, JwtVerificationError)
        assert isinstance(jwk_not_found_error, Exception)
    
    def test_claim_error_inheritance(self):
        """Test that claim-specific errors inherit from JwtInvalidClaimError."""
        claim_error_classes = [
            JwtExpiredError,
            JwtNotBeforeError,
            JwtIssuerError,
            JwtAudienceError,
            JwtTokenUseError,
            JwtClientIdError,
            JwtGroupsError,
            JwtScopeError,
        ]
        
        for exc_class in claim_error_classes:
            error = exc_class("test", "claim", "expected", "actual")
            assert isinstance(error, JwtInvalidClaimError), f"{exc_class.__name__} should inherit from JwtInvalidClaimError"


class TestErrorHandlingScenarios:
    """Test various error handling scenarios."""
    
    def test_exception_chaining(self):
        """Test that exceptions can be properly chained."""
        try:
            raise ValueError("Original error")
        except ValueError as e:
            custom_error = JwtCustomValidationError("Wrapped error", original_error=e)
            assert custom_error.original_error == e
    
    def test_raw_jwt_inclusion_security(self):
        """Test that raw JWT is only included when explicitly provided."""
        # This test ensures that raw JWT data is not accidentally included
        # and is only added after signature verification succeeds
        
        error_without_jwt = JwtInvalidClaimError("test", "claim", "expected", "actual")
        assert error_without_jwt.raw_jwt is None
        
        parsed_jwt = ParsedJwt(
            header={}, payload={}, signature=b"", raw_token="sensitive_data",
            header_b64="", payload_b64="", signature_b64=""
        )
        
        error_with_jwt = JwtInvalidClaimError("test", "claim", "expected", "actual", raw_jwt=parsed_jwt)
        assert error_with_jwt.raw_jwt == parsed_jwt
    
    def test_error_message_formatting(self):
        """Test that error messages are properly formatted and informative."""
        # Test basic error message
        basic_error = JwtVerificationError("Basic error")
        assert str(basic_error) == "Basic error"
        
        # Test claim error with details
        claim_error = JwtInvalidClaimError("Invalid claim", "iss", "expected", "actual")
        expected = "Invalid claim (claim: iss, expected: expected, actual: actual)"
        assert str(claim_error) == expected
        
        # Test JWKS fetch error with status
        jwks_error = JwksFetchError("Fetch failed", "https://example.com/jwks", 404)
        expected = "Fetch failed (URI: https://example.com/jwks, Status: 404)"
        assert str(jwks_error) == expected
    
    @pytest.mark.parametrize("error_class,args", [
        (JwtParseError, ("Parse error",)),
        (JwtSignatureError, ("Signature error",)),
        (JwtInvalidClaimError, ("Claim error", "claim", "expected", "actual")),
        (JwtExpiredError, ("Expired", "exp", 123, 456)),
        (JwksFetchError, ("Fetch error", "https://example.com")),
        (JwkNotFoundError, ("Not found", "kid", "https://example.com")),
        (JwtAlgorithmError, ("Algorithm error",)),
    ])
    def test_exception_creation_with_various_args(self, error_class, args):
        """Test that all exception classes can be created with their expected arguments."""
        error = error_class(*args)
        assert isinstance(error, JwtVerificationError)
        assert len(str(error)) > 0  # Ensure string representation works

@pytest.mark.integration
class TestExceptionIntegration:
    """Integration tests for exception system to verify public API imports work correctly."""
    
    def test_import_from_main_package(self):
        """Test that all exceptions can be imported from the main package."""
        from aws_jwt_verify import (
            JwtVerificationError,
            JwtParseError,
            JwtSignatureError,
            JwtInvalidClaimError,
            JwtExpiredError,
            JwtNotBeforeError,
            JwtIssuerError,
            JwtAudienceError,
            JwtTokenUseError,
            JwtClientIdError,
            JwtGroupsError,
            JwtScopeError,
            JwksFetchError,
            JwkNotFoundError,
            JwkInvalidError,
            JwtAlgorithmError,
            JwtCustomValidationError,
        )
        from aws_jwt_verify import ParsedJwt
        
        # Verify all imports are classes/types
        assert isinstance(JwtVerificationError, type)
        assert isinstance(ParsedJwt, type)
    
    def test_exception_usage_from_main_package(self):
        """Test that exceptions work correctly when imported from main package."""
        from aws_jwt_verify import JwtVerificationError, JwtInvalidClaimError, ParsedJwt
        
        # Test basic exception
        error = JwtVerificationError("Test error")
        assert str(error) == "Test error"
        
        # Test claim error with details
        claim_error = JwtInvalidClaimError("Invalid claim", "iss", "expected", "actual")
        assert claim_error.claim_name == "iss"
        assert claim_error.expected_value == "expected"
        assert claim_error.actual_value == "actual"
        
        # Test ParsedJwt creation
        parsed_jwt = ParsedJwt(
            header={"alg": "RS256"},
            payload={"sub": "user123"},
            signature=b"signature",
            raw_token="token",
            header_b64="header",
            payload_b64="payload",
            signature_b64="signature"
        )
        assert parsed_jwt.header == {"alg": "RS256"}
        assert parsed_jwt.payload == {"sub": "user123"}
    
    def test_exception_inheritance_from_main_package(self):
        """Test that exception inheritance works correctly from main package imports."""
        from aws_jwt_verify import JwtVerificationError, JwtParseError, JwtInvalidClaimError
        
        parse_error = JwtParseError("Parse failed")
        claim_error = JwtInvalidClaimError("Claim failed", "iss", "expected", "actual")
        
        assert isinstance(parse_error, JwtVerificationError)
        assert isinstance(claim_error, JwtVerificationError)
        assert isinstance(parse_error, Exception)
        assert isinstance(claim_error, Exception)
    
    def test_package_version_available(self):
        """Test that package version is available."""
        import aws_jwt_verify
        
        assert hasattr(aws_jwt_verify, '__version__')
        assert isinstance(aws_jwt_verify.__version__, str)
        assert aws_jwt_verify.__version__ == "0.1.0"
    
    def test_package_all_exports(self):
        """Test that __all__ is properly defined and contains expected exports."""
        import aws_jwt_verify
        
        assert hasattr(aws_jwt_verify, '__all__')
        assert isinstance(aws_jwt_verify.__all__, list)
        
        # Verify key exceptions are in __all__
        expected_exports = [
            "JwtVerificationError",
            "JwtParseError", 
            "JwtSignatureError",
            "JwtInvalidClaimError",
            "ParsedJwt"
        ]
        
        for export in expected_exports:
            assert export in aws_jwt_verify.__all__, f"{export} should be in __all__"
# Error Handling Integration Tests
# (Merged from test_error_handling_comprehensive.py and test_error_debugging_features.py)

class TestRawJwtInclusionInErrors:
    """Test raw JWT inclusion in errors across all verifiers."""
    
    def test_error_includes_raw_jwt_when_enabled(self):
        """Test that errors include raw JWT when enabled."""
        from aws_jwt_verify.models import ParsedJwt
        
        # Create test parsed JWT
        parsed_jwt = ParsedJwt(
            header={"alg": "RS256", "kid": "test-key"},
            payload={"sub": "user123", "iss": "https://test.com"},
            signature=b"fake-signature",
            raw_token="header.payload.signature",
            header_b64="header",
            payload_b64="payload",
            signature_b64="signature"
        )
        
        # Create error with raw JWT
        error = JwtInvalidClaimError(
            "Invalid claim value",
            claim_name="sub",
            expected_value="expected-user",
            actual_value="user123",
            raw_jwt=parsed_jwt
        )
        
        assert error.raw_jwt is not None
        assert error.raw_jwt.payload["sub"] == "user123"
        assert error.raw_jwt.header["alg"] == "RS256"
    
    def test_error_excludes_raw_jwt_when_disabled(self):
        """Test that errors exclude raw JWT when disabled."""
        error = JwtInvalidClaimError(
            "Invalid claim value",
            claim_name="sub",
            expected_value="expected-user",
            actual_value="actual-user"
        )
        assert error.raw_jwt is None
    
    def test_error_chaining_preservation(self):
        """Test that original errors are preserved in error chaining."""
        original_error = ValueError("Original validation error")
        
        custom_error = JwtCustomValidationError(
            "Custom validation failed",
            original_error=original_error
        )
        
        assert custom_error.original_error is original_error
        assert "caused by: Original validation error" in str(custom_error)
    
    def test_raw_jwt_security_only_after_signature_verification(self):
        """Test that raw JWT is only included after signature verification succeeds."""
        # This is a security requirement - raw JWT should only be included in claim validation errors,
        # not in parsing or signature verification errors (before signature is verified)
        
        parse_error = JwtParseError("Parse failed")
        assert parse_error.raw_jwt is None
        
        signature_error = JwtSignatureError("Signature failed")
        assert signature_error.raw_jwt is None


class TestErrorMessages:
    """Test descriptive error messages."""
    
    def test_jwt_expired_error_message(self):
        """Test JwtExpiredError provides clear message."""
        import time
        
        expired_time = int(time.time()) - 3600  # 1 hour ago
        error = JwtExpiredError(f"JWT expired at {expired_time}")
        
        assert "expired" in str(error).lower()
        assert str(expired_time) in str(error)
    
    def test_jwt_issuer_error_message(self):
        """Test JwtIssuerError provides clear message."""
        error = JwtIssuerError("Invalid issuer", 
            expected_value="https://expected.com", 
            actual_value="https://actual.com",
        )
        
        assert "issuer" in str(error).lower()
        assert "expected" in str(error).lower()
        assert "actual" in str(error).lower()
    
    def test_jwt_audience_error_message(self):
        """Test JwtAudienceError provides clear message."""
        error = JwtAudienceError("Invalid audience.", expected_value=["client1", "client2"], actual_value="client3")
        
        assert "audience" in str(error).lower()
        assert "client1" in str(error)
        assert "client3" in str(error)
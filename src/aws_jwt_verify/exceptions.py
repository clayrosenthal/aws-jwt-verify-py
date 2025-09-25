"""
JWT Verification Exception Classes

This module provides a comprehensive exception hierarchy for JWT verification errors,
supporting detailed error reporting and optional raw JWT inclusion for debugging.
"""

from typing import Any, Optional
from dataclasses import dataclass

from .models import ParsedJwt



class JwtVerificationError(Exception):
    """
    Base exception for all JWT verification errors.
    
    This is the root exception class that all other JWT verification errors inherit from.
    It supports optional inclusion of raw JWT data for debugging purposes.
    """
    
    def __init__(self, message: str, raw_jwt: Optional[ParsedJwt] = None):
        """
        Initialize JWT verification error.
        
        Args:
            message: Human-readable error description
            raw_jwt: Optional parsed JWT data for debugging (only included after signature verification)
        """
        super().__init__(message)
        self.message = message
        self.raw_jwt = raw_jwt
    
    def __str__(self) -> str:
        return self.message


class JwtParseError(JwtVerificationError):
    """
    JWT structure or parsing errors.
    
    Raised when the JWT token cannot be parsed due to invalid structure,
    malformed base64 encoding, or invalid JSON in header/payload.
    """
    pass


class JwtSignatureError(JwtVerificationError):
    """
    JWT signature verification errors.
    
    Raised when the JWT signature is invalid, the algorithm is not supported,
    or signature verification fails for any reason.
    """
    pass


class JwtInvalidClaimError(JwtVerificationError):
    """
    JWT claims validation errors.
    
    Raised when JWT claims fail validation. Includes specific information
    about which claim failed and the expected vs actual values.
    """
    
    def __init__(
        self, 
        message: str, 
        claim_name: str, 
        expected_value: Any, 
        actual_value: Any,
        raw_jwt: Optional[ParsedJwt] = None
    ):
        """
        Initialize JWT claim validation error.
        
        Args:
            message: Human-readable error description
            claim_name: Name of the claim that failed validation
            expected_value: Expected value for the claim
            actual_value: Actual value found in the JWT
            raw_jwt: Optional parsed JWT data for debugging
        """
        super().__init__(message, raw_jwt)
        self.claim_name = claim_name
        self.expected_value = expected_value
        self.actual_value = actual_value
    
    def __str__(self) -> str:
        return f"{self.message} (claim: {self.claim_name}, expected: {self.expected_value}, actual: {self.actual_value})"


class JwtExpiredError(JwtInvalidClaimError):
    """
    JWT expiration errors.
    
    Raised when the JWT has expired (exp claim) or is not yet valid (nbf claim).
    """
    
    def __init__(
        self, 
        message: str, 
        claim_name: str = 'exp', 
        expected_value: Any = None, 
        actual_value: Any = None,
        raw_jwt: Optional[ParsedJwt] = None
    ):
        super().__init__(message, claim_name, expected_value, actual_value, raw_jwt)


class JwtNotBeforeError(JwtInvalidClaimError):
    """
    JWT not-before errors.
    
    Raised when the JWT is not yet valid according to the nbf (not before) claim.
    """
    
    def __init__(
        self, 
        message: str, 
        claim_name: str, 
        expected_value: Any, 
        actual_value: Any,
        raw_jwt: Optional[ParsedJwt] = None
    ):
        super().__init__(message, claim_name, expected_value, actual_value, raw_jwt)


class JwtIssuerError(JwtInvalidClaimError):
    """
    JWT issuer validation errors.
    
    Raised when the JWT issuer (iss claim) does not match the expected value.
    """
    def __init__(
        self, 
        message: str, 
        expected_value: Any, 
        actual_value: Any,
        claim_name: str = 'iss', 
        raw_jwt: Optional[ParsedJwt] = None
    ):
        super().__init__(message, claim_name, expected_value, actual_value, raw_jwt)


class JwtAudienceError(JwtInvalidClaimError):
    """
    JWT audience validation errors.
    
    Raised when the JWT audience (aud claim) does not match any expected values.
    """
    def __init__(
        self, 
        message: str, 
        expected_value: Any, 
        actual_value: Any,
        claim_name: str = 'aud', 
        raw_jwt: Optional[ParsedJwt] = None
    ):
        super().__init__(message, claim_name, expected_value, actual_value, raw_jwt)


class JwtTokenUseError(JwtInvalidClaimError):
    """
    JWT token_use validation errors (Cognito-specific).
    
    Raised when the Cognito JWT token_use claim does not match the expected value.
    """
    def __init__(
        self, 
        message: str, 
        expected_value: Any, 
        actual_value: Any,
        claim_name: str = 'token_use', 
        raw_jwt: Optional[ParsedJwt] = None
    ):
        super().__init__(message, claim_name, expected_value, actual_value, raw_jwt)


class JwtClientIdError(JwtInvalidClaimError):
    """
    JWT client_id validation errors.
    
    Raised when the JWT client_id claim does not match any expected values.
    """
    def __init__(
        self, 
        message: str, 
        expected_value: Any, 
        actual_value: Any,
        claim_name: str = 'client_id', 
        raw_jwt: Optional[ParsedJwt] = None
    ):
        super().__init__(message, claim_name, expected_value, actual_value, raw_jwt)


class JwtGroupsError(JwtInvalidClaimError):
    """
    JWT groups validation errors (Cognito-specific).
    
    Raised when the Cognito JWT cognito:groups claim does not contain any expected groups.
    """
    def __init__(
        self, 
        message: str, 
        expected_value: Any, 
        actual_value: Any,
        claim_name: str = 'cognito:groups', 
        raw_jwt: Optional[ParsedJwt] = None
    ):
        super().__init__(message, claim_name, expected_value, actual_value, raw_jwt)


class JwtScopeError(JwtInvalidClaimError):
    """
    JWT scope validation errors.
    
    Raised when the JWT scope claim does not contain any expected scopes.
    """
    def __init__(
        self, 
        message: str, 
        expected_value: Any, 
        actual_value: Any,
        claim_name: str = 'scope', 
        raw_jwt: Optional[ParsedJwt] = None
    ):
        super().__init__(message, claim_name, expected_value, actual_value, raw_jwt)


class JwksFetchError(JwtVerificationError):
    """
    JWKS fetching errors.
    
    Raised when fetching JWKS from the remote endpoint fails due to network issues,
    HTTP errors, or invalid JWKS format.
    """
    
    def __init__(self, message: str, jwks_uri: str, status_code: Optional[int] = None):
        """
        Initialize JWKS fetch error.
        
        Args:
            message: Human-readable error description
            jwks_uri: The JWKS URI that failed to fetch
            status_code: HTTP status code if applicable
        """
        super().__init__(message)
        self.jwks_uri = jwks_uri
        self.status_code = status_code
    
    def __str__(self) -> str:
        if self.status_code:
            return f"{self.message} (URI: {self.jwks_uri}, Status: {self.status_code})"
        return f"{self.message} (URI: {self.jwks_uri})"


class JwkNotFoundError(JwtVerificationError):
    """
    JWK not found for given key ID.
    
    Raised when no matching JWK is found for the JWT's kid (key ID) claim
    in the fetched JWKS.
    """
    
    def __init__(self, message: str, kid: str, jwks_uri: str):
        """
        Initialize JWK not found error.
        
        Args:
            message: Human-readable error description
            kid: The key ID that was not found
            jwks_uri: The JWKS URI where the key was expected
        """
        super().__init__(message)
        self.kid = kid
        self.jwks_uri = jwks_uri
    
    def __str__(self) -> str:
        return f"{self.message} (kid: {self.kid}, JWKS URI: {self.jwks_uri})"


class JwkInvalidError(JwtVerificationError):
    """
    JWK format or content errors.
    
    Raised when a JWK has invalid format, missing required fields,
    or unsupported key type/algorithm.
    """
    
    def __init__(self, message: str, kid: Optional[str] = None):
        """
        Initialize JWK invalid error.
        
        Args:
            message: Human-readable error description
            kid: The key ID of the invalid JWK, if available
        """
        super().__init__(message)
        self.kid = kid
    
    def __str__(self) -> str:
        if self.kid:
            return f"{self.message} (kid: {self.kid})"
        return self.message


class JwtAlgorithmError(JwtVerificationError):
    """
    JWT algorithm validation errors.
    
    Raised when the JWT uses an unsupported algorithm, "none" algorithm,
    or when there's a mismatch between JWT header algorithm and JWK algorithm.
    """
    
    def __init__(self, message: str, algorithm: Optional[str] = None):
        """
        Initialize JWT algorithm error.
        
        Args:
            message: Human-readable error description
            algorithm: The problematic algorithm, if available
        """
        super().__init__(message)
        self.algorithm = algorithm
    
    def __str__(self) -> str:
        if self.algorithm:
            return f"{self.message} (algorithm: {self.algorithm})"
        return self.message


class JwtCustomValidationError(JwtVerificationError):
    """
    Custom JWT validation errors.
    
    Raised when custom JWT validation functions fail or throw errors.
    """
    
    def __init__(self, message: str, original_error: Optional[Exception] = None, raw_jwt: Optional[ParsedJwt] = None):
        """
        Initialize custom validation error.
        
        Args:
            message: Human-readable error description
            original_error: The original exception from custom validation, if any
            raw_jwt: Optional parsed JWT data for debugging
        """
        super().__init__(message, raw_jwt)
        self.original_error = original_error
    
    def __str__(self) -> str:
        if self.original_error:
            return f"{self.message} (caused by: {self.original_error})"
        return self.message
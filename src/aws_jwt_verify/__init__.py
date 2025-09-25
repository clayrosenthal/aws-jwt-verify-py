"""
AWS JWT Verify Python Library

A comprehensive library for verifying JWTs signed by Amazon Cognito, 
Application Load Balancer, and any OIDC-compatible Identity Provider.

This library provides secure JWT verification with zero runtime dependencies
(except for cryptography), comprehensive error handling, and support for
multiple signature algorithms including RSA, ECDSA, and EdDSA.

Quick Start:
    >>> from aws_jwt_verify import CognitoJwtVerifier
    >>> verifier = CognitoJwtVerifier(
    ...     user_pool_id="us-east-1_EXAMPLE",
    ...     token_use="id",
    ...     client_id="your-client-id"
    ... )
    >>> claims = verifier.verify(jwt_token)

Utility Functions:
    >>> from aws_jwt_verify import inspect_jwt, is_jwt_expired
    >>> jwt_info = inspect_jwt(jwt_token)
    >>> expired = is_jwt_expired(jwt_token)
"""

import importlib.metadata
from typing import Dict, Any, Optional, Union, List, Callable

# Import all exceptions
from .exceptions import (
    # Base exception
    JwtVerificationError,
    
    # Parsing and structure errors
    JwtParseError,
    
    # Signature verification errors
    JwtSignatureError,
    
    # Claims validation errors
    JwtInvalidClaimError,
    JwtExpiredError,
    JwtNotBeforeError,
    JwtIssuerError,
    JwtAudienceError,
    JwtTokenUseError,
    JwtClientIdError,
    JwtGroupsError,
    JwtScopeError,
    
    # JWKS-related errors
    JwksFetchError,
    JwkNotFoundError,
    JwkInvalidError,
    
    # Algorithm and security errors
    JwtAlgorithmError,
    
    # Custom validation errors
    JwtCustomValidationError,
)

# Import core components
from .http_fetcher import HttpFetcher
from .jwks_cache import JwksCache, SimpleJwksCache, PenaltyBox
from .signature_verifier import SignatureVerifier
from .engine import JwtEngine
from .claims_validator import ClaimsValidator
from .models import VerificationConfig, JwkKey, JwksResponse, ParsedJwt

# Import verifiers
from .cognito import CognitoJwtVerifier
from .alb import AlbJwtVerifier
from .jwt_verifier import JwtVerifier

# Import utility functions
from .utils import (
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

# Get version from package metadata
try:
    __version__ = importlib.metadata.version("aws-jwt-verify")
except importlib.metadata.PackageNotFoundError:
    __version__ = "0.1.0"  # Fallback version


# Convenience functions for common use cases
def verify_cognito_token(
    jwt_token: str,
    user_pool_id: str,
    token_use: Optional[str] = None,
    client_id: Optional[Union[str, List[str]]] = None,
    **kwargs
) -> Dict[str, Any]:
    """
    Convenience function to verify a Cognito JWT token.
    
    Args:
        jwt_token: The JWT token to verify
        user_pool_id: Cognito User Pool ID
        token_use: Expected token use ('id' or 'access')
        client_id: Expected client ID(s)
        **kwargs: Additional arguments passed to CognitoJwtVerifier
        
    Returns:
        Verified JWT claims as dictionary
        
    Raises:
        JwtVerificationError: If verification fails
        
    Example:
        >>> claims = verify_cognito_token(
        ...     jwt_token,
        ...     user_pool_id="us-east-1_EXAMPLE",
        ...     token_use="id",
        ...     client_id="your-client-id"
        ... )
    """
    verifier = CognitoJwtVerifier(
        user_pool_id=user_pool_id,
        token_use=token_use,
        client_id=client_id,
        **kwargs
    )
    return verifier.verify(jwt_token)


def verify_alb_token(
    jwt_token: str,
    alb_arn: Union[str, List[str]],
    issuer: str,
    client_id: Optional[Union[str, List[str]]] = None,
    **kwargs
) -> Dict[str, Any]:
    """
    Convenience function to verify an ALB JWT token.
    
    Args:
        jwt_token: The JWT token to verify
        alb_arn: ALB ARN(s)
        issuer: Expected issuer
        client_id: Expected client ID(s)
        **kwargs: Additional arguments passed to AlbJwtVerifier
        
    Returns:
        Verified JWT claims as dictionary
        
    Raises:
        JwtVerificationError: If verification fails
        
    Example:
        >>> claims = verify_alb_token(
        ...     jwt_token,
        ...     alb_arn="arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/1234567890123456",
        ...     issuer="https://example.com",
        ...     client_id="your-client-id"
        ... )
    """
    verifier = AlbJwtVerifier(
        alb_arn=alb_arn,
        issuer=issuer,
        client_id=client_id,
        **kwargs
    )
    return verifier.verify(jwt_token)


def verify_jwt_token(
    jwt_token: str,
    issuer: Optional[str] = None,
    audience: Optional[Union[str, List[str]]] = None,
    jwks_uri: Optional[str] = None,
    **kwargs
) -> Dict[str, Any]:
    """
    Convenience function to verify a generic JWT token.
    
    Args:
        jwt_token: The JWT token to verify
        issuer: Expected issuer
        audience: Expected audience(s)
        jwks_uri: JWKS URI (defaults to {issuer}/.well-known/jwks.json)
        **kwargs: Additional arguments passed to JwtVerifier
        
    Returns:
        Verified JWT claims as dictionary
        
    Raises:
        JwtVerificationError: If verification fails
        
    Example:
        >>> claims = verify_jwt_token(
        ...     jwt_token,
        ...     issuer="https://example.com",
        ...     audience="your-audience"
        ... )
    """
    verifier = JwtVerifier(
        issuer=issuer,
        audience=audience,
        jwks_uri=jwks_uri,
        **kwargs
    )
    return verifier.verify(jwt_token)


# Async convenience functions
async def verify_cognito_token_async(
    jwt_token: str,
    user_pool_id: str,
    token_use: Optional[str] = None,
    client_id: Optional[Union[str, List[str]]] = None,
    **kwargs
) -> Dict[str, Any]:
    """
    Async convenience function to verify a Cognito JWT token.
    
    Args:
        jwt_token: The JWT token to verify
        user_pool_id: Cognito User Pool ID
        token_use: Expected token use ('id' or 'access')
        client_id: Expected client ID(s)
        **kwargs: Additional arguments passed to CognitoJwtVerifier
        
    Returns:
        Verified JWT claims as dictionary
        
    Raises:
        JwtVerificationError: If verification fails
    """
    verifier = CognitoJwtVerifier(
        user_pool_id=user_pool_id,
        token_use=token_use,
        client_id=client_id,
        **kwargs
    )
    return await verifier.verify_async(jwt_token)


async def verify_alb_token_async(
    jwt_token: str,
    alb_arn: Union[str, List[str]],
    issuer: str,
    client_id: Optional[Union[str, List[str]]] = None,
    **kwargs
) -> Dict[str, Any]:
    """
    Async convenience function to verify an ALB JWT token.
    
    Args:
        jwt_token: The JWT token to verify
        alb_arn: ALB ARN(s)
        issuer: Expected issuer
        client_id: Expected client ID(s)
        **kwargs: Additional arguments passed to AlbJwtVerifier
        
    Returns:
        Verified JWT claims as dictionary
        
    Raises:
        JwtVerificationError: If verification fails
    """
    verifier = AlbJwtVerifier(
        alb_arn=alb_arn,
        issuer=issuer,
        client_id=client_id,
        **kwargs
    )
    return await verifier.verify_async(jwt_token)


async def verify_jwt_token_async(
    jwt_token: str,
    issuer: Optional[str] = None,
    audience: Optional[Union[str, List[str]]] = None,
    jwks_uri: Optional[str] = None,
    **kwargs
) -> Dict[str, Any]:
    """
    Async convenience function to verify a generic JWT token.
    
    Args:
        jwt_token: The JWT token to verify
        issuer: Expected issuer
        audience: Expected audience(s)
        jwks_uri: JWKS URI (defaults to {issuer}/.well-known/jwks.json)
        **kwargs: Additional arguments passed to JwtVerifier
        
    Returns:
        Verified JWT claims as dictionary
        
    Raises:
        JwtVerificationError: If verification fails
    """
    verifier = JwtVerifier(
        issuer=issuer,
        audience=audience,
        jwks_uri=jwks_uri,
        **kwargs
    )
    return await verifier.verify_async(jwt_token)


__all__ = [
    # Version
    "__version__",
    
    # Main Verifiers
    "CognitoJwtVerifier",
    "AlbJwtVerifier", 
    "JwtVerifier",
    
    # Convenience Functions
    "verify_cognito_token",
    "verify_alb_token",
    "verify_jwt_token",
    "verify_cognito_token_async",
    "verify_alb_token_async",
    "verify_jwt_token_async",
    
    # Utility Functions
    "inspect_jwt",
    "get_jwt_header",
    "get_jwt_payload",
    "is_jwt_expired",
    "get_jwt_expiration_datetime",
    "get_jwt_issued_datetime",
    "get_jwt_algorithm",
    "get_jwt_key_id",
    "format_jwt_claims",
    "validate_jwt_structure",
    "extract_cognito_user_pool_id",
    "extract_cognito_region",
    "is_cognito_jwt",
    "get_cognito_token_use",
    "get_cognito_groups",
    "get_jwt_scopes",
    
    # Exceptions
    "JwtVerificationError",
    "JwtParseError",
    "JwtSignatureError",
    "JwtInvalidClaimError",
    "JwtExpiredError",
    "JwtNotBeforeError",
    "JwtIssuerError",
    "JwtAudienceError",
    "JwtTokenUseError",
    "JwtClientIdError",
    "JwtGroupsError",
    "JwtScopeError",
    "JwksFetchError",
    "JwkNotFoundError",
    "JwkInvalidError",
    "JwtAlgorithmError",
    "JwtCustomValidationError",
    
    # Core Components (for advanced usage)
    "HttpFetcher",
    "JwksCache",
    "SimpleJwksCache",
    "PenaltyBox",
    "SignatureVerifier",
    "JwtEngine",
    "ClaimsValidator",
    
    # Data Models
    "VerificationConfig",
    "JwkKey", 
    "JwksResponse",
    "ParsedJwt",
]
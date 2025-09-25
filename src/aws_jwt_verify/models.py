"""
Data models and configuration classes for AWS JWT verification.

This module contains dataclasses for JWKS representation, verifier configurations,
and internal verification parameters.
"""

from dataclasses import dataclass
from typing import Any, Callable, Literal

@dataclass
class ParsedJwt:
    """Represents a parsed JWT with its components."""
    header: dict
    payload: dict
    signature: bytes
    raw_token: str
    header_b64: str
    payload_b64: str
    signature_b64: str

@dataclass
class JwkKey:
    """Represents a JSON Web Key (JWK) from a JWKS response."""
    
    kty: str  # Key type (e.g., "RSA", "EC", "OKP")
    kid: str  # Key ID
    use: str | None = None  # Key use (e.g., "sig", "enc")
    alg: str | None = None  # Algorithm (e.g., "RS256", "ES256")
    n: str | None = None  # RSA modulus (base64url encoded)
    e: str | None = None  # RSA exponent (base64url encoded)
    x: str | None = None  # EC/Ed25519/Ed448 x coordinate (base64url encoded)
    y: str | None = None  # EC y coordinate (base64url encoded)
    crv: str | None = None  # EC/Ed curve name (e.g., "P-256", "Ed25519")
    raw_jwk: dict[str, Any] | None = None  # Original JWK data for extensibility
    
    def __post_init__(self):
        """Validate JWK key data after initialization."""
        if not self.kty:
            raise ValueError("JWK key type (kty) is required")
        if not self.kid:
            raise ValueError("JWK key ID (kid) is required")
            
        # Validate RSA keys
        if self.kty == "RSA":
            if not self.n or not self.e:
                raise ValueError("RSA keys must have both 'n' (modulus) and 'e' (exponent)")
                
        # Validate EC keys
        elif self.kty == "EC":
            if not self.x or not self.y or not self.crv:
                raise ValueError("EC keys must have 'x', 'y', and 'crv' parameters")
                
        # Validate OKP (Octet Key Pair) keys for Ed25519/Ed448
        elif self.kty == "OKP":
            if not self.x or not self.crv:
                raise ValueError("OKP keys must have 'x' and 'crv' parameters")
            if self.crv not in ("Ed25519", "Ed448"):
                raise ValueError(f"Unsupported OKP curve: {self.crv}")


@dataclass
class JwksResponse:
    """Represents a JWKS (JSON Web Key Set) response with caching metadata."""
    
    keys: list[JwkKey]
    cache_time: float  # Unix timestamp when cached
    ttl: int = 3600  # Time to live in seconds
    
    def __post_init__(self):
        """Validate JWKS response data after initialization."""
        if not isinstance(self.keys, list):
            raise ValueError("JWKS keys must be a list")
        if self.ttl < 0:
            raise ValueError("TTL must be non-negative")


@dataclass
class CognitoConfig:
    """Configuration for Amazon Cognito JWT verification."""
    
    user_pool_id: str
    token_use: Literal["id", "access"] | None = None
    client_id: str | list[str] | None = None
    groups: str | list[str] | None = None
    scope: str | list[str] | None = None
    
    def __post_init__(self):
        """Validate Cognito configuration after initialization."""
        if not self.user_pool_id:
            raise ValueError("Cognito User Pool ID is required")
        if not self.user_pool_id.startswith("us-"):
            # Basic validation for User Pool ID format
            if not any(self.user_pool_id.startswith(region) for region in [
                "us-", "eu-", "ap-", "ca-", "sa-", "af-", "me-"
            ]):
                raise ValueError("Invalid User Pool ID format")
        
        if self.token_use and self.token_use not in ("id", "access"):
            raise ValueError("token_use must be 'id' or 'access'")


@dataclass
class AlbConfig:
    """Configuration for AWS Application Load Balancer JWT verification."""
    
    alb_arn: str | list[str]
    issuer: str
    client_id: str | list[str] | None = None
    jwks_uri: str | None = None
    
    def __post_init__(self):
        """Validate ALB configuration after initialization."""
        if not self.alb_arn:
            raise ValueError("ALB ARN is required")
        if not self.issuer:
            raise ValueError("Issuer is required for ALB verification")
            
        # Validate ARN format(s)
        arns = [self.alb_arn] if isinstance(self.alb_arn, str) else self.alb_arn
        for arn in arns:
            if not arn.startswith("arn:aws"):
                raise ValueError(f"Invalid ALB ARN format: {arn}")


@dataclass
class GenericConfig:
    """Configuration for generic OIDC-compatible JWT verification."""
    
    issuer: str | None
    audience: str | list[str] | None
    jwks_uri: str | None = None
    scope: str | list[str] | None = None
    
    def __post_init__(self):
        """Validate generic JWT configuration after initialization."""
        # Note: issuer and audience can be None for explicit null validation
        # as per security requirements 9.3 and 9.4
        pass


@dataclass
class VerificationConfig:
    """Internal configuration for JWT verification process."""
    
    issuer: str | None
    audience: str | list[str] | None
    jwks_uri: str
    grace_seconds: int = 0
    custom_jwt_check: Callable | None = None
    include_raw_jwt_in_errors: bool = False
    additional_claims: dict[str, Any] | None = None  # For service-specific claims
    
    def __post_init__(self):
        """Validate verification configuration after initialization."""
        if not self.jwks_uri:
            raise ValueError("JWKS URI is required for verification")
        if self.grace_seconds < 0:
            raise ValueError("Grace seconds must be non-negative")
        if self.additional_claims is None:
            self.additional_claims = {}
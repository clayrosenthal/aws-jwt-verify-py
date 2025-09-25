"""
Utility Functions for JWT Inspection and Common Operations

This module provides convenience functions for common JWT operations,
including JWT inspection without verification and helper functions
for working with JWT data.
"""

import time
from typing import Dict, Any, Optional, Union, List
from datetime import datetime, timezone

from .jwt import JwtParser
from .models import ParsedJwt
from .exceptions import JwtParseError


def inspect_jwt(jwt_token: str) -> Dict[str, Any]:
    """
    Inspect a JWT token without verification.
    
    This function parses a JWT token and returns its header and payload
    without performing any cryptographic verification. Useful for debugging
    and inspecting JWT contents.
    
    Args:
        jwt_token: The JWT token string to inspect
        
    Returns:
        Dictionary containing:
        - header: JWT header claims
        - payload: JWT payload claims
        - algorithm: Algorithm from header
        - key_id: Key ID from header (if present)
        - expires_at: Expiration timestamp (if present)
        - issued_at: Issued at timestamp (if present)
        - not_before: Not before timestamp (if present)
        - issuer: Issuer claim (if present)
        - audience: Audience claim (if present)
        - subject: Subject claim (if present)
        
    Raises:
        JwtParseError: If the JWT structure is invalid
        
    Example:
        >>> jwt_info = inspect_jwt("eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9...")
        >>> print(f"Algorithm: {jwt_info['algorithm']}")
        >>> print(f"Expires: {jwt_info['expires_at']}")
    """
    parsed_jwt = JwtParser.parse_unverified(jwt_token)
    
    # Extract common claims for convenience
    header = parsed_jwt.header
    payload = parsed_jwt.payload
    
    result = {
        'header': header,
        'payload': payload,
        'algorithm': header.get('alg'),
        'key_id': header.get('kid'),
        'expires_at': payload.get('exp'),
        'issued_at': payload.get('iat'),
        'not_before': payload.get('nbf'),
        'issuer': payload.get('iss'),
        'audience': payload.get('aud'),
        'subject': payload.get('sub'),
    }
    
    return result


def get_jwt_header(jwt_token: str) -> Dict[str, Any]:
    """
    Extract JWT header without verification.
    
    Args:
        jwt_token: The JWT token string
        
    Returns:
        JWT header as dictionary
        
    Raises:
        JwtParseError: If the JWT structure is invalid
    """
    parsed_jwt = JwtParser.parse_unverified(jwt_token)
    return parsed_jwt.header


def get_jwt_payload(jwt_token: str) -> Dict[str, Any]:
    """
    Extract JWT payload without verification.
    
    Args:
        jwt_token: The JWT token string
        
    Returns:
        JWT payload as dictionary
        
    Raises:
        JwtParseError: If the JWT structure is invalid
    """
    parsed_jwt = JwtParser.parse_unverified(jwt_token)
    return parsed_jwt.payload


def is_jwt_expired(jwt_token: str, grace_seconds: int = 0) -> bool:
    """
    Check if a JWT token is expired without full verification.
    
    Args:
        jwt_token: The JWT token string
        grace_seconds: Grace period in seconds to allow for clock skew
        
    Returns:
        True if the token is expired, False otherwise
        
    Raises:
        JwtParseError: If the JWT structure is invalid
        
    Note:
        This function only checks the 'exp' claim and does not perform
        cryptographic verification. Use only for informational purposes.
    """
    try:
        payload = get_jwt_payload(jwt_token)
        exp = payload.get('exp')
        
        if exp is None:
            return False  # No expiration claim
        
        if not isinstance(exp, (int, float)):
            return True  # Invalid exp claim format
        
        current_time = int(time.time())
        return current_time > (exp + grace_seconds)
        
    except JwtParseError:
        return True  # Invalid JWT structure


def get_jwt_expiration_datetime(jwt_token: str) -> Optional[datetime]:
    """
    Get JWT expiration as datetime object.
    
    Args:
        jwt_token: The JWT token string
        
    Returns:
        Expiration datetime in UTC, or None if no expiration claim
        
    Raises:
        JwtParseError: If the JWT structure is invalid
    """
    payload = get_jwt_payload(jwt_token)
    exp = payload.get('exp')
    
    if exp is None:
        return None
    
    if not isinstance(exp, (int, float)):
        return None
    
    return datetime.fromtimestamp(exp, tz=timezone.utc)


def get_jwt_issued_datetime(jwt_token: str) -> Optional[datetime]:
    """
    Get JWT issued at time as datetime object.
    
    Args:
        jwt_token: The JWT token string
        
    Returns:
        Issued at datetime in UTC, or None if no issued at claim
        
    Raises:
        JwtParseError: If the JWT structure is invalid
    """
    payload = get_jwt_payload(jwt_token)
    iat = payload.get('iat')
    
    if iat is None:
        return None
    
    if not isinstance(iat, (int, float)):
        return None
    
    return datetime.fromtimestamp(iat, tz=timezone.utc)


def get_jwt_algorithm(jwt_token: str) -> str:
    """
    Get JWT algorithm from header.
    
    Args:
        jwt_token: The JWT token string
        
    Returns:
        Algorithm string from JWT header
        
    Raises:
        JwtParseError: If the JWT structure is invalid
    """
    header = get_jwt_header(jwt_token)
    return header['alg']  # 'alg' is required and validated during parsing


def get_jwt_key_id(jwt_token: str) -> Optional[str]:
    """
    Get JWT key ID from header.
    
    Args:
        jwt_token: The JWT token string
        
    Returns:
        Key ID string from JWT header, or None if not present
        
    Raises:
        JwtParseError: If the JWT structure is invalid
    """
    header = get_jwt_header(jwt_token)
    return header.get('kid')


def format_jwt_claims(jwt_token: str, include_header: bool = True) -> str:
    """
    Format JWT claims for human-readable display.
    
    Args:
        jwt_token: The JWT token string
        include_header: Whether to include header claims in output
        
    Returns:
        Formatted string representation of JWT claims
        
    Raises:
        JwtParseError: If the JWT structure is invalid
    """
    jwt_info = inspect_jwt(jwt_token)
    
    lines = []
    
    if include_header:
        lines.append("=== JWT Header ===")
        for key, value in jwt_info['header'].items():
            lines.append(f"{key}: {value}")
        lines.append("")
    
    lines.append("=== JWT Payload ===")
    for key, value in jwt_info['payload'].items():
        # Format timestamp claims as human-readable dates
        if key in ('exp', 'iat', 'nbf') and isinstance(value, (int, float)):
            dt = datetime.fromtimestamp(value, tz=timezone.utc)
            lines.append(f"{key}: {value} ({dt.isoformat()})")
        else:
            lines.append(f"{key}: {value}")
    
    return "\n".join(lines)


def validate_jwt_structure(jwt_token: str) -> bool:
    """
    Validate JWT structure without full parsing.
    
    Args:
        jwt_token: The JWT token string to validate
        
    Returns:
        True if structure is valid, False otherwise
    """
    try:
        JwtParser.validate_jwt_structure(jwt_token)
        return True
    except JwtParseError:
        return False


def extract_cognito_user_pool_id(jwt_token: str) -> Optional[str]:
    """
    Extract Cognito User Pool ID from JWT issuer claim.
    
    Args:
        jwt_token: The JWT token string
        
    Returns:
        User Pool ID if this is a Cognito JWT, None otherwise
        
    Raises:
        JwtParseError: If the JWT structure is invalid
    """
    payload = get_jwt_payload(jwt_token)
    issuer = payload.get('iss')
    
    if not isinstance(issuer, str):
        return None
    
    # Cognito issuer format: https://cognito-idp.{region}.amazonaws.com/{user_pool_id}
    if 'cognito-idp' in issuer and 'amazonaws.com' in issuer:
        parts = issuer.rstrip('/').split('/')
        if len(parts) >= 1:
            return parts[-1]  # Last part is the user pool ID
    
    return None


def extract_cognito_region(jwt_token: str) -> Optional[str]:
    """
    Extract AWS region from Cognito JWT issuer claim.
    
    Args:
        jwt_token: The JWT token string
        
    Returns:
        AWS region if this is a Cognito JWT, None otherwise
        
    Raises:
        JwtParseError: If the JWT structure is invalid
    """
    payload = get_jwt_payload(jwt_token)
    issuer = payload.get('iss')
    
    if not isinstance(issuer, str):
        return None
    
    # Cognito issuer format: https://cognito-idp.{region}.amazonaws.com/{user_pool_id}
    if 'cognito-idp' in issuer and 'amazonaws.com' in issuer:
        # Extract region from cognito-idp.{region}.amazonaws.com
        try:
            domain_part = issuer.split('//')[1].split('/')[0]  # Get domain part
            if domain_part.startswith('cognito-idp.') and domain_part.endswith('.amazonaws.com'):
                region = domain_part[12:-14]  # Remove 'cognito-idp.' and '.amazonaws.com'
                return region
        except (IndexError, AttributeError):
            pass
    
    return None


def is_cognito_jwt(jwt_token: str) -> bool:
    """
    Check if JWT is from Amazon Cognito.
    
    Args:
        jwt_token: The JWT token string
        
    Returns:
        True if this appears to be a Cognito JWT, False otherwise
        
    Raises:
        JwtParseError: If the JWT structure is invalid
    """
    return extract_cognito_user_pool_id(jwt_token) is not None


def get_cognito_token_use(jwt_token: str) -> Optional[str]:
    """
    Get Cognito token use (id or access) from JWT.
    
    Args:
        jwt_token: The JWT token string
        
    Returns:
        Token use string ('id' or 'access'), or None if not present
        
    Raises:
        JwtParseError: If the JWT structure is invalid
    """
    payload = get_jwt_payload(jwt_token)
    return payload.get('token_use')


def get_cognito_groups(jwt_token: str) -> List[str]:
    """
    Get Cognito groups from JWT.
    
    Args:
        jwt_token: The JWT token string
        
    Returns:
        List of group names, empty list if no groups
        
    Raises:
        JwtParseError: If the JWT structure is invalid
    """
    payload = get_jwt_payload(jwt_token)
    groups = payload.get('cognito:groups', [])
    
    if isinstance(groups, list):
        return groups
    
    return []


def get_jwt_scopes(jwt_token: str) -> List[str]:
    """
    Get scopes from JWT (typically for access tokens).
    
    Args:
        jwt_token: The JWT token string
        
    Returns:
        List of scopes, empty list if no scopes
        
    Raises:
        JwtParseError: If the JWT structure is invalid
    """
    payload = get_jwt_payload(jwt_token)
    scope = payload.get('scope')
    
    if isinstance(scope, str):
        # Scopes are typically space-separated
        return scope.split()
    elif isinstance(scope, list):
        return scope
    
    return []
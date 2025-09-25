# AWS JWT Verify - API Reference

This document provides a comprehensive reference for the `aws-jwt-verify` Python library API.

## Quick Start

```python
from aws_jwt_verify import verify_cognito_token, inspect_jwt

# Verify a Cognito JWT
claims = verify_cognito_token(
    jwt_token="your.jwt.token",
    user_pool_id="us-east-1_EXAMPLE123",
    token_use="id",
    client_id="your-client-id"
)

# Inspect a JWT without verification
jwt_info = inspect_jwt("your.jwt.token")
print(f"Algorithm: {jwt_info['algorithm']}")
print(f"Expires: {jwt_info['expires_at']}")
```

## Convenience Functions

### Synchronous Verification

#### `verify_cognito_token(jwt_token, user_pool_id, **kwargs)`
Verify a Cognito JWT token.

**Parameters:**
- `jwt_token` (str): The JWT token to verify
- `user_pool_id` (str): Cognito User Pool ID
- `token_use` (str, optional): Expected token use ('id' or 'access')
- `client_id` (str|list, optional): Expected client ID(s)
- `groups` (str|list, optional): Required groups
- `scope` (str|list, optional): Required scopes (for access tokens)
- `grace_seconds` (int, optional): Clock skew tolerance (default: 0)
- `include_raw_jwt_in_errors` (bool, optional): Include JWT in errors (default: False)

**Returns:** `dict` - Verified JWT claims

#### `verify_alb_token(jwt_token, alb_arn, issuer, **kwargs)`
Verify an ALB JWT token.

**Parameters:**
- `jwt_token` (str): The JWT token to verify
- `alb_arn` (str|list): ALB ARN(s)
- `issuer` (str): Expected issuer
- `client_id` (str|list, optional): Expected client ID(s)
- Additional parameters same as above

**Returns:** `dict` - Verified JWT claims

#### `verify_jwt_token(jwt_token, issuer=None, audience=None, **kwargs)`
Verify a generic JWT token.

**Parameters:**
- `jwt_token` (str): The JWT token to verify
- `issuer` (str, optional): Expected issuer
- `audience` (str|list, optional): Expected audience(s)
- `jwks_uri` (str, optional): JWKS URI (defaults to {issuer}/.well-known/jwks.json)
- `scope` (str|list, optional): Required scopes
- Additional parameters same as above

**Returns:** `dict` - Verified JWT claims

### Asynchronous Verification

All convenience functions have async counterparts:
- `verify_cognito_token_async()`
- `verify_alb_token_async()`
- `verify_jwt_token_async()`

These functions have the same parameters but return `Awaitable[dict]`.

## Utility Functions

### JWT Inspection

#### `inspect_jwt(jwt_token)`
Inspect a JWT token without verification.

**Parameters:**
- `jwt_token` (str): The JWT token to inspect

**Returns:** `dict` with keys:
- `header`: JWT header claims
- `payload`: JWT payload claims
- `algorithm`: Algorithm from header
- `key_id`: Key ID from header (if present)
- `expires_at`: Expiration timestamp (if present)
- `issued_at`: Issued at timestamp (if present)
- `not_before`: Not before timestamp (if present)
- `issuer`: Issuer claim (if present)
- `audience`: Audience claim (if present)
- `subject`: Subject claim (if present)

#### `get_jwt_header(jwt_token)`
Extract JWT header without verification.

#### `get_jwt_payload(jwt_token)`
Extract JWT payload without verification.

#### `get_jwt_algorithm(jwt_token)`
Get JWT algorithm from header.

#### `get_jwt_key_id(jwt_token)`
Get JWT key ID from header (returns None if not present).

### JWT Validation

#### `is_jwt_expired(jwt_token, grace_seconds=0)`
Check if a JWT token is expired without full verification.

#### `validate_jwt_structure(jwt_token)`
Validate JWT structure without full parsing (returns bool).

### Time Utilities

#### `get_jwt_expiration_datetime(jwt_token)`
Get JWT expiration as datetime object (UTC).

#### `get_jwt_issued_datetime(jwt_token)`
Get JWT issued at time as datetime object (UTC).

### Formatting

#### `format_jwt_claims(jwt_token, include_header=True)`
Format JWT claims for human-readable display.

### Cognito Utilities

#### `extract_cognito_user_pool_id(jwt_token)`
Extract Cognito User Pool ID from JWT issuer claim.

#### `extract_cognito_region(jwt_token)`
Extract AWS region from Cognito JWT issuer claim.

#### `is_cognito_jwt(jwt_token)`
Check if JWT is from Amazon Cognito.

#### `get_cognito_token_use(jwt_token)`
Get Cognito token use ('id' or 'access') from JWT.

#### `get_cognito_groups(jwt_token)`
Get Cognito groups from JWT (returns list).

### Scope Utilities

#### `get_jwt_scopes(jwt_token)`
Get scopes from JWT (returns list).

## Verifier Classes

For advanced usage, you can use the verifier classes directly:

### `CognitoJwtVerifier`

```python
from aws_jwt_verify import CognitoJwtVerifier

verifier = CognitoJwtVerifier(
    user_pool_id="us-east-1_EXAMPLE123",
    token_use="id",
    client_id="your-client-id",
    groups=["admin", "user"],
    grace_seconds=30
)

# Synchronous verification
claims = verifier.verify(jwt_token)

# Asynchronous verification
claims = await verifier.verify_async(jwt_token)

# Override parameters for specific verification
claims = verifier.verify(jwt_token, client_id="different-client")
```

### `AlbJwtVerifier`

```python
from aws_jwt_verify import AlbJwtVerifier

verifier = AlbJwtVerifier(
    alb_arn="arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/1234567890123456",
    issuer="https://example.com",
    client_id="your-client-id"
)

claims = verifier.verify(jwt_token)
```

### `JwtVerifier`

```python
from aws_jwt_verify import JwtVerifier

def custom_validation(header, payload, jwk):
    if payload.get('custom_claim') != 'expected_value':
        raise ValueError("Custom validation failed")

verifier = JwtVerifier(
    issuer="https://example.com",
    audience=["aud1", "aud2"],
    jwks_uri="https://example.com/.well-known/jwks.json",
    scope=["read", "write"],
    custom_jwt_check=custom_validation
)

claims = verifier.verify(jwt_token)
```

## Exception Handling

The library provides specific exception types for different error conditions:

```python
from aws_jwt_verify import (
    JwtVerificationError,  # Base exception
    JwtParseError,         # JWT structure/parsing errors
    JwtSignatureError,     # Signature verification errors
    JwtExpiredError,       # JWT expiration errors
    JwtInvalidClaimError,  # Claims validation errors
    JwksFetchError,        # JWKS fetching errors
    JwkNotFoundError,      # JWK not found errors
)

try:
    claims = verify_cognito_token(jwt_token, user_pool_id="us-east-1_EXAMPLE")
except JwtExpiredError:
    print("JWT is expired")
except JwtSignatureError:
    print("JWT signature is invalid")
except JwtVerificationError as e:
    print(f"JWT verification failed: {e}")
```

## Advanced Configuration

### Custom JWKS Cache

```python
from aws_jwt_verify import SimpleJwksCache, HttpFetcher, CognitoJwtVerifier

# Create custom cache with longer TTL
custom_cache = SimpleJwksCache(
    fetcher=HttpFetcher(timeout=10, max_retries=2),
    cache_ttl=7200  # 2 hours
)

verifier = CognitoJwtVerifier(
    user_pool_id="us-east-1_EXAMPLE123",
    jwks_cache=custom_cache
)
```

### Shared Cache Between Verifiers

```python
from aws_jwt_verify import SimpleJwksCache, CognitoJwtVerifier, JwtVerifier

shared_cache = SimpleJwksCache()

cognito_verifier = CognitoJwtVerifier(
    user_pool_id="us-east-1_EXAMPLE123",
    jwks_cache=shared_cache
)

generic_verifier = JwtVerifier(
    issuer="https://example.com",
    audience="test-audience",
    jwks_cache=shared_cache
)
```

## Supported Algorithms

The library supports the following JWT signature algorithms:
- **RSA**: RS256, RS384, RS512
- **ECDSA**: ES256, ES384, ES512
- **EdDSA**: Ed25519, Ed448

## Security Features

- Zero runtime dependencies (except cryptography)
- Automatic rejection of "none" algorithm
- Automatic rejection of symmetric algorithms
- Critical JWT header extension handling
- Comprehensive input validation
- Secure default configurations
- Optional raw JWT inclusion in errors for debugging

## Version Information

```python
import aws_jwt_verify
print(aws_jwt_verify.__version__)
```

## Complete API Reference

For a complete list of all exported symbols:

```python
import aws_jwt_verify
print(aws_jwt_verify.__all__)
```

This will show all 54+ exported functions, classes, and constants available in the library.
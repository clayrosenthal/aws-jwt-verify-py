#!/usr/bin/env python3
"""
AWS JWT Verify - API Usage Examples

This file demonstrates various ways to use the aws-jwt-verify library,
including convenience functions, utility functions, and direct verifier usage.
"""

import asyncio
from aws_jwt_verify import (
    # Convenience functions
    verify_cognito_token,
    verify_alb_token,
    verify_jwt_token,
    verify_cognito_token_async,
    
    # Utility functions
    inspect_jwt,
    is_jwt_expired,
    get_jwt_algorithm,
    extract_cognito_user_pool_id,
    format_jwt_claims,
    
    # Direct verifier classes
    CognitoJwtVerifier,
    AlbJwtVerifier,
    JwtVerifier,
    
    # Exceptions
    JwtVerificationError,
    JwtExpiredError,
)


def example_convenience_functions():
    """Demonstrate convenience functions for quick JWT verification."""
    print("=== Convenience Functions Examples ===\n")
    
    # Example JWT token (this would be a real JWT in practice)
    jwt_token = "eyJhbGciOiJSUzI1NiIsImtpZCI6InRlc3Qta2V5In0.eyJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tIiwiYXVkIjoidGVzdC1hdWRpZW5jZSIsInN1YiI6InRlc3QtdXNlciJ9."
    
    # 1. Cognito JWT verification
    print("1. Cognito JWT Verification:")
    try:
        claims = verify_cognito_token(
            jwt_token=jwt_token,
            user_pool_id="us-east-1_EXAMPLE123",
            token_use="id",
            client_id="your-client-id"
        )
        print(f"   ✓ Verified Cognito JWT: {claims.get('sub')}")
    except JwtVerificationError as e:
        print(f"   ✗ Cognito verification failed: {e}")
    
    # 2. ALB JWT verification
    print("\n2. ALB JWT Verification:")
    try:
        claims = verify_alb_token(
            jwt_token=jwt_token,
            alb_arn="arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/1234567890123456",
            issuer="https://example.com",
            client_id="your-client-id"
        )
        print(f"   ✓ Verified ALB JWT: {claims.get('sub')}")
    except JwtVerificationError as e:
        print(f"   ✗ ALB verification failed: {e}")
    
    # 3. Generic JWT verification
    print("\n3. Generic JWT Verification:")
    try:
        claims = verify_jwt_token(
            jwt_token=jwt_token,
            issuer="https://example.com",
            audience="test-audience"
        )
        print(f"   ✓ Verified generic JWT: {claims.get('sub')}")
    except JwtVerificationError as e:
        print(f"   ✗ Generic verification failed: {e}")


def example_utility_functions():
    """Demonstrate utility functions for JWT inspection."""
    print("\n=== Utility Functions Examples ===\n")
    
    # Example JWT token
    jwt_token = "eyJhbGciOiJSUzI1NiIsImtpZCI6InRlc3Qta2V5IiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL2NvZ25pdG8taWRwLnVzLWVhc3QtMS5hbWF6b25hd3MuY29tL3VzLWVhc3QtMV9FWEFNUExFIiwiYXVkIjoidGVzdC1jbGllbnQtaWQiLCJ0b2tlbl91c2UiOiJpZCIsInN1YiI6InRlc3QtdXNlci1pZCIsImV4cCI6MTcwMDAwMDAwMCwiaWF0IjoxNjAwMDAwMDAwfQ."
    
    # 1. Inspect JWT without verification
    print("1. JWT Inspection:")
    try:
        jwt_info = inspect_jwt(jwt_token)
        print(f"   Algorithm: {jwt_info['algorithm']}")
        print(f"   Key ID: {jwt_info['key_id']}")
        print(f"   Issuer: {jwt_info['issuer']}")
        print(f"   Subject: {jwt_info['subject']}")
        print(f"   Expires at: {jwt_info['expires_at']}")
    except Exception as e:
        print(f"   ✗ Inspection failed: {e}")
    
    # 2. Check if JWT is expired
    print("\n2. Expiration Check:")
    try:
        expired = is_jwt_expired(jwt_token)
        print(f"   JWT is expired: {expired}")
        
        # With grace period
        expired_with_grace = is_jwt_expired(jwt_token, grace_seconds=300)
        print(f"   JWT is expired (5min grace): {expired_with_grace}")
    except Exception as e:
        print(f"   ✗ Expiration check failed: {e}")
    
    # 3. Extract algorithm
    print("\n3. Algorithm Extraction:")
    try:
        algorithm = get_jwt_algorithm(jwt_token)
        print(f"   JWT Algorithm: {algorithm}")
    except Exception as e:
        print(f"   ✗ Algorithm extraction failed: {e}")
    
    # 4. Cognito-specific utilities
    print("\n4. Cognito Utilities:")
    try:
        user_pool_id = extract_cognito_user_pool_id(jwt_token)
        print(f"   User Pool ID: {user_pool_id}")
        
        from aws_jwt_verify import extract_cognito_region, is_cognito_jwt
        region = extract_cognito_region(jwt_token)
        print(f"   AWS Region: {region}")
        
        is_cognito = is_cognito_jwt(jwt_token)
        print(f"   Is Cognito JWT: {is_cognito}")
    except Exception as e:
        print(f"   ✗ Cognito utilities failed: {e}")
    
    # 5. Format JWT claims for display
    print("\n5. JWT Claims Formatting:")
    try:
        formatted = format_jwt_claims(jwt_token, include_header=True)
        print("   Formatted JWT:")
        print("   " + formatted.replace("\n", "\n   "))
    except Exception as e:
        print(f"   ✗ Formatting failed: {e}")


def example_direct_verifiers():
    """Demonstrate direct usage of verifier classes."""
    print("\n=== Direct Verifier Usage Examples ===\n")
    
    jwt_token = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tIn0."
    
    # 1. Cognito Verifier with custom configuration
    print("1. Cognito Verifier:")
    try:
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_EXAMPLE123",
            token_use="id",
            client_id=["client1", "client2"],  # Multiple clients
            groups=["admin", "user"],  # Required groups
            grace_seconds=30,  # Clock skew tolerance
            include_raw_jwt_in_errors=True  # Debug info
        )
        
        # Verify with parameter overrides
        claims = verifier.verify(
            jwt_token,
            client_id="client1"  # Override for this verification
        )
        print(f"   ✓ Verified with Cognito verifier: {claims.get('sub')}")
    except JwtVerificationError as e:
        print(f"   ✗ Cognito verifier failed: {e}")
    
    # 2. ALB Verifier with multiple ALBs
    print("\n2. ALB Verifier:")
    try:
        verifier = AlbJwtVerifier(
            alb_arn=[
                "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/alb1/1234567890123456",
                "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/alb2/1234567890123456"
            ],
            issuer="https://example.com",
            client_id="your-client-id"
        )
        
        claims = verifier.verify(jwt_token)
        print(f"   ✓ Verified with ALB verifier: {claims.get('sub')}")
    except JwtVerificationError as e:
        print(f"   ✗ ALB verifier failed: {e}")
    
    # 3. Generic JWT Verifier with custom validation
    print("\n3. Generic JWT Verifier:")
    try:
        def custom_validation(header, payload, jwk):
            """Custom validation function."""
            if payload.get('custom_claim') != 'expected_value':
                raise ValueError("Custom claim validation failed")
        
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience=["aud1", "aud2"],  # Multiple audiences
            jwks_uri="https://example.com/.well-known/jwks.json",
            scope=["read", "write"],  # Required scopes
            custom_jwt_check=custom_validation
        )
        
        claims = verifier.verify(jwt_token)
        print(f"   ✓ Verified with generic verifier: {claims.get('sub')}")
    except JwtVerificationError as e:
        print(f"   ✗ Generic verifier failed: {e}")


async def example_async_verification():
    """Demonstrate async JWT verification."""
    print("\n=== Async Verification Examples ===\n")
    
    jwt_token = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tIn0."
    
    # 1. Async convenience function
    print("1. Async Convenience Function:")
    try:
        claims = await verify_cognito_token_async(
            jwt_token=jwt_token,
            user_pool_id="us-east-1_EXAMPLE123",
            token_use="access"
        )
        print(f"   ✓ Async verification successful: {claims.get('sub')}")
    except JwtVerificationError as e:
        print(f"   ✗ Async verification failed: {e}")
    
    # 2. Async verifier method
    print("\n2. Async Verifier Method:")
    try:
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_EXAMPLE123",
            token_use="access"
        )
        
        claims = await verifier.verify_async(jwt_token)
        print(f"   ✓ Async verifier successful: {claims.get('sub')}")
    except JwtVerificationError as e:
        print(f"   ✗ Async verifier failed: {e}")


def example_error_handling():
    """Demonstrate comprehensive error handling."""
    print("\n=== Error Handling Examples ===\n")
    
    # 1. Specific exception handling
    print("1. Specific Exception Handling:")
    invalid_jwt = "invalid.jwt.token"
    
    try:
        claims = verify_cognito_token(
            jwt_token=invalid_jwt,
            user_pool_id="us-east-1_EXAMPLE123"
        )
    except JwtExpiredError as e:
        print(f"   JWT is expired: {e}")
    except JwtVerificationError as e:
        print(f"   JWT verification failed: {e}")
    except Exception as e:
        print(f"   Unexpected error: {e}")
    
    # 2. Error with raw JWT included
    print("\n2. Debug Information:")
    try:
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_EXAMPLE123",
            include_raw_jwt_in_errors=True
        )
        claims = verifier.verify("invalid.jwt")
    except JwtVerificationError as e:
        print(f"   Error with debug info: {e}")
        # In real usage, you could access e.raw_jwt for debugging


def example_advanced_usage():
    """Demonstrate advanced usage patterns."""
    print("\n=== Advanced Usage Examples ===\n")
    
    # 1. Custom JWKS cache
    print("1. Custom JWKS Cache:")
    try:
        from aws_jwt_verify import SimpleJwksCache, HttpFetcher
        
        # Create custom cache with longer TTL
        custom_cache = SimpleJwksCache(
            fetcher=HttpFetcher(timeout=10, max_retries=2),
            cache_ttl=7200  # 2 hours
        )
        
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="test-audience",
            jwks_cache=custom_cache
        )
        
        print("   ✓ Custom JWKS cache configured")
    except Exception as e:
        print(f"   ✗ Custom cache setup failed: {e}")
    
    # 2. Multiple verifiers sharing cache
    print("\n2. Shared Cache Between Verifiers:")
    try:
        from aws_jwt_verify import SimpleJwksCache
        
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
        
        print("   ✓ Shared cache configured for multiple verifiers")
    except Exception as e:
        print(f"   ✗ Shared cache setup failed: {e}")


def main():
    """Run all examples."""
    print("AWS JWT Verify - API Usage Examples")
    print("=" * 50)
    
    # Run synchronous examples
    example_convenience_functions()
    example_utility_functions()
    example_direct_verifiers()
    example_error_handling()
    example_advanced_usage()
    
    # Run async examples
    print("\nRunning async examples...")
    asyncio.run(example_async_verification())
    
    print("\n" + "=" * 50)
    print("Examples completed!")
    print("\nNote: These examples use test JWTs that will fail verification.")
    print("In real usage, provide valid JWTs from your identity provider.")


if __name__ == "__main__":
    main()
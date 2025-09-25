#!/usr/bin/env python3
"""
Example usage of AlbJwtVerifier for AWS Application Load Balancer JWT verification.

This example demonstrates how to use the AlbJwtVerifier class to verify JWTs
from AWS Application Load Balancer user claims.
"""

import asyncio
from aws_jwt_verify import AlbJwtVerifier
from aws_jwt_verify.exceptions import JwtVerificationError


def main():
    """Demonstrate ALB JWT verification."""
    
    # Example 1: Single ALB verification
    print("=== Single ALB JWT Verification ===")
    
    verifier = AlbJwtVerifier(
        alb_arn="arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/1234567890123456",
        issuer="https://example.com",
        client_id="your-client-id",
        grace_seconds=30  # Allow 30 seconds clock skew
    )
    
    print(f"Configured ALB ARNs: {verifier.configured_alb_arns}")
    print(f"JWKS URI: {verifier.get_jwks_uri(verifier.configured_alb_arns[0])}")
    
    # Example JWT token (this would come from your ALB in practice)
    # jwt_token = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9..."
    
    # try:
    #     payload = verifier.verify(jwt_token)
    #     print(f"JWT verification successful! Payload: {payload}")
    # except JwtVerificationError as e:
    #     print(f"JWT verification failed: {e}")
    
    # Example 2: Multiple ALBs verification
    print("\n=== Multiple ALBs JWT Verification ===")
    
    multi_alb_verifier = AlbJwtVerifier(
        alb_arn=[
            "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/alb1/1234567890123456",
            "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/alb2/abcdef1234567890"
        ],
        issuer="https://example.com",
        client_id=["client-1", "client-2"]  # Multiple allowed client IDs
    )
    
    print(f"Configured ALB ARNs: {multi_alb_verifier.configured_alb_arns}")
    for arn in multi_alb_verifier.configured_alb_arns:
        print(f"JWKS URI for {arn}: {multi_alb_verifier.get_jwks_uri(arn)}")
    
    # Example 3: GovCloud ALB verification
    print("\n=== GovCloud ALB JWT Verification ===")
    
    govcloud_verifier = AlbJwtVerifier(
        alb_arn="arn:aws-us-gov:elasticloadbalancing:us-gov-east-1:123456789012:loadbalancer/app/my-alb/1234567890123456",
        issuer="https://govcloud-example.com"
    )
    
    print(f"GovCloud JWKS URI: {govcloud_verifier.get_jwks_uri(govcloud_verifier.configured_alb_arns[0])}")
    
    # Example 4: Custom validation
    print("\n=== Custom JWT Validation ===")
    
    def custom_jwt_check(header, payload, jwk):
        """Custom validation function."""
        # Example: Check for specific custom claim
        if "custom_claim" not in payload:
            raise ValueError("Missing required custom claim")
        
        # Example: Validate custom claim value
        if payload["custom_claim"] != "expected_value":
            raise ValueError("Invalid custom claim value")
        
        print("Custom validation passed!")
    
    custom_verifier = AlbJwtVerifier(
        alb_arn="arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/1234567890123456",
        issuer="https://example.com",
        custom_jwt_check=custom_jwt_check,
        include_raw_jwt_in_errors=True  # Include JWT data in error messages for debugging
    )
    
    print("Custom verifier configured with custom validation function")
    
    # Example 5: Cache management
    print("\n=== Cache Management ===")
    
    # Pre-populate cache
    try:
        verifier.hydrate_cache()
        print("Cache hydrated successfully")
    except Exception as e:
        print(f"Cache hydration failed (expected in example): {e}")
    
    # Clear cache for specific ALB
    verifier.clear_cache(verifier.configured_alb_arns[0])
    print("Cache cleared for specific ALB")
    
    # Clear all caches
    verifier.clear_cache()
    print("All caches cleared")


async def async_example():
    """Demonstrate async ALB JWT verification."""
    print("\n=== Async ALB JWT Verification ===")
    
    verifier = AlbJwtVerifier(
        alb_arn="arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/1234567890123456",
        issuer="https://example.com"
    )
    
    # Async cache hydration
    try:
        await verifier.hydrate_cache_async()
        print("Async cache hydration successful")
    except Exception as e:
        print(f"Async cache hydration failed (expected in example): {e}")
    
    # Async JWT verification would be:
    # try:
    #     payload = await verifier.verify_async(jwt_token)
    #     print(f"Async JWT verification successful! Payload: {payload}")
    # except JwtVerificationError as e:
    #     print(f"Async JWT verification failed: {e}")


if __name__ == "__main__":
    main()
    
    # Run async example
    asyncio.run(async_example())
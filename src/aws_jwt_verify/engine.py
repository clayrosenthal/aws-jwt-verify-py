"""
JWT Verification Engine

This module provides the core JWT verification engine that orchestrates the complete
verification process including parsing, signature verification, and claims validation.
"""

import asyncio
import inspect
from typing import Dict, Any, Callable, Optional

from .jwt import JwtParser
from .signature_verifier import SignatureVerifier
from .claims_validator import ClaimsValidator
from .jwks_cache import JwksCache, SimpleJwksCache
from .models import VerificationConfig, ParsedJwt
from .exceptions import (
    JwtVerificationError, JwtParseError, JwtSignatureError, 
    JwkNotFoundError, JwksFetchError, JwtCustomValidationError
)
from .performance import OptimizedJwtProcessor
from .performance import (
    get_global_performance_monitor, OptimizedJwtProcessor
)


class JwtEngine:
    """
    Core JWT verification engine that orchestrates the complete verification process.
    
    This class integrates JWT parsing, signature verification, claims validation,
    and custom validation hooks to provide comprehensive JWT verification capabilities.
    Enhanced with performance monitoring and optimized processing.
    """
    
    def __init__(self, jwks_cache: Optional[JwksCache] = None, enable_performance_monitoring: bool = True):
        """
        Initialize JWT verification engine.
        
        Args:
            jwks_cache: JWKS cache instance (creates default if None)
            enable_performance_monitoring: Enable performance monitoring
        """
        self.jwks_cache = jwks_cache or SimpleJwksCache()
        self.parser = JwtParser()
        self.signature_verifier = SignatureVerifier()
        self.claims_validator = ClaimsValidator()
        self.enable_performance_monitoring = enable_performance_monitoring
        
        # Performance monitoring
        if self.enable_performance_monitoring:
            self._performance_monitor = get_global_performance_monitor()
        else:
            self._performance_monitor = None
    
    def verify_jwt(self, jwt_token: str, verification_config: VerificationConfig) -> Dict[str, Any]:
        """
        Verify JWT token synchronously with performance monitoring.
        
        This method performs the complete JWT verification process:
        1. Pre-validate JWT structure for early rejection
        2. Parse and validate JWT structure
        3. Fetch appropriate JWK for signature verification
        4. Verify JWT signature
        5. Validate standard and service-specific claims
        6. Execute custom validation if provided
        
        Args:
            jwt_token: The JWT token string to verify
            verification_config: Configuration for verification process
            
        Returns:
            JWT payload dictionary if verification succeeds
            
        Raises:
            JwtParseError: If JWT parsing fails
            JwtSignatureError: If signature verification fails
            JwkNotFoundError: If no matching JWK is found
            JwksFetchError: If JWKS fetching fails
            JwtInvalidClaimError: If claims validation fails
            JwtVerificationError: For other verification failures
        """
        if self._performance_monitor:
            with self._performance_monitor.measure_operation("jwt_verification_complete"):
                return self._verify_jwt_internal(jwt_token, verification_config)
        else:
            return self._verify_jwt_internal(jwt_token, verification_config)
    
    def _verify_jwt_internal(self, jwt_token: str, verification_config: VerificationConfig) -> Dict[str, Any]:
        """Internal JWT verification with optimizations."""
        try:
            # Step 0: Quick structure validation for early rejection
            if not OptimizedJwtProcessor.pre_validate_jwt_structure(jwt_token):
                raise JwtParseError("Invalid JWT structure")
            
            # Step 1: Parse JWT
            parsed_jwt = self._parse_jwt(jwt_token)
            
            # Step 2: Get JWK for signature verification
            jwk = self._get_jwk_for_verification(parsed_jwt, verification_config.jwks_uri)
            
            # Step 3: Verify signature
            self._verify_signature(parsed_jwt, jwk)
            
            # Step 4: Validate claims
            self._validate_claims(parsed_jwt, verification_config)
            
            # Step 5: Execute custom validation if provided
            if verification_config.custom_jwt_check:
                self._execute_custom_validation(
                    parsed_jwt, jwk, verification_config.custom_jwt_check, is_async=False
                )
            
            return parsed_jwt.payload
            
        except JwtVerificationError:
            # Re-raise JWT verification errors as-is
            raise
        except Exception as e:
            # Wrap unexpected errors
            raise JwtVerificationError(f"Unexpected error during JWT verification: {str(e)}")
    
    async def verify_jwt_async(self, jwt_token: str, verification_config: VerificationConfig) -> Dict[str, Any]:
        """
        Verify JWT token asynchronously.
        
        This method performs the complete JWT verification process asynchronously:
        1. Parse and validate JWT structure
        2. Fetch appropriate JWK for signature verification
        3. Verify JWT signature
        4. Validate standard and service-specific claims
        5. Execute custom validation if provided
        
        Args:
            jwt_token: The JWT token string to verify
            verification_config: Configuration for verification process
            
        Returns:
            JWT payload dictionary if verification succeeds
            
        Raises:
            JwtParseError: If JWT parsing fails
            JwtSignatureError: If signature verification fails
            JwkNotFoundError: If no matching JWK is found
            JwksFetchError: If JWKS fetching fails
            JwtInvalidClaimError: If claims validation fails
            JwtVerificationError: For other verification failures
        """
        try:
            # Step 1: Parse JWT
            parsed_jwt = self._parse_jwt(jwt_token)
            
            # Step 2: Get JWK for signature verification (async)
            jwk = await self._get_jwk_for_verification_async(parsed_jwt, verification_config.jwks_uri)
            
            # Step 3: Verify signature
            self._verify_signature(parsed_jwt, jwk)
            
            # Step 4: Validate claims
            self._validate_claims(parsed_jwt, verification_config)
            
            # Step 5: Execute custom validation if provided
            if verification_config.custom_jwt_check:
                await self._execute_custom_validation_async(
                    parsed_jwt, jwk, verification_config.custom_jwt_check
                )
            
            return parsed_jwt.payload
            
        except JwtVerificationError:
            # Re-raise JWT verification errors as-is
            raise
        except Exception as e:
            # Wrap unexpected errors
            raise JwtVerificationError(f"Unexpected error during JWT verification: {str(e)}")
    
    def _parse_jwt(self, jwt_token: str) -> ParsedJwt:
        """
        Parse JWT token and validate structure.
        
        Args:
            jwt_token: The JWT token string to parse
            
        Returns:
            ParsedJwt object with parsed components
            
        Raises:
            JwtParseError: If parsing fails
        """
        try:
            return self.parser.parse_unverified(jwt_token)
        except JwtParseError:
            raise
        except Exception as e:
            raise JwtParseError(f"Failed to parse JWT: {str(e)}")
    
    def _get_jwk_for_verification(self, parsed_jwt: ParsedJwt, jwks_uri: str) -> Dict[str, Any]:
        """
        Get JWK for signature verification.
        
        Args:
            parsed_jwt: Parsed JWT with header information
            jwks_uri: JWKS endpoint URI
            
        Returns:
            JWK dictionary for signature verification
            
        Raises:
            JwkNotFoundError: If no matching JWK is found
            JwksFetchError: If JWKS fetching fails
        """
        # Extract key ID from JWT header
        kid = parsed_jwt.header.get('kid')
        if not kid:
            raise JwkNotFoundError("JWT header missing required 'kid' (key ID) field", "", jwks_uri)
        
        # Get JWK from cache (may trigger fetch)
        jwk_key = self.jwks_cache.get_jwk(jwks_uri, kid)
        if jwk_key is None:
            raise JwkNotFoundError(f"No JWK found for key ID: {kid}", kid, jwks_uri)
        
        # Return raw JWK data for signature verification
        return jwk_key.raw_jwk or self._jwk_key_to_dict(jwk_key)
    
    async def _get_jwk_for_verification_async(self, parsed_jwt: ParsedJwt, jwks_uri: str) -> Dict[str, Any]:
        """
        Asynchronously get JWK for signature verification.
        
        Args:
            parsed_jwt: Parsed JWT with header information
            jwks_uri: JWKS endpoint URI
            
        Returns:
            JWK dictionary for signature verification
            
        Raises:
            JwkNotFoundError: If no matching JWK is found
            JwksFetchError: If JWKS fetching fails
        """
        # Extract key ID from JWT header
        kid = parsed_jwt.header.get('kid')
        if not kid:
            raise JwkNotFoundError("JWT header missing required 'kid' (key ID) field", "", jwks_uri)
        
        # Get JWK from cache (may trigger async fetch)
        jwk_key = await self.jwks_cache.get_jwk_async(jwks_uri, kid)
        if jwk_key is None:
            raise JwkNotFoundError(f"No JWK found for key ID: {kid}", kid, jwks_uri)
        
        # Return raw JWK data for signature verification
        return jwk_key.raw_jwk or self._jwk_key_to_dict(jwk_key)
    
    def _jwk_key_to_dict(self, jwk_key) -> Dict[str, Any]:
        """
        Convert JwkKey object to dictionary format for signature verification.
        
        Args:
            jwk_key: JwkKey object
            
        Returns:
            JWK dictionary
        """
        jwk_dict = {
            'kty': jwk_key.kty,
            'kid': jwk_key.kid,
        }
        
        # Add optional fields if present
        if jwk_key.use is not None:
            jwk_dict['use'] = jwk_key.use
        if jwk_key.alg is not None:
            jwk_dict['alg'] = jwk_key.alg
        if jwk_key.n is not None:
            jwk_dict['n'] = jwk_key.n
        if jwk_key.e is not None:
            jwk_dict['e'] = jwk_key.e
        if jwk_key.x is not None:
            jwk_dict['x'] = jwk_key.x
        if jwk_key.y is not None:
            jwk_dict['y'] = jwk_key.y
        if jwk_key.crv is not None:
            jwk_dict['crv'] = jwk_key.crv
        
        return jwk_dict
    
    def _verify_signature(self, parsed_jwt: ParsedJwt, jwk: Dict[str, Any]) -> None:
        """
        Verify JWT signature.
        
        Args:
            parsed_jwt: Parsed JWT with signature
            jwk: JWK for signature verification
            
        Raises:
            JwtSignatureError: If signature verification fails
        """
        try:
            is_valid = self.signature_verifier.verify_signature(parsed_jwt, jwk)
            if not is_valid:
                raise JwtSignatureError("JWT signature verification failed")
        except JwtSignatureError:
            raise
        except Exception as e:
            raise JwtSignatureError(f"Signature verification error: {str(e)}")
    
    def _validate_claims(self, parsed_jwt: ParsedJwt, verification_config: VerificationConfig) -> None:
        """
        Validate JWT claims.
        
        Args:
            parsed_jwt: Parsed JWT with payload
            verification_config: Configuration for claims validation
            
        Raises:
            JwtInvalidClaimError: If claims validation fails
        """
        # Determine whether to include raw JWT in errors
        jwt_for_errors = parsed_jwt if verification_config.include_raw_jwt_in_errors else None
        
        # Validate standard claims
        self.claims_validator.validate_standard_claims(
            parsed_jwt.payload, 
            verification_config,
            jwt_for_errors
        )
        
        # Validate service-specific claims if configured
        if verification_config.additional_claims:
            self._validate_additional_claims(
                parsed_jwt.payload, 
                verification_config.additional_claims,
                jwt_for_errors
            )
    
    def _validate_additional_claims(
        self, 
        payload: Dict[str, Any], 
        additional_claims: Dict[str, Any],
        parsed_jwt: Optional[ParsedJwt] = None
    ) -> None:
        """
        Validate service-specific additional claims.
        
        Args:
            payload: JWT payload
            additional_claims: Additional claims configuration
            parsed_jwt: Optional parsed JWT for error context
        """
        # Handle Cognito-specific claims
        if 'cognito' in additional_claims:
            cognito_config = additional_claims['cognito']
            self.claims_validator.validate_cognito_claims(
                payload,
                token_use=cognito_config.get('token_use'),
                client_id=cognito_config.get('client_id'),
                groups=cognito_config.get('groups'),
                scope=cognito_config.get('scope'),
                parsed_jwt=parsed_jwt
            )
        
        # Handle ALB-specific claims
        if 'alb' in additional_claims:
            alb_config = additional_claims['alb']
            self.claims_validator.validate_alb_claims(
                payload,
                client_id=alb_config.get('client_id'),
                parsed_jwt=parsed_jwt
            )
        
        # Handle generic OIDC claims
        if 'generic' in additional_claims:
            generic_config = additional_claims['generic']
            self.claims_validator.validate_generic_claims(
                payload,
                scope=generic_config.get('scope'),
                parsed_jwt=parsed_jwt
            )
    
    def _execute_custom_validation(
        self, 
        parsed_jwt: ParsedJwt, 
        jwk: Dict[str, Any], 
        custom_jwt_check: Callable,
        is_async: bool = False
    ) -> None:
        """
        Execute custom JWT validation function.
        
        Args:
            parsed_jwt: Parsed JWT
            jwk: JWK used for verification
            custom_jwt_check: Custom validation function
            is_async: Whether this is called from async context
            
        Raises:
            JwtCustomValidationError: If custom validation fails
        """
        try:
            # Validate custom function signature
            self._validate_custom_function_signature(custom_jwt_check)
            
            # Check if custom function is async in sync context
            if is_async is False and inspect.iscoroutinefunction(custom_jwt_check):
                raise JwtCustomValidationError(
                    "Async custom JWT check function cannot be used in synchronous verification. "
                    "Use verify_jwt_async() instead."
                )
            
            # Execute custom validation
            result = custom_jwt_check(parsed_jwt.header, parsed_jwt.payload, jwk)
            
            # Handle async result in sync context (shouldn't happen due to check above)
            if inspect.iscoroutine(result):
                raise JwtCustomValidationError(
                    "Custom JWT check function returned a coroutine in synchronous context"
                )
            
        except JwtCustomValidationError:
            raise
        except Exception as e:
            # Include more detailed error context for debugging
            error_context = {
                'function_name': getattr(custom_jwt_check, '__name__', 'unknown'),
                'jwt_header': parsed_jwt.header,
                'jwk_kid': jwk.get('kid', 'unknown')
            }
            
            raise JwtCustomValidationError(
                f"Custom JWT validation failed: {str(e)}. "
                f"Function: {error_context['function_name']}, "
                f"JWT algorithm: {error_context['jwt_header'].get('alg', 'unknown')}, "
                f"JWK key ID: {error_context['jwk_kid']}",
                original_error=e,
                raw_jwt=parsed_jwt
            )
    
    async def _execute_custom_validation_async(
        self, 
        parsed_jwt: ParsedJwt, 
        jwk: Dict[str, Any], 
        custom_jwt_check: Callable
    ) -> None:
        """
        Execute custom JWT validation function asynchronously.
        
        Args:
            parsed_jwt: Parsed JWT
            jwk: JWK used for verification
            custom_jwt_check: Custom validation function (sync or async)
            
        Raises:
            JwtCustomValidationError: If custom validation fails
        """
        try:
            # Validate custom function signature
            self._validate_custom_function_signature(custom_jwt_check)
            
            # Execute custom validation (handle both sync and async functions)
            if inspect.iscoroutinefunction(custom_jwt_check):
                await custom_jwt_check(parsed_jwt.header, parsed_jwt.payload, jwk)
            else:
                custom_jwt_check(parsed_jwt.header, parsed_jwt.payload, jwk)
                
        except JwtCustomValidationError:
            raise
        except Exception as e:
            # Include more detailed error context for debugging
            error_context = {
                'function_name': getattr(custom_jwt_check, '__name__', 'unknown'),
                'is_async': inspect.iscoroutinefunction(custom_jwt_check),
                'jwt_header': parsed_jwt.header,
                'jwk_kid': jwk.get('kid', 'unknown')
            }
            
            raise JwtCustomValidationError(
                f"Custom JWT validation failed: {str(e)}. "
                f"Function: {error_context['function_name']} ({'async' if error_context['is_async'] else 'sync'}), "
                f"JWT algorithm: {error_context['jwt_header'].get('alg', 'unknown')}, "
                f"JWK key ID: {error_context['jwk_kid']}",
                original_error=e,
                raw_jwt=parsed_jwt
            ) 
   
    def _validate_custom_function_signature(self, custom_jwt_check: Callable) -> None:
        """
        Validate that custom JWT check function has the correct signature.
        
        Expected signature: (header: dict, payload: dict, jwk: dict) -> None
        
        Args:
            custom_jwt_check: Custom validation function to validate
            
        Raises:
            JwtVerificationError: If function signature is invalid
        """
        try:
            # Get function signature
            sig = inspect.signature(custom_jwt_check)
            params = list(sig.parameters.keys())
            
            # Check parameter count (should be exactly 3)
            if len(params) != 3:
                raise JwtVerificationError(
                    f"Custom JWT check function must accept exactly 3 parameters "
                    f"(header, payload, jwk), but got {len(params)}: {params}"
                )
            
            # Check parameter names (for better error messages)
            expected_params = ['header', 'payload', 'jwk']
            for i, (expected, actual) in enumerate(zip(expected_params, params)):
                if actual != expected:
                    # This is a warning, not an error, as parameter names can vary
                    # but we'll document the expected signature
                    pass
            
        except (ValueError, TypeError) as e:
            raise JwtVerificationError(
                f"Unable to validate custom JWT check function signature: {str(e)}"
            )
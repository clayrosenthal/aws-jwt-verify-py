"""
AWS Application Load Balancer JWT Verification

This module provides JWT verification capabilities specifically for AWS Application
Load Balancer (ALB) user claims JWTs, supporting ALB ARN-based configuration,
automatic JWKS URI derivation, and AWS GovCloud regions.
"""

import re
from typing import Dict, Any, Union, List, Optional, Callable

from .engine import JwtEngine
from .jwks_cache import JwksCache, SimpleJwksCache
from .models import VerificationConfig, AlbConfig
from .exceptions import JwtVerificationError


class AlbJwtVerifier:
    """
    JWT verifier for AWS Application Load Balancer user claims.
    
    This class provides comprehensive JWT verification for ALB user claims JWTs,
    including automatic JWKS URI derivation from ALB ARN and region,
    ALB-specific claims validation, and support for multiple ALBs.
    
    Example:
        # Single ALB verification
        verifier = AlbJwtVerifier(
            alb_arn="arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/1234567890123456",
            issuer="https://example.com",
            client_id="your-client-id"
        )
        
        # Verify JWT
        payload = verifier.verify(jwt_token)
        
        # Multiple ALBs
        verifier = AlbJwtVerifier(
            alb_arn=[
                "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/alb1/1234567890123456",
                "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/alb2/1234567890123456"
            ],
            issuer="https://example.com"
        )
    """
    
    # AWS GovCloud region mappings for JWKS URIs
    GOVCLOUD_REGIONS = {
        'us-gov-east-1': 'us-gov-east-1',
        'us-gov-west-1': 'us-gov-west-1'
    }
    
    def __init__(
        self,
        alb_arn: Union[str, List[str]],
        issuer: str,
        client_id: Optional[Union[str, List[str]]] = None,
        jwks_uri: Optional[str] = None,
        grace_seconds: int = 0,
        custom_jwt_check: Optional[Callable] = None,
        include_raw_jwt_in_errors: bool = False,
        jwks_cache: Optional[JwksCache] = None
    ):
        """
        Initialize ALB JWT verifier.
        
        Args:
            alb_arn: ALB ARN(s) - single string or list for multiple ALBs
            issuer: Expected issuer (IDP) for JWT validation
            client_id: Expected client ID(s) - None to skip validation
            jwks_uri: Custom JWKS URI - None to derive from ALB ARN
            grace_seconds: Clock skew tolerance in seconds (default: 0)
            custom_jwt_check: Custom validation function - receives (header, payload, jwk)
            include_raw_jwt_in_errors: Include raw JWT data in claim validation errors
            jwks_cache: Custom JWKS cache implementation (creates default if None)
            
        Raises:
            ValueError: If configuration parameters are invalid
        """
        # Normalize alb_arn to list
        if isinstance(alb_arn, str):
            self.alb_arns = [alb_arn]
        else:
            self.alb_arns = list(alb_arn)
        
        if not self.alb_arns:
            raise ValueError("At least one ALB ARN is required")
        
        if not issuer:
            raise ValueError("Issuer is required for ALB JWT verification")
        
        # Validate each ALB ARN and create configurations
        self.alb_configs = []
        for arn in self.alb_arns:
            config = AlbConfig(
                alb_arn=arn,
                issuer=issuer,
                client_id=client_id,
                jwks_uri=jwks_uri
            )
            self.alb_configs.append(config)
        
        # Store common configuration
        self.issuer = issuer
        self.client_id = client_id
        self.custom_jwks_uri = jwks_uri
        self.grace_seconds = grace_seconds
        self.custom_jwt_check = custom_jwt_check
        self.include_raw_jwt_in_errors = include_raw_jwt_in_errors
        
        # Initialize JWT engine with cache
        self.jwks_cache = jwks_cache or SimpleJwksCache()
        self.jwt_engine = JwtEngine(self.jwks_cache)
        
        # Pre-compute JWKS URIs for all ALBs
        self.jwks_uris = {}
        for arn in self.alb_arns:
            if jwks_uri:
                self.jwks_uris[arn] = jwks_uri
            else:
                self.jwks_uris[arn] = self._derive_jwks_uri_from_arn(arn)
    
    def verify(
        self,
        jwt_token: str,
        issuer: Optional[str] = None,
        client_id: Optional[Union[str, List[str]]] = None,
        grace_seconds: Optional[int] = None,
        custom_jwt_check: Optional[Callable] = None,
        include_raw_jwt_in_errors: Optional[bool] = None
    ) -> Dict[str, Any]:
        """
        Verify ALB JWT token synchronously.
        
        This method attempts verification against all configured ALBs
        until one succeeds or all fail.
        
        Args:
            jwt_token: The JWT token string to verify
            issuer: Override issuer validation
            client_id: Override client_id validation
            grace_seconds: Override grace_seconds
            custom_jwt_check: Override custom validation function
            include_raw_jwt_in_errors: Override error context inclusion
            
        Returns:
            JWT payload dictionary if verification succeeds
            
        Raises:
            JwtVerificationError: If verification fails for all configured ALBs
        """
        # Use overrides or fall back to instance defaults
        effective_issuer = issuer if issuer is not None else self.issuer
        effective_client_id = client_id if client_id is not None else self.client_id
        effective_grace_seconds = grace_seconds if grace_seconds is not None else self.grace_seconds
        effective_custom_jwt_check = custom_jwt_check if custom_jwt_check is not None else self.custom_jwt_check
        effective_include_raw_jwt = include_raw_jwt_in_errors if include_raw_jwt_in_errors is not None else self.include_raw_jwt_in_errors
        
        # Try verification against each configured ALB
        last_error = None
        for arn in self.alb_arns:
            try:
                # Create verification config for this ALB
                verification_config = self._create_verification_config(
                    alb_arn=arn,
                    issuer=effective_issuer,
                    client_id=effective_client_id,
                    grace_seconds=effective_grace_seconds,
                    custom_jwt_check=effective_custom_jwt_check,
                    include_raw_jwt_in_errors=effective_include_raw_jwt
                )
                
                # Attempt verification
                return self.jwt_engine.verify_jwt(jwt_token, verification_config)
                
            except JwtVerificationError as e:
                last_error = e
                continue  # Try next ALB
        
        # If we get here, all ALBs failed
        if last_error:
            raise last_error
        else:
            raise JwtVerificationError("JWT verification failed for all configured ALBs")
    
    async def verify_async(
        self,
        jwt_token: str,
        issuer: Optional[str] = None,
        client_id: Optional[Union[str, List[str]]] = None,
        grace_seconds: Optional[int] = None,
        custom_jwt_check: Optional[Callable] = None,
        include_raw_jwt_in_errors: Optional[bool] = None
    ) -> Dict[str, Any]:
        """
        Verify ALB JWT token asynchronously.
        
        This method attempts verification against all configured ALBs
        until one succeeds or all fail.
        
        Args:
            jwt_token: The JWT token string to verify
            issuer: Override issuer validation
            client_id: Override client_id validation
            grace_seconds: Override grace_seconds
            custom_jwt_check: Override custom validation function
            include_raw_jwt_in_errors: Override error context inclusion
            
        Returns:
            JWT payload dictionary if verification succeeds
            
        Raises:
            JwtVerificationError: If verification fails for all configured ALBs
        """
        # Use overrides or fall back to instance defaults
        effective_issuer = issuer if issuer is not None else self.issuer
        effective_client_id = client_id if client_id is not None else self.client_id
        effective_grace_seconds = grace_seconds if grace_seconds is not None else self.grace_seconds
        effective_custom_jwt_check = custom_jwt_check if custom_jwt_check is not None else self.custom_jwt_check
        effective_include_raw_jwt = include_raw_jwt_in_errors if include_raw_jwt_in_errors is not None else self.include_raw_jwt_in_errors
        
        # Try verification against each configured ALB
        last_error = None
        for arn in self.alb_arns:
            try:
                # Create verification config for this ALB
                verification_config = self._create_verification_config(
                    alb_arn=arn,
                    issuer=effective_issuer,
                    client_id=effective_client_id,
                    grace_seconds=effective_grace_seconds,
                    custom_jwt_check=effective_custom_jwt_check,
                    include_raw_jwt_in_errors=effective_include_raw_jwt
                )
                
                # Attempt async verification
                return await self.jwt_engine.verify_jwt_async(jwt_token, verification_config)
                
            except JwtVerificationError as e:
                last_error = e
                continue  # Try next ALB
        
        # If we get here, all ALBs failed
        if last_error:
            raise last_error
        else:
            raise JwtVerificationError("JWT verification failed for all configured ALBs")
    
    def _derive_jwks_uri_from_arn(self, alb_arn: str) -> str:
        """
        Derive JWKS URI from ALB ARN.
        
        Args:
            alb_arn: ALB ARN (e.g., "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/1234567890123456")
            
        Returns:
            JWKS URI for the ALB's region
            
        Raises:
            ValueError: If ALB ARN format is invalid
        """
        # Validate and parse ALB ARN format
        # Expected format: arn:aws:elasticloadbalancing:region:account-id:loadbalancer/app/name/id
        arn_pattern = r'^arn:aws(-us-gov)?:elasticloadbalancing:([a-z0-9-]+):(\d+):loadbalancer/app/([^/]+)/([a-f0-9]+)$'
        match = re.match(arn_pattern, alb_arn)
        
        if not match:
            raise ValueError(f"Invalid ALB ARN format: {alb_arn}")
        
        # Extract components
        partition = match.group(1) or ""  # Empty for standard AWS, "-us-gov" for GovCloud
        region = match.group(2)
        account_id = match.group(3)
        alb_name = match.group(4)
        alb_id = match.group(5)
        
        # Determine the correct JWKS URI based on partition and region
        if partition == "-us-gov":
            # AWS GovCloud regions
            if region in self.GOVCLOUD_REGIONS:
                return f"https://public-keys.auth.elb.{region}.amazonaws-us-gov.com"
            else:
                raise ValueError(f"Unsupported GovCloud region: {region}")
        else:
            # Standard AWS regions
            return f"https://public-keys.auth.elb.{region}.amazonaws.com"
    
    def _create_verification_config(
        self,
        alb_arn: str,
        issuer: str,
        client_id: Optional[Union[str, List[str]]] = None,
        grace_seconds: int = 0,
        custom_jwt_check: Optional[Callable] = None,
        include_raw_jwt_in_errors: bool = False
    ) -> VerificationConfig:
        """
        Create verification configuration for a specific ALB.
        
        Args:
            alb_arn: ALB ARN
            issuer: Expected issuer
            client_id: Client ID validation
            grace_seconds: Clock skew tolerance
            custom_jwt_check: Custom validation function
            include_raw_jwt_in_errors: Include raw JWT in errors
            
        Returns:
            VerificationConfig for the ALB
        """
        # Get JWKS URI for this ALB
        jwks_uri = self.jwks_uris[alb_arn]
        
        # Create ALB-specific additional claims configuration
        additional_claims = {
            'alb': {
                'client_id': client_id
            }
        }
        
        return VerificationConfig(
            issuer=issuer,
            audience=None,  # ALB uses different audience validation logic
            jwks_uri=jwks_uri,
            grace_seconds=grace_seconds,
            custom_jwt_check=custom_jwt_check,
            include_raw_jwt_in_errors=include_raw_jwt_in_errors,
            additional_claims=additional_claims
        )
    
    def clear_cache(self, alb_arn: Optional[str] = None) -> None:
        """
        Clear JWKS cache for specified ALB or all ALBs.
        
        Args:
            alb_arn: Specific ALB ARN to clear (None for all)
        """
        if alb_arn is not None:
            if alb_arn in self.jwks_uris:
                self.jwks_cache.clear_cache(self.jwks_uris[alb_arn])
            else:
                raise ValueError(f"ALB ARN not configured: {alb_arn}")
        else:
            # Clear cache for all configured ALBs
            for jwks_uri in self.jwks_uris.values():
                self.jwks_cache.clear_cache(jwks_uri)
    
    def hydrate_cache(self, alb_arn: Optional[str] = None) -> None:
        """
        Pre-fetch and cache JWKS for specified ALB or all ALBs.
        
        Args:
            alb_arn: Specific ALB ARN to hydrate (None for all)
        """
        if alb_arn is not None:
            if alb_arn in self.jwks_uris:
                self.jwks_cache.hydrate_cache(self.jwks_uris[alb_arn])
            else:
                raise ValueError(f"ALB ARN not configured: {alb_arn}")
        else:
            # Hydrate cache for all configured ALBs
            for jwks_uri in self.jwks_uris.values():
                self.jwks_cache.hydrate_cache(jwks_uri)
    
    async def hydrate_cache_async(self, alb_arn: Optional[str] = None) -> None:
        """
        Asynchronously pre-fetch and cache JWKS for specified ALB or all ALBs.
        
        Args:
            alb_arn: Specific ALB ARN to hydrate (None for all)
        """
        if alb_arn is not None:
            if alb_arn in self.jwks_uris:
                await self.jwks_cache.hydrate_cache_async(self.jwks_uris[alb_arn])
            else:
                raise ValueError(f"ALB ARN not configured: {alb_arn}")
        else:
            # Hydrate cache for all configured ALBs
            for jwks_uri in self.jwks_uris.values():
                await self.jwks_cache.hydrate_cache_async(jwks_uri)
    
    @property
    def configured_alb_arns(self) -> List[str]:
        """Get list of configured ALB ARNs."""
        return self.alb_arns.copy()
    
    def get_jwks_uri(self, alb_arn: str) -> str:
        """
        Get JWKS URI for a specific ALB.
        
        Args:
            alb_arn: ALB ARN
            
        Returns:
            JWKS URI for the ALB
            
        Raises:
            ValueError: If ALB ARN is not configured
        """
        if alb_arn not in self.jwks_uris:
            raise ValueError(f"ALB ARN not configured: {alb_arn}")
        return self.jwks_uris[alb_arn]
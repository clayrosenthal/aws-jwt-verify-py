"""
Amazon Cognito JWT Verification

This module provides JWT verification capabilities specifically for Amazon Cognito
User Pools, supporting both ID tokens and access tokens with comprehensive
claims validation.
"""

import re
from typing import Dict, Any, Union, List, Optional, Callable, Literal

from .engine import JwtEngine
from .jwks_cache import JwksCache, SimpleJwksCache
from .models import VerificationConfig, CognitoConfig
from .exceptions import JwtVerificationError
from .performance import get_global_shared_cache_manager


class CognitoJwtVerifier:
    """
    JWT verifier for Amazon Cognito User Pools.
    
    This class provides comprehensive JWT verification for Cognito ID tokens and
    access tokens, including automatic JWKS URI derivation from User Pool ID,
    Cognito-specific claims validation, and support for multiple User Pools.
    
    Example:
        # Single User Pool verification
        verifier = CognitoJwtVerifier(
            user_pool_id="us-east-1_EXAMPLE",
            token_use="id",
            client_id="your-client-id"
        )
        
        # Verify JWT
        payload = verifier.verify(jwt_token)
        
        # Multiple User Pools
        verifier = CognitoJwtVerifier(
            user_pool_id=["us-east-1_POOL1", "us-west-2_POOL2"],
            token_use="access"
        )
    """
    
    def __init__(
        self,
        user_pool_id: Union[str, List[str]],
        token_use: Optional[Literal["id", "access"]] = None,
        client_id: Optional[Union[str, List[str]]] = None,
        groups: Optional[Union[str, List[str]]] = None,
        scope: Optional[Union[str, List[str]]] = None,
        grace_seconds: int = 0,
        custom_jwt_check: Optional[Callable] = None,
        include_raw_jwt_in_errors: bool = False,
        jwks_cache: Optional[JwksCache] = None
    ):
        """
        Initialize Cognito JWT verifier.
        
        Args:
            user_pool_id: Cognito User Pool ID(s) - single string or list for multiple pools
            token_use: Expected token use ("id" or "access") - None to skip validation
            client_id: Expected client ID(s) - None to skip validation
            groups: Expected group(s) for group membership validation - None to skip
            scope: Expected scope(s) for access token validation - None to skip
            grace_seconds: Clock skew tolerance in seconds (default: 0)
            custom_jwt_check: Custom validation function - receives (header, payload, jwk)
            include_raw_jwt_in_errors: Include raw JWT data in claim validation errors
            jwks_cache: Custom JWKS cache implementation (creates default if None)
            
        Raises:
            ValueError: If configuration parameters are invalid
        """
        # Normalize user_pool_id to list
        if isinstance(user_pool_id, str):
            self.user_pool_ids = [user_pool_id]
        else:
            self.user_pool_ids = list(user_pool_id)
        
        if not self.user_pool_ids:
            raise ValueError("At least one User Pool ID is required")
        
        # Validate each User Pool ID and create configurations
        self.cognito_configs = []
        for pool_id in self.user_pool_ids:
            config = CognitoConfig(
                user_pool_id=pool_id,
                token_use=token_use,
                client_id=client_id,
                groups=groups,
                scope=scope
            )
            self.cognito_configs.append(config)
        
        # Store common configuration
        self.token_use = token_use
        self.client_id = client_id
        self.groups = groups
        self.scope = scope
        self.grace_seconds = grace_seconds
        self.custom_jwt_check = custom_jwt_check
        self.include_raw_jwt_in_errors = include_raw_jwt_in_errors
        
        # Initialize JWT engine with cache (use shared cache if none provided)
        if jwks_cache is None:
            # Use shared cache manager for efficient cache sharing
            cache_manager = get_global_shared_cache_manager()
            cache_config = {
                'cache_ttl': 3600,
                'enable_performance_monitoring': True
            }
            self.jwks_cache = cache_manager.get_shared_cache(cache_config, SimpleJwksCache)
            cache_manager.register_verifier(self, cache_config)
        else:
            self.jwks_cache = jwks_cache
        
        self.jwt_engine = JwtEngine(self.jwks_cache)
        
        # Pre-compute JWKS URIs for all User Pools
        self.jwks_uris = {}
        for pool_id in self.user_pool_ids:
            self.jwks_uris[pool_id] = self._derive_jwks_uri(pool_id)
    
    def verify(
        self,
        jwt_token: str,
        token_use: Optional[Literal["id", "access"]] = None,
        client_id: Optional[Union[str, List[str]]] = None,
        groups: Optional[Union[str, List[str]]] = None,
        scope: Optional[Union[str, List[str]]] = None,
        grace_seconds: Optional[int] = None,
        custom_jwt_check: Optional[Callable] = None,
        include_raw_jwt_in_errors: Optional[bool] = None
    ) -> Dict[str, Any]:
        """
        Verify Cognito JWT token synchronously.
        
        This method attempts verification against all configured User Pools
        until one succeeds or all fail.
        
        Args:
            jwt_token: The JWT token string to verify
            token_use: Override token_use validation
            client_id: Override client_id validation
            groups: Override groups validation
            scope: Override scope validation
            grace_seconds: Override grace_seconds
            custom_jwt_check: Override custom validation function
            include_raw_jwt_in_errors: Override error context inclusion
            
        Returns:
            JWT payload dictionary if verification succeeds
            
        Raises:
            JwtVerificationError: If verification fails for all configured User Pools
        """
        # Use overrides or fall back to instance defaults
        effective_token_use = token_use if token_use is not None else self.token_use
        effective_client_id = client_id if client_id is not None else self.client_id
        effective_groups = groups if groups is not None else self.groups
        effective_scope = scope if scope is not None else self.scope
        effective_grace_seconds = grace_seconds if grace_seconds is not None else self.grace_seconds
        effective_custom_jwt_check = custom_jwt_check if custom_jwt_check is not None else self.custom_jwt_check
        effective_include_raw_jwt = include_raw_jwt_in_errors if include_raw_jwt_in_errors is not None else self.include_raw_jwt_in_errors
        
        # Try verification against each configured User Pool
        last_error = None
        for pool_id in self.user_pool_ids:
            try:
                # Create verification config for this User Pool
                verification_config = self._create_verification_config(
                    pool_id=pool_id,
                    token_use=effective_token_use,
                    client_id=effective_client_id,
                    groups=effective_groups,
                    scope=effective_scope,
                    grace_seconds=effective_grace_seconds,
                    custom_jwt_check=effective_custom_jwt_check,
                    include_raw_jwt_in_errors=effective_include_raw_jwt
                )
                
                # Attempt verification
                return self.jwt_engine.verify_jwt(jwt_token, verification_config)
                
            except JwtVerificationError as e:
                last_error = e
                continue  # Try next User Pool
        
        # If we get here, all User Pools failed
        if last_error:
            raise last_error
        else:
            raise JwtVerificationError("JWT verification failed for all configured User Pools")
    
    async def verify_async(
        self,
        jwt_token: str,
        token_use: Optional[Literal["id", "access"]] = None,
        client_id: Optional[Union[str, List[str]]] = None,
        groups: Optional[Union[str, List[str]]] = None,
        scope: Optional[Union[str, List[str]]] = None,
        grace_seconds: Optional[int] = None,
        custom_jwt_check: Optional[Callable] = None,
        include_raw_jwt_in_errors: Optional[bool] = None
    ) -> Dict[str, Any]:
        """
        Verify Cognito JWT token asynchronously.
        
        This method attempts verification against all configured User Pools
        until one succeeds or all fail.
        
        Args:
            jwt_token: The JWT token string to verify
            token_use: Override token_use validation
            client_id: Override client_id validation
            groups: Override groups validation
            scope: Override scope validation
            grace_seconds: Override grace_seconds
            custom_jwt_check: Override custom validation function
            include_raw_jwt_in_errors: Override error context inclusion
            
        Returns:
            JWT payload dictionary if verification succeeds
            
        Raises:
            JwtVerificationError: If verification fails for all configured User Pools
        """
        # Use overrides or fall back to instance defaults
        effective_token_use = token_use if token_use is not None else self.token_use
        effective_client_id = client_id if client_id is not None else self.client_id
        effective_groups = groups if groups is not None else self.groups
        effective_scope = scope if scope is not None else self.scope
        effective_grace_seconds = grace_seconds if grace_seconds is not None else self.grace_seconds
        effective_custom_jwt_check = custom_jwt_check if custom_jwt_check is not None else self.custom_jwt_check
        effective_include_raw_jwt = include_raw_jwt_in_errors if include_raw_jwt_in_errors is not None else self.include_raw_jwt_in_errors
        
        # Try verification against each configured User Pool
        last_error = None
        for pool_id in self.user_pool_ids:
            try:
                # Create verification config for this User Pool
                verification_config = self._create_verification_config(
                    pool_id=pool_id,
                    token_use=effective_token_use,
                    client_id=effective_client_id,
                    groups=effective_groups,
                    scope=effective_scope,
                    grace_seconds=effective_grace_seconds,
                    custom_jwt_check=effective_custom_jwt_check,
                    include_raw_jwt_in_errors=effective_include_raw_jwt
                )
                
                # Attempt async verification
                return await self.jwt_engine.verify_jwt_async(jwt_token, verification_config)
                
            except JwtVerificationError as e:
                last_error = e
                continue  # Try next User Pool
        
        # If we get here, all User Pools failed
        if last_error:
            raise last_error
        else:
            raise JwtVerificationError("JWT verification failed for all configured User Pools")
    
    def _derive_jwks_uri(self, user_pool_id: str) -> str:
        """
        Derive JWKS URI from Cognito User Pool ID.
        
        Args:
            user_pool_id: Cognito User Pool ID (e.g., "us-east-1_EXAMPLE")
            
        Returns:
            JWKS URI for the User Pool
            
        Raises:
            ValueError: If User Pool ID format is invalid
        """
        # Validate User Pool ID format: region_poolId
        if not re.match(r'^[a-z0-9-]+_[A-Za-z0-9]+$', user_pool_id):
            raise ValueError(f"Invalid User Pool ID format: {user_pool_id}")
        
        # Extract region from User Pool ID
        region = user_pool_id.split('_')[0]
        
        # Construct JWKS URI
        return f"https://cognito-idp.{region}.amazonaws.com/{user_pool_id}/.well-known/jwks.json"
    
    def _create_verification_config(
        self,
        pool_id: str,
        token_use: Optional[str] = None,
        client_id: Optional[Union[str, List[str]]] = None,
        groups: Optional[Union[str, List[str]]] = None,
        scope: Optional[Union[str, List[str]]] = None,
        grace_seconds: int = 0,
        custom_jwt_check: Optional[Callable] = None,
        include_raw_jwt_in_errors: bool = False
    ) -> VerificationConfig:
        """
        Create verification configuration for a specific User Pool.
        
        Args:
            pool_id: User Pool ID
            token_use: Token use validation
            client_id: Client ID validation
            groups: Groups validation
            scope: Scope validation
            grace_seconds: Clock skew tolerance
            custom_jwt_check: Custom validation function
            include_raw_jwt_in_errors: Include raw JWT in errors
            
        Returns:
            VerificationConfig for the User Pool
        """
        # Derive issuer from User Pool ID
        region = pool_id.split('_')[0]
        issuer = f"https://cognito-idp.{region}.amazonaws.com/{pool_id}"
        
        # Get JWKS URI for this pool
        jwks_uri = self.jwks_uris[pool_id]
        
        # Create Cognito-specific additional claims configuration
        additional_claims = {
            'cognito': {
                'token_use': token_use,
                'client_id': client_id,
                'groups': groups,
                'scope': scope
            }
        }
        
        return VerificationConfig(
            issuer=issuer,
            audience=None,  # Cognito uses different audience validation logic
            jwks_uri=jwks_uri,
            grace_seconds=grace_seconds,
            custom_jwt_check=custom_jwt_check,
            include_raw_jwt_in_errors=include_raw_jwt_in_errors,
            additional_claims=additional_claims
        )
    
    def clear_cache(self, user_pool_id: Optional[str] = None) -> None:
        """
        Clear JWKS cache for specified User Pool or all pools.
        
        Args:
            user_pool_id: Specific User Pool ID to clear (None for all)
        """
        if user_pool_id is not None:
            if user_pool_id in self.jwks_uris:
                self.jwks_cache.clear_cache(self.jwks_uris[user_pool_id])
            else:
                raise ValueError(f"User Pool ID not configured: {user_pool_id}")
        else:
            # Clear cache for all configured User Pools
            for jwks_uri in self.jwks_uris.values():
                self.jwks_cache.clear_cache(jwks_uri)
    
    def hydrate_cache(self, user_pool_id: Optional[str] = None) -> None:
        """
        Pre-fetch and cache JWKS for specified User Pool or all pools.
        
        Args:
            user_pool_id: Specific User Pool ID to hydrate (None for all)
        """
        if user_pool_id is not None:
            if user_pool_id in self.jwks_uris:
                self.jwks_cache.hydrate_cache(self.jwks_uris[user_pool_id])
            else:
                raise ValueError(f"User Pool ID not configured: {user_pool_id}")
        else:
            # Hydrate cache for all configured User Pools
            for jwks_uri in self.jwks_uris.values():
                self.jwks_cache.hydrate_cache(jwks_uri)
    
    async def hydrate_cache_async(self, user_pool_id: Optional[str] = None) -> None:
        """
        Asynchronously pre-fetch and cache JWKS for specified User Pool or all pools.
        
        Args:
            user_pool_id: Specific User Pool ID to hydrate (None for all)
        """
        if user_pool_id is not None:
            if user_pool_id in self.jwks_uris:
                await self.jwks_cache.hydrate_cache_async(self.jwks_uris[user_pool_id])
            else:
                raise ValueError(f"User Pool ID not configured: {user_pool_id}")
        else:
            # Hydrate cache for all configured User Pools
            for jwks_uri in self.jwks_uris.values():
                await self.jwks_cache.hydrate_cache_async(jwks_uri)
    
    @property
    def configured_user_pools(self) -> List[str]:
        """Get list of configured User Pool IDs."""
        return self.user_pool_ids.copy()
    
    def get_jwks_uri(self, user_pool_id: str) -> str:
        """
        Get JWKS URI for a specific User Pool.
        
        Args:
            user_pool_id: User Pool ID
            
        Returns:
            JWKS URI for the User Pool
            
        Raises:
            ValueError: If User Pool ID is not configured
        """
        if user_pool_id not in self.jwks_uris:
            raise ValueError(f"User Pool ID not configured: {user_pool_id}")
        return self.jwks_uris[user_pool_id]
"""
Generic JWT Verification

This module provides JWT verification capabilities for any OIDC-compatible
Identity Provider (IDP), supporting configurable issuer, audience, and JWKS URI
parameters with automatic JWKS URI derivation and scope validation.
"""

from typing import Dict, Any, Union, List, Optional, Callable

from .engine import JwtEngine
from .jwks_cache import JwksCache, SimpleJwksCache
from .models import VerificationConfig, GenericConfig
from .exceptions import JwtVerificationError


class JwtVerifier:
    """
    Generic JWT verifier for any OIDC-compatible Identity Provider.
    
    This class provides comprehensive JWT verification for any OIDC-compatible IDP,
    including configurable issuer and audience validation, automatic JWKS URI
    derivation from issuer, scope validation, and support for multiple IDPs.
    
    Example:
        # Single IDP verification
        verifier = JwtVerifier(
            issuer="https://example.com",
            audience="your-client-id",
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
        
        # Verify JWT
        payload = verifier.verify(jwt_token)
        
        # Multiple IDPs with automatic JWKS URI derivation
        verifier = JwtVerifier(
            issuer=["https://idp1.com", "https://idp2.com"],
            audience=["client1", "client2"]
        )
        
        # Skip issuer validation (explicit null)
        verifier = JwtVerifier(
            issuer=None,
            audience="your-client-id",
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
    """
    
    def __init__(
        self,
        issuer: Optional[Union[str, List[str]]],
        audience: Optional[Union[str, List[str]]],
        jwks_uri: Optional[Union[str, List[str]]] = None,
        scope: Optional[Union[str, List[str]]] = None,
        grace_seconds: int = 0,
        custom_jwt_check: Optional[Callable] = None,
        include_raw_jwt_in_errors: bool = False,
        jwks_cache: Optional[JwksCache] = None
    ):
        """
        Initialize generic JWT verifier.
        
        Args:
            issuer: Expected issuer(s) - single string, list, or None for explicit skip
            audience: Expected audience(s) - single string, list, or None for explicit skip
            jwks_uri: JWKS URI(s) - None to derive from issuer(s) using /.well-known/jwks.json
            scope: Expected scope(s) for scope validation - None to skip
            grace_seconds: Clock skew tolerance in seconds (default: 0)
            custom_jwt_check: Custom validation function - receives (header, payload, jwk)
            include_raw_jwt_in_errors: Include raw JWT data in claim validation errors
            jwks_cache: Custom JWKS cache implementation (creates default if None)
            
        Raises:
            ValueError: If configuration parameters are invalid
        """
        # Normalize issuer to list (None means explicit null validation)
        if issuer is None:
            self.issuers = None
        elif isinstance(issuer, str):
            self.issuers = [issuer]
        else:
            self.issuers = list(issuer)
        
        # Normalize audience to list (None means explicit null validation)
        if audience is None:
            self.audiences = None
        elif isinstance(audience, str):
            self.audiences = [audience]
        else:
            self.audiences = list(audience)
        
        # Normalize jwks_uri to list
        if jwks_uri is None:
            self.jwks_uris = None
        elif isinstance(jwks_uri, str):
            self.jwks_uris = [jwks_uri]
        else:
            self.jwks_uris = list(jwks_uri)
        
        # Normalize scope to list
        if scope is None:
            self.scopes = None
        elif isinstance(scope, str):
            self.scopes = [scope]
        else:
            self.scopes = list(scope)
        
        # Validate configuration
        if self.issuers is not None and not self.issuers:
            raise ValueError("If issuer is provided, at least one issuer is required")
        
        if self.audiences is not None and not self.audiences:
            raise ValueError("If audience is provided, at least one audience is required")
        
        if self.jwks_uris is not None and not self.jwks_uris:
            raise ValueError("If jwks_uri is provided, at least one JWKS URI is required")
        
        if self.scopes is not None and not self.scopes:
            raise ValueError("If scope is provided, at least one scope is required")
        
        # Create generic configurations for each IDP
        self.generic_configs = []
        
        # Determine the number of configurations needed
        if self.issuers is not None:
            # Use issuers as the primary configuration driver
            for issuer in self.issuers:
                config = GenericConfig(
                    issuer=issuer,
                    audience=self.audiences,
                    jwks_uri=self.jwks_uris,
                    scope=self.scopes
                )
                self.generic_configs.append(config)
        else:
            # No issuers specified, create single configuration
            config = GenericConfig(
                issuer=None,
                audience=self.audiences,
                jwks_uri=self.jwks_uris,
                scope=self.scopes
            )
            self.generic_configs.append(config)
        
        # Store common configuration
        self.grace_seconds = grace_seconds
        self.custom_jwt_check = custom_jwt_check
        self.include_raw_jwt_in_errors = include_raw_jwt_in_errors
        
        # Initialize JWT engine with cache
        self.jwks_cache = jwks_cache or SimpleJwksCache()
        self.jwt_engine = JwtEngine(self.jwks_cache)
        
        # Pre-compute effective JWKS URIs for all configurations
        self.effective_jwks_uris = {}
        for i, config in enumerate(self.generic_configs):
            self.effective_jwks_uris[i] = self._determine_jwks_uri(config)
    
    def verify(
        self,
        jwt_token: str,
        issuer: Optional[Union[str, List[str]]] = None,
        audience: Optional[Union[str, List[str]]] = None,
        jwks_uri: Optional[str] = None,
        scope: Optional[Union[str, List[str]]] = None,
        grace_seconds: Optional[int] = None,
        custom_jwt_check: Optional[Callable] = None,
        include_raw_jwt_in_errors: Optional[bool] = None
    ) -> Dict[str, Any]:
        """
        Verify JWT token synchronously.
        
        This method attempts verification against all configured IDPs
        until one succeeds or all fail.
        
        Args:
            jwt_token: The JWT token string to verify
            issuer: Override issuer validation
            audience: Override audience validation
            jwks_uri: Override JWKS URI
            scope: Override scope validation
            grace_seconds: Override grace_seconds
            custom_jwt_check: Override custom validation function
            include_raw_jwt_in_errors: Override error context inclusion
            
        Returns:
            JWT payload dictionary if verification succeeds
            
        Raises:
            JwtVerificationError: If verification fails for all configured IDPs
        """
        # Use overrides or fall back to instance defaults
        effective_issuer = issuer if issuer is not None else self.issuers
        effective_audience = audience if audience is not None else self.audiences
        effective_jwks_uri = jwks_uri if jwks_uri is not None else None
        effective_scope = scope if scope is not None else self.scopes
        effective_grace_seconds = grace_seconds if grace_seconds is not None else self.grace_seconds
        effective_custom_jwt_check = custom_jwt_check if custom_jwt_check is not None else self.custom_jwt_check
        effective_include_raw_jwt = include_raw_jwt_in_errors if include_raw_jwt_in_errors is not None else self.include_raw_jwt_in_errors
        
        # If overrides are provided, create temporary configurations
        if any(param is not None for param in [issuer, audience, jwks_uri, scope]):
            return self._verify_with_overrides(
                jwt_token=jwt_token,
                issuer=effective_issuer,
                audience=effective_audience,
                jwks_uri=effective_jwks_uri,
                scope=effective_scope,
                grace_seconds=effective_grace_seconds,
                custom_jwt_check=effective_custom_jwt_check,
                include_raw_jwt_in_errors=effective_include_raw_jwt
            )
        
        # Try verification against each configured IDP
        last_error = None
        for i, config in enumerate(self.generic_configs):
            try:
                # Create verification config for this IDP
                verification_config = self._create_verification_config(
                    config_index=i,
                    grace_seconds=effective_grace_seconds,
                    custom_jwt_check=effective_custom_jwt_check,
                    include_raw_jwt_in_errors=effective_include_raw_jwt
                )
                
                # Attempt verification
                return self.jwt_engine.verify_jwt(jwt_token, verification_config)
                
            except JwtVerificationError as e:
                last_error = e
                continue  # Try next IDP
        
        # If we get here, all IDPs failed
        if last_error:
            raise last_error
        else:
            raise JwtVerificationError("JWT verification failed for all configured IDPs")
    
    async def verify_async(
        self,
        jwt_token: str,
        issuer: Optional[Union[str, List[str]]] = None,
        audience: Optional[Union[str, List[str]]] = None,
        jwks_uri: Optional[str] = None,
        scope: Optional[Union[str, List[str]]] = None,
        grace_seconds: Optional[int] = None,
        custom_jwt_check: Optional[Callable] = None,
        include_raw_jwt_in_errors: Optional[bool] = None
    ) -> Dict[str, Any]:
        """
        Verify JWT token asynchronously.
        
        This method attempts verification against all configured IDPs
        until one succeeds or all fail.
        
        Args:
            jwt_token: The JWT token string to verify
            issuer: Override issuer validation
            audience: Override audience validation
            jwks_uri: Override JWKS URI
            scope: Override scope validation
            grace_seconds: Override grace_seconds
            custom_jwt_check: Override custom validation function
            include_raw_jwt_in_errors: Override error context inclusion
            
        Returns:
            JWT payload dictionary if verification succeeds
            
        Raises:
            JwtVerificationError: If verification fails for all configured IDPs
        """
        # Use overrides or fall back to instance defaults
        effective_issuer = issuer if issuer is not None else self.issuers
        effective_audience = audience if audience is not None else self.audiences
        effective_jwks_uri = jwks_uri if jwks_uri is not None else None
        effective_scope = scope if scope is not None else self.scopes
        effective_grace_seconds = grace_seconds if grace_seconds is not None else self.grace_seconds
        effective_custom_jwt_check = custom_jwt_check if custom_jwt_check is not None else self.custom_jwt_check
        effective_include_raw_jwt = include_raw_jwt_in_errors if include_raw_jwt_in_errors is not None else self.include_raw_jwt_in_errors
        
        # If overrides are provided, create temporary configurations
        if any(param is not None for param in [issuer, audience, jwks_uri, scope]):
            return await self._verify_with_overrides_async(
                jwt_token=jwt_token,
                issuer=effective_issuer,
                audience=effective_audience,
                jwks_uri=effective_jwks_uri,
                scope=effective_scope,
                grace_seconds=effective_grace_seconds,
                custom_jwt_check=effective_custom_jwt_check,
                include_raw_jwt_in_errors=effective_include_raw_jwt
            )
        
        # Try verification against each configured IDP
        last_error = None
        for i, config in enumerate(self.generic_configs):
            try:
                # Create verification config for this IDP
                verification_config = self._create_verification_config(
                    config_index=i,
                    grace_seconds=effective_grace_seconds,
                    custom_jwt_check=effective_custom_jwt_check,
                    include_raw_jwt_in_errors=effective_include_raw_jwt
                )
                
                # Attempt async verification
                return await self.jwt_engine.verify_jwt_async(jwt_token, verification_config)
                
            except JwtVerificationError as e:
                last_error = e
                continue  # Try next IDP
        
        # If we get here, all IDPs failed
        if last_error:
            raise last_error
        else:
            raise JwtVerificationError("JWT verification failed for all configured IDPs")
    
    def _verify_with_overrides(
        self,
        jwt_token: str,
        issuer: Optional[Union[str, List[str]]],
        audience: Optional[Union[str, List[str]]],
        jwks_uri: Optional[str],
        scope: Optional[Union[str, List[str]]],
        grace_seconds: int,
        custom_jwt_check: Optional[Callable],
        include_raw_jwt_in_errors: bool
    ) -> Dict[str, Any]:
        """Handle verification with parameter overrides."""
        # Normalize issuer for override verification
        if issuer is None:
            issuers_to_try = [None]
        elif isinstance(issuer, str):
            issuers_to_try = [issuer]
        else:
            issuers_to_try = list(issuer)
        
        # Try each issuer
        last_error = None
        for iss in issuers_to_try:
            try:
                # Determine JWKS URI
                if jwks_uri:
                    effective_jwks_uri = jwks_uri
                elif iss:
                    effective_jwks_uri = self._derive_jwks_uri_from_issuer(iss)
                else:
                    raise JwtVerificationError("JWKS URI is required when issuer is None")
                
                # Create verification config
                verification_config = VerificationConfig(
                    issuer=iss,
                    audience=audience,
                    jwks_uri=effective_jwks_uri,
                    grace_seconds=grace_seconds,
                    custom_jwt_check=custom_jwt_check,
                    include_raw_jwt_in_errors=include_raw_jwt_in_errors,
                    additional_claims={
                        'generic': {
                            'scope': scope
                        }
                    }
                )
                
                # Attempt verification
                return self.jwt_engine.verify_jwt(jwt_token, verification_config)
                
            except JwtVerificationError as e:
                last_error = e
                continue
        
        # All attempts failed
        if last_error:
            raise last_error
        else:
            raise JwtVerificationError("JWT verification failed")
    
    async def _verify_with_overrides_async(
        self,
        jwt_token: str,
        issuer: Optional[Union[str, List[str]]],
        audience: Optional[Union[str, List[str]]],
        jwks_uri: Optional[str],
        scope: Optional[Union[str, List[str]]],
        grace_seconds: int,
        custom_jwt_check: Optional[Callable],
        include_raw_jwt_in_errors: bool
    ) -> Dict[str, Any]:
        """Handle async verification with parameter overrides."""
        # Normalize issuer for override verification
        if issuer is None:
            issuers_to_try = [None]
        elif isinstance(issuer, str):
            issuers_to_try = [issuer]
        else:
            issuers_to_try = list(issuer)
        
        # Try each issuer
        last_error = None
        for iss in issuers_to_try:
            try:
                # Determine JWKS URI
                if jwks_uri:
                    effective_jwks_uri = jwks_uri
                elif iss:
                    effective_jwks_uri = self._derive_jwks_uri_from_issuer(iss)
                else:
                    raise JwtVerificationError("JWKS URI is required when issuer is None")
                
                # Create verification config
                verification_config = VerificationConfig(
                    issuer=iss,
                    audience=audience,
                    jwks_uri=effective_jwks_uri,
                    grace_seconds=grace_seconds,
                    custom_jwt_check=custom_jwt_check,
                    include_raw_jwt_in_errors=include_raw_jwt_in_errors,
                    additional_claims={
                        'generic': {
                            'scope': scope
                        }
                    }
                )
                
                # Attempt async verification
                return await self.jwt_engine.verify_jwt_async(jwt_token, verification_config)
                
            except JwtVerificationError as e:
                last_error = e
                continue
        
        # All attempts failed
        if last_error:
            raise last_error
        else:
            raise JwtVerificationError("JWT verification failed")
    
    def _determine_jwks_uri(self, config: GenericConfig) -> str:
        """
        Determine the effective JWKS URI for a configuration.
        
        Args:
            config: Generic configuration
            
        Returns:
            Effective JWKS URI
            
        Raises:
            ValueError: If JWKS URI cannot be determined
        """
        if config.jwks_uri:
            # Use explicitly provided JWKS URI
            if isinstance(config.jwks_uri, list):
                return config.jwks_uri[0]  # Use first URI for this config
            return config.jwks_uri
        elif config.issuer:
            # Derive from issuer
            return self._derive_jwks_uri_from_issuer(config.issuer)
        else:
            raise ValueError("JWKS URI cannot be determined: no jwks_uri or issuer provided")
    
    def _derive_jwks_uri_from_issuer(self, issuer: str) -> str:
        """
        Derive JWKS URI from issuer using OIDC standard path.
        
        Args:
            issuer: Issuer URL
            
        Returns:
            JWKS URI derived from issuer
        """
        # Remove trailing slash if present
        issuer = issuer.rstrip('/')
        
        # Append standard OIDC JWKS path
        return f"{issuer}/.well-known/jwks.json"
    
    def _create_verification_config(
        self,
        config_index: int,
        grace_seconds: int = 0,
        custom_jwt_check: Optional[Callable] = None,
        include_raw_jwt_in_errors: bool = False
    ) -> VerificationConfig:
        """
        Create verification configuration for a specific IDP configuration.
        
        Args:
            config_index: Index of the configuration to use
            grace_seconds: Clock skew tolerance
            custom_jwt_check: Custom validation function
            include_raw_jwt_in_errors: Include raw JWT in errors
            
        Returns:
            VerificationConfig for the IDP
        """
        config = self.generic_configs[config_index]
        jwks_uri = self.effective_jwks_uris[config_index]
        
        # Create generic-specific additional claims configuration
        additional_claims = {
            'generic': {
                'scope': config.scope
            }
        }
        
        return VerificationConfig(
            issuer=config.issuer,
            audience=config.audience,
            jwks_uri=jwks_uri,
            grace_seconds=grace_seconds,
            custom_jwt_check=custom_jwt_check,
            include_raw_jwt_in_errors=include_raw_jwt_in_errors,
            additional_claims=additional_claims
        )
    
    def clear_cache(self, issuer: Optional[str] = None) -> None:
        """
        Clear JWKS cache for specified issuer or all issuers.
        
        Args:
            issuer: Specific issuer to clear (None for all)
        """
        if issuer is not None:
            # Clear cache for specific issuer
            jwks_uri = self._derive_jwks_uri_from_issuer(issuer)
            self.jwks_cache.clear_cache(jwks_uri)
        else:
            # Clear cache for all configured IDPs
            for jwks_uri in self.effective_jwks_uris.values():
                self.jwks_cache.clear_cache(jwks_uri)
    
    def hydrate_cache(self, issuer: Optional[str] = None) -> None:
        """
        Pre-fetch and cache JWKS for specified issuer or all issuers.
        
        Args:
            issuer: Specific issuer to hydrate (None for all)
        """
        if issuer is not None:
            # Hydrate cache for specific issuer
            jwks_uri = self._derive_jwks_uri_from_issuer(issuer)
            self.jwks_cache.hydrate_cache(jwks_uri)
        else:
            # Hydrate cache for all configured IDPs
            for jwks_uri in self.effective_jwks_uris.values():
                self.jwks_cache.hydrate_cache(jwks_uri)
    
    async def hydrate_cache_async(self, issuer: Optional[str] = None) -> None:
        """
        Asynchronously pre-fetch and cache JWKS for specified issuer or all issuers.
        
        Args:
            issuer: Specific issuer to hydrate (None for all)
        """
        if issuer is not None:
            # Hydrate cache for specific issuer
            jwks_uri = self._derive_jwks_uri_from_issuer(issuer)
            await self.jwks_cache.hydrate_cache_async(jwks_uri)
        else:
            # Hydrate cache for all configured IDPs
            for jwks_uri in self.effective_jwks_uris.values():
                await self.jwks_cache.hydrate_cache_async(jwks_uri)
    
    @property
    def configured_issuers(self) -> Optional[List[str]]:
        """Get list of configured issuers (None if explicit null validation)."""
        return self.issuers.copy() if self.issuers is not None else None
    
    @property
    def configured_audiences(self) -> Optional[List[str]]:
        """Get list of configured audiences (None if explicit null validation)."""
        return self.audiences.copy() if self.audiences is not None else None
    
    def get_jwks_uri(self, issuer: str) -> str:
        """
        Get JWKS URI for a specific issuer.
        
        Args:
            issuer: Issuer URL
            
        Returns:
            JWKS URI for the issuer
        """
        return self._derive_jwks_uri_from_issuer(issuer)
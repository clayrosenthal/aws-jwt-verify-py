"""
JWT Claims Validation

This module provides comprehensive JWT claims validation including standard JWT claims
(exp, nbf, iat, iss, aud) and service-specific claims for Cognito and ALB.
"""

import time
from typing import Any, Union, List, Optional

from .exceptions import (
    JwtExpiredError, JwtNotBeforeError, JwtIssuerError, JwtAudienceError,
    JwtTokenUseError, JwtClientIdError, JwtGroupsError, JwtScopeError,
    JwtInvalidClaimError
)
from .models import VerificationConfig, ParsedJwt


class ClaimsValidator:
    """
    JWT claims validator supporting standard and service-specific claims.
    
    This class provides methods to validate JWT claims according to RFC 7519
    and AWS service-specific requirements for Cognito and ALB.
    """
    
    def validate_standard_claims(
        self, 
        payload: dict, 
        config: VerificationConfig,
        parsed_jwt: Optional[ParsedJwt] = None
    ) -> None:
        """
        Validate standard JWT claims (exp, nbf, iat, iss, aud).
        
        Args:
            payload: JWT payload dictionary
            config: Verification configuration
            parsed_jwt: Optional parsed JWT for error context
            
        Raises:
            JwtExpiredError: If JWT is expired
            JwtNotBeforeError: If JWT is not yet valid
            JwtIssuerError: If issuer validation fails
            JwtAudienceError: If audience validation fails
            JwtInvalidClaimError: If other claim validation fails
        """
        current_time = int(time.time())
        
        # Validate expiration time (exp) - required
        self._validate_exp_claim(payload, current_time, config.grace_seconds, parsed_jwt)
        
        # Validate not before time (nbf) - optional
        self._validate_nbf_claim(payload, current_time, config.grace_seconds, parsed_jwt)
        
        # Validate issued at time (iat) - optional but validate if present
        self._validate_iat_claim(payload, current_time, config.grace_seconds, parsed_jwt)
        
        # Validate issuer (iss) - conditional based on config
        self._validate_issuer_claim(payload, config.issuer, parsed_jwt)
        
        # Validate audience (aud) - conditional based on config
        self._validate_audience_claim(payload, config.audience, parsed_jwt)
    
    def _validate_exp_claim(
        self, 
        payload: dict, 
        current_time: int, 
        grace_seconds: int,
        parsed_jwt: Optional[ParsedJwt] = None
    ) -> None:
        """Validate JWT expiration time claim."""
        if 'exp' not in payload:
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtInvalidClaimError(
                "JWT missing required 'exp' (expiration time) claim",
                "exp",
                "present",
                "missing",
                raw_jwt
            )
        
        exp = payload['exp']
        
        # Validate exp is a number
        if not isinstance(exp, (int, float)):
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtInvalidClaimError(
                "JWT 'exp' claim must be a number (Unix timestamp)",
                "exp",
                "number",
                type(exp).__name__,
                raw_jwt
            )
        
        exp = int(exp)
        
        # Check if token is expired (with grace period)
        # Token is expired when current_time >= exp, but we allow grace_seconds leeway
        if current_time > exp + grace_seconds:
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtExpiredError(
                f"JWT has expired. Current time: {current_time}, Expiration: {exp}, Grace: {grace_seconds}s",
                "exp",
                f"<= {current_time - grace_seconds}",
                exp,
                raw_jwt
            )
    
    def _validate_nbf_claim(
        self, 
        payload: dict, 
        current_time: int, 
        grace_seconds: int,
        parsed_jwt: Optional[ParsedJwt] = None
    ) -> None:
        """Validate JWT not before time claim."""
        if 'nbf' not in payload:
            return  # nbf is optional
        
        nbf = payload['nbf']
        
        # Validate nbf is a number
        if not isinstance(nbf, (int, float)):
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtInvalidClaimError(
                "JWT 'nbf' claim must be a number (Unix timestamp)",
                "nbf",
                "number",
                type(nbf).__name__,
                raw_jwt
            )
        
        nbf = int(nbf)
        
        # Check if token is not yet valid (with grace period)
        if current_time < (nbf - grace_seconds):
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtNotBeforeError(
                f"JWT is not yet valid. Current time: {current_time}, Not before: {nbf}, Grace: {grace_seconds}s",
                "nbf",
                f">= {current_time + grace_seconds}",
                nbf,
                raw_jwt
            )
    
    def _validate_iat_claim(
        self, 
        payload: dict, 
        current_time: int, 
        grace_seconds: int,
        parsed_jwt: Optional[ParsedJwt] = None
    ) -> None:
        """Validate JWT issued at time claim."""
        if 'iat' not in payload:
            return  # iat is optional
        
        iat = payload['iat']
        
        # Validate iat is a number
        if not isinstance(iat, (int, float)):
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtInvalidClaimError(
                "JWT 'iat' claim must be a number (Unix timestamp)",
                "iat",
                "number",
                type(iat).__name__,
                raw_jwt
            )
        
        iat = int(iat)
        
        # Check if iat is not in the future (with grace period)
        if iat > (current_time + grace_seconds):
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtInvalidClaimError(
                f"JWT 'iat' claim is in the future. Current time: {current_time}, Issued at: {iat}, Grace: {grace_seconds}s",
                "iat",
                f"<= {current_time + grace_seconds}",
                iat,
                raw_jwt
            )
    
    def _validate_issuer_claim(
        self, 
        payload: dict, 
        expected_issuer: Optional[str],
        parsed_jwt: Optional[ParsedJwt] = None
    ) -> None:
        """
        Validate JWT issuer claim with proper null value handling.
        
        Security requirement 9.3: Proper null value handling for issuer validation.
        - If expected_issuer is None, skip validation (explicit null for security)
        - If expected_issuer is provided, it must match exactly
        """
        # If expected_issuer is None, skip validation (explicit null for security)
        # This requires explicit configuration to skip issuer validation
        if expected_issuer is None:
            return
        
        if 'iss' not in payload:
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtIssuerError(
                "JWT missing required 'iss' (issuer) claim",
                "iss",
                expected_issuer,
                "missing",
                raw_jwt
            )
        
        actual_issuer = payload['iss']
        
        if not isinstance(actual_issuer, str):
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtIssuerError(
                "JWT 'iss' claim must be a string",
                "iss",
                "string",
                type(actual_issuer).__name__,
                raw_jwt
            )
        
        # Security: Reject empty issuer values
        if not actual_issuer.strip():
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtIssuerError(
                "JWT 'iss' claim cannot be empty or whitespace only",
                "iss",
                expected_issuer,
                actual_issuer,
                raw_jwt
            )
        
        if actual_issuer != expected_issuer:
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtIssuerError(
                f"JWT issuer mismatch. Expected: {expected_issuer}, Actual: {actual_issuer}",
                "iss",
                expected_issuer,
                actual_issuer,
                raw_jwt
            )
    
    def _validate_audience_claim(
        self, 
        payload: dict, 
        expected_audience: Optional[Union[str, List[str]]],
        parsed_jwt: Optional[ParsedJwt] = None
    ) -> None:
        """
        Validate JWT audience claim with proper null value handling.
        
        Security requirement 9.4: Proper null value handling for audience validation.
        - If expected_audience is None, skip validation (explicit null for security)
        - If expected_audience is provided, at least one must match
        """
        # If expected_audience is None, skip validation (explicit null for security)
        # This requires explicit configuration to skip audience validation
        if expected_audience is None:
            return
        
        if 'aud' not in payload:
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtAudienceError(
                "JWT missing required 'aud' (audience) claim",
                "aud",
                expected_audience,
                "missing",
                raw_jwt
            )
        
        actual_audience = payload['aud']
        
        # Normalize expected audience to list
        if isinstance(expected_audience, str):
            expected_audiences = [expected_audience]
        else:
            expected_audiences = expected_audience
        
        # Security: Validate expected audiences are not empty
        for i, exp_aud in enumerate(expected_audiences):
            if not isinstance(exp_aud, str) or not exp_aud.strip():
                raw_jwt = parsed_jwt if parsed_jwt else None
                raise JwtAudienceError(
                    f"Expected audience {i} cannot be empty or whitespace only",
                    "aud",
                    expected_audiences,
                    actual_audience,
                    raw_jwt
                )
        
        # Normalize actual audience to list
        if isinstance(actual_audience, str):
            actual_audiences = [actual_audience]
        elif isinstance(actual_audience, list):
            actual_audiences = actual_audience
        else:
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtAudienceError(
                "JWT 'aud' claim must be a string or array of strings",
                "aud",
                "string or array",
                type(actual_audience).__name__,
                raw_jwt
            )
        
        # Security: Validate actual audiences are not empty
        for i, act_aud in enumerate(actual_audiences):
            if not isinstance(act_aud, str) or not act_aud.strip():
                raw_jwt = parsed_jwt if parsed_jwt else None
                raise JwtAudienceError(
                    f"JWT 'aud' claim element {i} cannot be empty or whitespace only",
                    "aud",
                    expected_audiences,
                    actual_audiences,
                    raw_jwt
                )
        
        # Check if any expected audience matches any actual audience
        if not any(exp_aud in actual_audiences for exp_aud in expected_audiences):
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtAudienceError(
                f"JWT audience mismatch. Expected one of: {expected_audiences}, Actual: {actual_audiences}",
                "aud",
                expected_audiences,
                actual_audiences,
                raw_jwt
            )
    
    def validate_cognito_claims(
        self, 
        payload: dict,
        token_use: Optional[str] = None,
        client_id: Optional[Union[str, List[str]]] = None,
        groups: Optional[Union[str, List[str]]] = None,
        scope: Optional[Union[str, List[str]]] = None,
        parsed_jwt: Optional[ParsedJwt] = None
    ) -> None:
        """
        Validate Cognito-specific JWT claims.
        
        Args:
            payload: JWT payload dictionary
            token_use: Expected token use ("id" or "access")
            client_id: Expected client ID(s)
            groups: Expected group(s) for group membership validation
            scope: Expected scope(s) for access token validation
            parsed_jwt: Optional parsed JWT for error context
            
        Raises:
            JwtTokenUseError: If token_use validation fails
            JwtClientIdError: If client_id validation fails
            JwtGroupsError: If groups validation fails
            JwtScopeError: If scope validation fails
        """
        # Validate token_use claim
        if token_use is not None:
            self._validate_token_use_claim(payload, token_use, parsed_jwt)
        
        # Validate client_id claim
        if client_id is not None:
            self._validate_client_id_claim(payload, client_id, token_use, parsed_jwt)
        
        # Validate groups claim
        if groups is not None:
            self._validate_groups_claim(payload, groups, parsed_jwt)
        
        # Validate scope claim (for access tokens)
        if scope is not None:
            self._validate_scope_claim(payload, scope, parsed_jwt)
    
    def _validate_token_use_claim(
        self, 
        payload: dict, 
        expected_token_use: str,
        parsed_jwt: Optional[ParsedJwt] = None
    ) -> None:
        """Validate Cognito token_use claim."""
        if 'token_use' not in payload:
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtTokenUseError(
                "JWT missing required 'token_use' claim",
                "token_use",
                expected_token_use,
                "missing",
                raw_jwt
            )
        
        actual_token_use = payload['token_use']
        
        if not isinstance(actual_token_use, str):
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtTokenUseError(
                "JWT 'token_use' claim must be a string",
                "token_use",
                "string",
                type(actual_token_use).__name__,
                raw_jwt
            )
        
        if actual_token_use != expected_token_use:
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtTokenUseError(
                f"JWT token_use mismatch. Expected: {expected_token_use}, Actual: {actual_token_use}",
                "token_use",
                expected_token_use,
                actual_token_use,
                raw_jwt
            )
    
    def _validate_client_id_claim(
        self, 
        payload: dict, 
        expected_client_id: Union[str, List[str]],
        token_use: Optional[str] = None,
        parsed_jwt: Optional[ParsedJwt] = None
    ) -> None:
        """Validate client_id claim (location depends on token type)."""
        # For ID tokens, client_id is in 'aud' claim
        # For access tokens, client_id is in 'client_id' claim
        if token_use == "id":
            claim_name = "aud"
        else:
            claim_name = "client_id"
        
        if claim_name not in payload:
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtClientIdError(
                f"JWT missing required '{claim_name}' claim for client_id validation",
                claim_name,
                expected_client_id,
                "missing",
                raw_jwt
            )
        
        actual_client_id = payload[claim_name]
        
        # Normalize expected client_id to list
        if isinstance(expected_client_id, str):
            expected_client_ids = [expected_client_id]
        else:
            expected_client_ids = expected_client_id
        
        # For ID tokens, aud can be string or array
        # For access tokens, client_id is typically a string
        if isinstance(actual_client_id, str):
            actual_client_ids = [actual_client_id]
        elif isinstance(actual_client_id, list):
            actual_client_ids = actual_client_id
        else:
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtClientIdError(
                f"JWT '{claim_name}' claim must be a string or array of strings",
                claim_name,
                "string or array",
                type(actual_client_id).__name__,
                raw_jwt
            )
        
        # Check if any expected client_id matches any actual client_id
        if not any(exp_id in actual_client_ids for exp_id in expected_client_ids):
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtClientIdError(
                f"JWT client_id mismatch. Expected one of: {expected_client_ids}, Actual: {actual_client_ids}",
                claim_name,
                expected_client_ids,
                actual_client_ids,
                raw_jwt
            )
    
    def _validate_groups_claim(
        self, 
        payload: dict, 
        expected_groups: Union[str, List[str]],
        parsed_jwt: Optional[ParsedJwt] = None
    ) -> None:
        """Validate Cognito groups claim."""
        claim_name = "cognito:groups"
        
        if claim_name not in payload:
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtGroupsError(
                f"JWT missing required '{claim_name}' claim",
                claim_name,
                expected_groups,
                "missing",
                raw_jwt
            )
        
        actual_groups = payload[claim_name]
        
        if not isinstance(actual_groups, list):
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtGroupsError(
                f"JWT '{claim_name}' claim must be an array",
                claim_name,
                "array",
                type(actual_groups).__name__,
                raw_jwt
            )
        
        # Normalize expected groups to list
        if isinstance(expected_groups, str):
            expected_groups_list = [expected_groups]
        else:
            expected_groups_list = expected_groups
        
        # Check if user is in any of the expected groups
        if not any(group in actual_groups for group in expected_groups_list):
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtGroupsError(
                f"JWT groups validation failed. Expected one of: {expected_groups_list}, Actual: {actual_groups}",
                claim_name,
                expected_groups_list,
                actual_groups,
                raw_jwt
            )
    

    
    def validate_alb_claims(
        self, 
        payload: dict,
        client_id: Optional[Union[str, List[str]]] = None,
        parsed_jwt: Optional[ParsedJwt] = None
    ) -> None:
        """
        Validate ALB-specific JWT claims.
        
        Args:
            payload: JWT payload dictionary
            client_id: Expected client ID(s)
            parsed_jwt: Optional parsed JWT for error context
            
        Raises:
            JwtClientIdError: If client_id validation fails
        """
        # Validate client_id claim if specified
        if client_id is not None:
            self._validate_alb_client_id_claim(payload, client_id, parsed_jwt)
    
    def _validate_alb_client_id_claim(
        self, 
        payload: dict, 
        expected_client_id: Union[str, List[str]],
        parsed_jwt: Optional[ParsedJwt] = None
    ) -> None:
        """Validate ALB client_id claim."""
        claim_name = "client_id"
        
        if claim_name not in payload:
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtClientIdError(
                f"JWT missing required '{claim_name}' claim",
                claim_name,
                expected_client_id,
                "missing",
                raw_jwt
            )
        
        actual_client_id = payload[claim_name]
        
        if not isinstance(actual_client_id, str):
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtClientIdError(
                f"JWT '{claim_name}' claim must be a string",
                claim_name,
                "string",
                type(actual_client_id).__name__,
                raw_jwt
            )
        
        # Normalize expected client_id to list
        if isinstance(expected_client_id, str):
            expected_client_ids = [expected_client_id]
        else:
            expected_client_ids = expected_client_id
        
        # Check if actual client_id matches any expected client_id
        if actual_client_id not in expected_client_ids:
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtClientIdError(
                f"JWT client_id mismatch. Expected one of: {expected_client_ids}, Actual: {actual_client_id}",
                claim_name,
                expected_client_ids,
                actual_client_id,
                raw_jwt
            )
    
    def validate_generic_claims(
        self, 
        payload: dict,
        scope: Optional[Union[str, List[str]]] = None,
        parsed_jwt: Optional[ParsedJwt] = None
    ) -> None:
        """
        Validate generic JWT claims for OIDC-compatible IDPs.
        
        Args:
            payload: JWT payload dictionary
            scope: Expected scope(s) for scope validation - None to skip
            parsed_jwt: Optional parsed JWT for error context
            
        Raises:
            JwtScopeError: If scope validation fails
        """
        # Validate scope claim if specified
        if scope is not None:
            self._validate_scope_claim(payload, scope, parsed_jwt)
    
    def _validate_scope_claim(
        self, 
        payload: dict, 
        expected_scope: Union[str, List[str]],
        parsed_jwt: Optional[ParsedJwt] = None
    ) -> None:
        """
        Validate JWT scope claim for generic OIDC verification.
        
        Args:
            payload: JWT payload dictionary
            expected_scope: Expected scope(s) - string or list
            parsed_jwt: Optional parsed JWT for error context
            
        Raises:
            JwtScopeError: If scope validation fails
        """
        claim_name = "scope"
        
        # Get actual scope from payload
        actual_scope = payload.get(claim_name)
        
        if actual_scope is None:
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtScopeError(
                f"JWT missing required '{claim_name}' claim",
                claim_name,
                expected_scope,
                None,
                raw_jwt
            )
        
        # Normalize expected scope to list
        if isinstance(expected_scope, str):
            expected_scopes = [expected_scope]
        else:
            expected_scopes = list(expected_scope)
        
        # Parse actual scope - can be string (space-separated) or array
        if isinstance(actual_scope, str):
            actual_scopes = actual_scope.split()
        elif isinstance(actual_scope, list):
            actual_scopes = actual_scope
        else:
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtScopeError(
                f"JWT '{claim_name}' claim must be string or array, got: {type(actual_scope).__name__}",
                claim_name,
                expected_scopes,
                actual_scope,
                raw_jwt
            )
        
        # Check if any expected scope is present in actual scopes
        if not any(scope in actual_scopes for scope in expected_scopes):
            raw_jwt = parsed_jwt if parsed_jwt else None
            raise JwtScopeError(
                f"JWT scope validation failed. Expected at least one of: {expected_scopes}, Actual: {actual_scopes}",
                claim_name,
                expected_scopes,
                actual_scopes,
                raw_jwt
            )
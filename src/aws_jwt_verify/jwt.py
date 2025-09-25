"""
JWT Parsing and Structure Validation

This module provides JWT parsing functionality with comprehensive structure validation
and malformed token detection. It handles base64url decoding and JSON parsing while
providing detailed error information for debugging.
"""

import base64
import json
import re
from typing import Dict, Any

from .exceptions import JwtParseError
from .models import ParsedJwt


class JwtParser:
    """
    JWT parser with comprehensive structure validation and error handling.
    
    This class provides methods to parse JWT tokens, validate their structure,
    and extract header, payload, and signature components with proper error handling.
    """
    
    # JWT structure validation regex - exactly 3 parts separated by dots
    JWT_STRUCTURE_PATTERN = re.compile(r'^[^.]*\.[^.]*\.[^.]*$')
    
    @staticmethod
    def parse_unverified(jwt_token: str) -> ParsedJwt:
        """
        Parse JWT without verification for header/payload extraction.
        
        This method parses a JWT token and extracts its components without performing
        any cryptographic verification. It validates the JWT structure and decodes
        the header and payload components.
        
        Args:
            jwt_token: The JWT token string to parse
            
        Returns:
            ParsedJwt: Parsed JWT with header, payload, and signature components
            
        Raises:
            JwtParseError: If the JWT structure is invalid or parsing fails
        """
        if not jwt_token or not isinstance(jwt_token, str):
            raise JwtParseError("JWT token must be a non-empty string")
        
        # Remove any whitespace
        jwt_token = jwt_token.strip()
        
        if not jwt_token:
            raise JwtParseError("JWT token cannot be empty or whitespace only")
        
        # Validate JWT structure using regex
        if not JwtParser.JWT_STRUCTURE_PATTERN.match(jwt_token):
            raise JwtParseError("JWT token must have exactly 3 parts separated by dots (header.payload.signature)")
        
        # Split the JWT into its three parts
        parts = jwt_token.split('.')
        
        if len(parts) != 3:
            raise JwtParseError("JWT token must have exactly 3 parts separated by dots (header.payload.signature)")
        
        header_b64, payload_b64, signature_b64 = parts
        
        # Validate that header and payload are not empty
        if not header_b64:
            raise JwtParseError("JWT header cannot be empty")
        
        if not payload_b64:
            raise JwtParseError("JWT payload cannot be empty")
        
        # Note: signature can be empty for unsigned JWTs (though we'll reject "none" algorithm later)
        
        try:
            # Decode header
            header = JwtParser.decode_jwt_part(header_b64)
            
            # Validate header structure
            if not isinstance(header, dict):
                raise JwtParseError("JWT header must be a JSON object")
            
            # Check for required algorithm field
            if 'alg' not in header:
                raise JwtParseError("JWT header must contain 'alg' (algorithm) field")
            
            if not isinstance(header['alg'], str):
                raise JwtParseError("JWT header 'alg' field must be a string")
            
            if not header['alg']:
                raise JwtParseError("JWT header 'alg' field cannot be empty")
            
            # Security: Check for critical JWT header extensions (RFC 7515 Section 4.1.11)
            JwtParser._validate_critical_header_extensions(header)
            
        except JwtParseError:
            raise
        except Exception as e:
            raise JwtParseError(f"Failed to decode JWT header: {str(e)}")
        
        try:
            # Decode payload
            payload = JwtParser.decode_jwt_part(payload_b64)
            
            # Validate payload structure
            if not isinstance(payload, dict):
                raise JwtParseError("JWT payload must be a JSON object")
            
        except JwtParseError:
            raise
        except Exception as e:
            raise JwtParseError(f"Failed to decode JWT payload: {str(e)}")
        
        try:
            # Decode signature (can be empty for unsigned tokens)
            if signature_b64:
                signature = JwtParser.decode_base64url(signature_b64)
            else:
                signature = b''
                
        except Exception as e:
            raise JwtParseError(f"Failed to decode JWT signature: {str(e)}")
        
        return ParsedJwt(
            header=header,
            payload=payload,
            signature=signature,
            raw_token=jwt_token,
            header_b64=header_b64,
            payload_b64=payload_b64,
            signature_b64=signature_b64
        )
    
    @staticmethod
    def decode_jwt_part(encoded_part: str) -> Dict[str, Any]:
        """
        Decode base64url encoded JWT part and parse as JSON.
        
        Args:
            encoded_part: Base64url encoded JWT part (header or payload)
            
        Returns:
            Dict containing the decoded JSON data
            
        Raises:
            JwtParseError: If decoding or JSON parsing fails
        """
        if not encoded_part:
            raise JwtParseError("JWT part cannot be empty")
        
        try:
            # Decode base64url
            decoded_bytes = JwtParser.decode_base64url(encoded_part)
            
            # Parse JSON
            decoded_str = decoded_bytes.decode('utf-8')
            return json.loads(decoded_str)
            
        except UnicodeDecodeError as e:
            raise JwtParseError(f"JWT part contains invalid UTF-8 data: {str(e)}")
        except json.JSONDecodeError as e:
            raise JwtParseError(f"JWT part contains invalid JSON: {str(e)}")
        except Exception as e:
            raise JwtParseError(f"Failed to decode JWT part: {str(e)}")
    
    @staticmethod
    def decode_base64url(encoded_data: str) -> bytes:
        """
        Decode base64url encoded data.
        
        Base64url encoding is like base64 but uses URL-safe characters:
        - Uses '-' instead of '+'
        - Uses '_' instead of '/'
        - Omits padding '=' characters
        
        Args:
            encoded_data: Base64url encoded string
            
        Returns:
            Decoded bytes
            
        Raises:
            JwtParseError: If decoding fails
        """
        if not encoded_data:
            raise JwtParseError("Base64url data cannot be empty")
        
        try:
            # Add padding if necessary
            # Base64url omits padding, but Python's base64 decoder requires it
            missing_padding = len(encoded_data) % 4
            if missing_padding:
                encoded_data += '=' * (4 - missing_padding)
            
            # Convert base64url to base64
            base64_data = encoded_data.replace('-', '+').replace('_', '/')
            
            # Decode
            return base64.b64decode(base64_data)
            
        except Exception as e:
            raise JwtParseError(f"Invalid base64url encoding: {str(e)}")
    
    @staticmethod
    def validate_jwt_structure(jwt_token: str) -> None:
        """
        Validate JWT token structure without full parsing.
        
        This is a lightweight validation that checks basic JWT structure
        requirements without performing full decoding and parsing.
        
        Args:
            jwt_token: The JWT token string to validate
            
        Raises:
            JwtParseError: If the JWT structure is invalid
        """
        if not jwt_token or not isinstance(jwt_token, str):
            raise JwtParseError("JWT token must be a non-empty string")
        
        jwt_token = jwt_token.strip()
        
        if not jwt_token:
            raise JwtParseError("JWT token cannot be empty or whitespace only")
        
        # Split the JWT into its parts first
        parts = jwt_token.split('.')
        
        if len(parts) != 3:
            raise JwtParseError("JWT token must have exactly 3 parts separated by dots (header.payload.signature)")
        
        header_b64, payload_b64, signature_b64 = parts
        
        if not header_b64:
            raise JwtParseError("JWT header cannot be empty")
        
        if not payload_b64:
            raise JwtParseError("JWT payload cannot be empty")
        
        # Validate that parts contain only valid base64url characters
        base64url_pattern = re.compile(r'^[A-Za-z0-9_-]*$')
        
        if not base64url_pattern.match(header_b64):
            raise JwtParseError("JWT header contains invalid base64url characters")
        
        if not base64url_pattern.match(payload_b64):
            raise JwtParseError("JWT payload contains invalid base64url characters")
        
        if signature_b64 and not base64url_pattern.match(signature_b64):
            raise JwtParseError("JWT signature contains invalid base64url characters")
    
    @staticmethod
    def _validate_critical_header_extensions(header: Dict[str, Any]) -> None:
        """
        Validate critical JWT header extensions according to RFC 7515 Section 4.1.11.
        
        The "crit" (critical) header parameter indicates that extensions to the JWT
        specification are being used that MUST be understood and processed.
        
        Args:
            header: JWT header dictionary
            
        Raises:
            JwtParseError: If critical extensions are present but not supported
        """
        if 'crit' not in header:
            return  # No critical extensions
        
        crit = header['crit']
        
        # Validate crit structure
        if not isinstance(crit, list):
            raise JwtParseError("JWT header 'crit' field must be an array")
        
        if not crit:
            raise JwtParseError("JWT header 'crit' field cannot be empty if present")
        
        # Validate crit values are strings
        for i, crit_value in enumerate(crit):
            if not isinstance(crit_value, str):
                raise JwtParseError(f"JWT header 'crit' field element {i} must be a string")
            
            if not crit_value:
                raise JwtParseError(f"JWT header 'crit' field element {i} cannot be empty")
        
        # Check for standard header parameters in crit (not allowed per RFC)
        standard_headers = {'alg', 'jku', 'jwk', 'kid', 'x5u', 'x5c', 'x5t', 'x5t#S256', 'typ', 'cty', 'crit'}
        for crit_value in crit:
            if crit_value in standard_headers:
                raise JwtParseError(
                    f"JWT header 'crit' field cannot contain standard header parameter: {crit_value}"
                )
        
        # Check that all critical extensions are present in header
        for crit_value in crit:
            if crit_value not in header:
                raise JwtParseError(
                    f"JWT header missing critical extension parameter: {crit_value}"
                )
        
        # Since we don't support any critical extensions, reject all JWTs with crit
        # This is the secure default behavior per RFC 7515
        raise JwtParseError(
            f"JWT contains unsupported critical header extensions: {crit}. "
            "This implementation does not support any critical extensions for security reasons."
        )
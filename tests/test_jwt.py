"""
Unit tests for JWT parsing and structure validation.

This module contains comprehensive tests for the JWT module,
covering JWT parsing, validation, and utility functions.
"""

import base64
import json
import pytest
from unittest.mock import patch

from aws_jwt_verify.jwt import JwtParser
from aws_jwt_verify.models import ParsedJwt
from aws_jwt_verify.exceptions import JwtParseError


class TestJwtParser:
    """Test cases for JwtParser class."""
    
    def create_test_jwt(self, header=None, payload=None, signature=None):
        """Helper method to create test JWTs."""
        if header is None:
            header = {"alg": "RS256", "typ": "JWT"}
        if payload is None:
            payload = {"sub": "1234567890", "name": "John Doe", "iat": 1516239022}
        if signature is None:
            signature = "test-signature"
        
        # Encode parts
        header_b64 = base64.urlsafe_b64encode(
            json.dumps(header).encode('utf-8')
        ).decode('utf-8').rstrip('=')
        
        payload_b64 = base64.urlsafe_b64encode(
            json.dumps(payload).encode('utf-8')
        ).decode('utf-8').rstrip('=')
        
        if isinstance(signature, str):
            signature_b64 = base64.urlsafe_b64encode(
                signature.encode('utf-8')
            ).decode('utf-8').rstrip('=')
        else:
            signature_b64 = base64.urlsafe_b64encode(signature).decode('utf-8').rstrip('=')
        
        return f"{header_b64}.{payload_b64}.{signature_b64}"
    
    def test_parse_valid_jwt(self):
        """Test parsing a valid JWT token."""
        header = {"alg": "RS256", "typ": "JWT", "kid": "test-key"}
        payload = {"sub": "1234567890", "name": "John Doe", "iat": 1516239022, "exp": 1516242622}
        jwt_token = self.create_test_jwt(header, payload)
        
        result = JwtParser.parse_unverified(jwt_token)
        
        assert isinstance(result, ParsedJwt)
        assert result.header == header
        assert result.payload == payload
        assert result.raw_token == jwt_token
        assert result.header_b64 == jwt_token.split('.')[0]
        assert result.payload_b64 == jwt_token.split('.')[1]
        assert result.signature_b64 == jwt_token.split('.')[2]
        assert isinstance(result.signature, bytes)
    
    def test_parse_jwt_with_empty_signature(self):
        """Test parsing JWT with empty signature."""
        header = {"alg": "none"}
        payload = {"sub": "1234567890"}
        
        header_b64 = base64.urlsafe_b64encode(
            json.dumps(header).encode('utf-8')
        ).decode('utf-8').rstrip('=')
        
        payload_b64 = base64.urlsafe_b64encode(
            json.dumps(payload).encode('utf-8')
        ).decode('utf-8').rstrip('=')
        
        jwt_token = f"{header_b64}.{payload_b64}."
        
        result = JwtParser.parse_unverified(jwt_token)
        
        assert result.header == header
        assert result.payload == payload
        assert result.signature == b''
        assert result.signature_b64 == ''
    
    def test_parse_jwt_with_minimal_header(self):
        """Test parsing JWT with minimal required header."""
        header = {"alg": "HS256"}  # Only algorithm field
        payload = {"data": "test"}
        jwt_token = self.create_test_jwt(header, payload)
        
        result = JwtParser.parse_unverified(jwt_token)
        
        assert result.header == header
        assert result.payload == payload
    
    def test_parse_jwt_with_complex_payload(self):
        """Test parsing JWT with complex payload structure."""
        header = {"alg": "RS256"}
        payload = {
            "sub": "1234567890",
            "name": "John Doe",
            "admin": True,
            "iat": 1516239022,
            "exp": 1516242622,
            "aud": ["api1", "api2"],
            "scope": "read write",
            "custom": {
                "nested": "value",
                "array": [1, 2, 3]
            }
        }
        jwt_token = self.create_test_jwt(header, payload)
        
        result = JwtParser.parse_unverified(jwt_token)
        
        assert result.header == header
        assert result.payload == payload
    
    def test_decode_jwt_part_valid(self):
        """Test decoding valid JWT part."""
        data = {"test": "value", "number": 123}
        encoded = base64.urlsafe_b64encode(
            json.dumps(data).encode('utf-8')
        ).decode('utf-8').rstrip('=')
        
        result = JwtParser.decode_jwt_part(encoded)
        
        assert result == data
    
    def test_decode_base64url_valid(self):
        """Test decoding valid base64url data."""
        original_data = b"Hello, World!"
        encoded = base64.urlsafe_b64encode(original_data).decode('utf-8').rstrip('=')
        
        result = JwtParser.decode_base64url(encoded)
        
        assert result == original_data
    
    def test_decode_base64url_with_padding(self):
        """Test decoding base64url data that needs padding."""
        # Create data that will need padding when base64url encoded
        original_data = b"Hi!"
        encoded = base64.urlsafe_b64encode(original_data).decode('utf-8').rstrip('=')
        
        result = JwtParser.decode_base64url(encoded)
        
        assert result == original_data
    
    def test_validate_jwt_structure_valid(self):
        """Test JWT structure validation with valid token."""
        jwt_token = self.create_test_jwt()
        
        # Should not raise any exception
        JwtParser.validate_jwt_structure(jwt_token)
    
    def test_validate_jwt_structure_with_empty_signature(self):
        """Test JWT structure validation with empty signature."""
        header = {"alg": "none"}
        payload = {"sub": "test"}
        
        header_b64 = base64.urlsafe_b64encode(
            json.dumps(header).encode('utf-8')
        ).decode('utf-8').rstrip('=')
        
        payload_b64 = base64.urlsafe_b64encode(
            json.dumps(payload).encode('utf-8')
        ).decode('utf-8').rstrip('=')
        
        jwt_token = f"{header_b64}.{payload_b64}."
        
        # Should not raise any exception
        JwtParser.validate_jwt_structure(jwt_token)


class TestJwtParserErrorCases:
    """Test error cases for JWT parsing."""
    
    def test_parse_none_token(self):
        """Test parsing None token."""
        with pytest.raises(JwtParseError, match="JWT token must be a non-empty string"):
            JwtParser.parse_unverified(None)
    
    def test_parse_empty_token(self):
        """Test parsing empty token."""
        with pytest.raises(JwtParseError, match="JWT token must be a non-empty string"):
            JwtParser.parse_unverified("")
    
    def test_parse_whitespace_token(self):
        """Test parsing whitespace-only token."""
        with pytest.raises(JwtParseError, match="JWT token cannot be empty or whitespace only"):
            JwtParser.parse_unverified("   \t\n  ")
    
    def test_parse_non_string_token(self):
        """Test parsing non-string token."""
        with pytest.raises(JwtParseError, match="JWT token must be a non-empty string"):
            JwtParser.parse_unverified(123)
    
    def test_parse_token_wrong_parts_count(self):
        """Test parsing token with wrong number of parts."""
        with pytest.raises(JwtParseError, match="JWT token must have exactly 3 parts separated by dots"):
            JwtParser.parse_unverified("header.payload")
        
        with pytest.raises(JwtParseError, match="JWT token must have exactly 3 parts separated by dots"):
            JwtParser.parse_unverified("header.payload.signature.extra")
        
        with pytest.raises(JwtParseError, match="JWT token must have exactly 3 parts separated by dots"):
            JwtParser.parse_unverified("single-part")
    
    def test_parse_token_empty_header(self):
        """Test parsing token with empty header."""
        with pytest.raises(JwtParseError, match="JWT header cannot be empty"):
            JwtParser.parse_unverified(".payload.signature")
    
    def test_parse_token_empty_payload(self):
        """Test parsing token with empty payload."""
        with pytest.raises(JwtParseError, match="JWT payload cannot be empty"):
            JwtParser.parse_unverified("header..signature")
    
    def test_parse_token_invalid_base64url_header(self):
        """Test parsing token with invalid base64url in header."""
        # Create a token with invalid base64url padding
        with pytest.raises(JwtParseError, match="Invalid base64url encoding"):
            JwtParser.parse_unverified("invalid!.payload.signature")
    
    def test_parse_token_invalid_base64url_payload(self):
        """Test parsing token with invalid base64url in payload."""
        header = {"alg": "RS256"}
        header_b64 = base64.urlsafe_b64encode(
            json.dumps(header).encode('utf-8')
        ).decode('utf-8').rstrip('=')
        
        # Create a token with invalid base64url content
        with pytest.raises(JwtParseError, match="Invalid base64url encoding"):
            JwtParser.parse_unverified(f"{header_b64}.invalid!.signature")
    
    def test_parse_token_invalid_base64url_signature(self):
        """Test parsing token with invalid base64url in signature."""
        header = {"alg": "RS256"}
        payload = {"sub": "test"}
        
        header_b64 = base64.urlsafe_b64encode(
            json.dumps(header).encode('utf-8')
        ).decode('utf-8').rstrip('=')
        
        payload_b64 = base64.urlsafe_b64encode(
            json.dumps(payload).encode('utf-8')
        ).decode('utf-8').rstrip('=')
        
        # Create a token with invalid base64url content
        with pytest.raises(JwtParseError, match="Invalid base64url encoding"):
            JwtParser.parse_unverified(f"{header_b64}.{payload_b64}.invalid!")
    
    def test_parse_token_invalid_json_header(self):
        """Test parsing token with invalid JSON in header."""
        invalid_json = "invalid-json"
        header_b64 = base64.urlsafe_b64encode(invalid_json.encode('utf-8')).decode('utf-8').rstrip('=')
        payload_b64 = base64.urlsafe_b64encode(b'{"sub":"test"}').decode('utf-8').rstrip('=')
        
        with pytest.raises(JwtParseError, match="JWT part contains invalid JSON"):
            JwtParser.parse_unverified(f"{header_b64}.{payload_b64}.signature")
    
    def test_parse_token_invalid_json_payload(self):
        """Test parsing token with invalid JSON in payload."""
        header_b64 = base64.urlsafe_b64encode(b'{"alg":"RS256"}').decode('utf-8').rstrip('=')
        invalid_json = "invalid-json"
        payload_b64 = base64.urlsafe_b64encode(invalid_json.encode('utf-8')).decode('utf-8').rstrip('=')
        
        with pytest.raises(JwtParseError, match="JWT part contains invalid JSON"):
            JwtParser.parse_unverified(f"{header_b64}.{payload_b64}.signature")
    
    def test_parse_token_non_object_header(self):
        """Test parsing token with non-object header."""
        header_b64 = base64.urlsafe_b64encode(b'"string-header"').decode('utf-8').rstrip('=')
        payload_b64 = base64.urlsafe_b64encode(b'{"sub":"test"}').decode('utf-8').rstrip('=')
        
        with pytest.raises(JwtParseError, match="JWT header must be a JSON object"):
            JwtParser.parse_unverified(f"{header_b64}.{payload_b64}.signature")
    
    def test_parse_token_non_object_payload(self):
        """Test parsing token with non-object payload."""
        header_b64 = base64.urlsafe_b64encode(b'{"alg":"RS256"}').decode('utf-8').rstrip('=')
        payload_b64 = base64.urlsafe_b64encode(b'"string-payload"').decode('utf-8').rstrip('=')
        
        with pytest.raises(JwtParseError, match="JWT payload must be a JSON object"):
            JwtParser.parse_unverified(f"{header_b64}.{payload_b64}.signature")
    
    def test_parse_token_missing_algorithm(self):
        """Test parsing token with missing algorithm in header."""
        header = {"typ": "JWT"}  # Missing 'alg' field
        header_b64 = base64.urlsafe_b64encode(
            json.dumps(header).encode('utf-8')
        ).decode('utf-8').rstrip('=')
        payload_b64 = base64.urlsafe_b64encode(b'{"sub":"test"}').decode('utf-8').rstrip('=')
        
        with pytest.raises(JwtParseError, match="JWT header must contain 'alg' \\(algorithm\\) field"):
            JwtParser.parse_unverified(f"{header_b64}.{payload_b64}.signature")
    
    def test_parse_token_non_string_algorithm(self):
        """Test parsing token with non-string algorithm."""
        header = {"alg": 123}  # Non-string algorithm
        header_b64 = base64.urlsafe_b64encode(
            json.dumps(header).encode('utf-8')
        ).decode('utf-8').rstrip('=')
        payload_b64 = base64.urlsafe_b64encode(b'{"sub":"test"}').decode('utf-8').rstrip('=')
        
        with pytest.raises(JwtParseError, match="JWT header 'alg' field must be a string"):
            JwtParser.parse_unverified(f"{header_b64}.{payload_b64}.signature")
    
    def test_parse_token_empty_algorithm(self):
        """Test parsing token with empty algorithm."""
        header = {"alg": ""}  # Empty algorithm
        header_b64 = base64.urlsafe_b64encode(
            json.dumps(header).encode('utf-8')
        ).decode('utf-8').rstrip('=')
        payload_b64 = base64.urlsafe_b64encode(b'{"sub":"test"}').decode('utf-8').rstrip('=')
        
        with pytest.raises(JwtParseError, match="JWT header 'alg' field cannot be empty"):
            JwtParser.parse_unverified(f"{header_b64}.{payload_b64}.signature")
    
    def test_parse_token_invalid_utf8_header(self):
        """Test parsing token with invalid UTF-8 in header."""
        # Create invalid UTF-8 bytes
        invalid_utf8 = b'\xff\xfe'
        header_b64 = base64.urlsafe_b64encode(invalid_utf8).decode('utf-8').rstrip('=')
        payload_b64 = base64.urlsafe_b64encode(b'{"sub":"test"}').decode('utf-8').rstrip('=')
        
        with pytest.raises(JwtParseError, match="JWT part contains invalid UTF-8 data"):
            JwtParser.parse_unverified(f"{header_b64}.{payload_b64}.signature")
    
    def test_parse_token_invalid_utf8_payload(self):
        """Test parsing token with invalid UTF-8 in payload."""
        header_b64 = base64.urlsafe_b64encode(b'{"alg":"RS256"}').decode('utf-8').rstrip('=')
        # Create invalid UTF-8 bytes
        invalid_utf8 = b'\xff\xfe'
        payload_b64 = base64.urlsafe_b64encode(invalid_utf8).decode('utf-8').rstrip('=')
        
        with pytest.raises(JwtParseError, match="JWT part contains invalid UTF-8 data"):
            JwtParser.parse_unverified(f"{header_b64}.{payload_b64}.signature")
    
    def test_decode_jwt_part_empty(self):
        """Test decoding empty JWT part."""
        with pytest.raises(JwtParseError, match="JWT part cannot be empty"):
            JwtParser.decode_jwt_part("")
    
    def test_decode_jwt_part_invalid_base64url(self):
        """Test decoding JWT part with invalid base64url."""
        with pytest.raises(JwtParseError, match="Invalid base64url encoding"):
            JwtParser.decode_jwt_part("invalid@base64")
    
    def test_decode_jwt_part_invalid_json(self):
        """Test decoding JWT part with invalid JSON."""
        invalid_json = "not-json"
        encoded = base64.urlsafe_b64encode(invalid_json.encode('utf-8')).decode('utf-8').rstrip('=')
        
        with pytest.raises(JwtParseError, match="JWT part contains invalid JSON"):
            JwtParser.decode_jwt_part(encoded)
    
    def test_decode_jwt_part_invalid_utf8(self):
        """Test decoding JWT part with invalid UTF-8."""
        invalid_utf8 = b'\xff\xfe'
        encoded = base64.urlsafe_b64encode(invalid_utf8).decode('utf-8').rstrip('=')
        
        with pytest.raises(JwtParseError, match="JWT part contains invalid UTF-8 data"):
            JwtParser.decode_jwt_part(encoded)
    
    def test_decode_base64url_empty(self):
        """Test decoding empty base64url data."""
        with pytest.raises(JwtParseError, match="Base64url data cannot be empty"):
            JwtParser.decode_base64url("")
    
    def test_decode_base64url_invalid_characters(self):
        """Test decoding base64url with invalid characters."""
        with pytest.raises(JwtParseError, match="Invalid base64url encoding"):
            JwtParser.decode_base64url("invalid@characters")
    
    def test_validate_jwt_structure_none(self):
        """Test JWT structure validation with None."""
        with pytest.raises(JwtParseError, match="JWT token must be a non-empty string"):
            JwtParser.validate_jwt_structure(None)
    
    def test_validate_jwt_structure_empty(self):
        """Test JWT structure validation with empty string."""
        with pytest.raises(JwtParseError, match="JWT token must be a non-empty string"):
            JwtParser.validate_jwt_structure("")
    
    def test_validate_jwt_structure_wrong_parts(self):
        """Test JWT structure validation with wrong number of parts."""
        with pytest.raises(JwtParseError, match="JWT token must have exactly 3 parts separated by dots"):
            JwtParser.validate_jwt_structure("header.payload")
    
    def test_validate_jwt_structure_empty_header(self):
        """Test JWT structure validation with empty header."""
        with pytest.raises(JwtParseError, match="JWT header cannot be empty"):
            JwtParser.validate_jwt_structure(".payload.signature")
    
    def test_validate_jwt_structure_empty_payload(self):
        """Test JWT structure validation with empty payload."""
        with pytest.raises(JwtParseError, match="JWT payload cannot be empty"):
            JwtParser.validate_jwt_structure("header..signature")
    
    def test_validate_jwt_structure_invalid_characters_header(self):
        """Test JWT structure validation with invalid characters in header."""
        with pytest.raises(JwtParseError, match="JWT header contains invalid base64url characters"):
            JwtParser.validate_jwt_structure("invalid@header.payload.signature")
    
    def test_validate_jwt_structure_invalid_characters_payload(self):
        """Test JWT structure validation with invalid characters in payload."""
        with pytest.raises(JwtParseError, match="JWT payload contains invalid base64url characters"):
            JwtParser.validate_jwt_structure("header.invalid@payload.signature")
    
    def test_validate_jwt_structure_invalid_characters_signature(self):
        """Test JWT structure validation with invalid characters in signature."""
        with pytest.raises(JwtParseError, match="JWT signature contains invalid base64url characters"):
            JwtParser.validate_jwt_structure("header.payload.invalid@signature")


class TestJwtParserEdgeCases:
    """Test edge cases for JWT parsing."""
    
    def test_parse_jwt_with_whitespace(self):
        """Test parsing JWT with surrounding whitespace."""
        header = {"alg": "RS256"}
        payload = {"sub": "test"}
        jwt_token = TestJwtParser().create_test_jwt(header, payload)
        
        # Add whitespace
        jwt_with_whitespace = f"  \t{jwt_token}\n  "
        
        result = JwtParser.parse_unverified(jwt_with_whitespace)
        
        assert result.header == header
        assert result.payload == payload
        assert result.raw_token == jwt_token  # Should be trimmed
    
    def test_parse_jwt_with_unicode_content(self):
        """Test parsing JWT with Unicode content."""
        header = {"alg": "RS256", "typ": "JWT"}
        payload = {"name": "José María", "city": "São Paulo", "emoji": "🚀"}
        jwt_token = TestJwtParser().create_test_jwt(header, payload)
        
        result = JwtParser.parse_unverified(jwt_token)
        
        assert result.header == header
        assert result.payload == payload
    
    def test_parse_jwt_with_special_characters_in_base64url(self):
        """Test parsing JWT that results in base64url with special characters."""
        # Create content that will result in base64url with - and _ characters
        header = {"alg": "RS256", "special": "?>"}
        payload = {"data": "?>?"}
        jwt_token = TestJwtParser().create_test_jwt(header, payload)
        
        # Verify the token contains base64url special characters
        assert '-' in jwt_token or '_' in jwt_token
        
        result = JwtParser.parse_unverified(jwt_token)
        
        assert result.header == header
        assert result.payload == payload
    
    def test_parse_jwt_with_large_payload(self):
        """Test parsing JWT with large payload."""
        header = {"alg": "RS256"}
        # Create a large payload
        payload = {
            "sub": "1234567890",
            "large_data": "x" * 10000,  # 10KB of data
            "array": list(range(1000)),
            "nested": {
                "level1": {
                    "level2": {
                        "level3": "deep_value"
                    }
                }
            }
        }
        jwt_token = TestJwtParser().create_test_jwt(header, payload)
        
        result = JwtParser.parse_unverified(jwt_token)
        
        assert result.header == header
        assert result.payload == payload
    
    def test_parse_jwt_with_numeric_values(self):
        """Test parsing JWT with various numeric values."""
        header = {"alg": "RS256"}
        payload = {
            "int": 123,
            "float": 123.456,
            "negative": -789,
            "zero": 0,
            "exp": 1516239022,
            "iat": 1516239022,
            "nbf": 1516239022
        }
        jwt_token = TestJwtParser().create_test_jwt(header, payload)
        
        result = JwtParser.parse_unverified(jwt_token)
        
        assert result.header == header
        assert result.payload == payload
    
    def test_parse_jwt_with_boolean_and_null_values(self):
        """Test parsing JWT with boolean and null values."""
        header = {"alg": "RS256"}
        payload = {
            "active": True,
            "disabled": False,
            "optional": None,
            "empty_string": "",
            "empty_array": [],
            "empty_object": {}
        }
        jwt_token = TestJwtParser().create_test_jwt(header, payload)
        
        result = JwtParser.parse_unverified(jwt_token)
        
        assert result.header == header
        assert result.payload == payload
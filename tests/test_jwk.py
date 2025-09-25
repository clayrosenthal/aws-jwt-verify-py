"""
Tests for JWK (JSON Web Key) functionality.

This module tests JWK parsing, validation, and key operations.
"""

import pytest
from unittest.mock import Mock

from aws_jwt_verify.models import JwkKey
from aws_jwt_verify.exceptions import JwkInvalidError


class TestJwkKey:
    """Test JwkKey class functionality."""
    
    def test_rsa_jwk_creation(self):
        """Test creating RSA JWK."""
        jwk_data = {
            "kty": "RSA",
            "kid": "test-key-id",
            "use": "sig",
            "alg": "RS256",
            "n": "test-modulus",
            "e": "AQAB"
        }
        
        jwk = JwkKey(
            kty="RSA",
            kid="test-key-id",
            use="sig",
            alg="RS256",
            n="test-modulus",
            e="AQAB",
            raw_jwk=jwk_data
        )
        
        assert jwk.kty == "RSA"
        assert jwk.kid == "test-key-id"
        assert jwk.use == "sig"
        assert jwk.alg == "RS256"
        assert jwk.n == "test-modulus"
        assert jwk.e == "AQAB"
        assert jwk.raw_jwk == jwk_data
    
    def test_ec_jwk_creation(self):
        """Test creating EC JWK."""
        jwk_data = {
            "kty": "EC",
            "kid": "test-ec-key",
            "use": "sig",
            "alg": "ES256",
            "crv": "P-256",
            "x": "test-x",
            "y": "test-y"
        }
        
        jwk = JwkKey(
            kty="EC",
            kid="test-ec-key",
            use="sig",
            alg="ES256",
            crv="P-256",
            x="test-x",
            y="test-y",
            raw_jwk=jwk_data
        )
        
        assert jwk.kty == "EC"
        assert jwk.crv == "P-256"
        assert jwk.x == "test-x"
        assert jwk.y == "test-y"
    
    def test_jwk_validation_missing_required_fields(self):
        """Test JWK validation with missing required fields."""
        with pytest.raises(JwkInvalidError, match="Missing required field"):
            JwkKey(
                kty="RSA",
                # Missing kid
                use="sig",
                alg="RS256",
                raw_jwk={}
            )
    
    def test_jwk_validation_invalid_key_type(self):
        """Test JWK validation with invalid key type."""
        with pytest.raises(JwkInvalidError, match="Unsupported key type"):
            JwkKey(
                kty="INVALID",
                kid="test-key",
                use="sig",
                alg="RS256",
                raw_jwk={}
            )
    
    def test_jwk_string_representation(self):
        """Test JWK string representation."""
        jwk = JwkKey(
            kty="RSA",
            kid="test-key-id",
            use="sig",
            alg="RS256",
            n="test-modulus",
            e="AQAB",
            raw_jwk={}
        )
        
        jwk_str = str(jwk)
        assert "RSA" in jwk_str
        assert "test-key-id" in jwk_str
        assert "RS256" in jwk_str
"""
Unit tests for JWT signature verification.

This module contains comprehensive tests for the SignatureVerifier class,
including test vectors for all supported algorithms and security validations.
"""

import base64
import json
import pytest
from unittest.mock import patch, MagicMock

from cryptography.hazmat.primitives import hashes, serialization

from aws_jwt_verify.signature_verifier import SignatureVerifier
from aws_jwt_verify.models import ParsedJwt
from aws_jwt_verify.exceptions import (
    JwtSignatureError, JwtAlgorithmError, JwkInvalidError
)


class TestSignatureVerifier:
    """Test cases for SignatureVerifier class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.verifier = SignatureVerifier()
    
    def test_supported_algorithms(self):
        """Test that all expected algorithms are supported."""
        expected_algorithms = {
            "RS256", "RS384", "RS512",
            "ES256", "ES384", "ES512", 
            "Ed25519", "Ed448"
        }
        
        assert SignatureVerifier.get_supported_algorithms() == expected_algorithms
        
        for algorithm in expected_algorithms:
            assert SignatureVerifier.is_algorithm_supported(algorithm)
        
        # Test unsupported algorithms
        unsupported = ["HS256", "HS384", "HS512", "none", "RS128", "ES128"]
        for algorithm in unsupported:
            assert not SignatureVerifier.is_algorithm_supported(algorithm)
    
    def test_validate_algorithm_rejects_none(self):
        """Test that 'none' algorithm is rejected."""
        jwk = {"kty": "RSA", "kid": "test"}
        
        with pytest.raises(JwtAlgorithmError) as exc_info:
            self.verifier._validate_algorithm("none", jwk)
        
        assert "Algorithm 'none' is not allowed" in str(exc_info.value)
        assert exc_info.value.algorithm == "none"
    
    def test_validate_algorithm_rejects_symmetric(self):
        """Test that symmetric algorithms are rejected."""
        jwk = {"kty": "oct", "kid": "test"}
        symmetric_algorithms = ["HS256", "HS384", "HS512"]
        
        for algorithm in symmetric_algorithms:
            with pytest.raises(JwtAlgorithmError) as exc_info:
                self.verifier._validate_algorithm(algorithm, jwk)
            
            assert f"Symmetric algorithm '{algorithm}' is not allowed" in str(exc_info.value)
            assert exc_info.value.algorithm == algorithm
    
    def test_validate_algorithm_rejects_unsupported(self):
        """Test that unsupported algorithms are rejected."""
        jwk = {"kty": "RSA", "kid": "test"}
        unsupported_algorithms = ["RS128", "ES128", "PS256", "unknown"]
        
        for algorithm in unsupported_algorithms:
            with pytest.raises(JwtAlgorithmError) as exc_info:
                self.verifier._validate_algorithm(algorithm, jwk)
            
            assert f"Unsupported algorithm: {algorithm}" in str(exc_info.value)
            assert exc_info.value.algorithm == algorithm
    
    def test_validate_algorithm_checks_jwk_algorithm_match(self):
        """Test that JWK algorithm must match JWT algorithm."""
        jwk = {"kty": "RSA", "kid": "test", "alg": "RS256"}
        
        # Should pass when algorithms match
        self.verifier._validate_algorithm("RS256", jwk)
        
        # Should fail when algorithms don't match
        with pytest.raises(JwtAlgorithmError) as exc_info:
            self.verifier._validate_algorithm("RS384", jwk)
        
        assert "JWK algorithm 'RS256' does not match JWT algorithm 'RS384'" in str(exc_info.value)
    
    def test_validate_algorithm_allows_missing_jwk_algorithm(self):
        """Test that missing JWK algorithm is allowed."""
        jwk = {"kty": "RSA", "kid": "test"}  # No 'alg' field
        
        # Should pass when JWK doesn't specify algorithm
        self.verifier._validate_algorithm("RS256", jwk)
    
    def test_validate_algorithm_empty_algorithm(self):
        """Test that empty algorithm is rejected."""
        jwk = {"kty": "RSA", "kid": "test"}
        
        with pytest.raises(JwtAlgorithmError) as exc_info:
            self.verifier._validate_algorithm("", jwk)
        
        assert "JWT algorithm cannot be empty" in str(exc_info.value)
    
    def test_decode_base64url_valid(self):
        """Test base64url decoding with valid input."""
        # Test cases with and without padding
        test_cases = [
            ("SGVsbG8", b"Hello"),
            ("SGVsbG8gV29ybGQ", b"Hello World"),
            ("", b""),  # Empty string should work
        ]
        
        for encoded, expected in test_cases[:-1]:  # Skip empty string test
            result = self.verifier._decode_base64url(encoded)
            assert result == expected
    
    def test_decode_base64url_empty_string(self):
        """Test base64url decoding with empty string."""
        with pytest.raises(ValueError) as exc_info:
            self.verifier._decode_base64url("")
        
        assert "Base64url data cannot be empty" in str(exc_info.value)
    
    def test_decode_base64url_invalid(self):
        """Test base64url decoding with invalid input."""
        invalid_inputs = ["@#$%", "SGVsbG8@"]
        
        for invalid_input in invalid_inputs:
            with pytest.raises(ValueError):
                self.verifier._decode_base64url(invalid_input)


class TestRSASignatureVerification:
    """Test cases for RSA signature verification."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.verifier = SignatureVerifier()
        
        # Test RSA JWK (2048-bit key)
        self.rsa_jwk = {
            "kty": "RSA",
            "kid": "test-rsa-key",
            "use": "sig",
            "alg": "RS256",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            "e": "AQAB"
        }
        
        # Valid JWT components for testing
        self.jwt_header = {"alg": "RS256", "typ": "JWT", "kid": "test-rsa-key"}
        self.jwt_payload = {"sub": "1234567890", "name": "John Doe", "iat": 1516239022}
        
        # Create base64url encoded components
        self.header_b64 = self._encode_base64url(json.dumps(self.jwt_header, separators=(',', ':')))
        self.payload_b64 = self._encode_base64url(json.dumps(self.jwt_payload, separators=(',', ':')))
        
        # Mock signature (we'll mock the verification)
        self.signature = b"mock_signature"
        self.signature_b64 = self._encode_base64url(self.signature)
        
        self.parsed_jwt = ParsedJwt(
            header=self.jwt_header,
            payload=self.jwt_payload,
            signature=self.signature,
            raw_token=f"{self.header_b64}.{self.payload_b64}.{self.signature_b64}",
            header_b64=self.header_b64,
            payload_b64=self.payload_b64,
            signature_b64=self.signature_b64
        )
    
    def _encode_base64url(self, data):
        """Helper to encode data as base64url."""
        if isinstance(data, str):
            data = data.encode('utf-8')
        encoded = base64.urlsafe_b64encode(data).decode('ascii')
        return encoded.rstrip('=')
    
    def test_rsa_signature_verification_invalid_key_type(self):
        """Test RSA verification with invalid key type."""
        invalid_jwk = {"kty": "EC", "kid": "test"}
        
        with pytest.raises(JwkInvalidError) as exc_info:
            self.verifier._verify_rsa_signature(b"message", b"signature", invalid_jwk, "RS256")
        
        assert "Expected RSA key type, got: EC" in str(exc_info.value)
    
    def test_rsa_signature_verification_missing_parameters(self):
        """Test RSA verification with missing parameters."""
        # Missing 'n' parameter
        invalid_jwk = {"kty": "RSA", "kid": "test", "e": "AQAB"}
        
        with pytest.raises(JwkInvalidError) as exc_info:
            self.verifier._verify_rsa_signature(b"message", b"signature", invalid_jwk, "RS256")
        
        assert "RSA JWK must contain 'n' (modulus) and 'e' (exponent)" in str(exc_info.value)
        
        # Missing 'e' parameter
        invalid_jwk = {"kty": "RSA", "kid": "test", "n": "test"}
        
        with pytest.raises(JwkInvalidError) as exc_info:
            self.verifier._verify_rsa_signature(b"message", b"signature", invalid_jwk, "RS256")
        
        assert "RSA JWK must contain 'n' (modulus) and 'e' (exponent)" in str(exc_info.value)
    
    @patch('aws_jwt_verify.signature_verifier.rsa.RSAPublicNumbers')
    def test_rsa_signature_verification_success(self, mock_rsa_numbers):
        """Test successful RSA signature verification."""
        # Mock the RSA verification
        mock_public_key = MagicMock()
        mock_public_key.verify.return_value = None  # No exception means success
        mock_rsa_numbers.return_value.public_key.return_value = mock_public_key
        
        result = self.verifier._verify_rsa_signature(
            b"test_message", b"test_signature", self.rsa_jwk, "RS256"
        )
        
        assert result is True
        mock_public_key.verify.assert_called_once()
    
    @patch('aws_jwt_verify.signature_verifier.rsa.RSAPublicNumbers')
    def test_rsa_signature_verification_failure(self, mock_rsa_numbers):
        """Test failed RSA signature verification."""
        from cryptography.exceptions import InvalidSignature
        
        # Mock the RSA verification to raise InvalidSignature
        mock_public_key = MagicMock()
        mock_public_key.verify.side_effect = InvalidSignature("verification failed")
        mock_rsa_numbers.return_value.public_key.return_value = mock_public_key
        
        result = self.verifier._verify_rsa_signature(
            b"test_message", b"test_signature", self.rsa_jwk, "RS256"
        )
        
        assert result is False


class TestECDSASignatureVerification:
    """Test cases for ECDSA signature verification."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.verifier = SignatureVerifier()
        
        # Test ECDSA JWK (P-256 curve)
        self.ecdsa_jwk = {
            "kty": "EC",
            "kid": "test-ec-key",
            "use": "sig",
            "alg": "ES256",
            "crv": "P-256",
            "x": "WKn-ZIGevcwGIyyrzFoZNBdaq9_TsqzGHwHitJBcBmXQ",
            "y": "y77As5vbZdIh6AzlHgDz-bBz6-jhRlq0RO-M_fkS1A8"
        }
    
    def test_ecdsa_signature_verification_invalid_key_type(self):
        """Test ECDSA verification with invalid key type."""
        invalid_jwk = {"kty": "RSA", "kid": "test"}
        
        with pytest.raises(JwkInvalidError) as exc_info:
            self.verifier._verify_ecdsa_signature(b"message", b"signature", invalid_jwk, "ES256")
        
        assert "Expected EC key type, got: RSA" in str(exc_info.value)
    
    def test_ecdsa_signature_verification_missing_parameters(self):
        """Test ECDSA verification with missing parameters."""
        # Missing 'x' parameter
        invalid_jwk = {"kty": "EC", "kid": "test", "y": "test", "crv": "P-256"}
        
        with pytest.raises(JwkInvalidError) as exc_info:
            self.verifier._verify_ecdsa_signature(b"message", b"signature", invalid_jwk, "ES256")
        
        assert "EC JWK must contain 'x', 'y', and 'crv' parameters" in str(exc_info.value)
    
    def test_ecdsa_signature_verification_wrong_curve(self):
        """Test ECDSA verification with wrong curve for algorithm."""
        wrong_curve_jwk = {
            "kty": "EC",
            "kid": "test",
            "x": "test",
            "y": "test", 
            "crv": "P-384"  # Wrong curve for ES256
        }
        
        with pytest.raises(JwkInvalidError) as exc_info:
            self.verifier._verify_ecdsa_signature(b"message", b"signature", wrong_curve_jwk, "ES256")
        
        assert "Algorithm ES256 requires curve P-256, got: P-384" in str(exc_info.value)
    
    @patch('aws_jwt_verify.signature_verifier.ec.EllipticCurvePublicNumbers')
    def test_ecdsa_signature_verification_success(self, mock_ec_numbers):
        """Test successful ECDSA signature verification."""
        # Mock the ECDSA verification
        mock_public_key = MagicMock()
        mock_public_key.verify.return_value = None  # No exception means success
        mock_ec_numbers.return_value.public_key.return_value = mock_public_key
        
        result = self.verifier._verify_ecdsa_signature(
            b"test_message", b"test_signature", self.ecdsa_jwk, "ES256"
        )
        
        assert result is True
        mock_public_key.verify.assert_called_once()
    
    @patch('aws_jwt_verify.signature_verifier.ec.EllipticCurvePublicNumbers')
    def test_ecdsa_signature_verification_failure(self, mock_ec_numbers):
        """Test failed ECDSA signature verification."""
        from cryptography.exceptions import InvalidSignature
        
        # Mock the ECDSA verification to raise InvalidSignature
        mock_public_key = MagicMock()
        mock_public_key.verify.side_effect = InvalidSignature("verification failed")
        mock_ec_numbers.return_value.public_key.return_value = mock_public_key
        
        result = self.verifier._verify_ecdsa_signature(
            b"test_message", b"test_signature", self.ecdsa_jwk, "ES256"
        )
        
        assert result is False


class TestEdDSASignatureVerification:
    """Test cases for EdDSA signature verification."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.verifier = SignatureVerifier()
        
        # Test Ed25519 JWK
        self.ed25519_jwk = {
            "kty": "OKP",
            "kid": "test-ed25519-key",
            "use": "sig",
            "alg": "Ed25519",
            "crv": "Ed25519",
            "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
        }
        
        # Test Ed448 JWK
        self.ed448_jwk = {
            "kty": "OKP",
            "kid": "test-ed448-key",
            "use": "sig",
            "alg": "Ed448",
            "crv": "Ed448",
            "x": "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180"
        }
    
    def test_eddsa_signature_verification_invalid_key_type(self):
        """Test EdDSA verification with invalid key type."""
        invalid_jwk = {"kty": "RSA", "kid": "test"}
        
        with pytest.raises(JwkInvalidError) as exc_info:
            self.verifier._verify_eddsa_signature(b"message", b"signature", invalid_jwk, "Ed25519")
        
        assert "Expected OKP key type, got: RSA" in str(exc_info.value)
    
    def test_eddsa_signature_verification_missing_parameters(self):
        """Test EdDSA verification with missing parameters."""
        # Missing 'x' parameter
        invalid_jwk = {"kty": "OKP", "kid": "test", "crv": "Ed25519"}
        
        with pytest.raises(JwkInvalidError) as exc_info:
            self.verifier._verify_eddsa_signature(b"message", b"signature", invalid_jwk, "Ed25519")
        
        assert "OKP JWK must contain 'x' and 'crv' parameters" in str(exc_info.value)
    
    def test_eddsa_signature_verification_wrong_curve(self):
        """Test EdDSA verification with wrong curve for algorithm."""
        wrong_curve_jwk = {
            "kty": "OKP",
            "kid": "test",
            "x": "test",
            "crv": "Ed448"  # Wrong curve for Ed25519
        }
        
        with pytest.raises(JwkInvalidError) as exc_info:
            self.verifier._verify_eddsa_signature(b"message", b"signature", wrong_curve_jwk, "Ed25519")
        
        assert "Algorithm Ed25519 requires curve Ed25519, got: Ed448" in str(exc_info.value)
    
    @patch('aws_jwt_verify.signature_verifier.ed25519.Ed25519PublicKey')
    def test_ed25519_signature_verification_success(self, mock_ed25519):
        """Test successful Ed25519 signature verification."""
        # Mock the Ed25519 verification
        mock_public_key = MagicMock()
        mock_public_key.verify.return_value = None  # No exception means success
        mock_ed25519.from_public_bytes.return_value = mock_public_key
        
        result = self.verifier._verify_eddsa_signature(
            b"test_message", b"test_signature", self.ed25519_jwk, "Ed25519"
        )
        
        assert result is True
        mock_public_key.verify.assert_called_once()
    
    @patch('aws_jwt_verify.signature_verifier.ed448.Ed448PublicKey')
    def test_ed448_signature_verification_success(self, mock_ed448):
        """Test successful Ed448 signature verification."""
        # Mock the Ed448 verification
        mock_public_key = MagicMock()
        mock_public_key.verify.return_value = None  # No exception means success
        mock_ed448.from_public_bytes.return_value = mock_public_key
        
        result = self.verifier._verify_eddsa_signature(
            b"test_message", b"test_signature", self.ed448_jwk, "Ed448"
        )
        
        assert result is True
        mock_public_key.verify.assert_called_once()
    
    @patch('aws_jwt_verify.signature_verifier.ed25519.Ed25519PublicKey')
    def test_eddsa_signature_verification_failure(self, mock_ed25519):
        """Test failed EdDSA signature verification."""
        from cryptography.exceptions import InvalidSignature
        
        # Mock the EdDSA verification to raise InvalidSignature
        mock_public_key = MagicMock()
        mock_public_key.verify.side_effect = InvalidSignature("verification failed")
        mock_ed25519.from_public_bytes.return_value = mock_public_key
        
        result = self.verifier._verify_eddsa_signature(
            b"test_message", b"test_signature", self.ed25519_jwk, "Ed25519"
        )
        
        assert result is False


class TestSignatureVerifierIntegration:
    """Integration tests for SignatureVerifier."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.verifier = SignatureVerifier()
    
    def test_verify_signature_algorithm_validation(self):
        """Test that verify_signature validates algorithms properly."""
        # Create a parsed JWT with unsupported algorithm
        parsed_jwt = ParsedJwt(
            header={"alg": "HS256", "typ": "JWT"},
            payload={"sub": "test"},
            signature=b"signature",
            raw_token="header.payload.signature",
            header_b64="header",
            payload_b64="payload",
            signature_b64="signature"
        )
        
        jwk = {"kty": "oct", "kid": "test"}
        
        with pytest.raises(JwtAlgorithmError):
            self.verifier.verify_signature(parsed_jwt, jwk)
    
    @patch('aws_jwt_verify.signature_verifier.SignatureVerifier._verify_rsa_signature')
    def test_verify_signature_rsa_dispatch(self, mock_rsa_verify):
        """Test that RSA algorithms are dispatched correctly."""
        mock_rsa_verify.return_value = True
        
        parsed_jwt = ParsedJwt(
            header={"alg": "RS256", "typ": "JWT"},
            payload={"sub": "test"},
            signature=b"signature",
            raw_token="header.payload.signature",
            header_b64="header",
            payload_b64="payload",
            signature_b64="signature"
        )
        
        jwk = {"kty": "RSA", "kid": "test", "n": "test", "e": "AQAB"}
        
        result = self.verifier.verify_signature(parsed_jwt, jwk)
        
        assert result is True
        mock_rsa_verify.assert_called_once()
    
    @patch('aws_jwt_verify.signature_verifier.SignatureVerifier._verify_ecdsa_signature')
    def test_verify_signature_ecdsa_dispatch(self, mock_ecdsa_verify):
        """Test that ECDSA algorithms are dispatched correctly."""
        mock_ecdsa_verify.return_value = True
        
        parsed_jwt = ParsedJwt(
            header={"alg": "ES256", "typ": "JWT"},
            payload={"sub": "test"},
            signature=b"signature",
            raw_token="header.payload.signature",
            header_b64="header",
            payload_b64="payload",
            signature_b64="signature"
        )
        
        jwk = {"kty": "EC", "kid": "test", "x": "test", "y": "test", "crv": "P-256"}
        
        result = self.verifier.verify_signature(parsed_jwt, jwk)
        
        assert result is True
        mock_ecdsa_verify.assert_called_once()
    
    @patch('aws_jwt_verify.signature_verifier.SignatureVerifier._verify_eddsa_signature')
    def test_verify_signature_eddsa_dispatch(self, mock_eddsa_verify):
        """Test that EdDSA algorithms are dispatched correctly."""
        mock_eddsa_verify.return_value = True
        
        parsed_jwt = ParsedJwt(
            header={"alg": "Ed25519", "typ": "JWT"},
            payload={"sub": "test"},
            signature=b"signature",
            raw_token="header.payload.signature",
            header_b64="header",
            payload_b64="payload",
            signature_b64="signature"
        )
        
        jwk = {"kty": "OKP", "kid": "test", "x": "test", "crv": "Ed25519"}
        
        result = self.verifier.verify_signature(parsed_jwt, jwk)
        
        assert result is True
        mock_eddsa_verify.assert_called_once()
    
    def test_verify_signature_creates_correct_signing_input(self):
        """Test that signing input is created correctly."""
        with patch.object(self.verifier, '_verify_rsa_signature') as mock_rsa:
            mock_rsa.return_value = True
            
            parsed_jwt = ParsedJwt(
                header={"alg": "RS256", "typ": "JWT"},
                payload={"sub": "test"},
                signature=b"signature",
                raw_token="header.payload.signature",
                header_b64="test_header",
                payload_b64="test_payload",
                signature_b64="signature"
            )
            
            jwk = {"kty": "RSA", "kid": "test", "n": "test", "e": "AQAB"}
            
            self.verifier.verify_signature(parsed_jwt, jwk)
            
            # Check that the signing input was created correctly
            call_args = mock_rsa.call_args[0]
            signing_input = call_args[0]
            assert signing_input == b"test_header.test_payload"


@pytest.mark.parametrize("algorithm,expected_curve", [
    ("ES256", "P-256"),
    ("ES384", "P-384"),
    ("ES512", "P-521"),
])
def test_ecdsa_curve_mapping(algorithm, expected_curve):
    """Test ECDSA algorithm to curve mapping."""
    assert SignatureVerifier.ECDSA_CURVE_MAP[algorithm] == expected_curve


@pytest.mark.parametrize("algorithm", [
    "RS256", "RS384", "RS512",
    "ES256", "ES384", "ES512"
])
def test_algorithm_hash_mapping(algorithm):
    """Test that all RSA and ECDSA algorithms have hash mappings."""
    assert algorithm in SignatureVerifier.ALGORITHM_HASH_MAP


def test_ec_curve_mapping():
    """Test EC curve name to cryptography curve mapping."""
    from cryptography.hazmat.primitives.asymmetric import ec
    
    expected_curves = {
        "P-256": ec.SECP256R1,
        "P-384": ec.SECP384R1,
        "P-521": ec.SECP521R1
    }
    
    for curve_name, expected_curve_class in expected_curves.items():
        curve = SignatureVerifier.EC_CURVE_MAP[curve_name]
        assert isinstance(curve, expected_curve_class)


class TestSignatureVerifierRealCrypto:
    """Test cases using real cryptographic operations for more comprehensive testing."""
    
    def setup_method(self):
        """Set up test fixtures with real cryptographic keys."""
        self.verifier = SignatureVerifier()
    
    def test_rsa_signature_with_real_key(self):
        """Test RSA signature verification with a real key and signature."""
        from cryptography.hazmat.primitives.asymmetric import rsa, padding
        from cryptography.hazmat.primitives import hashes
        import json
        
        # Generate a real RSA key pair for testing
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )
        public_key = private_key.public_key()
        
        # Get public key components
        public_numbers = public_key.public_numbers()
        n = public_numbers.n
        e = public_numbers.e
        
        # Convert to base64url
        n_bytes = n.to_bytes((n.bit_length() + 7) // 8, byteorder='big')
        e_bytes = e.to_bytes((e.bit_length() + 7) // 8, byteorder='big')
        
        n_b64 = self._encode_base64url(n_bytes)
        e_b64 = self._encode_base64url(e_bytes)
        
        # Create JWK
        jwk = {
            "kty": "RSA",
            "kid": "test-key",
            "alg": "RS256",
            "n": n_b64,
            "e": e_b64
        }
        
        # Create test message
        message = b"test.message"
        
        # Sign the message
        signature = private_key.sign(
            message,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        
        # Create parsed JWT
        parsed_jwt = ParsedJwt(
            header={"alg": "RS256", "typ": "JWT"},
            payload={"sub": "test"},
            signature=signature,
            raw_token="header.payload.signature",
            header_b64="test",
            payload_b64="message",
            signature_b64="signature"
        )
        
        # Verify signature
        result = self.verifier.verify_signature(parsed_jwt, jwk)
        assert result is True
        
        # Test with wrong signature
        wrong_signature = b"wrong_signature_bytes_here_123456789"
        parsed_jwt_wrong = ParsedJwt(
            header={"alg": "RS256", "typ": "JWT"},
            payload={"sub": "test"},
            signature=wrong_signature,
            raw_token="header.payload.signature",
            header_b64="test",
            payload_b64="message",
            signature_b64="signature"
        )
        
        result = self.verifier.verify_signature(parsed_jwt_wrong, jwk)
        assert result is False
    
    def test_ecdsa_signature_with_real_key(self):
        """Test ECDSA signature verification with a real key and signature."""
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import hashes
        
        # Generate a real ECDSA key pair for testing
        private_key = ec.generate_private_key(ec.SECP256R1())
        public_key = private_key.public_key()
        
        # Get public key components
        public_numbers = public_key.public_numbers()
        x = public_numbers.x
        y = public_numbers.y
        
        # Convert to base64url (32 bytes for P-256)
        x_bytes = x.to_bytes(32, byteorder='big')
        y_bytes = y.to_bytes(32, byteorder='big')
        
        x_b64 = self._encode_base64url(x_bytes)
        y_b64 = self._encode_base64url(y_bytes)
        
        # Create JWK
        jwk = {
            "kty": "EC",
            "kid": "test-key",
            "alg": "ES256",
            "crv": "P-256",
            "x": x_b64,
            "y": y_b64
        }
        
        # Create test message
        message = b"test.message"
        
        # Sign the message
        signature = private_key.sign(
            message,
            ec.ECDSA(hashes.SHA256())
        )
        
        # Create parsed JWT
        parsed_jwt = ParsedJwt(
            header={"alg": "ES256", "typ": "JWT"},
            payload={"sub": "test"},
            signature=signature,
            raw_token="header.payload.signature",
            header_b64="test",
            payload_b64="message",
            signature_b64="signature"
        )
        
        # Verify signature
        result = self.verifier.verify_signature(parsed_jwt, jwk)
        assert result is True
        
        # Test with wrong signature
        wrong_signature = b"wrong_signature_bytes_here_123456789012345678901234567890"
        parsed_jwt_wrong = ParsedJwt(
            header={"alg": "ES256", "typ": "JWT"},
            payload={"sub": "test"},
            signature=wrong_signature,
            raw_token="header.payload.signature",
            header_b64="test",
            payload_b64="message",
            signature_b64="signature"
        )
        
        result = self.verifier.verify_signature(parsed_jwt_wrong, jwk)
        assert result is False
    
    def test_ed25519_signature_with_real_key(self):
        """Test Ed25519 signature verification with a real key and signature."""
        from cryptography.hazmat.primitives.asymmetric import ed25519
        
        # Generate a real Ed25519 key pair for testing
        private_key = ed25519.Ed25519PrivateKey.generate()
        public_key = private_key.public_key()
        
        # Get public key bytes
        public_key_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )
        
        x_b64 = self._encode_base64url(public_key_bytes)
        
        # Create JWK
        jwk = {
            "kty": "OKP",
            "kid": "test-key",
            "alg": "Ed25519",
            "crv": "Ed25519",
            "x": x_b64
        }
        
        # Create test message
        message = b"test.message"
        
        # Sign the message
        signature = private_key.sign(message)
        
        # Create parsed JWT
        parsed_jwt = ParsedJwt(
            header={"alg": "Ed25519", "typ": "JWT"},
            payload={"sub": "test"},
            signature=signature,
            raw_token="header.payload.signature",
            header_b64="test",
            payload_b64="message",
            signature_b64="signature"
        )
        
        # Verify signature
        result = self.verifier.verify_signature(parsed_jwt, jwk)
        assert result is True
        
        # Test with wrong signature
        wrong_signature = b"wrong_signature_bytes_here_1234567890123456789012345678901234567890123456789012345"
        parsed_jwt_wrong = ParsedJwt(
            header={"alg": "Ed25519", "typ": "JWT"},
            payload={"sub": "test"},
            signature=wrong_signature,
            raw_token="header.payload.signature",
            header_b64="test",
            payload_b64="message",
            signature_b64="signature"
        )
        
        result = self.verifier.verify_signature(parsed_jwt_wrong, jwk)
        assert result is False
    
    def _encode_base64url(self, data: bytes) -> str:
        """Helper to encode data as base64url."""
        encoded = base64.urlsafe_b64encode(data).decode('ascii')
        return encoded.rstrip('=')


@pytest.mark.parametrize("algorithm,key_size", [
    ("RS256", 2048),
    ("RS384", 2048),
    ("RS512", 2048),
])
def test_rsa_algorithms_with_different_hash_sizes(algorithm, key_size):
    """Test RSA algorithms with different hash sizes."""
    verifier = SignatureVerifier()
    
    # Check that the algorithm is supported and has correct hash mapping
    assert algorithm in verifier.SUPPORTED_ALGORITHMS
    assert algorithm in verifier.ALGORITHM_HASH_MAP
    
    # Verify hash algorithm is correct
    hash_alg = verifier.ALGORITHM_HASH_MAP[algorithm]
    if algorithm == "RS256":
        assert isinstance(hash_alg, hashes.SHA256)
    elif algorithm == "RS384":
        assert isinstance(hash_alg, hashes.SHA384)
    elif algorithm == "RS512":
        assert isinstance(hash_alg, hashes.SHA512)


@pytest.mark.parametrize("algorithm,curve,expected_curve", [
    ("ES256", "P-256", "P-256"),
    ("ES384", "P-384", "P-384"),
    ("ES512", "P-521", "P-521"),
])
def test_ecdsa_algorithms_with_curves(algorithm, curve, expected_curve):
    """Test ECDSA algorithms with their corresponding curves."""
    verifier = SignatureVerifier()
    
    # Check that the algorithm is supported
    assert algorithm in verifier.SUPPORTED_ALGORITHMS
    assert algorithm in verifier.ALGORITHM_HASH_MAP
    assert algorithm in verifier.ECDSA_CURVE_MAP
    
    # Verify curve mapping is correct
    assert verifier.ECDSA_CURVE_MAP[algorithm] == expected_curve
    assert expected_curve in verifier.EC_CURVE_MAP


def test_signature_verifier_error_handling_edge_cases():
    """Test edge cases in error handling."""
    verifier = SignatureVerifier()
    
    # Test with None algorithm
    jwk = {"kty": "RSA", "kid": "test"}
    
    with pytest.raises(JwtAlgorithmError) as exc_info:
        verifier._validate_algorithm(None, jwk)
    
    assert "JWT algorithm cannot be empty" in str(exc_info.value)
    
    # Test with case variations of "none"
    for none_variant in ["none", "None", "NONE"]:
        with pytest.raises(JwtAlgorithmError):
            verifier._validate_algorithm(none_variant, jwk)


def test_signature_verifier_jwk_validation_edge_cases():
    """Test JWK validation edge cases."""
    verifier = SignatureVerifier()
    
    # Test RSA JWK with empty parameters
    rsa_jwk = {"kty": "RSA", "kid": "test", "n": "", "e": "AQAB"}
    
    with pytest.raises(JwkInvalidError):
        verifier._verify_rsa_signature(b"message", b"signature", rsa_jwk, "RS256")
    
    # Test EC JWK with empty parameters
    ec_jwk = {"kty": "EC", "kid": "test", "x": "", "y": "test", "crv": "P-256"}
    
    with pytest.raises(JwkInvalidError):
        verifier._verify_ecdsa_signature(b"message", b"signature", ec_jwk, "ES256")
    
    # Test OKP JWK with empty parameters
    okp_jwk = {"kty": "OKP", "kid": "test", "x": "", "crv": "Ed25519"}
    
    with pytest.raises(JwkInvalidError):
        verifier._verify_eddsa_signature(b"message", b"signature", okp_jwk, "Ed25519")
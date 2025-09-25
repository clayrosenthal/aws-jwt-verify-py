"""
Cryptographic signature verification for JWT tokens.

This module provides comprehensive JWT signature verification supporting RSA, ECDSA,
and EdDSA algorithms with proper security validations and JWK-to-public-key conversion.
"""

import base64
import hashlib
from typing import Dict, Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448, padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PublicKey
from cryptography.exceptions import InvalidSignature

from .exceptions import JwtSignatureError, JwtAlgorithmError, JwkInvalidError
from .models import ParsedJwt



class SignatureVerifier:
    """
    JWT signature verifier supporting RSA, ECDSA, and EdDSA algorithms.
    
    This class provides methods to verify JWT signatures using various cryptographic
    algorithms while enforcing security best practices and proper algorithm validation.
    """
    
    # Supported signature algorithms
    SUPPORTED_ALGORITHMS = {
        "RS256", "RS384", "RS512",  # RSA with PKCS#1 v1.5 padding
        "ES256", "ES384", "ES512",  # ECDSA
        "Ed25519", "Ed448"          # EdDSA
    }
    
    # Algorithm to hash mapping for RSA and ECDSA
    ALGORITHM_HASH_MAP = {
        "RS256": hashes.SHA256(),
        "RS384": hashes.SHA384(),
        "RS512": hashes.SHA512(),
        "ES256": hashes.SHA256(),
        "ES384": hashes.SHA384(),
        "ES512": hashes.SHA512(),
    }
    
    # ECDSA algorithm to curve mapping
    ECDSA_CURVE_MAP = {
        "ES256": "P-256",
        "ES384": "P-384", 
        "ES512": "P-521"  # Note: P-521, not P-512
    }
    
    # EC curve name to cryptography curve mapping
    EC_CURVE_MAP = {
        "P-256": ec.SECP256R1(),
        "P-384": ec.SECP384R1(),
        "P-521": ec.SECP521R1()
    }
    
    def verify_signature(self, parsed_jwt: ParsedJwt, jwk: Dict[str, Any]) -> bool:
        """
        Verify JWT signature using the appropriate algorithm.
        
        Args:
            parsed_jwt: Parsed JWT with header, payload, and signature
            jwk: JSON Web Key for signature verification
            
        Returns:
            True if signature is valid, False otherwise
            
        Raises:
            JwtAlgorithmError: If algorithm is not supported or validation fails
            JwtSignatureError: If signature verification fails
            JwkInvalidError: If JWK format is invalid
        """
        algorithm = parsed_jwt.header.get("alg")
        
        # Validate algorithm
        self._validate_algorithm(algorithm, jwk)
        
        # Create signing input (header.payload)
        signing_input = f"{parsed_jwt.header_b64}.{parsed_jwt.payload_b64}".encode('utf-8')
        
        try:
            if algorithm.startswith("RS"):
                return self._verify_rsa_signature(
                    signing_input, parsed_jwt.signature, jwk, algorithm
                )
            elif algorithm.startswith("ES"):
                return self._verify_ecdsa_signature(
                    signing_input, parsed_jwt.signature, jwk, algorithm
                )
            elif algorithm in ("Ed25519", "Ed448"):
                return self._verify_eddsa_signature(
                    signing_input, parsed_jwt.signature, jwk, algorithm
                )
            else:
                raise JwtAlgorithmError(f"Unsupported algorithm: {algorithm}", algorithm)
                
        except (JwtAlgorithmError, JwtSignatureError, JwkInvalidError):
            # Re-raise JWT-specific errors as-is
            raise
        except InvalidSignature:
            # Cryptography library signature verification failed
            raise JwtSignatureError(
                f"JWT signature verification failed using algorithm {algorithm}. "
                f"The signature does not match the expected value for the given JWT header and payload. "
                f"This could indicate a tampered token, incorrect signing key, or algorithm mismatch. "
                f"JWK key ID: {jwk.get('kid', 'unknown')}, JWK key type: {jwk.get('kty', 'unknown')}"
            )
        except (ValueError, TypeError) as e:
            # Handle key format or parameter errors
            raise JwtSignatureError(
                f"Signature verification failed due to invalid key or parameters: {str(e)}. "
                f"Algorithm: {algorithm}, JWK key ID: {jwk.get('kid', 'unknown')}, "
                f"JWK key type: {jwk.get('kty', 'unknown')}"
            )
        except Exception as e:
            # Handle any other unexpected errors with detailed context
            raise JwtSignatureError(
                f"Unexpected error during signature verification: {str(e)}. "
                f"Algorithm: {algorithm}, JWK key ID: {jwk.get('kid', 'unknown')}, "
                f"JWK key type: {jwk.get('kty', 'unknown')}, "
                f"JWT header algorithm: {parsed_jwt.header.get('alg', 'unknown')}"
            )
    
    def _validate_algorithm(self, jwt_algorithm: str, jwk: Dict[str, Any]) -> None:
        """
        Validate JWT algorithm against security requirements and JWK.
        
        Security requirements implemented:
        - 9.1: Reject "none" algorithm
        - 9.2: Reject symmetric algorithms (HS256, HS384, HS512)
        - 9.5: JWK algorithm must match JWT algorithm
        
        Args:
            jwt_algorithm: Algorithm from JWT header
            jwk: JSON Web Key
            
        Raises:
            JwtAlgorithmError: If algorithm validation fails
        """
        if not jwt_algorithm:
            raise JwtAlgorithmError("JWT algorithm cannot be empty")
        
        # Security requirement 9.1: Reject "none" algorithm
        if jwt_algorithm.lower() == "none":
            raise JwtAlgorithmError("Algorithm 'none' is not allowed for security reasons", jwt_algorithm)
        
        # Security requirement 9.2: Reject symmetric algorithms
        symmetric_algorithms = {"HS256", "HS384", "HS512", "HS1", "HS224", "HS512/224", "HS512/256"}
        if jwt_algorithm in symmetric_algorithms:
            raise JwtAlgorithmError(
                f"Symmetric algorithm '{jwt_algorithm}' is not allowed for security reasons", 
                jwt_algorithm
            )
        
        # Additional security: Reject other potentially dangerous algorithms
        dangerous_algorithms = {"none", "None", "NONE", "null", "NULL"}
        if jwt_algorithm in dangerous_algorithms:
            raise JwtAlgorithmError(
                f"Dangerous algorithm '{jwt_algorithm}' is not allowed for security reasons",
                jwt_algorithm
            )
        
        # Check if algorithm is in our supported list
        if jwt_algorithm not in self.SUPPORTED_ALGORITHMS:
            raise JwtAlgorithmError(f"Unsupported algorithm: {jwt_algorithm}", jwt_algorithm)
        
        # Security requirement 9.5: Validate JWK algorithm matches JWT algorithm
        jwk_algorithm = jwk.get("alg")
        if jwk_algorithm is not None:
            if jwk_algorithm != jwt_algorithm:
                raise JwtAlgorithmError(
                    f"JWK algorithm '{jwk_algorithm}' does not match JWT algorithm '{jwt_algorithm}'. "
                    "This could indicate an algorithm confusion attack.",
                    jwt_algorithm
                )
        
        # Additional security: Validate JWK key type matches algorithm family
        self._validate_key_type_algorithm_compatibility(jwt_algorithm, jwk)
    
    def _verify_rsa_signature(self, message: bytes, signature: bytes, jwk: Dict[str, Any], algorithm: str) -> bool:
        """
        Verify RSA signature (RS256, RS384, RS512).
        
        Args:
            message: Message that was signed (header.payload)
            signature: JWT signature bytes
            jwk: RSA JWK
            algorithm: RSA algorithm (RS256, RS384, RS512)
            
        Returns:
            True if signature is valid
            
        Raises:
            JwkInvalidError: If RSA JWK is invalid
            JwtSignatureError: If signature verification fails
        """
        # Validate JWK key type
        if jwk.get("kty") != "RSA":
            raise JwkInvalidError(f"Expected RSA key type, got: {jwk.get('kty')}", jwk.get("kid"))
        
        # Extract RSA parameters
        n_b64 = jwk.get("n")
        e_b64 = jwk.get("e")
        
        if not n_b64 or not e_b64:
            raise JwkInvalidError("RSA JWK must contain 'n' (modulus) and 'e' (exponent)", jwk.get("kid"))
        
        try:
            # Decode RSA parameters
            n_bytes = self._decode_base64url(n_b64)
            e_bytes = self._decode_base64url(e_b64)
            
            # Convert to integers
            n = int.from_bytes(n_bytes, byteorder='big')
            e = int.from_bytes(e_bytes, byteorder='big')
            
            # Create RSA public key
            public_key = rsa.RSAPublicNumbers(e, n).public_key()
            
            # Get hash algorithm
            hash_algorithm = self.ALGORITHM_HASH_MAP[algorithm]
            
            # Verify signature using PKCS#1 v1.5 padding
            public_key.verify(
                signature,
                message,
                padding.PKCS1v15(),
                hash_algorithm
            )
            
            return True
            
        except InvalidSignature:
            return False
        except Exception as e:
            raise JwtSignatureError(f"RSA signature verification error: {str(e)}")
    
    def _verify_ecdsa_signature(self, message: bytes, signature: bytes, jwk: Dict[str, Any], algorithm: str) -> bool:
        """
        Verify ECDSA signature (ES256, ES384, ES512).
        
        Args:
            message: Message that was signed (header.payload)
            signature: JWT signature bytes
            jwk: EC JWK
            algorithm: ECDSA algorithm (ES256, ES384, ES512)
            
        Returns:
            True if signature is valid
            
        Raises:
            JwkInvalidError: If EC JWK is invalid
            JwtSignatureError: If signature verification fails
        """
        # Validate JWK key type
        if jwk.get("kty") != "EC":
            raise JwkInvalidError(f"Expected EC key type, got: {jwk.get('kty')}", jwk.get("kid"))
        
        # Extract EC parameters
        x_b64 = jwk.get("x")
        y_b64 = jwk.get("y")
        crv = jwk.get("crv")
        
        if not x_b64 or not y_b64 or not crv:
            raise JwkInvalidError("EC JWK must contain 'x', 'y', and 'crv' parameters", jwk.get("kid"))
        
        # Validate curve matches algorithm
        expected_curve = self.ECDSA_CURVE_MAP.get(algorithm)
        if crv != expected_curve:
            raise JwkInvalidError(
                f"Algorithm {algorithm} requires curve {expected_curve}, got: {crv}",
                jwk.get("kid")
            )
        
        try:
            # Decode EC coordinates
            x_bytes = self._decode_base64url(x_b64)
            y_bytes = self._decode_base64url(y_b64)
            
            # Convert to integers
            x = int.from_bytes(x_bytes, byteorder='big')
            y = int.from_bytes(y_bytes, byteorder='big')
            
            # Get curve
            curve = self.EC_CURVE_MAP[crv]
            
            # Create EC public key
            public_key = ec.EllipticCurvePublicNumbers(x, y, curve).public_key()
            
            # Get hash algorithm
            hash_algorithm = self.ALGORITHM_HASH_MAP[algorithm]
            
            # Verify signature using ECDSA
            public_key.verify(
                signature,
                message,
                ec.ECDSA(hash_algorithm)
            )
            
            return True
            
        except InvalidSignature:
            return False
        except Exception as e:
            raise JwtSignatureError(f"ECDSA signature verification error: {str(e)}")
    
    def _verify_eddsa_signature(self, message: bytes, signature: bytes, jwk: Dict[str, Any], algorithm: str) -> bool:
        """
        Verify EdDSA signature (Ed25519, Ed448).
        
        Args:
            message: Message that was signed (header.payload)
            signature: JWT signature bytes
            jwk: OKP JWK
            algorithm: EdDSA algorithm (Ed25519, Ed448)
            
        Returns:
            True if signature is valid
            
        Raises:
            JwkInvalidError: If OKP JWK is invalid
            JwtSignatureError: If signature verification fails
        """
        # Validate JWK key type
        if jwk.get("kty") != "OKP":
            raise JwkInvalidError(f"Expected OKP key type, got: {jwk.get('kty')}", jwk.get("kid"))
        
        # Extract OKP parameters
        x_b64 = jwk.get("x")
        crv = jwk.get("crv")
        
        if not x_b64 or not crv:
            raise JwkInvalidError("OKP JWK must contain 'x' and 'crv' parameters", jwk.get("kid"))
        
        # Validate curve matches algorithm
        if crv != algorithm:
            raise JwkInvalidError(
                f"Algorithm {algorithm} requires curve {algorithm}, got: {crv}",
                jwk.get("kid")
            )
        
        try:
            # Decode public key bytes
            public_key_bytes = self._decode_base64url(x_b64)
            
            # Create EdDSA public key
            if algorithm == "Ed25519":
                public_key = ed25519.Ed25519PublicKey.from_public_bytes(public_key_bytes)
            elif algorithm == "Ed448":
                public_key = ed448.Ed448PublicKey.from_public_bytes(public_key_bytes)
            else:
                raise JwtAlgorithmError(f"Unsupported EdDSA algorithm: {algorithm}", algorithm)
            
            # Verify signature (EdDSA doesn't use separate hash algorithm)
            public_key.verify(signature, message)
            
            return True
            
        except InvalidSignature:
            return False
        except Exception as e:
            raise JwtSignatureError(f"EdDSA signature verification error: {str(e)}")
    
    def _decode_base64url(self, encoded_data: str) -> bytes:
        """
        Decode base64url encoded data.
        
        Args:
            encoded_data: Base64url encoded string
            
        Returns:
            Decoded bytes
            
        Raises:
            ValueError: If decoding fails
        """
        if not encoded_data:
            raise ValueError("Base64url data cannot be empty")
        
        # Validate base64url characters (A-Z, a-z, 0-9, -, _)
        import re
        if not re.match(r'^[A-Za-z0-9_-]*$', encoded_data):
            raise ValueError("Invalid base64url characters")
        
        # Add padding if necessary
        missing_padding = len(encoded_data) % 4
        if missing_padding:
            encoded_data += '=' * (4 - missing_padding)
        
        # Convert base64url to base64
        base64_data = encoded_data.replace('-', '+').replace('_', '/')
        
        # Decode
        try:
            return base64.b64decode(base64_data, validate=True)
        except Exception as e:
            raise ValueError(f"Invalid base64url encoding: {str(e)}")
    
    @classmethod
    def get_supported_algorithms(cls) -> set[str]:
        """
        Get the set of supported signature algorithms.
        
        Returns:
            Set of supported algorithm names
        """
        return cls.SUPPORTED_ALGORITHMS.copy()
    
    @classmethod
    def is_algorithm_supported(cls, algorithm: str) -> bool:
        """
        Check if an algorithm is supported.
        
        Args:
            algorithm: Algorithm name to check
            
        Returns:
            True if algorithm is supported
        """
        return algorithm in cls.SUPPORTED_ALGORITHMS
    
    def _validate_key_type_algorithm_compatibility(self, algorithm: str, jwk: Dict[str, Any]) -> None:
        """
        Validate that JWK key type is compatible with the JWT algorithm.
        
        This prevents algorithm confusion attacks where an attacker might try to use
        a key of one type with an algorithm designed for another type.
        
        Args:
            algorithm: JWT algorithm
            jwk: JSON Web Key
            
        Raises:
            JwtAlgorithmError: If key type and algorithm are incompatible
        """
        kty = jwk.get("kty")
        if not kty:
            raise JwtAlgorithmError("JWK missing required 'kty' (key type) field", algorithm)
        
        # Define expected key types for algorithm families
        if algorithm.startswith("RS"):
            expected_kty = "RSA"
        elif algorithm.startswith("ES"):
            expected_kty = "EC"
        elif algorithm in ("Ed25519", "Ed448"):
            expected_kty = "OKP"
        else:
            # This shouldn't happen if SUPPORTED_ALGORITHMS is correct
            raise JwtAlgorithmError(f"Unknown algorithm family for: {algorithm}", algorithm)
        
        if kty != expected_kty:
            raise JwtAlgorithmError(
                f"JWK key type '{kty}' is incompatible with algorithm '{algorithm}'. "
                f"Expected key type: {expected_kty}. This could indicate an algorithm confusion attack.",
                algorithm
            )
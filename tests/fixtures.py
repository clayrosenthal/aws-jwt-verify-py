"""
Test fixtures for JWT verification testing.

This module provides comprehensive test fixtures for various JWT types,
configurations, and test scenarios used across the test suite.
"""

import json
import time
import base64
from typing import Dict, Any, Optional
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448, padding
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, NoEncryption


class JwtTestFixtures:
    """Comprehensive JWT test fixtures for various scenarios."""
    
    def __init__(self):
        self._rsa_keys = {}
        self._ec_keys = {}
        self._ed_keys = {}
        self._jwks_cache = {}
    
    def get_rsa_key_pair(self, key_id: str = "rsa-test-key", key_size: int = 2048):
        """Generate or retrieve RSA key pair."""
        cache_key = f"rsa-{key_id}-{key_size}"
        if cache_key not in self._rsa_keys:
            private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=key_size
            )
            public_key = private_key.public_key()
            public_numbers = public_key.public_numbers()
            
            # Convert to base64url encoding
            def int_to_base64url(value):
                byte_length = (value.bit_length() + 7) // 8
                value_bytes = value.to_bytes(byte_length, byteorder='big')
                return base64.urlsafe_b64encode(value_bytes).decode('ascii').rstrip('=')
            
            self._rsa_keys[cache_key] = {
                'private_key': private_key,
                'public_key': public_key,
                'jwk': {
                    'kty': 'RSA',
                    'kid': key_id,
                    'use': 'sig',
                    'alg': 'RS256',
                    'n': int_to_base64url(public_numbers.n),
                    'e': int_to_base64url(public_numbers.e)
                }
            }
        
        return self._rsa_keys[cache_key]
    
    def get_ec_key_pair(self, key_id: str = "ec-test-key", curve_name: str = "P-256"):
        """Generate or retrieve EC key pair."""
        cache_key = f"ec-{key_id}-{curve_name}"
        if cache_key not in self._ec_keys:
            curve_map = {
                'P-256': ec.SECP256R1(),
                'P-384': ec.SECP384R1(),
                'P-521': ec.SECP521R1()
            }
            
            private_key = ec.generate_private_key(curve_map[curve_name])
            public_key = private_key.public_key()
            public_numbers = public_key.public_numbers()
            
            # Convert coordinates to base64url
            def int_to_base64url(value, byte_length):
                value_bytes = value.to_bytes(byte_length, byteorder='big')
                return base64.urlsafe_b64encode(value_bytes).decode('ascii').rstrip('=')
            
            coord_size = {
                'P-256': 32,
                'P-384': 48, 
                'P-521': 66
            }[curve_name]
            
            alg_map = {
                'P-256': 'ES256',
                'P-384': 'ES384',
                'P-521': 'ES512'
            }
            
            self._ec_keys[cache_key] = {
                'private_key': private_key,
                'public_key': public_key,
                'jwk': {
                    'kty': 'EC',
                    'kid': key_id,
                    'use': 'sig',
                    'alg': alg_map[curve_name],
                    'crv': curve_name,
                    'x': int_to_base64url(public_numbers.x, coord_size),
                    'y': int_to_base64url(public_numbers.y, coord_size)
                }
            }
        
        return self._ec_keys[cache_key]
    
    def get_ed_key_pair(self, key_id: str = "ed-test-key", algorithm: str = "Ed25519"):
        """Generate or retrieve EdDSA key pair."""
        cache_key = f"ed-{key_id}-{algorithm}"
        if cache_key not in self._ed_keys:
            if algorithm == "Ed25519":
                private_key = ed25519.Ed25519PrivateKey.generate()
            elif algorithm == "Ed448":
                private_key = ed448.Ed448PrivateKey.generate()
            else:
                raise ValueError(f"Unsupported EdDSA algorithm: {algorithm}")
            
            public_key = private_key.public_key()
            public_bytes = public_key.public_bytes(
                encoding=Encoding.Raw,
                format=PublicFormat.Raw
            )
            
            self._ed_keys[cache_key] = {
                'private_key': private_key,
                'public_key': public_key,
                'jwk': {
                    'kty': 'OKP',
                    'kid': key_id,
                    'use': 'sig',
                    'alg': algorithm,
                    'crv': algorithm,
                    'x': base64.urlsafe_b64encode(public_bytes).decode('ascii').rstrip('=')
                }
            }
        
        return self._ed_keys[cache_key]
    
    def create_jwt_token(self, header: Dict[str, Any], payload: Dict[str, Any], 
                        key_info: Dict[str, Any], algorithm: str = "RS256") -> str:
        """Create a signed JWT token."""
        # Encode header and payload
        header_b64 = base64.urlsafe_b64encode(
            json.dumps(header, separators=(',', ':')).encode()
        ).decode().rstrip('=')
        
        payload_b64 = base64.urlsafe_b64encode(
            json.dumps(payload, separators=(',', ':')).encode()
        ).decode().rstrip('=')
        
        # Create signing input
        signing_input = f"{header_b64}.{payload_b64}".encode()
        
        # Sign based on algorithm
        private_key = key_info['private_key']
        
        if algorithm.startswith('RS'):
            hash_map = {
                'RS256': hashes.SHA256(),
                'RS384': hashes.SHA384(),
                'RS512': hashes.SHA512()
            }
            signature = private_key.sign(
                signing_input,
                padding.PKCS1v15(),
                hash_map[algorithm]
            )
        elif algorithm.startswith('ES'):
            hash_map = {
                'ES256': hashes.SHA256(),
                'ES384': hashes.SHA384(),
                'ES512': hashes.SHA512()
            }
            signature = private_key.sign(signing_input, ec.ECDSA(hash_map[algorithm]))
        elif algorithm in ['Ed25519', 'Ed448']:
            signature = private_key.sign(signing_input)
        else:
            raise ValueError(f"Unsupported algorithm: {algorithm}")
        
        # Encode signature
        signature_b64 = base64.urlsafe_b64encode(signature).decode().rstrip('=')
        
        return f"{header_b64}.{payload_b64}.{signature_b64}"
    
    def create_cognito_id_token(self, user_pool_id: str = "us-east-1_TEST123", 
                               client_id: str = "test-client-id",
                               user_id: str = "test-user-123",
                               groups: Optional[list] = None,
                               expired: bool = False,
                               key_id: str = "cognito-key") -> Dict[str, Any]:
        """Create a Cognito ID token with realistic claims."""
        key_info = self.get_rsa_key_pair(key_id)
        
        now = int(time.time())
        exp_time = now - 3600 if expired else now + 3600
        
        header = {
            'alg': 'RS256',
            'kid': key_id,
            'typ': 'JWT'
        }
        
        payload = {
            'iss': f'https://cognito-idp.us-east-1.amazonaws.com/{user_pool_id}',
            'aud': client_id,
            'token_use': 'id',
            'sub': user_id,
            'iat': now,
            'exp': exp_time,
            'auth_time': now,
            'email': 'test@example.com',
            'email_verified': True,
            'given_name': 'Test',
            'family_name': 'User'
        }
        
        if groups:
            payload['cognito:groups'] = groups
        
        token = self.create_jwt_token(header, payload, key_info, 'RS256')
        
        return {
            'token': token,
            'header': header,
            'payload': payload,
            'key_info': key_info,
            'jwks': {'keys': [key_info['jwk']]}
        }
    
    def create_cognito_access_token(self, user_pool_id: str = "us-east-1_TEST123",
                                   client_id: str = "test-client-id",
                                   user_id: str = "test-user-123",
                                   scope: Optional[str] = None,
                                   expired: bool = False,
                                   key_id: str = "cognito-access-key") -> Dict[str, Any]:
        """Create a Cognito access token with realistic claims."""
        key_info = self.get_rsa_key_pair(key_id)
        
        now = int(time.time())
        exp_time = now - 3600 if expired else now + 3600
        
        header = {
            'alg': 'RS256',
            'kid': key_id,
            'typ': 'JWT'
        }
        
        payload = {
            'iss': f'https://cognito-idp.us-east-1.amazonaws.com/{user_pool_id}',
            'client_id': client_id,
            'token_use': 'access',
            'sub': user_id,
            'iat': now,
            'exp': exp_time,
            'username': 'testuser'
        }
        
        if scope:
            payload['scope'] = scope
        
        token = self.create_jwt_token(header, payload, key_info, 'RS256')
        
        return {
            'token': token,
            'header': header,
            'payload': payload,
            'key_info': key_info,
            'jwks': {'keys': [key_info['jwk']]}
        }
    
    def create_alb_token(self, alb_arn: str = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/test-alb/1234567890123456",
                        issuer: str = "https://auth.example.com",
                        client_id: str = "test-client-id",
                        user_id: str = "test-user-123",
                        expired: bool = False,
                        key_id: str = "alb-key") -> Dict[str, Any]:
        """Create an ALB JWT token with realistic claims."""
        key_info = self.get_rsa_key_pair(key_id)
        
        now = int(time.time())
        exp_time = now - 3600 if expired else now + 3600
        
        header = {
            'alg': 'RS256',
            'kid': key_id,
            'typ': 'JWT'
        }
        
        payload = {
            'iss': issuer,
            'client_id': client_id,
            'sub': user_id,
            'iat': now,
            'exp': exp_time,
            'email': 'test@example.com',
            'name': 'Test User'
        }
        
        token = self.create_jwt_token(header, payload, key_info, 'RS256')
        
        return {
            'token': token,
            'header': header,
            'payload': payload,
            'key_info': key_info,
            'jwks': {'keys': [key_info['jwk']]}
        }
    
    def create_generic_oidc_token(self, issuer: str = "https://auth.example.com",
                                 audience: str = "test-audience",
                                 user_id: str = "test-user-123",
                                 scope: Optional[str] = None,
                                 expired: bool = False,
                                 algorithm: str = "RS256",
                                 key_id: str = "oidc-key") -> Dict[str, Any]:
        """Create a generic OIDC JWT token."""
        if algorithm.startswith('RS'):
            key_info = self.get_rsa_key_pair(key_id)
        elif algorithm.startswith('ES'):
            curve_map = {'ES256': 'P-256', 'ES384': 'P-384', 'ES512': 'P-521'}
            key_info = self.get_ec_key_pair(key_id, curve_map[algorithm])
        elif algorithm in ['Ed25519', 'Ed448']:
            key_info = self.get_ed_key_pair(key_id, algorithm)
        else:
            raise ValueError(f"Unsupported algorithm: {algorithm}")
        
        now = int(time.time())
        exp_time = now - 3600 if expired else now + 3600
        
        header = {
            'alg': algorithm,
            'kid': key_id,
            'typ': 'JWT'
        }
        
        payload = {
            'iss': issuer,
            'aud': audience,
            'sub': user_id,
            'iat': now,
            'exp': exp_time,
            'email': 'test@example.com',
            'name': 'Test User'
        }
        
        if scope:
            payload['scope'] = scope
        
        token = self.create_jwt_token(header, payload, key_info, algorithm)
        
        return {
            'token': token,
            'header': header,
            'payload': payload,
            'key_info': key_info,
            'jwks': {'keys': [key_info['jwk']]}
        }
    
    def create_malformed_tokens(self) -> Dict[str, str]:
        """Create various malformed JWT tokens for security testing."""
        valid_token_data = self.create_generic_oidc_token()
        valid_token = valid_token_data['token']
        parts = valid_token.split('.')
        
        return {
            'missing_parts': 'header.payload',
            'too_many_parts': 'header.payload.signature.extra',
            'empty_header': f'.{parts[1]}.{parts[2]}',
            'empty_payload': f'{parts[0]}..{parts[2]}',
            'empty_signature': f'{parts[0]}.{parts[1]}.',
            'invalid_base64_header': f'invalid-base64.{parts[1]}.{parts[2]}',
            'invalid_base64_payload': f'{parts[0]}.invalid-base64.{parts[2]}',
            'invalid_base64_signature': f'{parts[0]}.{parts[1]}.invalid-base64',
            'invalid_json_header': f'{base64.urlsafe_b64encode(b"not-json").decode().rstrip("=")}.{parts[1]}.{parts[2]}',
            'invalid_json_payload': f'{parts[0]}.{base64.urlsafe_b64encode(b"not-json").decode().rstrip("=")}.{parts[2]}',
            'none_algorithm': self._create_none_algorithm_token(),
            'symmetric_algorithm': self._create_symmetric_algorithm_token()
        }
    
    def _create_none_algorithm_token(self) -> str:
        """Create a JWT with 'none' algorithm (security vulnerability)."""
        header = {'alg': 'none', 'typ': 'JWT', 'kid': 'none-key'}
        payload = {
            'iss': 'https://malicious.com',
            'aud': 'target-audience',
            'sub': 'malicious-user',
            'exp': int(time.time()) + 3600
        }
        
        header_b64 = base64.urlsafe_b64encode(
            json.dumps(header).encode()
        ).decode().rstrip('=')
        
        payload_b64 = base64.urlsafe_b64encode(
            json.dumps(payload).encode()
        ).decode().rstrip('=')
        
        return f"{header_b64}.{payload_b64}."
    
    def _create_symmetric_algorithm_token(self) -> str:
        """Create a JWT with symmetric algorithm (security vulnerability)."""
        header = {'alg': 'HS256', 'typ': 'JWT', 'kid': 'malicious-key'}
        payload = {
            'iss': 'https://malicious.com',
            'aud': 'target-audience',
            'sub': 'malicious-user',
            'exp': int(time.time()) + 3600
        }
        
        header_b64 = base64.urlsafe_b64encode(
            json.dumps(header).encode()
        ).decode().rstrip('=')
        
        payload_b64 = base64.urlsafe_b64encode(
            json.dumps(payload).encode()
        ).decode().rstrip('=')
        
        # Create fake signature
        signature_b64 = base64.urlsafe_b64encode(b'fake-signature').decode().rstrip('=')
        
        return f"{header_b64}.{payload_b64}.{signature_b64}"
    
    def create_jwks_response(self, keys: list) -> Dict[str, Any]:
        """Create a JWKS response with multiple keys."""
        return {'keys': keys}
    
    def create_multi_key_jwks(self) -> Dict[str, Any]:
        """Create JWKS with multiple key types and algorithms."""
        rsa_key = self.get_rsa_key_pair("rsa-key-1")
        ec_key = self.get_ec_key_pair("ec-key-1", "P-256")
        ed_key = self.get_ed_key_pair("ed-key-1", "Ed25519")
        
        return {
            'keys': [
                rsa_key['jwk'],
                ec_key['jwk'],
                ed_key['jwk']
            ]
        }
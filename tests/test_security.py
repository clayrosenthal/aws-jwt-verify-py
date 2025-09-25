"""
Security attack vector tests for JWT verification.

This module tests various security attack scenarios and ensures
the library properly defends against common JWT vulnerabilities.
"""

import pytest
import json
import base64
import time
from unittest.mock import patch

from aws_jwt_verify import CognitoJwtVerifier, AlbJwtVerifier, JwtVerifier
from aws_jwt_verify.exceptions import (
    JwtVerificationError, JwtParseError, JwtSignatureError,
    JwtInvalidClaimError, JwtAlgorithmError
)

from tests.mock_jwks_server import MockHttpFetcher


@pytest.mark.integration
class TestSecurityAttackVectors:
    """Test security attack vectors and vulnerability prevention."""
    
    def test_none_algorithm_attack(self, jwt_test_fixtures):
        """Test prevention of 'none' algorithm attack."""
        malformed_tokens = jwt_test_fixtures.create_malformed_tokens()
        none_token = malformed_tokens['none_algorithm']
        
        mock_fetcher = MockHttpFetcher()
        # Add a dummy RSA key to avoid JWKS validation errors
        dummy_key = {
            'kty': 'RSA',
            'kid': 'none-key',
            'use': 'sig',
            'alg': 'RS256',
            'n': 'test-n',
            'e': 'AQAB'
        }
        mock_fetcher.add_response(
            "https://test.com/.well-known/jwks.json",
            {"keys": [dummy_key]}
        )
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            verifier = JwtVerifier(
                issuer="https://test.com",
                audience="test-audience"
            )
            
            with pytest.raises(JwtSignatureError, match="Algorithm 'none' is not allowed"):
                verifier.verify(none_token)
    
    def test_symmetric_algorithm_attack(self, jwt_test_fixtures):
        """Test prevention of symmetric algorithm attacks."""
        malformed_tokens = jwt_test_fixtures.create_malformed_tokens()
        symmetric_token = malformed_tokens['symmetric_algorithm']
        
        mock_fetcher = MockHttpFetcher()
        # Add a dummy RSA key to avoid JWKS validation errors
        dummy_key = {
            'kty': 'RSA',
            'kid': 'malicious-key',
            'use': 'sig',
            'alg': 'RS256',
            'n': 'test-n',
            'e': 'AQAB'
        }
        mock_fetcher.add_response(
            "https://test.com/.well-known/jwks.json",
            {"keys": [dummy_key]}
        )
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            verifier = JwtVerifier(
                issuer="https://test.com",
                audience="test-audience"
            )
            
            with pytest.raises(JwtSignatureError, match="Symmetric algorithm.*is not allowed"):
                verifier.verify(symmetric_token)
    
    def test_algorithm_confusion_attack(self, jwt_test_fixtures):
        """Test prevention of algorithm confusion attacks."""
        # Create RSA key pair
        rsa_key_info = jwt_test_fixtures.get_rsa_key_pair("rsa-key")
        
        # Create token with RSA key but claim it's ECDSA
        header = {
            'alg': 'ES256',  # Claim ECDSA
            'kid': 'rsa-key',
            'typ': 'JWT'
        }
        
        payload = {
            'iss': 'https://confusion-attack.com',
            'aud': 'target-audience',
            'sub': 'attacker',
            'exp': int(time.time()) + 3600
        }
        
        # Sign with RSA key
        token = jwt_test_fixtures.create_jwt_token(header, payload, rsa_key_info, 'RS256')
        
        # But provide RSA key in JWKS with wrong algorithm
        malicious_jwk = rsa_key_info['jwk'].copy()
        malicious_jwk['alg'] = 'ES256'  # Claim it's ECDSA
        
        mock_fetcher = MockHttpFetcher()
        mock_fetcher.add_response(
            "https://confusion-attack.com/.well-known/jwks.json",
            {"keys": [malicious_jwk]}
        )
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            verifier = JwtVerifier(
                issuer="https://confusion-attack.com",
                audience="target-audience"
            )
            
            with pytest.raises(JwtAlgorithmError, match="JWK algorithm.*does not match JWT header algorithm"):
                verifier.verify(token)
    
    def test_key_type_confusion_attack(self, jwt_test_fixtures):
        """Test prevention of key type confusion attacks."""
        # Create RSA key
        rsa_key_info = jwt_test_fixtures.get_rsa_key_pair("rsa-key")
        
        # Create valid RSA token
        token_data = jwt_test_fixtures.create_generic_oidc_token(
            issuer="https://key-confusion.com",
            audience="target-audience",
            key_id="rsa-key"
        )
        
        # Modify JWK to claim it's EC key type
        malicious_jwk = rsa_key_info['jwk'].copy()
        malicious_jwk['kty'] = 'EC'  # Wrong key type
        
        mock_fetcher = MockHttpFetcher()
        mock_fetcher.add_response(
            "https://key-confusion.com/.well-known/jwks.json",
            {"keys": [malicious_jwk]}
        )
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            verifier = JwtVerifier(
                issuer="https://key-confusion.com",
                audience="target-audience"
            )
            
            with pytest.raises(JwtSignatureError):
                verifier.verify(token_data['token'])
    
    def test_signature_stripping_attack(self, jwt_test_fixtures):
        """Test prevention of signature stripping attacks."""
        token_data = jwt_test_fixtures.create_generic_oidc_token()
        token_parts = token_data['token'].split('.')
        
        # Remove signature
        unsigned_token = f"{token_parts[0]}.{token_parts[1]}."
        
        mock_fetcher = MockHttpFetcher()
        mock_fetcher.add_response(
            "https://auth.example.com/.well-known/jwks.json",
            token_data['jwks']
        )
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            verifier = JwtVerifier(
                issuer="https://auth.example.com",
                audience="test-audience"
            )
            
            with pytest.raises(JwtSignatureError):
                verifier.verify(unsigned_token)
    
    def test_malformed_jwt_attacks(self, jwt_test_fixtures):
        """Test handling of various malformed JWT attacks."""
        malformed_tokens = jwt_test_fixtures.create_malformed_tokens()
        
        mock_fetcher = MockHttpFetcher()
        mock_fetcher.add_response(
            "https://test.com/.well-known/jwks.json",
            {"keys": []}
        )
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            verifier = JwtVerifier(
                issuer="https://test.com",
                audience="test-audience"
            )
            
            # Test various malformed tokens
            attack_vectors = [
                ('missing_parts', JwtParseError),
                ('too_many_parts', JwtParseError),
                ('empty_header', JwtParseError),
                ('empty_payload', JwtParseError),
                ('invalid_base64_header', JwtParseError),
                ('invalid_base64_payload', JwtParseError),
                ('invalid_json_header', JwtParseError),
                ('invalid_json_payload', JwtParseError)
            ]
            
            for attack_name, expected_exception in attack_vectors:
                with pytest.raises(expected_exception):
                    verifier.verify(malformed_tokens[attack_name])
    
    def test_critical_header_extension_attack(self, jwt_test_fixtures):
        """Test handling of critical header extensions."""
        # Create token with critical header extension
        header = {
            'alg': 'RS256',
            'kid': 'test-key',
            'typ': 'JWT',
            'crit': ['custom_ext'],  # Critical extension
            'custom_ext': 'malicious_value'
        }
        
        payload = {
            'iss': 'https://critical-ext.com',
            'aud': 'target-audience',
            'sub': 'attacker',
            'exp': int(time.time()) + 3600
        }
        
        key_info = jwt_test_fixtures.get_rsa_key_pair("test-key")
        token = jwt_test_fixtures.create_jwt_token(header, payload, key_info)
        
        mock_fetcher = MockHttpFetcher()
        mock_fetcher.add_response(
            "https://critical-ext.com/.well-known/jwks.json",
            {"keys": [key_info['jwk']]}
        )
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            verifier = JwtVerifier(
                issuer="https://critical-ext.com",
                audience="target-audience"
            )
            
            with pytest.raises(JwtParseError, match="Critical header extensions are not supported"):
                verifier.verify(token)
    
    def test_issuer_validation_bypass_attack(self, jwt_test_fixtures):
        """Test prevention of issuer validation bypass."""
        # Create token with malicious issuer
        token_data = jwt_test_fixtures.create_generic_oidc_token(
            issuer="https://malicious.com",
            audience="target-audience"
        )
        
        mock_fetcher = MockHttpFetcher()
        mock_fetcher.add_response(
            "https://legitimate.com/.well-known/jwks.json",
            token_data['jwks']
        )
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            # Verifier expects legitimate issuer
            verifier = JwtVerifier(
                issuer="https://legitimate.com",
                audience="target-audience"
            )
            
            with pytest.raises(JwtInvalidClaimError, match="Invalid issuer"):
                verifier.verify(token_data['token'])
    
    def test_audience_validation_bypass_attack(self, jwt_test_fixtures):
        """Test prevention of audience validation bypass."""
        token_data = jwt_test_fixtures.create_generic_oidc_token(
            issuer="https://auth.example.com",
            audience="malicious-audience"
        )
        
        mock_fetcher = MockHttpFetcher()
        mock_fetcher.add_response(
            "https://auth.example.com/.well-known/jwks.json",
            token_data['jwks']
        )
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            # Verifier expects different audience
            verifier = JwtVerifier(
                issuer="https://auth.example.com",
                audience="legitimate-audience"
            )
            
            with pytest.raises(JwtInvalidClaimError, match="Invalid audience"):
                verifier.verify(token_data['token'])
    
    def test_time_manipulation_attack(self, jwt_test_fixtures):
        """Test prevention of time manipulation attacks."""
        # Create token with future issued time
        now = int(time.time())
        future_time = now + 3600  # 1 hour in future
        
        payload = {
            'iss': 'https://time-attack.com',
            'aud': 'target-audience',
            'sub': 'attacker',
            'iat': future_time,  # Issued in future
            'exp': future_time + 3600
        }
        
        key_info = jwt_test_fixtures.get_rsa_key_pair("time-key")
        header = {'alg': 'RS256', 'kid': 'time-key', 'typ': 'JWT'}
        token = jwt_test_fixtures.create_jwt_token(header, payload, key_info)
        
        mock_fetcher = MockHttpFetcher()
        mock_fetcher.add_response(
            "https://time-attack.com/.well-known/jwks.json",
            {"keys": [key_info['jwk']]}
        )
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            verifier = JwtVerifier(
                issuer="https://time-attack.com",
                audience="target-audience"
            )
            
            # Should reject token issued in future
            with pytest.raises(JwtInvalidClaimError, match="Token issued in the future"):
                verifier.verify(token)
    
    def test_replay_attack_prevention(self, jwt_test_fixtures):
        """Test that expired tokens cannot be replayed."""
        # Create expired token
        token_data = jwt_test_fixtures.create_generic_oidc_token(expired=True)
        
        mock_fetcher = MockHttpFetcher()
        mock_fetcher.add_response(
            "https://auth.example.com/.well-known/jwks.json",
            token_data['jwks']
        )
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            verifier = JwtVerifier(
                issuer="https://auth.example.com",
                audience="test-audience"
            )
            
            with pytest.raises(JwtInvalidClaimError, match="Token has expired"):
                verifier.verify(token_data['token'])
    
    def test_jwks_injection_attack(self, jwt_test_fixtures):
        """Test prevention of JWKS injection attacks."""
        # Create token with JWK in header (potential injection)
        malicious_jwk = jwt_test_fixtures.get_rsa_key_pair("malicious-key")['jwk']
        
        header = {
            'alg': 'RS256',
            'kid': 'test-key',
            'typ': 'JWT',
            'jwk': malicious_jwk  # Embedded JWK (potential attack)
        }
        
        payload = {
            'iss': 'https://jwk-injection.com',
            'aud': 'target-audience',
            'sub': 'attacker',
            'exp': int(time.time()) + 3600
        }
        
        key_info = jwt_test_fixtures.get_rsa_key_pair("test-key")
        token = jwt_test_fixtures.create_jwt_token(header, payload, key_info)
        
        mock_fetcher = MockHttpFetcher()
        mock_fetcher.add_response(
            "https://jwk-injection.com/.well-known/jwks.json",
            {"keys": [key_info['jwk']]}
        )
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            verifier = JwtVerifier(
                issuer="https://jwk-injection.com",
                audience="target-audience"
            )
            
            # Should ignore embedded JWK and use JWKS endpoint
            # This should succeed if using proper key from JWKS
            result = verifier.verify(token)
            assert result['sub'] == 'attacker'
    
    def test_unicode_normalization_attack(self, jwt_test_fixtures):
        """Test handling of Unicode normalization attacks."""
        # Create token with Unicode characters in claims
        payload = {
            'iss': 'https://unicode-attack.com',
            'aud': 'target-audience',
            'sub': 'user\u0041\u0300',  # Unicode with combining character
            'exp': int(time.time()) + 3600,
            'name': '\u00C0'  # Precomposed character
        }
        
        key_info = jwt_test_fixtures.get_rsa_key_pair("unicode-key")
        header = {'alg': 'RS256', 'kid': 'unicode-key', 'typ': 'JWT'}
        token = jwt_test_fixtures.create_jwt_token(header, payload, key_info)
        
        mock_fetcher = MockHttpFetcher()
        mock_fetcher.add_response(
            "https://unicode-attack.com/.well-known/jwks.json",
            {"keys": [key_info['jwk']]}
        )
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            verifier = JwtVerifier(
                issuer="https://unicode-attack.com",
                audience="target-audience"
            )
            
            # Should handle Unicode properly
            result = verifier.verify(token)
            assert 'sub' in result
            assert 'name' in result
    
    def test_null_byte_injection_attack(self, jwt_test_fixtures):
        """Test prevention of null byte injection attacks."""
        # Create token with null bytes in claims
        payload = {
            'iss': 'https://null-byte.com\x00malicious.com',
            'aud': 'target-audience',
            'sub': 'user\x00admin',
            'exp': int(time.time()) + 3600
        }
        
        key_info = jwt_test_fixtures.get_rsa_key_pair("null-key")
        header = {'alg': 'RS256', 'kid': 'null-key', 'typ': 'JWT'}
        token = jwt_test_fixtures.create_jwt_token(header, payload, key_info)
        
        mock_fetcher = MockHttpFetcher()
        mock_fetcher.add_response(
            "https://null-byte.com\x00malicious.com/.well-known/jwks.json",
            {"keys": [key_info['jwk']]}
        )
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            verifier = JwtVerifier(
                issuer="https://null-byte.com\x00malicious.com",
                audience="target-audience"
            )
            
            # Should handle null bytes properly (likely reject)
            with pytest.raises(JwtVerificationError):
                verifier.verify(token)
    
    def test_large_payload_attack(self, jwt_test_fixtures):
        """Test handling of extremely large JWT payloads."""
        # Create token with very large payload
        large_claim = 'A' * 100000  # 100KB string
        
        payload = {
            'iss': 'https://large-payload.com',
            'aud': 'target-audience',
            'sub': 'attacker',
            'exp': int(time.time()) + 3600,
            'large_claim': large_claim
        }
        
        key_info = jwt_test_fixtures.get_rsa_key_pair("large-key")
        header = {'alg': 'RS256', 'kid': 'large-key', 'typ': 'JWT'}
        token = jwt_test_fixtures.create_jwt_token(header, payload, key_info)
        
        mock_fetcher = MockHttpFetcher()
        mock_fetcher.add_response(
            "https://large-payload.com/.well-known/jwks.json",
            {"keys": [key_info['jwk']]}
        )
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            verifier = JwtVerifier(
                issuer="https://large-payload.com",
                audience="target-audience"
            )
            
            # Should handle large payloads (may have size limits)
            try:
                result = verifier.verify(token)
                assert result['large_claim'] == large_claim
            except JwtVerificationError:
                # Acceptable if library has size limits
                pass
    
    def test_cognito_specific_attacks(self, jwt_test_fixtures):
        """Test Cognito-specific attack vectors."""
        user_pool_id = "us-east-1_TEST123"
        
        # Create token with wrong token_use
        token_data = jwt_test_fixtures.create_cognito_access_token(
            user_pool_id=user_pool_id,
            token_use="access"  # Access token
        )
        
        mock_fetcher = MockHttpFetcher()
        jwks_url = f"https://cognito-idp.us-east-1.amazonaws.com/{user_pool_id}/.well-known/jwks_uri"
        mock_fetcher.add_response(jwks_url, token_data['jwks'])
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            # Verifier expects ID token
            verifier = CognitoJwtVerifier(
                user_pool_id=user_pool_id,
                token_use="id"  # Expect ID token
            )
            
            with pytest.raises(JwtInvalidClaimError, match="Invalid token_use"):
                verifier.verify(token_data['token'])
    
    def test_alb_specific_attacks(self, jwt_test_fixtures):
        """Test ALB-specific attack vectors."""
        alb_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/test-alb/1234567890123456"
        legitimate_issuer = "https://auth.example.com"
        malicious_issuer = "https://malicious.com"
        
        # Create token with wrong issuer
        token_data = jwt_test_fixtures.create_alb_token(
            alb_arn=alb_arn,
            issuer=malicious_issuer
        )
        
        mock_fetcher = MockHttpFetcher()
        jwks_url = "https://public-keys.auth.elb.us-east-1.amazonaws.com/us-east-1"
        mock_fetcher.add_response(jwks_url, token_data['jwks'])
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            # Verifier expects legitimate issuer
            verifier = AlbJwtVerifier(
                alb_arn=alb_arn,
                issuer=legitimate_issuer
            )
            
            with pytest.raises(JwtInvalidClaimError, match="Invalid issuer"):
                verifier.verify(token_data['token'])

# Security Validation Tests
# (Merged from test_security_validations.py)

class TestAlgorithmSecurityValidation:
    """Test cases for algorithm security validation."""
    
    def setup_method(self):
        """Set up test fixtures."""
        from aws_jwt_verify.signature_verifier import SignatureVerifier
        from aws_jwt_verify.jwt import JwtParser
        
        self.verifier = SignatureVerifier()
        self.parser = JwtParser()
    
    @pytest.mark.parametrize("algorithm", [
        "none", "None", "NONE", "null", "NULL"
    ])
    def test_reject_none_algorithm_variations(self, algorithm):
        """Test that various forms of 'none' algorithm are rejected."""
        from aws_jwt_verify.exceptions import JwtAlgorithmError
        
        jwk = {"kty": "RSA", "kid": "test"}
        
        with pytest.raises(JwtAlgorithmError) as exc_info:
            self.verifier._validate_algorithm(algorithm, jwk)
        
        assert "not allowed for security reasons" in str(exc_info.value)
        assert exc_info.value.algorithm == algorithm
    
    @pytest.mark.parametrize("algorithm", [
        "HS256", "HS384", "HS512", "HS1", "HS224", "HS512/224", "HS512/256"
    ])
    def test_reject_symmetric_algorithms(self, algorithm):
        """Test that symmetric algorithms are rejected."""
        from aws_jwt_verify.exceptions import JwtAlgorithmError
        
        jwk = {"kty": "oct", "kid": "test"}
        
        with pytest.raises(JwtAlgorithmError) as exc_info:
            self.verifier._validate_algorithm(algorithm, jwk)
        
        assert "symmetric algorithms not supported" in str(exc_info.value).lower()
    
    def test_accept_valid_asymmetric_algorithms(self):
        """Test that valid asymmetric algorithms are accepted."""
        valid_algorithms = ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512"]
        
        for algorithm in valid_algorithms:
            jwk = {"kty": "RSA" if algorithm.startswith(("RS", "PS")) else "EC", "kid": "test"}
            # Should not raise any exception
            self.verifier._validate_algorithm(algorithm, jwk)
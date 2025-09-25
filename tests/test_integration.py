"""
End-to-end integration tests for JWT verification.

This module tests complete verification flows across all verifier types,
including real-world scenarios, error conditions, and edge cases.
"""

import pytest
import time
import asyncio
from unittest.mock import patch, Mock
from concurrent.futures import ThreadPoolExecutor, as_completed

from aws_jwt_verify import CognitoJwtVerifier, AlbJwtVerifier, JwtVerifier
from aws_jwt_verify.exceptions import (
    JwtVerificationError, JwtExpiredError, JwtIssuerError, 
    JwtAudienceError, JwkNotFoundError, JwtScopeError
)
from aws_jwt_verify.jwks_cache import SimpleJwksCache

from tests.mock_jwks_server import MockJwksServer, MockHttpFetcher, JwksTestScenarios


@pytest.mark.integration
class TestEndToEndIntegration:
    """End-to-end integration tests for all verifier types."""
    
    def test_cognito_complete_verification_flow(self, jwt_test_fixtures):
        """Test complete Cognito JWT verification flow."""
        # Create test data
        user_pool_id = "us-east-1_TEST123"
        client_id = "test-client-id"
        
        token_data = jwt_test_fixtures.create_cognito_id_token(
            user_pool_id=user_pool_id,
            client_id=client_id,
            groups=["admin", "users"]
        )
        
        # Mock JWKS fetching
        mock_fetcher = MockHttpFetcher()
        jwks_url = f"https://cognito-idp.us-east-1.amazonaws.com/{user_pool_id}/.well-known/jwks.json"
        mock_fetcher.add_response(jwks_url, token_data['jwks'])
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            # Create verifier
            verifier = CognitoJwtVerifier(
                user_pool_id=user_pool_id,
                token_use="id",
                client_id=client_id,
                groups=["admin"]
            )
            
            # Verify token
            result = verifier.verify(token_data['token'])
            
            # Assertions
            assert result['sub'] == token_data['payload']['sub']
            assert result['aud'] == client_id
            assert result['token_use'] == 'id'
            assert 'admin' in result['cognito:groups']
            
            # Verify cache was used
            assert mock_fetcher.call_count == 1
            
            # Second verification should use cache
            result2 = verifier.verify(token_data['token'])
            assert result2 == result
            assert mock_fetcher.call_count == 1  # No additional fetch
    
    @pytest.mark.asyncio
    async def test_cognito_async_verification_flow(self, jwt_test_fixtures):
        """Test complete async Cognito JWT verification flow."""
        user_pool_id = "us-east-1_TEST456"
        client_id = "async-client-id"
        
        token_data = jwt_test_fixtures.create_cognito_access_token(
            user_pool_id=user_pool_id,
            client_id=client_id,
            scope="read write admin"
        )
        
        mock_fetcher = MockHttpFetcher()
        jwks_url = f"https://cognito-idp.us-east-1.amazonaws.com/{user_pool_id}/.well-known/jwks.json"
        mock_fetcher.add_response(jwks_url, token_data['jwks'])
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            verifier = CognitoJwtVerifier(
                user_pool_id=user_pool_id,
                token_use="access",
                client_id=client_id,
                scope=["read", "admin"]
            )
            
            result = await verifier.verify_async(token_data['token'])
            
            assert result['client_id'] == client_id
            assert result['token_use'] == 'access'
            assert 'read' in result['scope']
            assert 'admin' in result['scope']
    
    def test_alb_complete_verification_flow(self, jwt_test_fixtures):
        """Test complete ALB JWT verification flow."""
        alb_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/test-alb/1234567890123456"
        issuer = "https://auth.example.com"
        client_id = "alb-client-id"
        
        token_data = jwt_test_fixtures.create_alb_token(
            alb_arn=alb_arn,
            issuer=issuer,
            client_id=client_id
        )
        
        mock_fetcher = MockHttpFetcher()
        jwks_url = "https://public-keys.auth.elb.us-east-1.amazonaws.com/us-east-1"
        mock_fetcher.add_response(jwks_url, token_data['jwks'])
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            verifier = AlbJwtVerifier(
                alb_arn=alb_arn,
                issuer=issuer,
                client_id=client_id
            )
            
            result = verifier.verify(token_data['token'])
            
            assert result['iss'] == issuer
            assert result['client_id'] == client_id
            assert result['sub'] == token_data['payload']['sub']
    
    def test_generic_oidc_verification_flow(self, jwt_test_fixtures):
        """Test complete generic OIDC JWT verification flow."""
        issuer = "https://auth.example.com"
        audience = "test-audience"
        
        token_data = jwt_test_fixtures.create_generic_oidc_token(
            issuer=issuer,
            audience=audience,
            scope="read write"
        )
        
        mock_fetcher = MockHttpFetcher()
        jwks_url = f"{issuer}/.well-known/jwks.json"
        mock_fetcher.add_response(jwks_url, token_data['jwks'])
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            verifier = JwtVerifier(
                issuer=issuer,
                audience=audience,
                scope=["read"]
            )
            
            result = verifier.verify(token_data['token'])
            
            assert result['iss'] == issuer
            assert result['aud'] == audience
            assert 'read' in result['scope']
    
    def test_multi_algorithm_verification(self, jwt_test_fixtures):
        """Test verification with multiple key algorithms."""
        issuer = "https://multi-alg.example.com"
        
        # Create tokens with different algorithms
        rsa_token = jwt_test_fixtures.create_generic_oidc_token(
            issuer=issuer,
            audience="rsa-audience",
            algorithm="RS256",
            key_id="rsa-key"
        )
        
        ec_token = jwt_test_fixtures.create_generic_oidc_token(
            issuer=issuer,
            audience="ec-audience", 
            algorithm="ES256",
            key_id="ec-key"
        )
        
        ed_token = jwt_test_fixtures.create_generic_oidc_token(
            issuer=issuer,
            audience="ed-audience",
            algorithm="Ed25519",
            key_id="ed-key"
        )
        
        # Create combined JWKS
        combined_jwks = {
            'keys': [
                rsa_token['key_info']['jwk'],
                ec_token['key_info']['jwk'],
                ed_token['key_info']['jwk']
            ]
        }
        
        mock_fetcher = MockHttpFetcher()
        jwks_url = f"{issuer}/.well-known/jwks.json"
        mock_fetcher.add_response(jwks_url, combined_jwks)
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            # Test RSA verification
            rsa_verifier = JwtVerifier(issuer=issuer, audience="rsa-audience")
            rsa_result = rsa_verifier.verify(rsa_token['token'])
            assert rsa_result['aud'] == "rsa-audience"
            
            # Test EC verification
            ec_verifier = JwtVerifier(issuer=issuer, audience="ec-audience")
            ec_result = ec_verifier.verify(ec_token['token'])
            assert ec_result['aud'] == "ec-audience"
            
            # Test EdDSA verification
            ed_verifier = JwtVerifier(issuer=issuer, audience="ed-audience")
            ed_result = ed_verifier.verify(ed_token['token'])
            assert ed_result['aud'] == "ed-audience"
    
    def test_key_rotation_scenario(self, jwt_test_fixtures):
        """Test JWT verification during key rotation."""
        issuer = "https://rotating-keys.example.com"
        audience = "rotation-test"
        
        # Create old and new key pairs
        old_token = jwt_test_fixtures.create_generic_oidc_token(
            issuer=issuer,
            audience=audience,
            key_id="old-key"
        )
        
        new_token = jwt_test_fixtures.create_generic_oidc_token(
            issuer=issuer,
            audience=audience,
            key_id="new-key"
        )
        
        mock_fetcher = MockHttpFetcher()
        jwks_url = f"{issuer}/.well-known/jwks.json"
        
        # Initially only old key is available
        old_jwks = {'keys': [old_token['key_info']['jwk']]}
        mock_fetcher.add_response(jwks_url, old_jwks)
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            verifier = JwtVerifier(issuer=issuer, audience=audience)
            
            # Verify old token works
            result1 = verifier.verify(old_token['token'])
            assert result1['sub'] == old_token['payload']['sub']
            
            # Simulate key rotation - add new key to JWKS
            rotated_jwks = {
                'keys': [
                    old_token['key_info']['jwk'],
                    new_token['key_info']['jwk']
                ]
            }
            mock_fetcher.add_response(jwks_url, rotated_jwks)
            
            # Clear cache to force refetch
            verifier.clear_cache()
            
            # Verify both tokens work after rotation
            result2 = verifier.verify(old_token['token'])
            result3 = verifier.verify(new_token['token'])
            
            assert result2['sub'] == old_token['payload']['sub']
            assert result3['sub'] == new_token['payload']['sub']
    
    def test_concurrent_verification_load(self, jwt_test_fixtures):
        """Test concurrent JWT verification under load."""
        issuer = "https://load-test.example.com"
        audience = "load-audience"
        
        # Create multiple tokens
        tokens = []
        jwks_keys = []
        
        for i in range(10):
            token_data = jwt_test_fixtures.create_generic_oidc_token(
                issuer=issuer,
                audience=audience,
                user_id=f"user-{i}",
                key_id=f"key-{i}"
            )
            tokens.append(token_data)
            jwks_keys.append(token_data['key_info']['jwk'])
        
        combined_jwks = {'keys': jwks_keys}
        
        mock_fetcher = MockHttpFetcher()
        jwks_url = f"{issuer}/.well-known/jwks.json"
        mock_fetcher.add_response(jwks_url, combined_jwks)
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            verifier = JwtVerifier(issuer=issuer, audience=audience)
            
            # Concurrent verification
            def verify_token(token_data):
                result = verifier.verify(token_data['token'])
                return result['sub']
            
            with ThreadPoolExecutor(max_workers=5) as executor:
                futures = [executor.submit(verify_token, token) for token in tokens]
                results = [future.result() for future in as_completed(futures)]
            
            # All verifications should succeed
            assert len(results) == 10
            expected_subs = [f"user-{i}" for i in range(10)]
            assert sorted(results) == sorted(expected_subs)
            
            # JWKS should only be fetched once due to caching
            assert mock_fetcher.call_count == 1
    
    def test_error_recovery_scenarios(self, jwt_test_fixtures):
        """Test error recovery in various failure scenarios."""
        issuer = "https://error-recovery.example.com"
        audience = "recovery-test"
        
        token_data = jwt_test_fixtures.create_generic_oidc_token(
            issuer=issuer,
            audience=audience
        )
        
        mock_fetcher = MockHttpFetcher()
        jwks_url = f"{issuer}/.well-known/jwks.json"
        
        # Set up error rate - fail first 2 requests, succeed on 3rd
        mock_fetcher.set_error_rate(0.67)  # ~67% failure rate
        mock_fetcher.add_response(jwks_url, token_data['jwks'])
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            verifier = JwtVerifier(issuer=issuer, audience=audience)
            
            # First attempts should fail
            with pytest.raises(Exception):
                verifier.verify(token_data['token'])
            
            with pytest.raises(Exception):
                verifier.verify(token_data['token'])
            
            # Reset error rate for success
            mock_fetcher.set_error_rate(0)
            
            # Should succeed after errors
            result = verifier.verify(token_data['token'])
            assert result['iss'] == issuer
    
    def test_custom_validation_integration(self, jwt_test_fixtures):
        """Test custom validation functions in end-to-end flow."""
        issuer = "https://custom-validation.example.com"
        audience = "custom-audience"
        
        token_data = jwt_test_fixtures.create_generic_oidc_token(
            issuer=issuer,
            audience=audience
        )
        
        # Add custom claim to payload
        token_data['payload']['custom_role'] = 'admin'
        
        # Recreate token with custom claim
        custom_token = jwt_test_fixtures.create_jwt_token(
            token_data['header'],
            token_data['payload'],
            token_data['key_info']
        )
        
        mock_fetcher = MockHttpFetcher()
        jwks_url = f"{issuer}/.well-known/jwks.json"
        mock_fetcher.add_response(jwks_url, token_data['jwks'])
        
        # Custom validation function
        def validate_admin_role(header, payload, jwk):
            if payload.get('custom_role') != 'admin':
                raise ValueError("User must have admin role")
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            verifier = JwtVerifier(
                issuer=issuer,
                audience=audience,
                custom_jwt_check=validate_admin_role
            )
            
            # Should succeed with admin role
            result = verifier.verify(custom_token)
            assert result['custom_role'] == 'admin'
            
            # Create token without admin role
            non_admin_payload = token_data['payload'].copy()
            non_admin_payload['custom_role'] = 'user'
            
            non_admin_token = jwt_test_fixtures.create_jwt_token(
                token_data['header'],
                non_admin_payload,
                token_data['key_info']
            )
            
            # Should fail without admin role
            with pytest.raises(JwtVerificationError):
                verifier.verify(non_admin_token)
    
    def test_cache_sharing_between_verifiers(self, jwt_test_fixtures):
        """Test cache sharing between multiple verifier instances."""
        issuer = "https://shared-cache.example.com"
        
        token_data = jwt_test_fixtures.create_generic_oidc_token(
            issuer=issuer,
            audience="audience1"
        )
        
        mock_fetcher = MockHttpFetcher()
        jwks_url = f"{issuer}/.well-known/jwks.json"
        mock_fetcher.add_response(jwks_url, token_data['jwks'])
        
        # Create shared cache
        shared_cache = SimpleJwksCache(fetcher=mock_fetcher)
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            # Create multiple verifiers with shared cache
            verifier1 = JwtVerifier(
                issuer=issuer,
                audience="audience1",
                jwks_cache=shared_cache
            )
            
            verifier2 = JwtVerifier(
                issuer=issuer,
                audience="audience2",
                jwks_cache=shared_cache
            )
            
            # First verification should fetch JWKS
            result1 = verifier1.verify(token_data['token'])
            assert mock_fetcher.call_count == 1
            
            # Create token for second verifier
            token2_data = jwt_test_fixtures.create_generic_oidc_token(
                issuer=issuer,
                audience="audience2",
                key_id=token_data['header']['kid']  # Same key
            )
            
            # Second verification should use cached JWKS
            result2 = verifier2.verify(token2_data['token'])
            assert mock_fetcher.call_count == 1  # No additional fetch
            
            assert result1['aud'] == "audience1"
            assert result2['aud'] == "audience2"


@pytest.mark.integration
class TestRealWorldScenarios:
    """Test real-world JWT verification scenarios."""
    
    def test_expired_token_handling(self, jwt_test_fixtures):
        """Test handling of expired tokens."""
        token_data = jwt_test_fixtures.create_cognito_id_token(expired=True)
        
        mock_fetcher = MockHttpFetcher()
        jwks_url = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_TEST123/.well-known/jwks_uri"
        mock_fetcher.add_response(jwks_url, token_data['jwks'])
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            verifier = CognitoJwtVerifier(
                user_pool_id="us-east-1_TEST123",
                token_use="id"
            )
            
            with pytest.raises(JwtExpiredError):
                verifier.verify(token_data['token'])
    
    def test_grace_period_handling(self, jwt_test_fixtures):
        """Test grace period for time-based claims."""
        # Create token that expires in 30 seconds
        now = int(time.time())
        token_data = jwt_test_fixtures.create_cognito_id_token()
        token_data['payload']['exp'] = now + 30
        
        # Recreate token with new expiration
        token = jwt_test_fixtures.create_jwt_token(
            token_data['header'],
            token_data['payload'],
            token_data['key_info']
        )
        
        mock_fetcher = MockHttpFetcher()
        jwks_url = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_TEST123/.well-known/jwks_uri"
        mock_fetcher.add_response(jwks_url, token_data['jwks'])
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            # Without grace period - should work
            verifier1 = CognitoJwtVerifier(
                user_pool_id="us-east-1_TEST123",
                token_use="id",
                grace_seconds=0
            )
            
            result1 = verifier1.verify(token)
            assert result1['exp'] == now + 30
            
            # With grace period - should also work
            verifier2 = CognitoJwtVerifier(
                user_pool_id="us-east-1_TEST123",
                token_use="id",
                grace_seconds=60
            )
            
            result2 = verifier2.verify(token)
            assert result2['exp'] == now + 30
    
    def test_multiple_audiences_handling(self, jwt_test_fixtures):
        """Test handling of multiple audiences in JWT."""
        issuer = "https://multi-aud.example.com"
        audiences = ["aud1", "aud2", "aud3"]
        
        token_data = jwt_test_fixtures.create_generic_oidc_token(
            issuer=issuer,
            audience=audiences  # Multiple audiences
        )
        
        mock_fetcher = MockHttpFetcher()
        jwks_url = f"{issuer}/.well-known/jwks.json"
        mock_fetcher.add_response(jwks_url, token_data['jwks'])
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            # Should accept any of the audiences
            for aud in audiences:
                verifier = JwtVerifier(issuer=issuer, audience=aud)
                result = verifier.verify(token_data['token'])
                assert aud in result['aud']
            
            # Should reject audience not in list
            verifier_invalid = JwtVerifier(issuer=issuer, audience="invalid-aud")
            with pytest.raises(JwtAudienceError):
                verifier_invalid.verify(token_data['token'])
    
    def test_missing_key_id_handling(self, jwt_test_fixtures):
        """Test handling of JWTs without key ID."""
        issuer = "https://no-kid.example.com"
        audience = "no-kid-audience"
        
        token_data = jwt_test_fixtures.create_generic_oidc_token(
            issuer=issuer,
            audience=audience
        )
        
        # Remove kid from header
        header_no_kid = token_data['header'].copy()
        del header_no_kid['kid']
        
        # Remove kid from JWK
        jwk_no_kid = token_data['key_info']['jwk'].copy()
        del jwk_no_kid['kid']
        
        token_no_kid = jwt_test_fixtures.create_jwt_token(
            header_no_kid,
            token_data['payload'],
            token_data['key_info']
        )
        
        jwks_no_kid = {'keys': [jwk_no_kid]}
        
        mock_fetcher = MockHttpFetcher()
        jwks_url = f"{issuer}/.well-known/jwks.json"
        mock_fetcher.add_response(jwks_url, jwks_no_kid)
        
        with patch('aws_jwt_verify.jwks_cache.HttpFetcher', return_value=mock_fetcher):
            verifier = JwtVerifier(issuer=issuer, audience=audience)
            
            # Should still work without kid if only one key
            result = verifier.verify(token_no_kid)
            assert result['iss'] == issuer

# Package API Tests
# (Merged from test_package_api.py)

class TestPackageExports:
    """Test that all expected symbols are exported."""
    
    def test_version_available(self):
        """Test that version is available."""
        import aws_jwt_verify
        assert hasattr(aws_jwt_verify, '__version__')
        assert isinstance(aws_jwt_verify.__version__, str)
        assert aws_jwt_verify.__version__  # Not empty
    
    def test_main_verifiers_exported(self):
        """Test that main verifier classes are exported."""
        import aws_jwt_verify
        assert hasattr(aws_jwt_verify, 'CognitoJwtVerifier')
        assert hasattr(aws_jwt_verify, 'AlbJwtVerifier')
        assert hasattr(aws_jwt_verify, 'JwtVerifier')
    
    def test_convenience_functions_exported(self):
        """Test that convenience functions are exported."""
        import aws_jwt_verify
        # Sync functions
        assert hasattr(aws_jwt_verify, 'verify_cognito_token')
        assert hasattr(aws_jwt_verify, 'verify_alb_token')
        assert hasattr(aws_jwt_verify, 'verify_jwt_token')
        
        # Async functions
        assert hasattr(aws_jwt_verify, 'verify_cognito_token_async')
        assert hasattr(aws_jwt_verify, 'verify_alb_token_async')
        assert hasattr(aws_jwt_verify, 'verify_jwt_token_async')
    
    def test_exceptions_exported(self):
        """Test that all exception classes are exported."""
        import aws_jwt_verify
        exception_classes = [
            'JwtVerificationError',
            'JwtParseError',
            'JwtSignatureError',
            'JwtInvalidClaimError',
            'JwtExpiredError',
            'JwtNotBeforeError',
            'JwtIssuerError',
            'JwtAudienceError',
            'JwtTokenUseError',
            'JwtClientIdError',
            'JwtGroupsError',
            'JwtScopeError',
            'JwksFetchError',
            'JwkNotFoundError',
            'JwkInvalidError',
            'JwtAlgorithmError',
            'JwtCustomValidationError',
        ]
        
        for exc_name in exception_classes:
            assert hasattr(aws_jwt_verify, exc_name), f"Missing exception class: {exc_name}"
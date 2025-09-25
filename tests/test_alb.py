"""
Tests for AWS Application Load Balancer JWT verification.

This module contains comprehensive unit tests for the AlbJwtVerifier class,
including ALB ARN parsing, JWKS URI derivation, GovCloud support, and
ALB-specific claims validation.
"""

import pytest
from unittest.mock import Mock, patch, AsyncMock
import time
from typing import Dict, Any

from aws_jwt_verify.alb import AlbJwtVerifier
from aws_jwt_verify.exceptions import (
    JwtVerificationError, JwtParseError, JwtSignatureError,
    JwtInvalidClaimError, JwtClientIdError, JwkNotFoundError,
    JwtExpiredError, JwtIssuerError
)
from aws_jwt_verify.models import JwkKey, ParsedJwt
from aws_jwt_verify.jwks_cache import SimpleJwksCache


class TestAlbJwtVerifier:
    """Test cases for AlbJwtVerifier class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.valid_alb_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/1234567890123456"
        self.valid_govcloud_arn = "arn:aws-us-gov:elasticloadbalancing:us-gov-east-1:123456789012:loadbalancer/app/my-alb/1234567890123456"
        self.valid_issuer = "https://example.com"
        self.valid_client_id = "test-client-id"
        
        # Create test JWT payload
        self.valid_payload = {
            "iss": self.valid_issuer,
            "aud": "test-audience",
            "client_id": self.valid_client_id,
            "sub": "test-user",
            "exp": int(time.time()) + 3600,
            "iat": int(time.time()),
            "nbf": int(time.time()) - 10
        }
        
        # Create test JWK
        self.test_jwk = JwkKey(
            kty="RSA",
            kid="test-key-id",
            use="sig",
            alg="RS256",
            n="test-modulus",
            e="AQAB",
            raw_jwk={
                "kty": "RSA",
                "kid": "test-key-id",
                "use": "sig",
                "alg": "RS256",
                "n": "test-modulus",
                "e": "AQAB"
            }
        )
    
    def test_init_single_alb(self):
        """Test AlbJwtVerifier initialization with single ALB."""
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_alb_arn,
            issuer=self.valid_issuer,
            client_id=self.valid_client_id
        )
        
        assert verifier.alb_arns == [self.valid_alb_arn]
        assert verifier.issuer == self.valid_issuer
        assert verifier.client_id == self.valid_client_id
        assert verifier.grace_seconds == 0
        assert verifier.custom_jwt_check is None
        assert verifier.include_raw_jwt_in_errors is False
        
        # Check JWKS URI derivation
        expected_jwks_uri = "https://public-keys.auth.elb.us-east-1.amazonaws.com"
        assert verifier.get_jwks_uri(self.valid_alb_arn) == expected_jwks_uri
    
    def test_init_multiple_albs(self):
        """Test AlbJwtVerifier initialization with multiple ALBs."""
        alb_arns = [
            "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/alb1/1234567890123456",
            "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/alb2/abcdef1234567890"
        ]
        
        verifier = AlbJwtVerifier(
            alb_arn=alb_arns,
            issuer=self.valid_issuer
        )
        
        assert verifier.alb_arns == alb_arns
        assert len(verifier.alb_configs) == 2
        
        # Check JWKS URIs for both ALBs
        assert verifier.get_jwks_uri(alb_arns[0]) == "https://public-keys.auth.elb.us-east-1.amazonaws.com"
        assert verifier.get_jwks_uri(alb_arns[1]) == "https://public-keys.auth.elb.us-west-2.amazonaws.com"
    
    def test_init_custom_jwks_uri(self):
        """Test AlbJwtVerifier initialization with custom JWKS URI."""
        custom_jwks_uri = "https://custom.example.com/.well-known/jwks.json"
        
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_alb_arn,
            issuer=self.valid_issuer,
            jwks_uri=custom_jwks_uri
        )
        
        assert verifier.get_jwks_uri(self.valid_alb_arn) == custom_jwks_uri
    
    def test_init_invalid_empty_alb_arn(self):
        """Test AlbJwtVerifier initialization with empty ALB ARN list."""
        with pytest.raises(ValueError, match="At least one ALB ARN is required"):
            AlbJwtVerifier(alb_arn=[], issuer=self.valid_issuer)
    
    def test_init_invalid_empty_issuer(self):
        """Test AlbJwtVerifier initialization with empty issuer."""
        with pytest.raises(ValueError, match="Issuer is required"):
            AlbJwtVerifier(alb_arn=self.valid_alb_arn, issuer="")
    
    def test_init_invalid_alb_arn_format(self):
        """Test AlbJwtVerifier initialization with invalid ALB ARN format."""
        invalid_arn = "invalid-arn-format"
        
        with pytest.raises(ValueError, match="Invalid ALB ARN format"):
            AlbJwtVerifier(alb_arn=invalid_arn, issuer=self.valid_issuer)
    
    def test_derive_jwks_uri_standard_regions(self):
        """Test JWKS URI derivation for standard AWS regions."""
        test_cases = [
            ("arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/test/1234567890123456", 
             "https://public-keys.auth.elb.us-east-1.amazonaws.com"),
            ("arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/test/1234567890123456", 
             "https://public-keys.auth.elb.us-west-2.amazonaws.com"),
            ("arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/test/1234567890123456", 
             "https://public-keys.auth.elb.eu-west-1.amazonaws.com"),
            ("arn:aws:elasticloadbalancing:ap-southeast-1:123456789012:loadbalancer/app/test/1234567890123456", 
             "https://public-keys.auth.elb.ap-southeast-1.amazonaws.com")
        ]
        
        for arn, expected_uri in test_cases:
            verifier = AlbJwtVerifier(alb_arn=arn, issuer=self.valid_issuer)
            assert verifier.get_jwks_uri(arn) == expected_uri
    
    def test_derive_jwks_uri_govcloud_regions(self):
        """Test JWKS URI derivation for AWS GovCloud regions."""
        test_cases = [
            ("arn:aws-us-gov:elasticloadbalancing:us-gov-east-1:123456789012:loadbalancer/app/test/1234567890123456", 
             "https://public-keys.auth.elb.us-gov-east-1.amazonaws-us-gov.com"),
            ("arn:aws-us-gov:elasticloadbalancing:us-gov-west-1:123456789012:loadbalancer/app/test/1234567890123456", 
             "https://public-keys.auth.elb.us-gov-west-1.amazonaws-us-gov.com")
        ]
        
        for arn, expected_uri in test_cases:
            verifier = AlbJwtVerifier(alb_arn=arn, issuer=self.valid_issuer)
            assert verifier.get_jwks_uri(arn) == expected_uri
    
    def test_derive_jwks_uri_invalid_govcloud_region(self):
        """Test JWKS URI derivation with invalid GovCloud region."""
        invalid_govcloud_arn = "arn:aws-us-gov:elasticloadbalancing:us-gov-invalid:123456789012:loadbalancer/app/test/1234567890123456"
        
        with pytest.raises(ValueError, match="Unsupported GovCloud region"):
            AlbJwtVerifier(alb_arn=invalid_govcloud_arn, issuer=self.valid_issuer)
    
    def test_derive_jwks_uri_invalid_arn_formats(self):
        """Test JWKS URI derivation with various invalid ARN formats."""
        invalid_arns = [
            "not-an-arn",
            "arn:aws:s3:::bucket/key",  # Wrong service
            "arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/app/test/1234567890123456/abcd1234",  # Wrong resource type
            "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/network/test/1234567890123456",  # Wrong load balancer type
            "arn:aws:elasticloadbalancing:us-east-1:invalid-account:loadbalancer/app/test/1234567890123456",  # Invalid account ID
            "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/test/invalid-id"  # Invalid ALB ID
        ]
        
        for invalid_arn in invalid_arns:
            with pytest.raises(ValueError, match="Invalid ALB ARN format"):
                AlbJwtVerifier(alb_arn=invalid_arn, issuer=self.valid_issuer)
    
    @patch('aws_jwt_verify.alb.JwtEngine')
    def test_verify_success(self, mock_jwt_engine_class):
        """Test successful JWT verification."""
        # Setup mock
        mock_engine = Mock()
        mock_engine.verify_jwt.return_value = self.valid_payload
        mock_jwt_engine_class.return_value = mock_engine
        
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_alb_arn,
            issuer=self.valid_issuer,
            client_id=self.valid_client_id
        )
        
        # Test verification
        result = verifier.verify("test.jwt.token")
        
        assert result == self.valid_payload
        mock_engine.verify_jwt.assert_called_once()
        
        # Check verification config
        call_args = mock_engine.verify_jwt.call_args
        verification_config = call_args[0][1]
        assert verification_config.issuer == self.valid_issuer
        assert verification_config.jwks_uri == "https://public-keys.auth.elb.us-east-1.amazonaws.com"
        assert verification_config.additional_claims['alb']['client_id'] == self.valid_client_id
    
    @patch('aws_jwt_verify.alb.JwtEngine')
    @pytest.mark.asyncio
    async def test_verify_async_success(self, mock_jwt_engine_class):
        """Test successful async JWT verification."""
        # Setup mock
        mock_engine = Mock()
        mock_engine.verify_jwt_async = AsyncMock(return_value=self.valid_payload)
        mock_jwt_engine_class.return_value = mock_engine
        
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_alb_arn,
            issuer=self.valid_issuer,
            client_id=self.valid_client_id
        )
        
        # Test async verification
        result = await verifier.verify_async("test.jwt.token")
        
        assert result == self.valid_payload
        mock_engine.verify_jwt_async.assert_called_once()
    
    @patch('aws_jwt_verify.alb.JwtEngine')
    def test_verify_with_overrides(self, mock_jwt_engine_class):
        """Test JWT verification with parameter overrides."""
        # Setup mock
        mock_engine = Mock()
        mock_engine.verify_jwt.return_value = self.valid_payload
        mock_jwt_engine_class.return_value = mock_engine
        
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_alb_arn,
            issuer=self.valid_issuer,
            client_id="original-client-id"
        )
        
        # Test verification with overrides
        override_issuer = "https://override.example.com"
        override_client_id = "override-client-id"
        
        result = verifier.verify(
            "test.jwt.token",
            issuer=override_issuer,
            client_id=override_client_id,
            grace_seconds=30,
            include_raw_jwt_in_errors=True
        )
        
        assert result == self.valid_payload
        
        # Check that overrides were applied
        call_args = mock_engine.verify_jwt.call_args
        verification_config = call_args[0][1]
        assert verification_config.issuer == override_issuer
        assert verification_config.grace_seconds == 30
        assert verification_config.include_raw_jwt_in_errors is True
        assert verification_config.additional_claims['alb']['client_id'] == override_client_id
    
    @patch('aws_jwt_verify.alb.JwtEngine')
    def test_verify_multiple_albs_first_succeeds(self, mock_jwt_engine_class):
        """Test JWT verification with multiple ALBs where first ALB succeeds."""
        # Setup mock
        mock_engine = Mock()
        mock_engine.verify_jwt.return_value = self.valid_payload
        mock_jwt_engine_class.return_value = mock_engine
        
        alb_arns = [
            "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/alb1/1234567890123456",
            "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/alb2/abcdef1234567890"
        ]
        
        verifier = AlbJwtVerifier(
            alb_arn=alb_arns,
            issuer=self.valid_issuer
        )
        
        # Test verification
        result = verifier.verify("test.jwt.token")
        
        assert result == self.valid_payload
        # Should only call verify_jwt once since first ALB succeeds
        mock_engine.verify_jwt.assert_called_once()
    
    @patch('aws_jwt_verify.alb.JwtEngine')
    def test_verify_multiple_albs_second_succeeds(self, mock_jwt_engine_class):
        """Test JWT verification with multiple ALBs where second ALB succeeds."""
        # Setup mock
        mock_engine = Mock()
        mock_engine.verify_jwt.side_effect = [
            JwtVerificationError("First ALB failed"),
            self.valid_payload
        ]
        mock_jwt_engine_class.return_value = mock_engine
        
        alb_arns = [
            "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/alb1/1234567890123456",
            "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/alb2/abcdef1234567890"
        ]
        
        verifier = AlbJwtVerifier(
            alb_arn=alb_arns,
            issuer=self.valid_issuer
        )
        
        # Test verification
        result = verifier.verify("test.jwt.token")
        
        assert result == self.valid_payload
        # Should call verify_jwt twice (first fails, second succeeds)
        assert mock_engine.verify_jwt.call_count == 2
    
    @patch('aws_jwt_verify.alb.JwtEngine')
    def test_verify_multiple_albs_all_fail(self, mock_jwt_engine_class):
        """Test JWT verification with multiple ALBs where all ALBs fail."""
        # Setup mock
        mock_engine = Mock()
        mock_engine.verify_jwt.side_effect = [
            JwtVerificationError("First ALB failed"),
            JwtVerificationError("Second ALB failed")
        ]
        mock_jwt_engine_class.return_value = mock_engine
        
        alb_arns = [
            "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/alb1/1234567890123456",
            "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/alb2/abcdef1234567890"
        ]
        
        verifier = AlbJwtVerifier(
            alb_arn=alb_arns,
            issuer=self.valid_issuer
        )
        
        # Test verification
        with pytest.raises(JwtVerificationError, match="Second ALB failed"):
            verifier.verify("test.jwt.token")
        
        # Should call verify_jwt twice (both fail)
        assert mock_engine.verify_jwt.call_count == 2
    
    def test_clear_cache_specific_alb(self):
        """Test clearing cache for specific ALB."""
        mock_cache = Mock()
        
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_alb_arn,
            issuer=self.valid_issuer,
            jwks_cache=mock_cache
        )
        
        verifier.clear_cache(self.valid_alb_arn)
        
        expected_jwks_uri = "https://public-keys.auth.elb.us-east-1.amazonaws.com"
        mock_cache.clear_cache.assert_called_once_with(expected_jwks_uri)
    
    def test_clear_cache_all_albs(self):
        """Test clearing cache for all ALBs."""
        mock_cache = Mock()
        
        alb_arns = [
            "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/alb1/1234567890123456",
            "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/alb2/abcdef1234567890"
        ]
        
        verifier = AlbJwtVerifier(
            alb_arn=alb_arns,
            issuer=self.valid_issuer,
            jwks_cache=mock_cache
        )
        
        verifier.clear_cache()
        
        # Should clear cache for both ALBs
        assert mock_cache.clear_cache.call_count == 2
        expected_calls = [
            "https://public-keys.auth.elb.us-east-1.amazonaws.com",
            "https://public-keys.auth.elb.us-west-2.amazonaws.com"
        ]
        actual_calls = [call[0][0] for call in mock_cache.clear_cache.call_args_list]
        assert set(actual_calls) == set(expected_calls)
    
    def test_clear_cache_invalid_alb_arn(self):
        """Test clearing cache with invalid ALB ARN."""
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_alb_arn,
            issuer=self.valid_issuer
        )
        
        with pytest.raises(ValueError, match="ALB ARN not configured"):
            verifier.clear_cache("invalid-arn")
    
    def test_hydrate_cache_specific_alb(self):
        """Test hydrating cache for specific ALB."""
        mock_cache = Mock()
        
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_alb_arn,
            issuer=self.valid_issuer,
            jwks_cache=mock_cache
        )
        
        verifier.hydrate_cache(self.valid_alb_arn)
        
        expected_jwks_uri = "https://public-keys.auth.elb.us-east-1.amazonaws.com"
        mock_cache.hydrate_cache.assert_called_once_with(expected_jwks_uri)
    
    def test_hydrate_cache_all_albs(self):
        """Test hydrating cache for all ALBs."""
        mock_cache = Mock()
        
        alb_arns = [
            "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/alb1/1234567890123456",
            "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/alb2/abcdef1234567890"
        ]
        
        verifier = AlbJwtVerifier(
            alb_arn=alb_arns,
            issuer=self.valid_issuer,
            jwks_cache=mock_cache
        )
        
        verifier.hydrate_cache()
        
        # Should hydrate cache for both ALBs
        assert mock_cache.hydrate_cache.call_count == 2
    
    @pytest.mark.asyncio
    async def test_hydrate_cache_async_specific_alb(self):
        """Test async hydrating cache for specific ALB."""
        mock_cache = Mock()
        mock_cache.hydrate_cache_async = AsyncMock()
        
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_alb_arn,
            issuer=self.valid_issuer,
            jwks_cache=mock_cache
        )
        
        await verifier.hydrate_cache_async(self.valid_alb_arn)
        
        expected_jwks_uri = "https://public-keys.auth.elb.us-east-1.amazonaws.com"
        mock_cache.hydrate_cache_async.assert_called_once_with(expected_jwks_uri)
    
    def test_configured_alb_arns_property(self):
        """Test configured_alb_arns property."""
        alb_arns = [
            "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/alb1/1234567890123456",
            "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/alb2/abcdef1234567890"
        ]
        
        verifier = AlbJwtVerifier(
            alb_arn=alb_arns,
            issuer=self.valid_issuer
        )
        
        configured_arns = verifier.configured_alb_arns
        assert configured_arns == alb_arns
        
        # Ensure it returns a copy (not the original list)
        configured_arns.append("new-arn")
        assert len(verifier.configured_alb_arns) == 2
    
    def test_get_jwks_uri_invalid_alb_arn(self):
        """Test get_jwks_uri with invalid ALB ARN."""
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_alb_arn,
            issuer=self.valid_issuer
        )
        
        with pytest.raises(ValueError, match="ALB ARN not configured"):
            verifier.get_jwks_uri("invalid-arn")


@pytest.mark.integration
class TestAlbJwtVerifierIntegration:
    """Integration tests for AlbJwtVerifier with complete verification flow."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.valid_alb_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/1234567890123456"
        self.valid_govcloud_arn = "arn:aws-us-gov:elasticloadbalancing:us-gov-east-1:123456789012:loadbalancer/app/my-alb/1234567890123456"
        self.valid_issuer = "https://example.com"
        self.valid_client_id = "test-client-id"
        
        # Create test JWT components
        self.jwt_header = {
            "alg": "RS256",
            "kid": "test-key-id",
            "typ": "JWT"
        }
        
        self.jwt_payload = {
            "iss": self.valid_issuer,
            "aud": "test-audience",
            "client_id": self.valid_client_id,
            "sub": "test-user",
            "exp": int(time.time()) + 3600,
            "iat": int(time.time()),
            "nbf": int(time.time()) - 10
        }
        
        # Create test JWK
        self.test_jwk = JwkKey(
            kty="RSA",
            kid="test-key-id",
            use="sig",
            alg="RS256",
            n="test-modulus",
            e="AQAB",
            raw_jwk={
                "kty": "RSA",
                "kid": "test-key-id",
                "use": "sig",
                "alg": "RS256",
                "n": "test-modulus",
                "e": "AQAB"
            }
        )
    
    def _create_test_jwt(self, header: Dict[str, Any] = None, payload: Dict[str, Any] = None) -> str:
        """Create a test JWT token with given header and payload."""
        import json
        import base64
        
        header = header or self.jwt_header
        payload = payload or self.jwt_payload
        
        header_b64 = base64.urlsafe_b64encode(json.dumps(header).encode()).decode().rstrip('=')
        payload_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip('=')
        signature_b64 = "fake-signature"
        
        return f"{header_b64}.{payload_b64}.{signature_b64}"
    
    @patch('aws_jwt_verify.jwks_cache.SimpleJwksCache.get_jwk')
    @patch('aws_jwt_verify.signature_verifier.SignatureVerifier.verify_signature')
    def test_complete_verification_flow_success(self, mock_verify_signature, mock_get_jwk):
        """Test complete JWT verification flow with successful result."""
        # Setup mocks
        mock_get_jwk.return_value = self.test_jwk
        mock_verify_signature.return_value = True
        
        # Create verifier
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_alb_arn,
            issuer=self.valid_issuer,
            client_id=self.valid_client_id,
            grace_seconds=30
        )
        
        # Create and verify JWT
        test_jwt = self._create_test_jwt()
        result = verifier.verify(test_jwt)
        
        # Verify result
        assert result == self.jwt_payload
        
        # Verify mocks were called correctly
        mock_get_jwk.assert_called_once_with(
            "https://public-keys.auth.elb.us-east-1.amazonaws.com",
            "test-key-id"
        )
        mock_verify_signature.assert_called_once()
    
    @patch('aws_jwt_verify.jwks_cache.SimpleJwksCache.get_jwk_async')
    @patch('aws_jwt_verify.signature_verifier.SignatureVerifier.verify_signature')
    @pytest.mark.asyncio
    async def test_complete_verification_flow_async_success(self, mock_verify_signature, mock_get_jwk_async):
        """Test complete async JWT verification flow with successful result."""
        # Setup mocks
        mock_get_jwk_async.return_value = self.test_jwk
        mock_verify_signature.return_value = True
        
        # Create verifier
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_alb_arn,
            issuer=self.valid_issuer,
            client_id=self.valid_client_id
        )
        
        # Create and verify JWT
        test_jwt = self._create_test_jwt()
        result = await verifier.verify_async(test_jwt)
        
        # Verify result
        assert result == self.jwt_payload
        
        # Verify mocks were called correctly
        mock_get_jwk_async.assert_called_once_with(
            "https://public-keys.auth.elb.us-east-1.amazonaws.com",
            "test-key-id"
        )
        mock_verify_signature.assert_called_once()
    
    @patch('aws_jwt_verify.jwks_cache.SimpleJwksCache.get_jwk')
    @patch('aws_jwt_verify.signature_verifier.SignatureVerifier.verify_signature')
    def test_verification_with_custom_jwt_check_success(self, mock_verify_signature, mock_get_jwk):
        """Test JWT verification with custom validation function that passes."""
        # Setup mocks
        mock_get_jwk.return_value = self.test_jwk
        mock_verify_signature.return_value = True
        
        # Create custom validation function
        custom_check_called = False
        def custom_jwt_check(header, payload, jwk):
            nonlocal custom_check_called
            custom_check_called = True
            assert header == self.jwt_header
            assert payload == self.jwt_payload
            assert jwk == self.test_jwk.raw_jwk
            # Custom validation passes
        
        # Create verifier with custom check
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_alb_arn,
            issuer=self.valid_issuer,
            client_id=self.valid_client_id,
            custom_jwt_check=custom_jwt_check
        )
        
        # Create and verify JWT
        test_jwt = self._create_test_jwt()
        result = verifier.verify(test_jwt)
        
        # Verify result and custom check was called
        assert result == self.jwt_payload
        assert custom_check_called
    
    @patch('aws_jwt_verify.jwks_cache.SimpleJwksCache.get_jwk')
    @patch('aws_jwt_verify.signature_verifier.SignatureVerifier.verify_signature')
    def test_verification_with_custom_jwt_check_failure(self, mock_verify_signature, mock_get_jwk):
        """Test JWT verification with custom validation function that fails."""
        # Setup mocks
        mock_get_jwk.return_value = self.test_jwk
        mock_verify_signature.return_value = True
        
        # Create custom validation function that fails
        def custom_jwt_check(header, payload, jwk):
            raise ValueError("Custom validation failed")
        
        # Create verifier with custom check
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_alb_arn,
            issuer=self.valid_issuer,
            client_id=self.valid_client_id,
            custom_jwt_check=custom_jwt_check
        )
        
        # Create and verify JWT
        test_jwt = self._create_test_jwt()
        
        with pytest.raises(JwtVerificationError, match="Custom JWT validation failed"):
            verifier.verify(test_jwt)
    
    @patch('aws_jwt_verify.jwks_cache.SimpleJwksCache.get_jwk_async')
    @patch('aws_jwt_verify.signature_verifier.SignatureVerifier.verify_signature')
    @pytest.mark.asyncio
    async def test_verification_with_async_custom_jwt_check(self, mock_verify_signature, mock_get_jwk_async):
        """Test async JWT verification with async custom validation function."""
        # Setup mocks
        mock_get_jwk_async.return_value = self.test_jwk
        mock_verify_signature.return_value = True
        
        # Create async custom validation function
        custom_check_called = False
        async def async_custom_jwt_check(header, payload, jwk):
            nonlocal custom_check_called
            custom_check_called = True
            assert header == self.jwt_header
            assert payload == self.jwt_payload
            # Custom validation passes
        
        # Create verifier with async custom check
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_alb_arn,
            issuer=self.valid_issuer,
            client_id=self.valid_client_id,
            custom_jwt_check=async_custom_jwt_check
        )
        
        # Create and verify JWT
        test_jwt = self._create_test_jwt()
        result = await verifier.verify_async(test_jwt)
        
        # Verify result and custom check was called
        assert result == self.jwt_payload
        assert custom_check_called
    
    def test_verification_with_malformed_jwt(self):
        """Test JWT verification with malformed JWT token."""
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_alb_arn,
            issuer=self.valid_issuer
        )
        
        # Test various malformed JWTs
        malformed_jwts = [
            "not.a.jwt",  # Invalid structure
            "invalid",  # Not enough parts
            "too.many.parts.here.invalid",  # Too many parts
            "invalid-base64.invalid-base64.invalid-base64"  # Invalid base64
        ]
        
        for malformed_jwt in malformed_jwts:
            with pytest.raises(JwtParseError):
                verifier.verify(malformed_jwt)
    
    @patch('aws_jwt_verify.jwks_cache.SimpleJwksCache.get_jwk')
    def test_verification_with_missing_kid(self, mock_get_jwk):
        """Test JWT verification with missing kid in header."""
        # Create JWT header without kid
        header_without_kid = {
            "alg": "RS256",
            "typ": "JWT"
        }
        
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_alb_arn,
            issuer=self.valid_issuer
        )
        
        test_jwt = self._create_test_jwt(header=header_without_kid)
        
        with pytest.raises(JwkNotFoundError, match="JWT header missing required 'kid'"):
            verifier.verify(test_jwt)
    
    @patch('aws_jwt_verify.jwks_cache.SimpleJwksCache.get_jwk')
    def test_verification_with_jwk_not_found(self, mock_get_jwk):
        """Test JWT verification when JWK is not found."""
        # Setup mock to return None (JWK not found)
        mock_get_jwk.return_value = None
        
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_alb_arn,
            issuer=self.valid_issuer
        )
        
        test_jwt = self._create_test_jwt()
        
        with pytest.raises(JwkNotFoundError, match="No JWK found for key ID"):
            verifier.verify(test_jwt)
    
    @patch('aws_jwt_verify.jwks_cache.SimpleJwksCache.get_jwk')
    @patch('aws_jwt_verify.signature_verifier.SignatureVerifier.verify_signature')
    def test_verification_with_signature_failure(self, mock_verify_signature, mock_get_jwk):
        """Test JWT verification with signature verification failure."""
        # Setup mocks
        mock_get_jwk.return_value = self.test_jwk
        mock_verify_signature.return_value = False  # Signature verification fails
        
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_alb_arn,
            issuer=self.valid_issuer
        )
        
        test_jwt = self._create_test_jwt()
        
        with pytest.raises(JwtSignatureError, match="JWT signature verification failed"):
            verifier.verify(test_jwt)
    
    @patch('aws_jwt_verify.jwks_cache.SimpleJwksCache.get_jwk')
    @patch('aws_jwt_verify.signature_verifier.SignatureVerifier.verify_signature')
    def test_verification_with_expired_token(self, mock_verify_signature, mock_get_jwk):
        """Test JWT verification with expired token."""
        # Setup mocks
        mock_get_jwk.return_value = self.test_jwk
        mock_verify_signature.return_value = True
        
        # Create expired JWT payload
        expired_payload = self.jwt_payload.copy()
        expired_payload["exp"] = int(time.time()) - 3600  # Expired 1 hour ago
        
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_alb_arn,
            issuer=self.valid_issuer
        )
        
        test_jwt = self._create_test_jwt(payload=expired_payload)
        
        with pytest.raises(JwtExpiredError, match="JWT has expired"):
            verifier.verify(test_jwt)
    
    @patch('aws_jwt_verify.jwks_cache.SimpleJwksCache.get_jwk')
    @patch('aws_jwt_verify.signature_verifier.SignatureVerifier.verify_signature')
    def test_verification_with_issuer_mismatch(self, mock_verify_signature, mock_get_jwk):
        """Test JWT verification with issuer mismatch."""
        # Setup mocks
        mock_get_jwk.return_value = self.test_jwk
        mock_verify_signature.return_value = True
        
        # Create JWT payload with wrong issuer
        wrong_issuer_payload = self.jwt_payload.copy()
        wrong_issuer_payload["iss"] = "https://wrong-issuer.com"
        
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_alb_arn,
            issuer=self.valid_issuer
        )
        
        test_jwt = self._create_test_jwt(payload=wrong_issuer_payload)
        
        with pytest.raises(JwtIssuerError, match="JWT issuer mismatch"):
            verifier.verify(test_jwt)
    
    @patch('aws_jwt_verify.jwks_cache.SimpleJwksCache.get_jwk')
    @patch('aws_jwt_verify.signature_verifier.SignatureVerifier.verify_signature')
    def test_verification_with_client_id_mismatch(self, mock_verify_signature, mock_get_jwk):
        """Test JWT verification with client_id mismatch."""
        # Setup mocks
        mock_get_jwk.return_value = self.test_jwk
        mock_verify_signature.return_value = True
        
        # Create JWT payload with wrong client_id
        wrong_client_id_payload = self.jwt_payload.copy()
        wrong_client_id_payload["client_id"] = "wrong-client-id"
        
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_alb_arn,
            issuer=self.valid_issuer,
            client_id=self.valid_client_id
        )
        
        test_jwt = self._create_test_jwt(payload=wrong_client_id_payload)
        
        with pytest.raises(JwtClientIdError, match="JWT client_id mismatch"):
            verifier.verify(test_jwt)
    
    @patch('aws_jwt_verify.jwks_cache.SimpleJwksCache.get_jwk')
    @patch('aws_jwt_verify.signature_verifier.SignatureVerifier.verify_signature')
    def test_verification_with_missing_client_id_claim(self, mock_verify_signature, mock_get_jwk):
        """Test JWT verification with missing client_id claim when required."""
        # Setup mocks
        mock_get_jwk.return_value = self.test_jwk
        mock_verify_signature.return_value = True
        
        # Create JWT payload without client_id
        no_client_id_payload = self.jwt_payload.copy()
        del no_client_id_payload["client_id"]
        
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_alb_arn,
            issuer=self.valid_issuer,
            client_id=self.valid_client_id
        )
        
        test_jwt = self._create_test_jwt(payload=no_client_id_payload)
        
        with pytest.raises(JwtClientIdError, match="JWT missing required 'client_id' claim"):
            verifier.verify(test_jwt)
    
    @patch('aws_jwt_verify.jwks_cache.SimpleJwksCache.get_jwk')
    @patch('aws_jwt_verify.signature_verifier.SignatureVerifier.verify_signature')
    def test_verification_with_multiple_client_ids(self, mock_verify_signature, mock_get_jwk):
        """Test JWT verification with multiple allowed client IDs."""
        # Setup mocks
        mock_get_jwk.return_value = self.test_jwk
        mock_verify_signature.return_value = True
        
        # Create verifier with multiple client IDs
        allowed_client_ids = ["client-1", "client-2", self.valid_client_id]
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_alb_arn,
            issuer=self.valid_issuer,
            client_id=allowed_client_ids
        )
        
        # Test with valid client_id
        test_jwt = self._create_test_jwt()
        result = verifier.verify(test_jwt)
        assert result == self.jwt_payload
        
        # Test with different valid client_id
        payload_with_client_1 = self.jwt_payload.copy()
        payload_with_client_1["client_id"] = "client-1"
        test_jwt_client_1 = self._create_test_jwt(payload=payload_with_client_1)
        result = verifier.verify(test_jwt_client_1)
        assert result["client_id"] == "client-1"
        
        # Test with invalid client_id
        payload_with_invalid_client = self.jwt_payload.copy()
        payload_with_invalid_client["client_id"] = "invalid-client"
        test_jwt_invalid = self._create_test_jwt(payload=payload_with_invalid_client)
        
        with pytest.raises(JwtClientIdError, match="JWT client_id mismatch"):
            verifier.verify(test_jwt_invalid)
    
    @patch('aws_jwt_verify.jwks_cache.SimpleJwksCache.get_jwk')
    @patch('aws_jwt_verify.signature_verifier.SignatureVerifier.verify_signature')
    def test_verification_with_grace_period(self, mock_verify_signature, mock_get_jwk):
        """Test JWT verification with grace period for time-based claims."""
        # Setup mocks
        mock_get_jwk.return_value = self.test_jwk
        mock_verify_signature.return_value = True
        
        # Create JWT payload that's slightly expired but within grace period
        current_time = int(time.time())
        slightly_expired_payload = self.jwt_payload.copy()
        slightly_expired_payload["exp"] = current_time - 10  # Expired 10 seconds ago
        
        # Create verifier with 30 second grace period
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_alb_arn,
            issuer=self.valid_issuer,
            grace_seconds=30
        )
        
        test_jwt = self._create_test_jwt(payload=slightly_expired_payload)
        result = verifier.verify(test_jwt)
        
        # Should succeed due to grace period
        assert result == slightly_expired_payload
    
    @patch('aws_jwt_verify.jwks_cache.SimpleJwksCache.get_jwk')
    @patch('aws_jwt_verify.signature_verifier.SignatureVerifier.verify_signature')
    def test_verification_with_include_raw_jwt_in_errors(self, mock_verify_signature, mock_get_jwk):
        """Test JWT verification with raw JWT included in errors."""
        # Setup mocks
        mock_get_jwk.return_value = self.test_jwk
        mock_verify_signature.return_value = True
        
        # Create JWT payload with wrong client_id
        wrong_client_id_payload = self.jwt_payload.copy()
        wrong_client_id_payload["client_id"] = "wrong-client-id"
        
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_alb_arn,
            issuer=self.valid_issuer,
            client_id=self.valid_client_id,
            include_raw_jwt_in_errors=True
        )
        
        test_jwt = self._create_test_jwt(payload=wrong_client_id_payload)
        
        with pytest.raises(JwtClientIdError) as exc_info:
            verifier.verify(test_jwt)
        
        # Check that raw JWT is included in the error
        error = exc_info.value
        assert error.raw_jwt is not None
        assert error.raw_jwt.payload == wrong_client_id_payload
    
    def test_verification_with_govcloud_alb(self):
        """Test JWT verification with GovCloud ALB ARN."""
        verifier = AlbJwtVerifier(
            alb_arn=self.valid_govcloud_arn,
            issuer=self.valid_issuer
        )
        
        # Check that GovCloud JWKS URI is correctly derived
        expected_jwks_uri = "https://public-keys.auth.elb.us-gov-east-1.amazonaws-us-gov.com"
        assert verifier.get_jwks_uri(self.valid_govcloud_arn) == expected_jwks_uri
    
    @patch('aws_jwt_verify.jwks_cache.SimpleJwksCache.get_jwk')
    @patch('aws_jwt_verify.signature_verifier.SignatureVerifier.verify_signature')
    def test_verification_multiple_albs_fallback(self, mock_verify_signature, mock_get_jwk):
        """Test JWT verification with multiple ALBs where first fails and second succeeds."""
        # Setup mocks
        mock_get_jwk.side_effect = [
            None,  # First ALB: JWK not found
            self.test_jwk  # Second ALB: JWK found
        ]
        mock_verify_signature.return_value = True
        
        alb_arns = [
            "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/alb1/1234567890123456",
            "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/alb2/abcdef1234567890"
        ]
        
        verifier = AlbJwtVerifier(
            alb_arn=alb_arns,
            issuer=self.valid_issuer
        )
        
        test_jwt = self._create_test_jwt()
        result = verifier.verify(test_jwt)
        
        # Should succeed with second ALB
        assert result == self.jwt_payload
        
        # Should have called get_jwk twice (once for each ALB)
        assert mock_get_jwk.call_count == 2
    
    @patch('aws_jwt_verify.jwks_cache.SimpleJwksCache.get_jwk')
    def test_verification_multiple_albs_all_fail(self, mock_get_jwk):
        """Test JWT verification with multiple ALBs where all fail."""
        # Setup mock to always return None (JWK not found for any ALB)
        mock_get_jwk.return_value = None
        
        alb_arns = [
            "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/alb1/1234567890123456",
            "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/alb2/abcdef1234567890"
        ]
        
        verifier = AlbJwtVerifier(
            alb_arn=alb_arns,
            issuer=self.valid_issuer
        )
        
        test_jwt = self._create_test_jwt()
        
        with pytest.raises(JwkNotFoundError, match="No JWK found for key ID"):
            verifier.verify(test_jwt)
        
        # Should have called get_jwk twice (once for each ALB)
        assert mock_get_jwk.call_count == 2
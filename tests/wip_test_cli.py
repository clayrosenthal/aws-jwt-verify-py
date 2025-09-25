"""
Tests for CLI functionality.

This module tests the command-line interface for JWT verification.
"""

import pytest
from unittest.mock import Mock, patch

from aws_jwt_verify.cli import main
from aws_jwt_verify.exceptions import JwtVerificationError


class TestCLI:
    """Test CLI functionality."""
    
    @patch('sys.argv', ['aws-jwt-verify', '--help'])
    def test_help_command(self):
        """Test CLI help command."""
        with pytest.raises(SystemExit) as exc_info:
            main()
        
        # Help should exit with code 0
        assert exc_info.value.code == 0
    
    @patch('aws_jwt_verify.CognitoJwtVerifier')
    @patch('sys.argv', [
        'aws-jwt-verify', 
        'test.jwt.token',
        'cognito',
        '--user-pool-id', 'us-east-1_TEST',
        '--client-id', 'test-client',
        '--token-use', 'id'
    ])
    def test_cognito_verification_success(self, mock_verifier_class):
        """Test successful Cognito JWT verification via CLI."""
        mock_verifier = Mock()
        mock_verifier.verify.return_value = {'sub': 'test-user', 'token_use': 'id'}
        mock_verifier_class.return_value = mock_verifier
        
        # Should not raise any exception
        main()
        
        mock_verifier_class.assert_called_once()
        mock_verifier.verify.assert_called_once()
    
    @patch('aws_jwt_verify.CognitoJwtVerifier')
    @patch('sys.argv', [
        'aws-jwt-verify', 
        'invalid.jwt.token',
        'cognito',
        '--user-pool-id', 'us-east-1_TEST',
        '--client-id', 'test-client',
        '--token-use', 'id'
    ])
    def test_cognito_verification_failure(self, mock_verifier_class):
        """Test failed Cognito JWT verification via CLI."""
        mock_verifier = Mock()
        mock_verifier.verify.side_effect = JwtVerificationError("Invalid token")
        mock_verifier_class.return_value = mock_verifier
        
        with pytest.raises(JwtVerificationError):
            main()
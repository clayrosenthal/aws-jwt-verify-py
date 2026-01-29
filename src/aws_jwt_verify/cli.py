#!/usr/bin/env python3
"""
Command line interface to jwt verifier

Mostly meant for testing and debugging, but should have core functionality
"""

import argparse

from .jwt_verifier import JwtVerifier
from .alb import AlbJwtVerifier
from .cognito import CognitoJwtVerifier

def jwt_command(args):
    verifier = JwtVerifier()
    print(verifier.verify(args.jwt, args.issuer, args.audience))

def cognito_command(args):
    verifier = CognitoJwtVerifier()
    print(verifier.verify(args.jwt, args.issuer, args.audience))

def alb_command(args):
    verifier = AlbJwtVerifier(
        alb_arn=args.alb_arn, 
        issuer=args.issuer,
        client_id=args.client_id,
    )
    print(verifier.verify(args.jwt))

def main():
    top_parser = argparse.ArgumentParser(
        prog="aws-jwt-verify",
        description="Verify JWT tokens",
    )
    subparsers = top_parser.add_subparsers(dest="command")

    # JWT command
    jwt_parser = subparsers.add_parser("jwt")
    jwt_parser.set_defaults(func=jwt_command)
    jwt_parser.add_argument(
        "jwt",
        help="JWT token to verify",
    )
    jwt_parser.add_argument(
        "--jwks-uri",
        help="JWKS URI to get JWK from",
        required=True
    )
    jwt_parser.add_argument(
        "--issuer",
        help="Expected issuer",
        required=True
    )

    # Cognito command
    cognito_parser = subparsers.add_parser("cognito")
    cognito_parser.set_defaults(func=cognito_command)
    cognito_parser.add_argument(
        "jwt",
        help="JWT token to verify",
    )
    cognito_parser.add_argument(
        "--user-pool-id",
        help="Cognito User pool ID",
        required=True
    )
    cognito_parser.add_argument(
        "--client-id",
        help="Client ID",
        required=True,
    )
    cognito_parser.add_argument(
        "--token-use",
        help="What the token will be used for",
        required=True,
    )

    # ALB command
    alb_parser = subparsers.add_parser("alb")
    alb_parser.set_defaults(func=alb_command)
    alb_parser.add_argument(
        "jwt",
        help="JWT token to verify",
    )
    alb_parser.add_argument(
        "--alb-arn",
        help="ALB Arn",
        required=True,
    )
    alb_parser.add_argument(
        "--client-id",
        help="Client ID",
        required=True,
    )
    alb_parser.add_argument(
        "--issuer",
        help="Expected issuer",
        required=True,
    )

    args = top_parser.parse_args()

    args.func(args)


if __name__ == "__main__":
    main()
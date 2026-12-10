import argparse
import getpass
import sys

import httpx

from app.config import settings


def main() -> None:
    parser = argparse.ArgumentParser(description="Log in to the local Keycloak and print an access token.")
    parser.add_argument("username")
    parser.add_argument("--client-id", default="zt-cli")
    args = parser.parse_args()

    resp = httpx.post(
        f"{settings.jwt_issuer}/protocol/openid-connect/token",
        data={
            "grant_type": "password",
            "client_id": args.client_id,
            "username": args.username,
            "password": getpass.getpass(f"password for {args.username}: "),
        },
        timeout=10,
    )
    if resp.status_code != 200:
        sys.exit(f"login failed: {resp.status_code} {resp.json().get('error_description', resp.text)}")
    print(resp.json()["access_token"])


if __name__ == "__main__":
    main()

"""Local demonstration of delegated token exchange (RS256 and JWKS).

The actor is a fixture. The exchange does not validate the subject token’s
audience. The gateway separately checks the delegated token’s audience.
"""

from __future__ import annotations

import base64
import time
from typing import Any
from uuid import uuid4

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, Form, HTTPException
from pydantic import BaseModel

from obo_lakehouse_guard.config import Settings, load_settings
from obo_lakehouse_guard.domain.models import PersonaRole, Region, UserPersona

PERSONAS: dict[str, UserPersona] = {
    "apac_rep": UserPersona(
        username="apac_rep",
        sub="user:apac_rep",
        display_name="Aiko Tanaka (APAC Support Rep)",
        region=Region.APAC,
        role=PersonaRole.REGIONAL_REP,
        allowed_scopes=["delta:read", "pg:refund:read"],
        can_view_unmasked_pii=False,
    ),
    "eu_rep": UserPersona(
        username="eu_rep",
        sub="user:eu_rep",
        display_name="Lukas Weber (EU Support Rep)",
        region=Region.EU,
        role=PersonaRole.REGIONAL_REP,
        allowed_scopes=["delta:read", "pg:refund:read"],
        can_view_unmasked_pii=False,
    ),
    "finance_admin": UserPersona(
        username="finance_admin",
        sub="user:finance_admin",
        display_name="Priya Nair (Global Finance Admin)",
        region=Region.ALL,
        role=PersonaRole.FINANCE_ADMIN,
        allowed_scopes=[
            "delta:read",
            "delta:pii:unmasked",
            "pg:refund:read",
            "pg:refund:approve",
        ],
        can_view_unmasked_pii=True,
    ),
}

DEMO_PASSWORDS: dict[str, str] = {
    "apac_rep": "apac-local-demo",
    "eu_rep": "eu-local-demo",
    "finance_admin": "finance-local-demo",
}


def _int_to_base64url(val: int) -> str:
    byte_len = (val.bit_length() + 7) // 8
    raw = val.to_bytes(byte_len, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class LocalRsaKeyStore:
    """In-memory RS256 signing key and JWKS publisher."""

    def __init__(self, kid: str = "obo-guard-rs256-v1") -> None:
        self.kid = kid
        self.private_key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        self.public_key = self.private_key.public_key()

    def jwks(self) -> dict[str, Any]:
        pub_numbers = self.public_key.public_numbers()
        return {
            "keys": [
                {
                    "kty": "RSA",
                    "use": "sig",
                    "alg": "RS256",
                    "kid": self.kid,
                    "n": _int_to_base64url(pub_numbers.n),
                    "e": _int_to_base64url(pub_numbers.e),
                }
            ]
        }


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "Bearer"
    expires_in: int
    scope: str
    issued_token_type: str = "urn:ietf:params:oauth:token-type:access_token"


def create_idp_app(settings: Settings | None = None) -> FastAPI:
    """Create the local RFC 8693 OIDC & OBO Token Exchange FastAPI app."""
    cfg = settings or load_settings()
    keystore = LocalRsaKeyStore()
    app = FastAPI(
        title="OBO Lakehouse Guard — Local OIDC / RFC 8693 IdP", version="0.1.0"
    )

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "issuer": cfg.idp_issuer}

    @app.get("/personas")
    def list_personas() -> list[dict[str, Any]]:
        return [p.model_dump() for p in PERSONAS.values()]

    @app.get("/realms/obo-guard/.well-known/openid-configuration")
    def discovery() -> dict[str, Any]:
        base = f"{cfg.idp_base_url}/realms/obo-guard"
        return {
            "issuer": cfg.idp_issuer,
            "token_endpoint": f"{base}/protocol/openid-connect/token",
            "jwks_uri": f"{base}/protocol/openid-connect/certs",
            "grant_types_supported": [
                "password",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ],
            "id_token_signing_alg_values_supported": ["RS256"],
        }

    @app.get("/realms/obo-guard/protocol/openid-connect/certs")
    def jwks() -> dict[str, Any]:
        return keystore.jwks()

    @app.post(
        "/realms/obo-guard/protocol/openid-connect/token", response_model=TokenResponse
    )
    def token_endpoint(
        grant_type: str = Form(...),
        username: str | None = Form(default=None),
        password: str | None = Form(default=None),
        subject_token: str | None = Form(default=None),
        scope: str | None = Form(default=None),
        audience: str | None = Form(default=None),
        actor: str = Form(default="agent:order-refund-assistant"),
        ttl_seconds: int = Form(default=300),
    ) -> TokenResponse:
        now = int(time.time())

        if grant_type == "password":
            if not username or username not in PERSONAS:
                raise HTTPException(status_code=401, detail="Unknown persona")
            if password != DEMO_PASSWORDS.get(username):
                raise HTTPException(status_code=401, detail="Invalid credentials")

            persona = PERSONAS[username]
            granted = _resolve_scopes(persona.allowed_scopes, scope)
            payload = {
                "iss": cfg.idp_issuer,
                "sub": persona.sub,
                "preferred_username": persona.username,
                "region": persona.region.value,
                "role": persona.role.value,
                "scope": " ".join(granted),
                "aud": "user-session",
                "token_use": "user_access",
                "iat": now,
                "exp": now + ttl_seconds,
                "jti": f"usr-{uuid4().hex[:12]}",
            }
            encoded = jwt.encode(
                payload,
                keystore.private_key,
                algorithm="RS256",
                headers={"kid": keystore.kid},
            )
            return TokenResponse(
                access_token=encoded,
                expires_in=max(0, ttl_seconds),
                scope=" ".join(granted),
            )

        if grant_type == "urn:ietf:params:oauth:grant-type:token-exchange":
            if not subject_token:
                raise HTTPException(
                    status_code=400, detail="subject_token is required for OBO exchange"
                )
            try:
                subj = jwt.decode(
                    subject_token,
                    keystore.public_key,
                    algorithms=["RS256"],
                    issuer=cfg.idp_issuer,
                    options={"verify_aud": False},
                )
            except jwt.PyJWTError as exc:
                raise HTTPException(
                    status_code=401, detail=f"Invalid subject_token: {exc}"
                ) from exc

            uname = subj.get("preferred_username", "")
            persona = PERSONAS.get(uname)
            if not persona:
                raise HTTPException(
                    status_code=401, detail="Subject persona no longer exists"
                )

            # Strict down-scoping: intersection of persona allowed scopes and requested scopes
            subject_scopes = subj.get("scope", "").split()
            allowed_base = [s for s in subject_scopes if s in persona.allowed_scopes]
            granted = _resolve_scopes(allowed_base, scope)
            target_aud = audience or cfg.gateway_audience

            obo_payload = {
                "iss": cfg.idp_issuer,
                "sub": persona.sub,
                "preferred_username": persona.username,
                "region": persona.region.value,
                "role": persona.role.value,
                "scope": " ".join(granted),
                "aud": target_aud,
                "act": {"sub": actor},
                "token_use": "obo",
                "iat": now,
                "exp": now + ttl_seconds,
                "jti": f"obo-{uuid4().hex[:12]}",
            }
            encoded = jwt.encode(
                obo_payload,
                keystore.private_key,
                algorithm="RS256",
                headers={"kid": keystore.kid},
            )
            return TokenResponse(
                access_token=encoded,
                expires_in=max(0, ttl_seconds),
                scope=" ".join(granted),
            )

        raise HTTPException(
            status_code=400, detail=f"Unsupported grant_type: {grant_type}"
        )

    return app


def _resolve_scopes(allowed: list[str], requested: str | None) -> list[str]:
    if not requested:
        return list(allowed)
    req_list = [s.strip() for s in requested.split() if s.strip()]
    return [s for s in req_list if s in allowed]


app = create_idp_app()

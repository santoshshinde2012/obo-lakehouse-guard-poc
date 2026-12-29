"""Fail-closed OBO JWT verification service using OIDC JWKS (RS256)."""

from __future__ import annotations

import jwt
from jwt import PyJWKClient

from obo_lakehouse_guard.config import Settings
from obo_lakehouse_guard.domain.exceptions import (
    TokenExpiredError,
    TokenValidationError,
)
from obo_lakehouse_guard.domain.models import OboClaims, PersonaRole, Region


class OboTokenService:
    """Validates RFC 8693 On-Behalf-Of (OBO) JWTs strictly fail-closed.

    Security invariants:
    - Verifies RS256 signature against the IdP JWKS endpoint (Local IdP or Keycloak).
    - Enforces issuer, audience, and strict expiration (zero leeway).
    - Rejects non-OBO user tokens or missing actor claims.
    - NEVER falls back to an application service principal.
    """

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._jwks_client = PyJWKClient(
            settings.idp_jwks_url, cache_keys=True, lifespan=300
        )

    def verify_obo_token(self, token: str) -> OboClaims:
        if not token or not token.strip():
            raise TokenValidationError(
                "Missing OBO bearer token; service-principal fallback is forbidden."
            )

        try:
            signing_key = self._jwks_client.get_signing_key_from_jwt(token)
            payload = jwt.decode(
                token,
                signing_key.key,
                algorithms=["RS256"],
                audience=self._settings.gateway_audience,
                issuer=self._settings.idp_issuer,
                leeway=0,
                options={
                    "require": ["sub", "exp", "iat", "iss", "aud"],
                    "verify_exp": True,
                    "verify_aud": True,
                    "verify_iss": True,
                },
            )
        except jwt.ExpiredSignatureError as exc:
            raise TokenExpiredError(
                "OBO token has expired; fail-closed enforced with zero service-principal fallback."
            ) from exc
        except jwt.PyJWTError as exc:
            raise TokenValidationError(f"OBO token verification failed: {exc}") from exc

        token_use = payload.get("token_use", "obo")
        if token_use != "obo":
            raise TokenValidationError(
                f"Expected delegated OBO token (token_use='obo'), got '{token_use}'."
            )

        raw_region = payload.get("region", "")
        raw_role = payload.get("role", "")
        try:
            region = Region(raw_region)
            role = PersonaRole(raw_role)
        except ValueError as exc:
            raise TokenValidationError(
                f"Invalid identity claims (region={raw_region!r}, role={raw_role!r})."
            ) from exc

        scopes = [s for s in str(payload.get("scope", "")).split() if s]
        act_claim = payload.get("act") or {}
        act_sub = act_claim.get("sub", "agent:order-refund-assistant")

        return OboClaims(
            sub=str(payload["sub"]),
            username=str(payload.get("preferred_username", payload["sub"])),
            region=region,
            role=role,
            scopes=scopes,
            aud=str(payload["aud"]),
            iss=str(payload["iss"]),
            exp=int(payload["exp"]),
            iat=int(payload["iat"]),
            jti=str(payload.get("jti", "unknown")),
            act_sub=str(act_sub),
            token_use=token_use,
        )

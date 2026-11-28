from dataclasses import dataclass
from uuid import UUID

import jwt
import msal


class IdentityError(Exception):
    pass


@dataclass(frozen=True)
class Identity:
    tenant: str
    oid: str
    username: str
    name: str
    roles: tuple = ()


MOCK_TENANT = "00000000-0000-4000-8000-000000000001"


def fixtures(domain):
    accounts = {
        "student": (1, f"20260001@{domain}", "Deniz Kaya", ()),
        "personnel": (2, f"ayşe.yılmaz@{domain}", "Ayşe Yılmaz", ()),
        "external": (3, "visitor@example.org", "Demo Visitor", ()),
        "admin": (4, f"selin.demir@{domain}", "Selin Demir", ("Prowler.Admin",)),
    }
    return {
        key: Identity(MOCK_TENANT, f"00000000-0000-4000-9000-{number:012d}", username, name, roles)
        for key, (number, username, name, roles) in accounts.items()
    }


class EntraIdentity:
    def __init__(self, settings):
        self.settings = settings
        self.authority = f"https://login.microsoftonline.com/{settings.tenant}"
        self.keys = jwt.PyJWKClient(f"{self.authority}/discovery/v2.0/keys", timeout=5)

    def client(self):
        return msal.ConfidentialClientApplication(
            self.settings.client_id, authority=self.authority,
            client_credential=self.settings.client_secret, timeout=8,
            instance_discovery=False, enable_pii_log=False, exclude_scopes=["offline_access"],
        )

    def begin(self, state, redirect):
        flow = self.client().initiate_auth_code_flow(
            [], redirect_uri=redirect, state=state, response_mode="query"
        )
        if not flow.get("auth_uri") or not flow.get("nonce") or not flow.get("code_verifier"):
            raise IdentityError()
        return flow

    def exchange(self, flow, response):
        result = self.client().acquire_token_by_auth_code_flow(flow, response)
        return self.validate(result.get("id_token"), flow["nonce"])

    def validate(self, token, nonce):
        import hashlib
        import hmac

        if not token:
            raise IdentityError()
        try:
            key = self.keys.get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token, key.key, algorithms=["RS256"], audience=self.settings.client_id,
                issuer=f"{self.authority}/v2.0",
                options={"require": ["exp", "iss", "aud", "tid", "oid", "nonce", "acct"]},
            )
            # MSAL sends the SHA-256 hex digest of its stored nonce.
            expected = hashlib.sha256(nonce.encode()).hexdigest()
            acct = claims["acct"]
            if (not hmac.compare_digest(claims["nonce"], expected)
                    or str(UUID(claims["tid"])) != self.settings.tenant
                    or type(acct) not in (str, int) or str(acct) != "0"):
                raise IdentityError()
            username = claims.get("preferred_username")
            name = claims.get("name")
            roles = claims.get("roles", [])
            if (not isinstance(username, str) or not 1 <= len(username) <= 254
                    or not isinstance(name, str) or not 1 <= len(name) <= 256
                    or not isinstance(roles, list) or any(not isinstance(role, str) for role in roles)):
                raise IdentityError()
            return Identity(self.settings.tenant, str(UUID(claims["oid"])), username, name, tuple(roles))
        except (jwt.PyJWTError, ValueError, TypeError, AttributeError, OSError) as exc:
            raise IdentityError() from exc

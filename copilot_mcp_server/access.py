"""Who may use the server under a given profile.

The CoPilot backend stays the only authority on what data an account sees.
The checks here only decide whether an account may use this server at all:
an admin is kept out of a profile, a role must fit the profile, and a
customer user needs `COPILOT_CUSTOMER_ACCESS` to admit their customers.
"""

from __future__ import annotations

import base64
import json
import logging
from typing import Any, Dict, Iterable, List, Optional

from copilot_mcp_server.catalog import AGENT, ANALYST, CUSTOMER
from copilot_mcp_server.config import CUSTOMER_ACCESS_ALL, ServerConfig
from copilot_mcp_server.exceptions import CoPilotAccessDeniedError

logger = logging.getLogger(__name__)

SCOPE_ADMIN = "admin"
SCOPE_ANALYST = "analyst"
SCOPE_CUSTOMER_USER = "customer_user"


def decode_claims(token: str) -> Optional[Dict[str, Any]]:
    """Read the claims of a CoPilot JWT without checking its signature.

    The signature is the backend's to check, and it does on every call. The
    claims are read here only to refuse an account early. Returns None when
    the token is not a JWT.
    """
    parts = token.split(".")
    if len(parts) != 3:
        return None
    payload = parts[1]
    payload += "=" * (-len(payload) % 4)
    try:
        claims = json.loads(base64.urlsafe_b64decode(payload.encode("ascii")))
    except (ValueError, UnicodeError):
        return None
    return claims if isinstance(claims, dict) else None


def token_scopes(token: str) -> Optional[List[str]]:
    """Return the scopes of a token, or None when they cannot be read."""
    claims = decode_claims(token)
    if claims is None:
        return None
    scopes = claims.get("scopes")
    if not isinstance(scopes, list):
        return None
    return [str(scope) for scope in scopes]


def profile_for_scopes(scopes: Iterable[str]) -> str:
    """Pick the profile for `COPILOT_PROFILE=auto` from an account's scopes."""
    scopes = set(scopes)
    if SCOPE_ADMIN in scopes:
        raise CoPilotAccessDeniedError(
            "The CoPilot account is an admin. This server does not run a profile with an "
            "admin account: use an account with the analyst or customer_user role"
        )
    if SCOPE_CUSTOMER_USER in scopes:
        return CUSTOMER
    if SCOPE_ANALYST in scopes:
        return ANALYST
    raise CoPilotAccessDeniedError(
        f"COPILOT_PROFILE=auto cannot pick a profile for the scopes {sorted(scopes)}: "
        "the account needs the analyst, responder or customer_user role"
    )


class AccessPolicy:
    """The account checks of one server process."""

    def __init__(self, server: ServerConfig) -> None:
        self.profile = server.profile
        self.customer_access = server.customer_access
        self._warned_admin = False

    @property
    def needs_customer_lookup(self) -> bool:
        """True when the account's customers must be read from the backend."""
        return (
            self.profile == CUSTOMER
            and self.customer_access is not None
            and CUSTOMER_ACCESS_ALL not in self.customer_access
        )

    def check_scopes(self, scopes: Optional[List[str]]) -> None:
        """Refuse an account whose role does not fit the profile.

        `scopes` is None when the token could not be read. With no profile
        that is let through, as before profiles existed. Under a profile it is
        refused: the role cannot be established.
        """
        if self.profile is None:
            if scopes and SCOPE_ADMIN in scopes and not self._warned_admin:
                self._warned_admin = True
                logger.warning(
                    "The CoPilot account is an admin. Every tool call runs with admin "
                    "access. Use a dedicated non-admin account, and set COPILOT_PROFILE."
                )
            return

        if scopes is None:
            raise CoPilotAccessDeniedError(
                "The CoPilot token could not be read, so its role is unknown. "
                f"The '{self.profile}' profile refuses it"
            )
        if SCOPE_ADMIN in scopes:
            raise CoPilotAccessDeniedError(
                f"The CoPilot account is an admin. The '{self.profile}' profile refuses admin "
                "accounts: use an account with the role the profile expects"
            )
        if self.profile in (ANALYST, AGENT):
            if SCOPE_ANALYST not in scopes:
                raise CoPilotAccessDeniedError(
                    f"The '{self.profile}' profile expects an account with the analyst or "
                    f"responder role (the token has the scopes {sorted(scopes)})"
                )
            return
        if self.profile == CUSTOMER:
            if SCOPE_CUSTOMER_USER not in scopes:
                raise CoPilotAccessDeniedError(
                    "The 'customer' profile expects an account with the customer_user role "
                    f"(the token has the scopes {sorted(scopes)})"
                )
            if self.customer_access is None:
                raise CoPilotAccessDeniedError(
                    "Customer access to this server is not enabled: COPILOT_CUSTOMER_ACCESS is "
                    "not set. Set it to the allowed customer codes, or to * for every customer"
                )

    def check_customers(self, customer_codes: Iterable[str]) -> None:
        """Admit a customer user only if all their customers are on the list."""
        if not self.needs_customer_lookup:
            return
        allowed = set(self.customer_access or [])
        codes = set(customer_codes)
        if not codes:
            raise CoPilotAccessDeniedError(
                "The CoPilot account has no customer assigned, so it cannot be matched "
                "against COPILOT_CUSTOMER_ACCESS"
            )
        outside = sorted(codes - allowed)
        if outside:
            raise CoPilotAccessDeniedError(
                "Customer access to this server is not enabled for: " + ", ".join(outside)
            )

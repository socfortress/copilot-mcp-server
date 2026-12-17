"""Custom exceptions for the CoPilot MCP Server."""


class CoPilotMCPError(Exception):
    """Base exception for CoPilot MCP Server."""


class CoPilotAuthenticationError(CoPilotMCPError):
    """Raised when authentication with CoPilot fails."""


class CoPilotLoginRefusedError(CoPilotAuthenticationError):
    """Raised when CoPilot answered the login and refused the account.

    Unlike a backend that cannot be reached, this will not fix itself: the
    credentials are wrong, or the account cannot log in this way.
    """


class CoPilotTwoFactorRequiredError(CoPilotLoginRefusedError):
    """Raised when the CoPilot account requires 2FA, which is unsupported."""


class CoPilotAPIError(CoPilotMCPError):
    """Raised when the CoPilot API returns an error response."""


class ConfigurationError(CoPilotMCPError):
    """Raised when configuration is invalid or incomplete."""


class CoPilotAccessDeniedError(CoPilotMCPError):
    """Raised when the CoPilot account is not allowed to use this server's profile."""

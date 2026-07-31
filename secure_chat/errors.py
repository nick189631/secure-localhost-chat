"""Application-specific exceptions with safe, stable error codes."""


class SecureChatError(Exception):
    """Base class for expected application errors."""


class ValidationError(SecureChatError):
    """Raised when user-controlled input fails validation."""

    def __init__(self, message: str, code: str = "INVALID_INPUT") -> None:
        super().__init__(message)
        self.code = code


class ProtocolError(SecureChatError):
    """Raised for malformed or unsafe wire protocol input."""

    def __init__(self, message: str, code: str = "BAD_REQUEST") -> None:
        super().__init__(message)
        self.code = code


class UsernameUnavailable(SecureChatError):
    """Raised when a requested username is already registered."""


class SessionError(SecureChatError):
    """Raised when a session cannot authorize a request."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class ServerResponseError(SecureChatError):
    """A safe error response returned by the chat server."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        retry_after: int | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.retry_after = retry_after

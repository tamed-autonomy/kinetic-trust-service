"""How a rule of the server says no, without a need for the web server."""

__all__ = ["Refusal", "too_much"]


class Refusal(Exception):
    """Answer with an error. The caller sees every argument."""

    def __init__(self, status, code, message, details=None, headers=None):
        super().__init__(code)
        self.status = status
        self.code = code
        self.message = message
        self.details = details or {}
        self.headers = headers or {}


def too_much(text="Too many requests", *, wait=1):
    """``wait`` is in seconds."""
    return Refusal(429, "RATE_LIMITED", text, headers={"Retry-After": str(wait)})

class Denied(Exception):
    """A safe, bounded reason code. Never include input values."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class AuthenticationError(Exception):
    """The outer envelope could not be authenticated."""


class IntegrityError(Exception):
    """The state or a purported receipt failed verification."""


def require(condition: bool, code: str) -> None:
    if not condition:
        raise Denied(code)

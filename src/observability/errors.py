"""Shared marker for sanitized exceptions with stable trace codes."""


class TraceableError(Exception):
    """A trusted boundary error whose code may be mapped to a trace category."""

    code: str

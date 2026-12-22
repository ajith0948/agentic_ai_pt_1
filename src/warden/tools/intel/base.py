"""What the threat-intel clients share (TASKS T5.4, FR-TOOL-03, C-4).

Every indicator is checked for format before a request is built, so a value that is not an IP
address, a hash or a domain is never sent to a provider. Errors carry no key and no provider reply.
"""

from __future__ import annotations

from warden.security.ioc import is_well_formed

IP_KINDS = frozenset({"ipv4", "ipv6"})
HASH_KINDS = frozenset({"md5", "sha1", "sha256"})
DOMAIN_KINDS = frozenset({"domain"})
ANY_KINDS = IP_KINDS | HASH_KINDS | DOMAIN_KINDS


class IntelError(RuntimeError):
    """A provider or fixture could not answer. The message holds no key and no reply body."""


def checked_ioc(value: str, kinds: frozenset[str]) -> str:
    """Return ``value`` if it is well formed as one of ``kinds``, else raise ``ValueError``.

    The message does not repeat the value, because a refused value may be raw case text.
    """
    if not any(is_well_formed(kind, value) for kind in kinds):
        raise ValueError("the value is not a well-formed indicator of the expected kind")
    return value


def status_message(provider: str, status: int) -> str:
    """A safe message for a provider's HTTP status. Never the reply body, never the key."""
    if status in (401, 403):
        return f"{provider} rejected the key"
    if status == 429:
        return f"{provider} rate limit reached"
    return f"{provider} answered {status}"

"""DreamAV persistent trust library."""

from .catalog import cached_verify, verify_catalog, verify_file_trust
from .store import TrustEntry, TrustStore, sha256_file

__all__ = [
    "TrustEntry",
    "TrustStore",
    "cached_verify",
    "sha256_file",
    "verify_catalog",
    "verify_file_trust",
]

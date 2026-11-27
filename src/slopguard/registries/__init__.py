"""Async registry intelligence clients and local TTL cache."""

from slopguard.registries.cache import RegistryCache
from slopguard.registries.npm import fetch_npm_metadata
from slopguard.registries.pypi import fetch_pypi_metadata

__all__ = ["RegistryCache", "fetch_npm_metadata", "fetch_pypi_metadata"]

"""Shared pytest fixtures for OBO Lakehouse Guard."""

from __future__ import annotations

import httpx
import pytest

from obo_lakehouse_guard.config import Settings, load_settings


@pytest.fixture(scope="session")
def settings() -> Settings:
    return load_settings()


@pytest.fixture(scope="session")
def http_client() -> httpx.Client:
    with httpx.Client(timeout=10.0) as client:
        yield client

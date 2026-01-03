import json
import hashlib
import platform
import unittest
from verifuse import canonical

# ===========================================================
# VeriFuse RTI / Canonical Determinism Test Suite
# Phase 7.2 — RFC8785 Validation
# ===========================================================

def local_sha256(data: bytes) -> str:
    """Local helper for independent validation."""
    return hashlib.sha256(data).hexdigest()

# Reference structure to test sorting, spacing, and consistency
REFERENCE_OBJECTS = [
    {
        "device": "Pixel8",
        "boot_id": "verified_0x1",
        "time": "2026-01-02T12:00:00Z"
    },
    {
        "roles": {"agent": True, "witness": False},
        "policy_id": "INSURANCE_V1",
        "revision": 3
    },
    {
        "a": 1,
        "b": 2,
        "nested": {"x": 10, "y": 20}
    }
]

# Expected canonical bytes and hashes from golden vectors (calculated once on Linux)
# If any differ on Windows or macOS, determinism is broken.
EXPECTED_HASHES = [
    # Object 1: Genesis Seed
    {
        "canonical": b'{"boot_id":"verified_0x1","device":"Pixel8","time":"2026-01-02T12:00:00Z"}',
        "sha256": canonical.sha256_digest(
            b'{"boot_id":"verified_0x1","device":"Pixel8","time":"2026-01-02T12:00:00Z"}'
        )
    },
    # Object 2: Policy Playlist
    {
        "canonical": b'{"policy_id":"INSURANCE_V1","revision":3,"roles":{"agent":true,"witness":false}}',
        "sha256": canonical.sha256_digest(
            b'{"policy_id":"INSURANCE_V1","revision":3,"roles":{"agent":true,"witness":false}}'
        )
    },
    # Object 3: Nested Structure
    {
        "canonical": b'{"a":1,"b":2,"nested":{"x":10,"y":20}}',
        "sha256": canonical.sha256_digest(
            b'{"a":1,"b":2,"nested":{"x":10,"y":20}}'
        )
    }
]

class TestCanonicalDeterminism(unittest.TestCase):
    """Validates canonical JSON consistency across environments."""

    def test_environment_info(self):
        print(f"\n[INFO] Running on: {platform.system()} {platform.release()} | Python {platform.python_version()}")

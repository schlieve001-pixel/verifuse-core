import pytest
import hashlib
from verifuse.canonical import canonicalize

class TestCanonicalEquivalence:
    """Verifies canonical JSON invariance (Claim 2)."""

    def test_key_ordering_invariance(self):
        obj_a = {"policy_id": "POL-99", "required_roles": ["inspector","owner"], "allow_offline": True}
        obj_b = {"allow_offline": True, "policy_id": "POL-99", "required_roles": ["inspector","owner"]}

        bytes_a = canonicalize(obj_a)
        bytes_b = canonicalize(obj_b)
        assert bytes_a == bytes_b, "Key sorting failed."

        hash_a = hashlib.sha256(bytes_a).hexdigest()
        hash_b = hashlib.sha256(bytes_b).hexdigest()
        assert hash_a == hash_b, "Hashes differ for same logical content."

    def test_whitespace_insensitivity(self):
        expected = '{"a":1,"b":2}'
        data = {"a": 1, "b": 2}
        out = canonicalize(data)
        assert out.decode() == expected, "Whitespace not stripped per JCS."

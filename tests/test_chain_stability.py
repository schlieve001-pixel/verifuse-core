import pytest
import hashlib
from verifuse.canonical import canonicalize

class TestChainStability:
    """Validates sequential hash chaining (Claim 1 & 11)."""

    def compute_layer_hash(self, data, prev=None):
        canon = canonicalize(data)
        h = hashlib.sha256()
        if prev:
            h.update(prev)
        h.update(canon)
        return h.digest()

    def test_avalanche_effect(self):
        # Genuine capture
        rti0_real = {"device_id":"DEV-001","timestamp":1700000000}
        rti1_media = {"file_hash":"abc12345","filename":"evidence.jpg"}
        h0_real = self.compute_layer_hash(rti0_real)
        h1_real = self.compute_layer_hash(rti1_media, h0_real)

        # Tampered timestamp
        rti0_fake = {"device_id":"DEV-001","timestamp":1700000001}
        h0_fake = self.compute_layer_hash(rti0_fake)
        h1_fake = self.compute_layer_hash(rti1_media, h0_fake)

        assert h0_real != h0_fake, "H0 unchanged after tamper."
        assert h1_real != h1_fake, "H1 not chained to H0 properly."

        print(f"\nGenuine H1: {h1_real.hex()}")
        print(f"Faked H1:   {h1_fake.hex()}")

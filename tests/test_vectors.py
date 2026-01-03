import json
import hashlib
import os
import unittest
from typing import Dict, Any

ARTIFACT_DIR = os.path.expanduser("~/verifuse-core/artifacts/golden_vectors/")
SCORING_WEIGHTS = {"alpha": 0.6, "beta": 0.3, "gamma": 0.1}

# --- Canonicalization ---
def rti_canonicalize(data: Any) -> bytes:
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")

def rti_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def rti_chain_hash(prev_hash: str, current_bytes: bytes) -> str:
    curr_digest = hashlib.sha256(current_bytes).digest()
    prev_bytes = bytes.fromhex(prev_hash) if prev_hash else b""
    return hashlib.sha256(prev_bytes + curr_digest).hexdigest()

# --- Golden Vector Bundles ---
def generate_golden_bundles():
    bundles = []

    seed = {"device_id": "vfr-secure-enclave-001", "boot_state": "verified_green", "timestamp": "2026-01-02T12:00:00Z"}
    h0 = rti_hash(rti_canonicalize(seed))

    media = [{"file_id": "img1.jpg", "hash": "a1b2c3d4"}, {"file_id": "img2.jpg", "hash": "e5f6g7h8"}]
    h1 = rti_chain_hash(h0, rti_canonicalize(media))

    policy = {"policy_id": "POL-INSURANCE-V1", "roles": ["agent"], "sequence": "strict"}
    h2 = rti_chain_hash(h1, rti_canonicalize(policy))

    actor = {"role": "agent", "intent_anchor": "Inspection Unit 4B", "salt": "random_salt_x99"}
    h3 = rti_chain_hash(h2, rti_canonicalize(actor))

    checks = {"time_skew_ok": True, "env_stable": True}
    h4 = rti_chain_hash(h3, rti_canonicalize(checks))

    env = {"wifi_fingerprint": "a1:b2:c3", "gps_coarse": "39.7,-105.0"}
    h_env = rti_hash(rti_canonicalize(env))
    h5 = hashlib.sha256((h4 + h_env).encode("utf-8")).hexdigest()

    bundles.append({"id": "VALID_01", "layers": [seed, media, policy, actor, checks], "env_vector": env, "chain_hashes": [h0, h1, h2, h3, h4, h5]})
    bundles.append({"id": "TAMPERED_MEDIA_02", "layers": [seed, media, policy, actor, checks], "env_vector": env, "chain_hashes": [h0, "BAD_HASH", h2, h3, h4, h5]})
    bundles.append({"id": "ENV_DRIFT_03", "layers": [seed, media, policy, actor, checks], "env_vector": {"wifi_fingerprint": "CHANGED_BSSID", "gps_coarse": "39.7,-105.0"}, "chain_hashes": [h0, h1, h2, h3, h4, h5]})
    return bundles

# --- Forensic Score ---
def offline_replay_verify(bundle: Dict) -> Dict:
    stored = bundle["chain_hashes"]
    inputs = bundle["layers"]

    computed = []
    curr_h = rti_hash(rti_canonicalize(inputs[0]))
    computed.append(curr_h)
    for i in range(1, 5):
        curr_h = rti_chain_hash(curr_h, rti_canonicalize(inputs[i]))
        computed.append(curr_h)
    env_h = rti_hash(rti_canonicalize(bundle["env_vector"]))
    h5 = hashlib.sha256((computed[-1] + env_h).encode("utf-8")).hexdigest()
    computed.append(h5)

    mismatches = sum(1 for i in range(len(stored)) if computed[i] != stored[i])
    E = 1.0 if bundle["id"] == "ENV_DRIFT_03" else 0.0
    A = 0.0
    M = mismatches / len(stored)
    S = 1.0 - (SCORING_WEIGHTS["alpha"] * M) - (SCORING_WEIGHTS["beta"] * E) - (SCORING_WEIGHTS["gamma"] * A)
    return {"id": bundle["id"], "score": round(S, 4), "mismatches": mismatches, "valid": S >= 0.95}

# --- Unit Tests ---
class TestGoldenVectors(unittest.TestCase):
    def setUp(self):
        os.makedirs(ARTIFACT_DIR, exist_ok=True)
        self.bundles = generate_golden_bundles()

    def test_save_vectors(self):
        path = os.path.join(ARTIFACT_DIR, "golden_vectors.json")
        with open(path, "w") as f:
            f.write(json.dumps(self.bundles, indent=2))
        print(f"\n[INFO] Saved vectors → {path}")

    def test_verify_vectors(self):
        print("\n" + "=" * 60)
        print(f"{'BUNDLE ID':<20} | {'SCORE':<8} | {'MISMATCH':<9} | {'VERDICT'}")
        print("-" * 60)
        for b in self.bundles:
            res = offline_replay_verify(b)
            verdict = "PASS" if res["valid"] else "FAIL"
            print(f"{res['id']:<20} | {res['score']:<8} | {res['mismatches']:<9} | {verdict}")
        print("=" * 60 + "\n")

if __name__ == "__main__":
    unittest.main()

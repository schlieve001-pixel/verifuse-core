#!/usr/bin/env python3
import hashlib
import json
import sys
import os

# Ensure we can import canonical.py from the parent directory
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from verifuse.canonical import canonicalize


def compute_hash(data_bytes):
    """Return SHA-256 hex digest of given bytes"""
    return hashlib.sha256(data_bytes).hexdigest()


def print_header(title):
    print(f"\n{'='*60}\n{title}\n{'='*60}")


def run_golden_generation():
    print_header("VERIFUSE RTI - PATENT ENABLEMENT VECTORS (APPENDIX A)")

    # === SCENARIO 1: RTI-0 GENESIS (Standard) ===
    rti0_data = {
        "device_id": "VF-HW-8821",
        "timestamp": "2025-11-15T14:30:00Z",
        "policy_id": "POL-INSURANCE-V1"
    }

    # Canonicalize (RFC 8785-compliant)
    rti0_bytes = canonicalize(rti0_data)
    h0 = hashlib.sha256(rti0_bytes).hexdigest()

    print(f"\n[STEP 1] RTI-0 GENESIS STATE")
    print(f"Input Dict:      {json.dumps(rti0_data)}")
    print(f"Canonical (JCS): {rti0_bytes.decode('utf-8')}")
    print(f"RTI-0 Digest:    {h0}")

    # === SCENARIO 2: RTI-1 MEDIA BINDING (Chained) ===
    rti1_data = {
        "file_name": "collision_front.jpg",
        "file_hash": "a1b2c3d4e5f6...",
        "sequence_index": 1
    }

    rti1_bytes = canonicalize(rti1_data)

    # CHAINING LOGIC: SHA256( H0_bytes + RTI1_bytes )
    h0_bytes = bytes.fromhex(h0)
    combined_input = h0_bytes + rti1_bytes
    h1 = hashlib.sha256(combined_input).hexdigest()

    print(f"\n[STEP 2] RTI-1 MEDIA BINDING (CHAINED)")
    print(f"Input Dict:      {json.dumps(rti1_data)}")
    print(f"Previous Hash:   {h0}")
    print(f"Fusion Input:    [H0_BYTES] + {rti1_bytes.decode('utf-8')}")
    print(f"RTI-1 Digest:    {h1}")

    # === SCENARIO 3: AVALANCHE TEST (Tamper Detection) ===
    rti0_tampered = rti0_data.copy()
    rti0_tampered["timestamp"] = "2025-11-15T14:30:01Z"  # +1 second tamper

    rti0_t_bytes = canonicalize(rti0_tampered)
    h0_tampered = hashlib.sha256(rti0_t_bytes).hexdigest()

    combined_tampered = bytes.fromhex(h0_tampered) + rti1_bytes
    h1_tampered = hashlib.sha256(combined_tampered).hexdigest()

    print(f"\n[STEP 3] AVALANCHE / TAMPER EVIDENCE")
    print(f"Change:          Timestamp +1 second")
    print(f"New RTI-0 Hash:  {h0_tampered}")
    print(f"New RTI-1 Hash:  {h1_tampered}")

    if h1 != h1_tampered:
        print("\n[RESULT] SUCCESS: Downstream hash H1 changed completely.")
    else:
        print("\n[RESULT] FAILURE: Collision detected.")


if __name__ == "__main__":
    run_golden_generation()

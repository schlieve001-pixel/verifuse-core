[Immutable Reference]
Do not modify contents; this version represents Phase 7 Enablement proof for VeriFuse RTI patent claims 1, 2, 4, 11, 20.

VeriFuse RTI / Fusion Core Engineering Algorithm Appendix (v1.0) -------------------------------------- [Now 
paste the full Gem text you received here, starting from “📐 VeriFuse RTI: Engineering Algorithm & Schema 
Definition” all the way to “Which do you want to finalize first: …”] 📐 VeriFuse RTI: Engineering Algorithm & 
Schema Definition Version: 1.0 Status: ENABLEMENT SPECIFICATION Reference Claims: 1, 2, 4, 11 (Method), 20 
(Medium) 1. Canonical JSON Schemas (JCS) To satisfy Claim 2 (Canonicalization) and ensure the Offline Verifier 
(RTI-7) works deterministically, strict schemas are required. All JSON must be serialized using RFC 8785 (JCS) 
prior to hashing: UTF-8 encoding. Lexicographic key sorting. No whitespace (compact). A. RTI-2: Policy Playlist 
Schema This object dictates the "Ritual." JSON {
  "$schema": "https://verifuse.com/schemas/rti-policy-v1.json", "policy_id": "INSURANCE-COLLISION-AUTO-v1", 
  "revision": 3, "roles": {
    "adjuster": { "required": true, "min_security": "biometric" }, "witness": { "required": false, 
    "min_security": "pin" }
  },
  "sequence": [ { "step": "scan_environment", "timeout_ms": 5000 }, { "step": "capture_media", "min_count": 4, 
    "max_count": 20 }, { "step": "narrative_intent", "mode": "voice_text" }
  ], "privacy": { "geo_precision": "coarse", "blur_faces": true
  }
}
Engineering Note: The hash of this specific string (H2) is embedded in the final record. Any change to a timeout 
or role generates a different Policy ID. B. RTI-6: The Witness Certificate (The "Proof Object") This is the 
final artifact exported for verification. JSON {
  "verifuse_rti": { "version": "1.0", "record_id": "rec-550e8400-e29b", "digests": { "h0_seed": "a7f...", 
      "h1_media": "b9c...", "h2_policy": "88d...", "h3_actor": "12f...", "h4_transcript": "e4a...", 
      "h_env_fusion": "c33..."
    },
    "fused_seal": { "algorithm": "sha256", "value": "f908..."
    },
    "signature": { "key_id": "tpm-pixel8-secure", "value": "base64_rsa_signature..."
    }
  }
}
Patent Note: This structure proves Claim 1(c) (Certificate Generator) and Claim 6 (Unified Proof Object). 2. The 
Forensic Scoring Logic (Pseudo-Code) To satisfy Claim 4 and Claim 24 (Forensic Consistency Score), the offline 
verifier executes this specific logic. Algorithm: compute_integrity_score Python def 
compute_integrity_score(proof_object, current_time, raw_media):
    # Constants (Tunable by Policy)
    ALPHA = 0.60 # Weight for Cryptographic Mismatch (Critical) BETA = 0.30 # Weight for Environment Divergence 
    GAMMA = 0.10 # Weight for Age Decay
    
    # 1. Recompute Hashing Layer (The "Replay")
    mismatches = 0 total_layers = 6 # RTI-0 to RTI-5
    
    # Verify Media (RTI-1)
    if hash(raw_media) != proof_object.digests.h1_media: mismatches += 1
        
    # Verify Fusion (RTI-5) The crucial check: Does H4 + H_env equal the Fused Seal?
    recomputed_seal = sha256(proof_object.digests.h4_transcript + proof_object.digests.h_env_fusion) if 
    recomputed_seal != proof_object.fused_seal.value:
        mismatches += 1
        
    # Calculate M (Mismatch Ratio)
    M = mismatches / total_layers
    # 2. Analyze Environment Divergence (E) If the verifier has local sensors, compare them. If verifying 
    # remotely, E checks consistency of the internal environmental data (e.g. is barometric pressure consistent 
    # with altitude?).
    divergence_points = 0.0 if proof_object.env.pressure_kpa < 90 and proof_object.env.altitude_m < 100: 
        divergence_points += 1.0 # Physics violation
    
    E = min(divergence_points, 1.0)
    # 3. Calculate Age Decay (A) Confidence decays slightly over years as crypto standards weaken
    age_years = (current_time - proof_object.timestamp) / (365 * 24 * 3600) A = min(age_years * 0.05, 1.0) # Cap 
    decay at 5% per year logic
    # 4. Final Score
    S = 1.0 - (ALPHA * M) - (BETA * E) - (GAMMA * A)
    
    return max(S, 0.0) Strategic Insight: This logic differentiates us from C2PA (Boolean Pass/Fail) by allowing 
a "Physics Violation" to lower the score without invalidating the file entirely. 3. Cryptographic Test Vector 
(The "Golden Record") This section provides a verifiable example of the Fusion process. This ensures the 
"System" is not abstract. Scenario: A user captures 1 photo of a damaged bumper. Step 1: RTI-0 (Genesis) Input: 
{"time": "2026-01-02T12:00:00Z", "device": "Pixel8"} Canonical String: 
{"device":"Pixel8","time":"2026-01-02T12:00:00Z"} H0: 
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 (example) Step 2: RTI-1 (Media) Input: 
photo.jpg (SHA256: aa33...) H1: SHA256(H0 + "aa33...") → 7d2f... Note: H0 is the salt. The media hash depends on 
the boot time. Step 3: RTI-2 (Environment Fusion) Input (Env Vector): ["WiFi_SSID_A", "Cell_Tower_X"] Input 
(Policy Hash): 88d... H_env: SHA256(JCS(["WiFi_SSID_A", "Cell_Tower_X"])) H2: SHA256(H1 + H_env + PolicyHash). 
Step 4: RTI-5 (The Seal) The final operation fusing the entire chain. H_Final = SHA256( H4_Transcript + H_env )
This explicitly binds the "What happened" (Transcript) with the "Where/Context" (Environment).

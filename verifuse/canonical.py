import json
import hashlib

def canonicalize(data) -> bytes:
    """
    Canonicalize JSON per RFC 8785 (JCS subset):
    - UTF-8 encoded
    - Lexicographically sorted keys
    - Compact separators (no spaces)
    """
    if isinstance(data, (dict, list)):
        canonical_str = json.dumps(data, sort_keys=True, separators=(',', ':'))
    elif isinstance(data, str):
        # Assume it's already a JSON string
        canonical_str = data
    else:
        raise TypeError("Unsupported type for canonicalization")

    return canonical_str.encode('utf-8')


def sha256_digest(data: bytes) -> str:
    """Return hex SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def chain_hash(previous_hash: str, current_data: bytes) -> str:
    """Hash chaining function for RTI stack (Hn = SHA256(Hn-1 + current_data))."""
    combined = previous_hash.encode('utf-8') + current_data
    return hashlib.sha256(combined).hexdigest()

"""Security helpers for time-limited scan share links."""
import hashlib
import hmac
import secrets

# PBKDF2-HMAC-SHA256 work factor recommended by current OWASP guidance.
_PASSWORD_ITERATIONS = 600_000
_SALT_BYTES = 16
_TOKEN_BYTES = 32


def generate_share_token() -> str:
    """Return an unguessable, URL-safe 256-bit bearer token."""
    return secrets.token_urlsafe(_TOKEN_BYTES)


def hash_share_token(token: str) -> str:
    """Return a deterministic digest suitable for token lookup."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def hash_share_password(password: str) -> str:
    """Hash a password with a random salt using PBKDF2-HMAC-SHA256."""
    salt = secrets.token_bytes(_SALT_BYTES)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, _PASSWORD_ITERATIONS
    )
    return "pbkdf2_sha256${}${}${}".format(
        _PASSWORD_ITERATIONS, salt.hex(), digest.hex()
    )


def verify_share_password(password: str, encoded_hash: str) -> bool:
    """Constant-time verification of a persisted password hash."""
    try:
        algorithm, iterations_text, salt_hex, expected_hex = encoded_hash.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        iterations = int(iterations_text)
        # Reject unknown or unexpectedly cheap/costly stored parameters.
        if iterations != _PASSWORD_ITERATIONS:
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(expected_hex)
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, iterations
        )
        return hmac.compare_digest(actual, expected)
    except (TypeError, ValueError):
        return False

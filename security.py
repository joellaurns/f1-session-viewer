"""Argon2id with HMAC pepper and Fernet TOTP protection; fail closed.
Select Vault (default) or an explicitly configured protected key file.
Never generate or replace persistent keys during application startup.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError
from cryptography.fernet import Fernet, InvalidToken

HASHER = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)


class KeyErrorConfig(RuntimeError):
    pass


def _require_env(name):
    value = os.environ.get(name)
    if not value:
        raise KeyErrorConfig(f"{name} is not set")
    return value


def _load_keys():
    source = os.environ.get("F1_KEY_SOURCE", "vault")
    try:
        if source == "file":
            with open(_require_env("F1_KEY_FILE"), encoding="utf-8") as fh:
                data = json.load(fh)
            pepper, key = data["pepper"], data["fernet_key"]
        elif source == "vault":
            import hvac
            addr = _require_env("VAULT_ADDR")
            if not addr.startswith("https://"):
                raise KeyErrorConfig("Vault must use HTTPS")
            client = hvac.Client(url=addr, verify=_require_env("VAULT_CACERT"), timeout=10)
            try:
                client.auth.approle.login(role_id=_require_env("VAULT_ROLE_ID"),
                    secret_id=_require_env("VAULT_SECRET_ID"), use_token=True)
            finally:
                os.environ.pop("VAULT_SECRET_ID", None)
            read = client.secrets.kv.v2.read_secret_version
            pepper = read(path="f1/pepper", mount_point="secret")["data"]["data"]["pepper"]
            key = read(path="f1/totp", mount_point="secret")["data"]["data"]["fernet_key"]
        else:
            raise KeyErrorConfig("Unknown F1_KEY_SOURCE")
        if not isinstance(pepper, str) or len(pepper.encode()) < 32:
            raise KeyErrorConfig("Password pepper must contain at least 32 bytes")
        return pepper.encode(), Fernet(key.encode())
    except Exception:
        raise KeyErrorConfig("Unable to load application keys; check configured source and permissions") from None


PEPPER, CIPHER = _load_keys()


def _peppered(password):
    return base64.b64encode(hmac.new(PEPPER, password.encode(), hashlib.sha256).digest())


def hash_password(password):
    return HASHER.hash(_peppered(password))


def verify_password(stored_hash, password):
    if not stored_hash or not password or not stored_hash.startswith("$argon2id$"):
        return False
    try:
        return HASHER.verify(stored_hash, _peppered(password))
    except (VerificationError, InvalidHashError):
        return False


def needs_rehash(stored_hash):
    return HASHER.check_needs_rehash(stored_hash)


# Per-worker dummy hash makes unknown-account checks use Argon2 too.
_DUMMY_HASH = hash_password(secrets.token_urlsafe(32))


def burn_password_check(password):
    verify_password(_DUMMY_HASH, password or "invalid")


def encrypt_secret(secret):
    return "fernet:v1:" + CIPHER.encrypt(secret.encode("ascii")).decode("ascii")


def decrypt_secret(value):
    if not value.startswith("fernet:v1:"):
        raise KeyErrorConfig("Unencrypted or unsupported TOTP value")
    try:
        return CIPHER.decrypt(value[len("fernet:v1:"):].encode("ascii")).decode("ascii")
    except (InvalidToken, UnicodeError):
        raise KeyErrorConfig("TOTP decryption failed") from None

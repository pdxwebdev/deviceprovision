"""Device branch key derivation (child seed -> Kp0/Kp1 precommitments)."""

from __future__ import annotations

import hashlib
import secrets

from bitcoin.wallet import P2PKHBitcoinAddress
from coincurve import PrivateKey

from yadacoin.core.keyrotation import derive_secure_path


SEED_SIZE = 64


class DeviceKeyError(ValueError):
    pass


def generate_device_seed() -> bytes:
    return secrets.token_bytes(SEED_SIZE)


def _pub_addr(key_dict: dict):
    pub = PrivateKey(key_dict["private_key"]).public_key.format(compressed=True)
    return pub.hex(), str(P2PKHBitcoinAddress.from_pubkey(pub))


def derive_device_branch_keys(seed: bytes) -> dict:
    if not isinstance(seed, (bytes, bytearray)) or len(seed) < 32:
        raise DeviceKeyError("device seed must be at least 32 bytes")
    digest = hashlib.sha512(b"yadacoin-device-branch-v1" + bytes(seed)).digest()
    root = derive_secure_path(
        digest[:32], digest[32:], "yadacoin-device-branch-root"
    )
    next_key = derive_secure_path(
        root["private_key"], root["chain_code"], "yadacoin-device-branch-next"
    )
    kp0_pub, kp0_addr = _pub_addr(root)
    kp1_pub, kp1_addr = _pub_addr(next_key)
    return {
        "kp0": {
            "private_key": root["private_key"],
            "chain_code": root["chain_code"],
            "public_key": kp0_pub,
            "address": kp0_addr,
        },
        "kp1": {
            "private_key": next_key["private_key"],
            "chain_code": next_key["chain_code"],
            "public_key": kp1_pub,
            "address": kp1_addr,
        },
        "prerotated_key_hash": kp0_addr,
        "twice_prerotated_key_hash": kp1_addr,
    }

"""Device branch key derivation (child seed -> PQ Kp0/Kp1 precommitments)."""

from __future__ import annotations

import hashlib
import secrets

from yadacoin.core import pqcrypto
from yadacoin.core.pqaddress import encode_pq_address
from yadacoin.core.pqkeychain import pq_kel_seed


SEED_SIZE = 64
KEY_TYPE = "pq"
KEY_ALGORITHM = "ML-DSA-65"
# Domain separation keeps device branch keys distinct from any wallet KEL
# chain derived from the same 64-byte seed.
KEY_DOMAIN = b"yadacoin-device-branch-pq-v1"
SECOND_FACTOR = "yadacoin-device-branch"


class DeviceKeyError(ValueError):
    pass


def generate_device_seed() -> bytes:
    return secrets.token_bytes(SEED_SIZE)


def _seed_material(seed: bytes) -> bytes:
    if not isinstance(seed, (bytes, bytearray)) or len(seed) < 32:
        raise DeviceKeyError("device seed must be at least 32 bytes")
    return hashlib.sha512(KEY_DOMAIN + bytes(seed)).digest()


def derive_device_key(seed_material: bytes, index: int) -> dict:
    """Derive one ML-DSA-65 branch key at rotation *index*.

    The returned 32-byte ``private_key`` is the raw ML-DSA seed accepted by
    ``pqcrypto.pq_keypair_from_seed``; ``public_key`` is the 1952-byte ML-DSA
    public key as hex and ``address`` is its PQ Bech32m address.
    """
    seed = pq_kel_seed(seed_material, SECOND_FACTOR, index)
    try:
        _, public_key = pqcrypto.pq_keypair_from_seed(seed)
    except Exception as exc:
        raise DeviceKeyError(f"failed to derive PQ device key: {exc}") from exc
    return {
        "index": index,
        "key_type": KEY_TYPE,
        "algorithm": KEY_ALGORITHM,
        "private_key": seed,
        "public_key": public_key.hex(),
        "address": encode_pq_address(public_key),
    }


def derive_device_branch_keys(seed: bytes) -> dict:
    seed_material = _seed_material(seed)
    kp0 = derive_device_key(seed_material, 0)
    kp1 = derive_device_key(seed_material, 1)
    return {
        "key_type": KEY_TYPE,
        "algorithm": KEY_ALGORITHM,
        "version": 8,
        "seed_material": seed_material,
        "second_factor": SECOND_FACTOR,
        "kp0": kp0,
        "kp1": kp1,
        "prerotated_key_hash": kp0["address"],
        "twice_prerotated_key_hash": kp1["address"],
    }


async def build_device_branch_spend(
    keys: dict,
    *,
    announcement_public_key_hash: str | None = None,
    tip=None,
    inputs=None,
    outputs=None,
    fee: float = 0.0,
    masternode_fee: float = 0.0,
    start_index: int = 0,
    rotations: int = 2,
    txn_time: int = 0,
    inception_public_key_hash: str | None = None,
    spending_addresses=None,
):
    """Build a fused v8 device branch spend.

    For the first branch-root spend pass ``announcement_public_key_hash`` (the
    announcing ``BranchAnnouncement`` transaction's ``public_key_hash``) and
    no ``tip``. For later spends pass the branch ``tip`` (the last rotation
    event of the previous device transaction) and the next ``start_index``.
    """
    if not isinstance(keys, dict) or keys.get("key_type") != KEY_TYPE:
        raise DeviceKeyError("device keys must be derived ML-DSA branch keys")
    if tip is None and not announcement_public_key_hash:
        raise DeviceKeyError(
            "announcement_public_key_hash is required for a branch root spend"
        )
    from yadacoin.core.pqv8 import build_pq_multi_rotation_txn

    return await build_pq_multi_rotation_txn(
        tip=tip,
        prev_public_key_hash=announcement_public_key_hash if tip is None else None,
        inception_public_key_hash=inception_public_key_hash,
        seed_material=keys["seed_material"],
        second_factor=keys["second_factor"],
        start_index=start_index,
        rotations=rotations,
        inputs=inputs,
        outputs=outputs,
        fee=fee,
        masternode_fee=masternode_fee,
        spending_addresses=spending_addresses,
        txn_time=txn_time,
    )

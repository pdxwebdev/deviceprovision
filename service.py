"""Device provisioning state machine: request -> signed rotation -> broadcast."""

from __future__ import annotations

import json
import os
import secrets
import time
from pathlib import Path

from plugins.deviceprovision.binding import (
    describe_backend,
    unseal_device_seed,
    wrap_device_seed,
    backend_name,
)
from plugins.deviceprovision.device import (
    derive_device_branch_keys,
    generate_device_seed,
)
from plugins.deviceprovision.protocol import (
    build_request_payload,
    build_rotation_payload,
    decode_payload,
    encode_payload,
    validate_request_payload,
    validate_rotation_payload,
    ProvisioningError,
)
from yadacoin.core.transaction import Transaction


STATE_VERSION = 1
SCHEMA_VERSION = 1
DEFAULT_STATE_DIR = "~/.yadacoin/deviceprovision"


class ProvisioningStateError(RuntimeError):
    pass


def _now() -> int:
    return int(time.time())


def state_dir(config=None) -> Path:
    path = os.environ.get("DEVICEPROVISION_STATE_DIR", "")
    if not path and config is not None:
        path = str(getattr(config, "deviceprovision_state_dir", "") or "")
    if not path:
        path = DEFAULT_STATE_DIR
    path = Path(path).expanduser()
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def _state_path(config, request_id: str) -> Path:
    from plugins.deviceprovision.protocol import REQUEST_ID_RE

    if not isinstance(request_id, str) or not REQUEST_ID_RE.match(request_id):
        raise ProvisioningStateError("invalid request id")
    return state_dir(config) / f"{request_id}.json"


def _write_state(config, request_id: str, state: dict) -> None:
    path = _state_path(config, request_id)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w") as handle:
            json.dump(state, handle, sort_keys=True)
    finally:
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
    os.replace(tmp, path)


def _read_state(config, request_id: str) -> dict:
    path = _state_path(config, request_id)
    try:
        with open(path, "r") as handle:
            state = json.load(handle)
    except FileNotFoundError:
        raise ProvisioningStateError("provisioning request not found")
    except ValueError as exc:
        raise ProvisioningStateError("provisioning state file is corrupt") from exc
    if not isinstance(state, dict) or state.get("version") != STATE_VERSION:
        raise ProvisioningStateError("unsupported provisioning state version")
    return state


def _public_state(state: dict) -> dict:
    binding = state.get("binding") or {}
    return {
        "request_id": state.get("request_id"),
        "status": state.get("status"),
        "request": state.get("request"),
        "backend": binding.get("backend"),
        "disclosure": binding.get("disclosure"),
        "branch_transaction_id": state.get("branch_transaction_id", ""),
        "txids": list(state.get("txids") or []),
        "created_at": state.get("created_at"),
        "updated_at": state.get("updated_at"),
    }


def backend_disclosure(config=None, requested_backend: str | None = None) -> dict:
    name = backend_name(config, requested_backend)
    return describe_backend(name, config)


def _latest_pending_request_id(config) -> str:
    candidates = []
    for path in state_dir(config).glob("*.json"):
        try:
            state = json.loads(path.read_text())
        except Exception:
            continue
        if state.get("status") == "pending":
            candidates.append((int(state.get("created_at") or 0), state.get("request_id")))
    if not candidates:
        raise ProvisioningStateError("no pending provisioning request")
    return max(candidates)[1]


def create_request(
    config, *, label: str = "", requested_backend: str | None = None
) -> dict:
    """Generate a device seed, seal it with the selected backend, emit request QR."""
    seed = generate_device_seed()
    keys = derive_device_branch_keys(seed)
    request_id = secrets.token_hex(16)
    request = build_request_payload(
        request_id=request_id,
        label=label,
        prerotated_key_hash=keys["prerotated_key_hash"],
        twice_prerotated_key_hash=keys["twice_prerotated_key_hash"],
        created_at=_now(),
    )
    envelope = wrap_device_seed(config, seed, requested_backend=requested_backend)
    state = {
        "version": STATE_VERSION,
        "request_id": request_id,
        "request": request,
        "binding": envelope,
        "status": "pending",
        "branch_transaction_id": "",
        "txids": [],
        "created_at": _now(),
        "updated_at": _now(),
    }
    _write_state(config, request_id, state)
    del seed
    return {
        **_public_state(state),
        "qr": encode_payload(request),
    }


def get_status(config, request_id: str) -> dict:
    return _public_state(_read_state(config, request_id))


def list_requests(config) -> list[dict]:
    results = []
    for path in state_dir(config).glob("*.json"):
        try:
            state = json.loads(path.read_text())
        except Exception:
            continue
        if isinstance(state, dict) and state.get("version") == STATE_VERSION:
            results.append(_public_state(state))
    results.sort(key=lambda item: int(item.get("created_at") or 0), reverse=True)
    return results


class _RawTransaction:
    def __init__(self, raw: dict, signature: str):
        self._raw = raw
        self.transaction_signature = signature

    def to_dict(self):
        return dict(self._raw)


async def complete_provisioning(
    config,
    signed_payload,
    *,
    request_id: str | None = None,
    broadcast: bool = True,
) -> dict:
    """Validate a wallet-signed device branch rotation and broadcast it."""
    payload = decode_payload(signed_payload)
    rid = request_id or payload.get("request_id") or _latest_pending_request_id(config)
    state = _read_state(config, rid)
    if state.get("status") != "pending":
        raise ProvisioningStateError("provisioning request is not pending")
    request = validate_request_payload(state.get("request") or {})
    rotation = validate_rotation_payload(payload, request)

    txns = []
    for raw in rotation["transactions"]:
        try:
            txns.append(Transaction.from_dict(dict(raw)))
        except Exception:
            # Standalone CLI/operator runs may not have a fully initialized
            # node Config; the broadcast hook / node path validates on receipt.
            txns.append(
                _RawTransaction(
                    raw,
                    str(raw.get("transaction_signature") or raw.get("id") or ""),
                )
            )
    txids = []
    if broadcast:
        hook = getattr(config, "_deviceprovision_broadcast", None)
        if hook is not None:
            result = hook(txns)
            if hasattr(result, "__await__"):
                import asyncio

                result = await result
            if isinstance(result, str):
                txids = [result]
            else:
                txids = [str(item) for item in (result or [])]
        else:
            from yadacoin.core.kelannouncement import _broadcast

            for txn in txns:
                if not isinstance(txn, Transaction):
                    raise ProvisioningStateError(
                        "node configuration is required to broadcast transactions"
                    )
                await _broadcast(config, txn)
                txid = str(getattr(txn, "transaction_signature", "") or "")
                if txid:
                    txids.append(txid)
            if txids and getattr(config, "mongo", None) is not None:
                for txid in txids:
                    row = await config.mongo.async_db.miner_transactions.find_one(
                        {"id": txid}
                    )
                    if row is None:
                        raise ProvisioningStateError(
                            f"broadcast transaction {txid} is not visible in the mempool"
                        )
        state["status"] = "broadcast"
        state["txids"] = txids
    else:
        state["status"] = "signed"
        state["txids"] = []
    branch_txid = rotation.get("branch_transaction_id") or ""
    state["branch_transaction_id"] = branch_txid
    state["updated_at"] = _now()
    # Never persist the signed rotation or any one-time wallet key material;
    # only the wrapped device seed, request, and broadcast identifiers remain.
    _write_state(config, rid, state)
    return {
        **_public_state(state),
        "rotation": {
            "branch_transaction_id": branch_txid,
            "prerotated_key_hash": rotation.get("prerotated_key_hash"),
            "twice_prerotated_key_hash": rotation.get("twice_prerotated_key_hash"),
        },
    }


_DUMMY_PQ_PUBLIC_KEY = None


def _dummy_pq_public_key() -> str:
    """Shape-only PQ signer key for test/CLI rotation payloads."""
    global _DUMMY_PQ_PUBLIC_KEY
    if _DUMMY_PQ_PUBLIC_KEY is None:
        from yadacoin.core.pqkeychain import pq_kel_key

        _, public_key, _ = pq_kel_key("deviceprovision-rotation-dummy", "test", 0)
        _DUMMY_PQ_PUBLIC_KEY = public_key.hex()
    return _DUMMY_PQ_PUBLIC_KEY


def build_rotation_for_tests(
    request: dict, *, transaction_signature: str = "branch-tx"
) -> dict:
    """Helper used by tests/CLI tooling to shape a rotation payload from a request."""
    request = validate_request_payload(request)
    relationship = {
        "branch": {
            "prerotated_key_hash": request["prerotated_key_hash"],
            "twice_prerotated_key_hash": request["twice_prerotated_key_hash"],
            "type": "device",
        }
    }
    raw = {
        "id": transaction_signature,
        "transaction_signature": transaction_signature,
        "public_key": _dummy_pq_public_key(),
        "hash": "00" * 32,
        "relationship": relationship,
        "relationship_hash": __import__("hashlib").sha256(
            __import__("yadacoin.core.branchannouncement", fromlist=["BranchAnnouncement"])
            .BranchAnnouncement.from_dict(relationship["branch"])
            .to_string()
            .encode("utf-8")
        ).hexdigest(),
        "outputs": [],
        "inputs": [],
        "version": 8,
        "fee": 0.0,
        "masternode_fee": 0.0,
    }
    return build_rotation_payload(
        request_id=request["request_id"], transactions=[raw]
    )


def unseal_device(config, request_id: str) -> bytes:
    state = _read_state(config, request_id)
    binding = state.get("binding") or {}
    seed = unseal_device_seed(config, binding)
    return seed


def derive_device_keys(config, request_id: str) -> dict:
    seed = unseal_device(config, request_id)
    try:
        return derive_device_branch_keys(seed)
    finally:
        del seed

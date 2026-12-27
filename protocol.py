"""Wire payloads for device provisioning (QR-friendly JSON)."""

from __future__ import annotations

import json
import re
import time

from yadacoin.core.branchannouncement import (
    BRANCH_TYPE_DEVICE,
    KNOWN_BRANCH_TYPES,
    normalize_branch_type,
)


REQUEST_TYPE = "yadacoin-device-provisioning-request"
ROTATION_TYPE = "yadacoin-device-provisioning-rotation"
PAYLOAD_VERSION = 1
REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")


class ProvisioningError(ValueError):
    pass


def encode_payload(payload: dict) -> str:
    """Compact JSON suitable for a QR encoder or clipboard transfer."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def decode_payload(text: str) -> dict:
    if isinstance(text, dict):
        return text
    if not isinstance(text, str) or not text.strip():
        raise ProvisioningError("payload is empty")
    try:
        payload = json.loads(text)
    except ValueError as exc:
        raise ProvisioningError("payload is not valid JSON") from exc
    if not isinstance(payload, dict):
        raise ProvisioningError("payload must be a JSON object")
    return payload


def _valid_address(value) -> bool:
    return isinstance(value, str) and 0 < len(value) <= 128 and not any(
        ch.isspace() for ch in value
    )


def build_request_payload(
    *, request_id: str, label: str, prerotated_key_hash: str,
    twice_prerotated_key_hash: str, created_at: int | None = None,
) -> dict:
    if not request_id or not isinstance(request_id, str):
        raise ProvisioningError("request_id is required")
    if not REQUEST_ID_RE.match(request_id):
        raise ProvisioningError("request_id contains invalid characters")
    if not _valid_address(prerotated_key_hash):
        raise ProvisioningError("prerotated_key_hash is required")
    if not _valid_address(twice_prerotated_key_hash):
        raise ProvisioningError("twice_prerotated_key_hash is required")
    if not isinstance(label, str):
        raise ProvisioningError("label must be a string")
    return {
        "type": REQUEST_TYPE,
        "version": PAYLOAD_VERSION,
        "request_id": request_id,
        "label": label,
        "prerotated_key_hash": prerotated_key_hash,
        "twice_prerotated_key_hash": twice_prerotated_key_hash,
        "created_at": int(created_at or time.time()),
    }


def validate_request_payload(payload: dict) -> dict:
    payload = decode_payload(payload)
    if payload.get("type") != REQUEST_TYPE:
        raise ProvisioningError("not a device provisioning request")
    if payload.get("version") != PAYLOAD_VERSION:
        raise ProvisioningError("unsupported request payload version")
    if not payload.get("request_id") or not isinstance(payload.get("request_id"), str):
        raise ProvisioningError("request_id is required")
    if not REQUEST_ID_RE.match(payload["request_id"]):
        raise ProvisioningError("request_id contains invalid characters")
    if not _valid_address(payload.get("prerotated_key_hash")):
        raise ProvisioningError("prerotated_key_hash is required")
    if not _valid_address(payload.get("twice_prerotated_key_hash")):
        raise ProvisioningError("twice_prerotated_key_hash is required")
    return {
        "type": REQUEST_TYPE,
        "version": PAYLOAD_VERSION,
        "request_id": str(payload["request_id"]),
        "label": str(payload.get("label") or ""),
        "prerotated_key_hash": str(payload["prerotated_key_hash"]),
        "twice_prerotated_key_hash": str(payload["twice_prerotated_key_hash"]),
        "created_at": int(payload.get("created_at") or 0),
    }


def _branch_of(txn_dict: dict):
    if not isinstance(txn_dict, dict):
        return None
    relationship = txn_dict.get("relationship")
    if not isinstance(relationship, dict):
        return None
    inner = relationship.get("branch")
    return inner if isinstance(inner, dict) else None


def build_rotation_payload(
    *,
    request_id: str,
    transactions: list[dict],
    created_at: int | None = None,
) -> dict:
    return {
        "type": ROTATION_TYPE,
        "version": PAYLOAD_VERSION,
        "request_id": request_id,
        "transactions": transactions,
        "created_at": int(created_at or time.time()),
    }


def validate_rotation_payload(payload: dict, request: dict | None = None) -> dict:
    payload = decode_payload(payload)
    if payload.get("type") != ROTATION_TYPE:
        raise ProvisioningError("not a device provisioning rotation payload")
    if payload.get("version") != PAYLOAD_VERSION:
        raise ProvisioningError("unsupported rotation payload version")
    txns = payload.get("transactions")
    if not isinstance(txns, list) or not txns:
        raise ProvisioningError("transactions must be a non-empty list")
    if len(txns) > 4:
        raise ProvisioningError("rotation payload contains too many transactions")
    parsed = []
    branch_txn = None
    for raw in txns:
        if not isinstance(raw, dict):
            raise ProvisioningError("each transaction must be an object")
        sig = raw.get("transaction_signature") or raw.get("id")
        if not isinstance(sig, str) or not sig:
            raise ProvisioningError("rotation transaction is missing its signature")
        if not isinstance(raw.get("hash"), str) or not raw.get("hash"):
            raise ProvisioningError("rotation transaction is missing its hash")
        if "outputs" in raw and not isinstance(raw.get("outputs"), list):
            raise ProvisioningError("transaction outputs must be a list")
        if "inputs" in raw and not isinstance(raw.get("inputs"), list):
            raise ProvisioningError("transaction inputs must be a list")
        branch = _branch_of(raw)
        relationship = raw.get("relationship")
        if branch is not None:
            if branch_txn is not None:
                raise ProvisioningError(
                    "rotation payload must contain exactly one branch announcement"
                )
            if not str(raw.get("public_key") or "").strip():
                raise ProvisioningError("branch announcement missing signing public key")
            branch_txn = (sig, raw, branch)
        elif relationship not in (None, "", {}):
            raise ProvisioningError(
                "rotation payload contains an unexpected relationship"
            )
        parsed.append((sig, raw))
    if branch_txn is None:
        raise ProvisioningError("rotation payload contains no branch announcement")
    branch_sig, _raw, branch = branch_txn
    # If a relationship_hash is supplied it must commit to the branch preimage.
    import hashlib as _hashlib

    from yadacoin.core.branchannouncement import BranchAnnouncement

    try:
        branch_obj = BranchAnnouncement.from_dict(branch)
    except Exception as exc:
        raise ProvisioningError(f"invalid branch relationship: {exc}") from exc
    expected_rel_hash = _hashlib.sha256(branch_obj.to_string().encode("utf-8")).hexdigest()
    supplied_rel_hash = _raw.get("relationship_hash")
    if supplied_rel_hash and supplied_rel_hash != expected_rel_hash:
        raise ProvisioningError("branch relationship_hash does not match relationship")
    try:
        branch_type = normalize_branch_type(branch.get("type") or "")
    except ValueError as exc:
        raise ProvisioningError(str(exc)) from exc
    if branch_type != BRANCH_TYPE_DEVICE:
        raise ProvisioningError("branch announcement must have type 'device'")
    if branch.get("type") not in KNOWN_BRANCH_TYPES:
        raise ProvisioningError("unknown branch type")
    request_id = str(payload.get("request_id") or "")
    if not request_id:
        raise ProvisioningError("request_id is required")
    if request is not None:
        request = validate_request_payload(request)
        if request_id != request["request_id"]:
            raise ProvisioningError("rotation payload request_id does not match request")
        if branch.get("prerotated_key_hash") != request["prerotated_key_hash"]:
            raise ProvisioningError("branch prerotated_key_hash does not match request")
        if branch.get("twice_prerotated_key_hash") != request["twice_prerotated_key_hash"]:
            raise ProvisioningError(
                "branch twice_prerotated_key_hash does not match request"
            )
    return {
        "type": ROTATION_TYPE,
        "version": PAYLOAD_VERSION,
        "request_id": request_id,
        "transactions": txns,
        "branch_transaction_id": str(branch_sig or ""),
        "prerotated_key_hash": str(branch.get("prerotated_key_hash") or ""),
        "twice_prerotated_key_hash": str(
            branch.get("twice_prerotated_key_hash") or ""
        ),
        "created_at": int(payload.get("created_at") or 0),
    }

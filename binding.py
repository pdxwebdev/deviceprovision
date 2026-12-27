"""Device binding backends: TPM 2.0, VPS wrap, and software fallback."""

from __future__ import annotations

import base64
import hashlib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


WRAP_INFO = b"yadacoin-deviceprovision-wrap-v1"
TPM_TOOLS = ("tpm2_createprimary", "tpm2_create", "tpm2_load", "tpm2_unseal")


class BindingError(RuntimeError):
    pass


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def _machine_id() -> str:
    env = os.environ.get("DEVICEPROVISION_MACHINE_ID", "")
    if env:
        return env
    try:
        return Path("/etc/machine-id").read_text().strip() or "unknown-machine"
    except OSError:
        return "unknown-machine"


def _deploy_secret(config) -> str:
    env = os.environ.get("DEVICEPROVISION_DEPLOY_SECRET", "")
    if env:
        return env
    value = getattr(config, "device_deploy_secret", "") if config is not None else ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="ignore")
    return str(value or "")


def _derive_key(secret: bytes, salt: bytes, machine_id: str) -> bytes:
    info = WRAP_INFO + b"|" + machine_id.encode("utf-8")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=info,
    ).derive(secret)


class Tpm2Backend:
    """Seal/unseal a device seed with ``tpm2-tools`` against the TPM 2.0 chip."""

    name = "tpm"

    def __init__(self, runner=None, tcti: str = ""):
        self._runner = runner
        self.tcti = tcti or os.environ.get("DEVICEPROVISION_TPM_TCTI", "")

    @staticmethod
    def available() -> bool:
        tpm_ok = Path("/dev/tpmrm0").exists() or bool(
            os.environ.get("DEVICEPROVISION_TPM_TCTI")
        )
        tools_ok = all(shutil.which(tool) for tool in TPM_TOOLS)
        return bool(tpm_ok and tools_ok)

    def _run(self, args: list[str], input_bytes: bytes | None = None) -> bytes:
        if self._runner is not None:
            return self._runner(args, input_bytes)
        env = os.environ.copy()
        if self.tcti:
            env["TPM2TOOLS_TCTI"] = self.tcti
        proc = subprocess.run(
            args,
            input=input_bytes,
            capture_output=True,
            check=True,
            env=env,
        )
        return proc.stdout

    def seal(self, seed: bytes) -> dict:
        with tempfile.TemporaryDirectory(prefix="deviceprov-tpm-") as td:
            work = Path(td)
            primary = work / "primary.ctx"
            pub = work / "seal.pub"
            priv = work / "seal.priv"
            ctx = work / "seal.ctx"
            self._run(["tpm2_createprimary", "-C", "o", "-c", str(primary)])
            # Feed the seed over stdin so plaintext never touches a temp file.
            self._run(
                [
                    "tpm2_create",
                    "-C",
                    str(primary),
                    "-i",
                    "-",
                    "-u",
                    str(pub),
                    "-r",
                    str(priv),
                ],
                input_bytes=bytes(seed),
            )
            self._run(
                [
                    "tpm2_load",
                    "-C",
                    str(primary),
                    "-u",
                    str(pub),
                    "-r",
                    str(priv),
                    "-c",
                    str(ctx),
                ]
            )
            return {
                "scheme": "tpm2",
                "public": _b64e(pub.read_bytes()),
                "private": _b64e(priv.read_bytes()),
            }

    def unseal(self, wrapped: dict) -> bytes:
        if wrapped.get("scheme") != "tpm2":
            raise BindingError("wrapped seed is not a TPM 2.0 object")
        with tempfile.TemporaryDirectory(prefix="deviceprov-tpm-") as td:
            work = Path(td)
            primary = work / "primary.ctx"
            pub = work / "seal.pub"
            priv = work / "seal.priv"
            ctx = work / "seal.ctx"
            pub.write_bytes(_b64d(wrapped["public"]))
            priv.write_bytes(_b64d(wrapped["private"]))
            self._run(["tpm2_createprimary", "-C", "o", "-c", str(primary)])
            self._run(
                [
                    "tpm2_load",
                    "-C",
                    str(primary),
                    "-u",
                    str(pub),
                    "-r",
                    str(priv),
                    "-c",
                    str(ctx),
                ]
            )
            return self._run(["tpm2_unseal", "-c", str(ctx)])


class SoftwareWrapBackend:
    """AES-256-GCM wrap bound to machine-id + deploy secret (or machine only)."""

    name = "vps_wrap"

    def __init__(self, config=None, *, require_deploy_secret: bool = False):
        self.config = config
        self.deploy_secret = _deploy_secret(config)
        self.machine_id = _machine_id()
        self.require_deploy_secret = require_deploy_secret

    @property
    def effective_name(self) -> str:
        return "vps_wrap" if self.deploy_secret else "software_wrap"

    def _secret_bytes(self) -> bytes:
        if self.deploy_secret:
            return self.deploy_secret.encode("utf-8")
        return self.machine_id.encode("utf-8")

    def seal(self, seed: bytes) -> dict:
        if self.require_deploy_secret and not self.deploy_secret:
            raise BindingError(
                "device deploy secret is not configured "
                "(set DEVICEPROVISION_DEPLOY_SECRET or device_deploy_secret)"
            )
        salt = os.urandom(16)
        nonce = os.urandom(12)
        key = _derive_key(self._secret_bytes(), salt, self.machine_id)
        ciphertext = AESGCM(key).encrypt(nonce, seed, self.machine_id.encode("utf-8"))
        return {
            "scheme": self.effective_name,
            "salt": _b64e(salt),
            "nonce": _b64e(nonce),
            "ciphertext": _b64e(ciphertext),
            "machine_bound": True,
            "has_deploy_secret": bool(self.deploy_secret),
        }

    def unseal(self, wrapped: dict) -> bytes:
        scheme = wrapped.get("scheme")
        if scheme not in ("vps_wrap", "software_wrap"):
            raise BindingError("wrapped seed is not a software/VPS wrap")
        secret = self._secret_bytes()
        if scheme == "vps_wrap" and not self.deploy_secret:
            raise BindingError("device deploy secret is required to unseal")
        salt = _b64d(wrapped["salt"])
        nonce = _b64d(wrapped["nonce"])
        key = _derive_key(secret, salt, self.machine_id)
        try:
            return AESGCM(key).decrypt(
                nonce,
                _b64d(wrapped["ciphertext"]),
                self.machine_id.encode("utf-8"),
            )
        except Exception as exc:
            raise BindingError("device seed could not be unsealed") from exc


def describe_backend(name: str, config=None) -> dict:
    disclosures = {
        "tpm": {
            "backend": "tpm",
            "label": "Hardware TPM 2.0",
            "risk": "medium",
            "security_boundary": (
                "The device seed is sealed to the TPM and cannot be exported; "
                "the live host can use it through the TPM only while its "
                "storage is intact. This build uses default TPM object auth "
                "without a PCR policy, so local processes with TPM access can "
                "unseal it."
            ),
            "upgrade_hint": (
                "Configure TPM object authorization and a PCR policy for a "
                "stronger local boundary."
            ),
        },
        "swtpm": {
            "backend": "swtpm",
            "label": "Software TPM (swtpm, CI/lab only)",
            "risk": "high",
            "security_boundary": (
                "A software TPM is not a hardware security boundary; the "
                "wrapped seed and swtpm state can be copied."
            ),
            "upgrade_hint": "Use a host with a real TPM 2.0 (/dev/tpmrm0).",
        },
        "vps_wrap": {
            "backend": "vps_wrap",
            "label": "VPS wrap (machine-id + deploy secret)",
            "risk": "medium",
            "security_boundary": (
                "The device seed is wrapped with a key derived from the "
                "machine-id and the operator deploy secret. A copied disk is "
                "useless without the deploy secret; a stolen live host is a "
                "revocation event. Keep the deploy secret out of config.json "
                "on the same disk (use an env/deployment secret)."
            ),
            "upgrade_hint": (
                "Upgrade to a host with TPM 2.0 (/dev/tpmrm0 + tpm2-tools) "
                "for unexportable hardware binding."
            ),
        },
        "software_wrap": {
            "backend": "software_wrap",
            "label": "Software wrap (machine-id only)",
            "risk": "high",
            "security_boundary": (
                "No hardware TPM or deploy secret is configured. The seed is "
                "bound only to local machine metadata and local state files; "
                "treat a copied disk/state as a compromised device."
            ),
            "upgrade_hint": (
                "Configure DEVICEPROVISION_DEPLOY_SECRET or move to a host "
                "with TPM 2.0 and tpm2-tools."
            ),
        },
    }
    return dict(disclosures.get(name, disclosures["software_wrap"]))


def backend_name(config=None, requested: str | None = None) -> str:
    name = requested
    if not name:
        name = os.environ.get("DEVICEPROVISION_BACKEND", "")
    if not name and config is not None:
        name = str(getattr(config, "deviceprovision_backend", "") or "")
    name = name.strip().lower()
    if name in ("tpm", "tpm2", "hardware"):
        if os.environ.get("DEVICEPROVISION_TPM_TCTI") or name == "swtpm":
            if not Tpm2Backend.available():
                raise BindingError("software TPM backend requested but unavailable")
            return "swtpm"
        if not Tpm2Backend.available():
            raise BindingError("TPM 2.0 backend requested but unavailable")
        return "tpm"
    if name == "swtpm":
        if not Tpm2Backend.available():
            raise BindingError("software TPM backend requested but unavailable")
        return "swtpm"
    if name in ("vps", "vps_wrap", "wrap"):
        if not _deploy_secret(config):
            raise BindingError("vps_wrap requested but deploy secret is not configured")
        return "vps_wrap"
    if name in ("software", "software_wrap"):
        return "software_wrap"
    if name:
        raise BindingError(f"unknown device binding backend: {name}")
    if Tpm2Backend.available():
        return "tpm"
    if _deploy_secret(config):
        return "vps_wrap"
    return "software_wrap"


def wrap_device_seed(config, seed: bytes, requested_backend: str | None = None) -> dict:
    if not isinstance(seed, (bytes, bytearray)) or len(seed) < 32:
        raise BindingError("device seed must be at least 32 bytes")
    name = backend_name(config, requested_backend)
    if name in ("tpm", "swtpm"):
        wrapped = Tpm2Backend().seal(bytes(seed))
    else:
        backend = SoftwareWrapBackend(
            config, require_deploy_secret=(name == "vps_wrap")
        )
        wrapped = backend.seal(bytes(seed))
    return {
        "backend": name,
        "wrapped": wrapped,
        "disclosure": describe_backend(name, config),
    }


def unseal_device_seed(config, envelope: dict) -> bytes:
    backend = envelope.get("backend")
    wrapped = envelope.get("wrapped") or {}
    if backend in ("tpm", "swtpm"):
        return Tpm2Backend().unseal(wrapped)
    if backend in ("vps_wrap", "software_wrap"):
        return SoftwareWrapBackend(config).unseal(wrapped)
    raise BindingError("unknown device binding backend")

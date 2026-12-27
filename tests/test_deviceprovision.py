import asyncio
import base64
import json
import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import tornado
from tornado import testing
from tornado.web import Application

from plugins.deviceprovision import binding, protocol, service
from plugins.deviceprovision.handlers import HANDLERS
from yadacoin.core.config import Config
from yadacoin.http.base import BaseHandler


class TestProtocol(unittest.TestCase):
    def _request(self):
        return protocol.build_request_payload(
            request_id="req-12345",
            label="laptop",
            prerotated_key_hash="1Kp0",
            twice_prerotated_key_hash="1Kp1",
        )

    def test_request_roundtrip(self):
        request = self._request()
        encoded = protocol.encode_payload(request)
        self.assertEqual(protocol.validate_request_payload(encoded), request)

    def test_request_requires_addresses(self):
        with self.assertRaises(protocol.ProvisioningError):
            protocol.build_request_payload(
                request_id="req-12345",
                label="",
                prerotated_key_hash="",
                twice_prerotated_key_hash="1Kp1",
            )

    def _rotation(self, *, branch_type="device", kp0="1Kp0", kp1="1Kp1",
                  signature="branch-tx", request_id="req-12345"):
        raw = {
            "id": signature,
            "transaction_signature": signature,
            "hash": "00" * 32,
            "public_key": "02" + "11" * 32,
            "relationship": {
                "branch": {
                    "prerotated_key_hash": kp0,
                    "twice_prerotated_key_hash": kp1,
                    "type": branch_type,
                }
            },
            "outputs": [],
            "inputs": [],
        }
        return protocol.build_rotation_payload(
            request_id=request_id, transactions=[raw]
        )

    def test_device_rotation_validates_against_request(self):
        raw = self._rotation()
        encoded = protocol.encode_payload(raw)
        validated = protocol.validate_rotation_payload(encoded, self._request())
        self.assertEqual(validated["branch_transaction_id"], "branch-tx")
        self.assertEqual(validated["prerotated_key_hash"], "1Kp0")

    def test_non_device_branch_rejected(self):
        with self.assertRaises(protocol.ProvisioningError):
            protocol.validate_rotation_payload(
                self._rotation(branch_type="peer"), self._request()
            )

    def test_request_mismatch_rejected(self):
        with self.assertRaises(protocol.ProvisioningError):
            protocol.validate_rotation_payload(
                self._rotation(kp0="1Other"), self._request()
            )
        with self.assertRaises(protocol.ProvisioningError):
            protocol.validate_rotation_payload(
                self._rotation(request_id="other-12345"), self._request()
            )

    def test_missing_signature_rejected(self):
        with self.assertRaises(protocol.ProvisioningError):
            protocol.validate_rotation_payload(
                self._rotation(signature=""), self._request()
            )

    def test_extra_branch_or_relationship_rejected(self):
        first = self._rotation()
        extra = self._rotation(signature="branch-tx-2")
        payload = protocol.build_rotation_payload(
            request_id="req-12345",
            transactions=first["transactions"] + extra["transactions"],
        )
        with self.assertRaises(protocol.ProvisioningError):
            protocol.validate_rotation_payload(payload, self._request())
        raw = self._rotation()["transactions"][0]
        other = dict(raw)
        other["id"] = "other-tx"
        other["transaction_signature"] = "other-tx"
        other["relationship"] = {"revocation": {"grant_transaction_id": "x"}}
        payload = protocol.build_rotation_payload(
            request_id="req-12345", transactions=[raw, other]
        )
        with self.assertRaises(protocol.ProvisioningError):
            protocol.validate_rotation_payload(payload, self._request())


class TestBinding(unittest.TestCase):
    def test_software_wrap_roundtrip(self):
        seed = os.urandom(64)
        c = SimpleNamespace()
        env = binding.wrap_device_seed(c, seed, requested_backend="software")
        self.assertEqual(env["backend"], "software_wrap")
        self.assertEqual(env["disclosure"]["risk"], "high")
        self.assertEqual(binding.unseal_device_seed(c, env), seed)

    def test_vps_wrap_roundtrip_requires_deploy_secret(self):
        seed = os.urandom(64)
        c = SimpleNamespace(device_deploy_secret="deploy-secret")
        env = binding.wrap_device_seed(c, seed, requested_backend="vps_wrap")
        self.assertEqual(env["backend"], "vps_wrap")
        self.assertEqual(env["disclosure"]["risk"], "medium")
        self.assertEqual(binding.unseal_device_seed(c, env), seed)
        wrong = SimpleNamespace(device_deploy_secret="wrong-secret")
        with self.assertRaises(binding.BindingError):
            binding.unseal_device_seed(wrong, env)
        with self.assertRaises(binding.BindingError):
            binding.wrap_device_seed(c, seed, requested_backend="vps_wrap") if False else binding.wrap_device_seed(
                SimpleNamespace(), seed, requested_backend="vps_wrap"
            )

    def test_tpm_backend_with_fake_runner(self):
        seed = os.urandom(64)

        class FakeRunner:
            def __init__(self):
                self.calls = []

            def __call__(self, args, input_bytes=None):
                self.calls.append(args)
                if args[0] == "tpm2_create":
                    pub = args[args.index("-u") + 1]
                    priv = args[args.index("-r") + 1]
                    with open(pub, "wb") as fh:
                        fh.write(b"pub")
                    with open(priv, "wb") as fh:
                        fh.write(b"priv")
                    return b""
                if args[0] == "tpm2_unseal":
                    return seed
                return b""

        runner = FakeRunner()
        backend = binding.Tpm2Backend(runner=runner)
        wrapped = backend.seal(seed)
        self.assertEqual(wrapped["scheme"], "tpm2")
        self.assertEqual(backend.unseal(wrapped), seed)
        names = [call[0] for call in runner.calls]
        self.assertIn("tpm2_createprimary", names)
        self.assertIn("tpm2_create", names)
        self.assertIn("tpm2_load", names)
        self.assertIn("tpm2_unseal", names)
        self.assertEqual(binding.describe_backend("tpm")["risk"], "medium")
        self.assertEqual(binding.describe_backend("swtpm")["risk"], "high")


class TestService(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["DEVICEPROVISION_STATE_DIR"] = self.tmp.name
        self.prev_backend = os.environ.pop("DEVICEPROVISION_BACKEND", None)
        self.prev_secret = os.environ.pop("DEVICEPROVISION_DEPLOY_SECRET", None)
        self.config = SimpleNamespace()
        self.broadcasted = []

        def hook(txns):
            self.broadcasted.extend(txns)
            return ["tx-1"]

        self.config._deviceprovision_broadcast = hook

    def tearDown(self):
        self.tmp.cleanup()
        os.environ.pop("DEVICEPROVISION_STATE_DIR", None)
        if self.prev_backend is not None:
            os.environ["DEVICEPROVISION_BACKEND"] = self.prev_backend
        if self.prev_secret is not None:
            os.environ["DEVICEPROVISION_DEPLOY_SECRET"] = self.prev_secret

    async def test_request_complete_and_unseal(self):
        created = service.create_request(self.config, label="laptop")
        self.assertEqual(created["status"], "pending")
        self.assertIn("prerotated_key_hash", created["request"])
        self.assertIn("disclosure", created)
        self.assertIn("risk", created["disclosure"])
        state_path = os.path.join(self.tmp.name, created["request_id"] + ".json")
        self.assertEqual(os.stat(state_path).st_mode & 0o777, 0o600)

        rotation = service.build_rotation_for_tests(created["request"])
        result = await service.complete_provisioning(self.config, rotation)
        self.assertEqual(result["status"], "broadcast")
        self.assertEqual(result["txids"], ["tx-1"])
        self.assertEqual(result["branch_transaction_id"], "branch-tx")
        self.assertEqual(len(self.broadcasted), 1)
        # signed rotation payload is not persisted
        with open(state_path) as handle:
            saved = handle.read()
        self.assertNotIn("signed_payload", saved)
        self.assertNotIn("transaction_signature", saved)

        seed = service.unseal_device(self.config, created["request_id"])
        self.assertEqual(len(seed), 64)
        keys = service.derive_device_keys(self.config, created["request_id"])
        self.assertEqual(keys["prerotated_key_hash"], created["request"]["prerotated_key_hash"])
        self.assertEqual(
            keys["twice_prerotated_key_hash"],
            created["request"]["twice_prerotated_key_hash"],
        )
        from plugins.deviceprovision.device import build_device_branch_spend
        from yadacoin.core.pqaddress import address_key_type

        self.assertEqual(keys["key_type"], "pq")
        self.assertEqual(keys["algorithm"], "ML-DSA-65")
        self.assertEqual(keys["version"], 8)
        self.assertEqual(address_key_type(keys["prerotated_key_hash"]), "pq")
        self.assertEqual(address_key_type(keys["twice_prerotated_key_hash"]), "pq")
        self.assertNotEqual(
            keys["prerotated_key_hash"], keys["twice_prerotated_key_hash"]
        )
        self.assertEqual(len(bytes.fromhex(keys["kp0"]["public_key"])), 1952)
        self.assertEqual(len(bytes.fromhex(keys["kp1"]["public_key"])), 1952)
        self.assertEqual(
            len(bytes.fromhex(keys["kp0"]["public_key"])),
            len(bytes.fromhex(keys["kp1"]["public_key"])),
        )
        branch_txn = await build_device_branch_spend(
            keys,
            announcement_public_key_hash="announcement-public-key-hash",
            inception_public_key_hash="identity-inception-tag",
            outputs=[],
            txn_time=1,
        )
        self.assertEqual(branch_txn.version, 8)
        self.assertEqual(branch_txn.rotations[0].public_key_hash, keys["prerotated_key_hash"])
        self.assertEqual(branch_txn.rotations[0].prev_public_key_hash, "announcement-public-key-hash")
        self.assertEqual(branch_txn.rotations[1].public_key_hash, keys["twice_prerotated_key_hash"])
        # Follow-up spend links from the previous branch tip using the next
        # deterministic PQ key indices.
        from plugins.deviceprovision.device import derive_device_key

        next_key = derive_device_key(keys["seed_material"], 2)
        next_txn = await build_device_branch_spend(
            keys,
            tip=branch_txn.expand_multi_rotation_events()[-1],
            start_index=2,
            outputs=[],
            txn_time=2,
        )
        self.assertEqual(next_txn.rotations[0].prev_public_key_hash, keys["twice_prerotated_key_hash"])
        self.assertEqual(next_txn.rotations[0].public_key_hash, next_key["address"])

    async def test_complete_rejects_mismatched_rotation(self):
        created = service.create_request(self.config)
        bad = service.build_rotation_for_tests(
            {**created["request"], "prerotated_key_hash": "1Other"}
        )
        with self.assertRaises(protocol.ProvisioningError):
            await service.complete_provisioning(self.config, bad)

    async def test_no_broadcast_marks_signed(self):
        created = service.create_request(self.config)
        rotation = service.build_rotation_for_tests(created["request"])
        result = await service.complete_provisioning(
            self.config, rotation, broadcast=False
        )
        self.assertEqual(result["status"], "signed")
        self.assertEqual(result["txids"], [])

    async def test_status_and_list(self):
        created = service.create_request(self.config)
        status = service.get_status(self.config, created["request_id"])
        self.assertEqual(status["status"], "pending")
        self.assertNotIn("binding", status)
        listed = service.list_requests(self.config)
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["request_id"], created["request_id"])


if __name__ == "__main__":
    unittest.main()


class TestDeviceProvisionHandlers(testing.AsyncHTTPTestCase):
    def get_new_ioloop(self):
        return tornado.ioloop.IOLoop()

    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["DEVICEPROVISION_STATE_DIR"] = self.tmp.name
        self.auth = patch.object(
            BaseHandler, "wallet_is_unlocked", new=AsyncMock(return_value=True)
        )
        self.auth.start()
        Config().deviceprovision_state_dir = self.tmp.name

    def tearDown(self):
        self.auth.stop()
        os.environ.pop("DEVICEPROVISION_STATE_DIR", None)
        self.tmp.cleanup()
        super().tearDown()
        asyncio.set_event_loop(None)

    def get_app(self):
        return Application(
            HANDLERS,
            app_title="YadaCoin Test",
            yadacoin_vars={},
            cookie_secret="test_secret_key_for_testing_only",
        )

    def test_backend_request_complete_roundtrip(self):
        backend = self.fetch("/deviceprovision/backend")
        self.assertEqual(backend.code, 200)
        self.assertIn("risk", json.loads(backend.body)["backend"])

        created = self.fetch(
            "/deviceprovision/request",
            method="POST",
            body=json.dumps({"label": "laptop", "backend": "software"}),
        )
        self.assertEqual(created.code, 200)
        data = json.loads(created.body)
        self.assertEqual(data["status"], "pending")
        self.assertEqual(data["backend"], "software_wrap")
        request = data["request"]

        rotation = service.build_rotation_for_tests(request)
        applied = patch.dict(
            os.environ, {"DEVICEPROVISION_STATE_DIR": self.tmp.name}, clear=False
        )
        applied.start()
        try:
            completed = self.fetch(
                "/deviceprovision/complete",
                method="POST",
                body=json.dumps(
                    {
                        "request_id": data["request_id"],
                        "signed_payload": rotation,
                        "broadcast": False,
                    }
                ),
            )
        finally:
            applied.stop()
        self.assertEqual(completed.code, 200)
        out = json.loads(completed.body)
        self.assertEqual(out["status"], "signed")
        self.assertEqual(out["branch_transaction_id"], "branch-tx")

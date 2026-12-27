# deviceprovision

Provisions a device as a typed `device` branch of a YadaCoin identity. The
branch announcement is signed by the wallet's one-time master KEL rotation and
commits the device's `prerotated` / `twice_prerotated` addresses; the child
seed never leaves the device and is sealed with the local binding backend.

## Flow

1. **On the device**: create a request. The plugin generates the child seed
   (64 bytes), derives PQ `Kp0` / `Kp1` (ML-DSA-65 via `pq_kel_key` using the
   domain-separated device-branch seed material), seals the seed with the
   selected binding backend, and emits a provisioning request QR payload
   (`yadacoin-device-provisioning-request`). The request commits PQ addresses
   for the device branch keys.
2. **In the wallet**: the operator wallet scans the request and produces a
   signed branch rotation (`type: "device"`) whose `prerotated_key_hash` /
   `twice_prerotated_key_hash` match the request, wrapped in a
   `yadacoin-device-provisioning-rotation` QR payload. Hardware-wallet BIP85
   derivation is deferred.
3. **On the device**: paste/ingest the signed rotation. The plugin validates
   that the branch type is `device` and the commitments match the request,
   broadcasts the wallet-signed transaction package into the node mempool, and
   records the transaction ids. The one-time wallet/key material is not
   persisted or logged.

## Binding backends

Selection is automatic unless forced with `--backend` /
`DEVICEPROVISION_BACKEND`:

| Backend | Selected when | Guarantee |
| --- | --- | --- |
| `tpm` | `/dev/tpmrm0` + `tpm2-tools` | Seed sealed to TPM 2.0, unexportable (default object auth, no PCR policy yet) |
| `swtpm` | `DEVICEPROVISION_TPM_TCTI` (software TPM) | CI/lab only, high risk — not a hardware boundary |
| `vps_wrap` | `DEVICEPROVISION_DEPLOY_SECRET` / `device_deploy_secret` set | Copied disk useless without deploy secret (keep the secret off the host disk) |
| `software_wrap` | fallback | High risk: machine metadata only; upgrade recommended |

The active backend, its risk, security boundary, and upgrade hint are shown in
the operator web page `/deviceprovision/` and `python -m plugins.deviceprovision.run backend`.

## CLI

```bash
python -m plugins.deviceprovision.run backend
python -m plugins.deviceprovision.run request --label laptop \
  --config config.json
python -m plugins.deviceprovision.run complete --payload rotation.json \
  --config config.json
python -m plugins.deviceprovision.run status --request-id <id>
```

`--state-dir` (or `DEVICEPROVISION_STATE_DIR`) defaults to
`~/.yadacoin/deviceprovision`. State files are `0600` and contain only the
request, wrapped seed envelope, backend disclosure, and broadcast txids.
`complete` needs a node `config.json` with Mongo configured for local
broadcast; tests/labs can inject a broadcast hook instead. Pass the deploy
secret only through `DEVICEPROVISION_DEPLOY_SECRET` or config (never argv).
The CLI intentionally has no `unseal` command; seed unsealing is an
in-process operation for the device agent so plaintext seeds are not printed.

## HTTP (operator session only)

- `GET /deviceprovision/` — operator web interface
- `GET /deviceprovision/backend` — active backend disclosure
- `POST /deviceprovision/request` — `{"label": "...", "backend"?: "tpm|vps_wrap|software"}`
- `POST /deviceprovision/complete` — `{"signed_payload": "...", "request_id"?: "...", "broadcast"?: true}`
- `GET /deviceprovision/status` — list requests (or `?request_id=` for one)

## Revocation

Device branches never expire. Invalidation is only a `RevocationAnnouncement`
in the mempool or on chain that references the branch announcement
transaction id; core verification rejects non-branch references and requires
the same identity's KEL as issuer.

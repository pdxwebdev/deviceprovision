"""Device provisioning HTTP handlers (operator-session web interface)."""

from __future__ import annotations

import json
import os

from yadacoin.http.base import BaseHandler
from plugins.deviceprovision import service


def _parse_bool(value, default=True):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if value in (1, 0):
        return bool(value)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "1", "yes"):
            return True
        if low in ("false", "0", "no"):
            return False
    raise ValueError("broadcast must be a boolean")


def _body(handler) -> dict:
    try:
        data = json.loads(handler.request.body or b"{}")
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


class DeviceProvisionHandler(BaseHandler):
    def get_template_path(self):
        return os.path.join(os.path.dirname(__file__), "templates")

    def _error(self, status: int, code: str, message: str):
        self.set_status(status)
        self.render_as_json(
            {
                "error": {"code": code, "message": message},
                "version": service.SCHEMA_VERSION
                if hasattr(service, "SCHEMA_VERSION")
                else 1,
            }
        )

    async def _require_operator(self) -> bool:
        if await self.wallet_is_unlocked():
            return True
        self._error(401, "unauthorized", "operator session required")
        return False


class PageHandler(DeviceProvisionHandler):
    async def get(self):
        if not await self._require_operator():
            return
        self.render("deviceprovision.html")


class BackendHandler(DeviceProvisionHandler):
    async def get(self):
        if not await self._require_operator():
            return
        try:
            disclosure = service.backend_disclosure(self.config)
        except Exception as exc:
            self._error(400, "backend_unavailable", str(exc))
            return
        self.render_as_json({"backend": disclosure})


class RequestHandler(DeviceProvisionHandler):
    async def post(self):
        if not await self._require_operator():
            return
        body = _body(self)
        try:
            result = await _maybe_await(
                service.create_request(
                    self.config,
                    label=str(body.get("label") or ""),
                    requested_backend=body.get("backend") or None,
                )
            )
        except Exception as exc:
            self._error(400, "provisioning_error", str(exc))
            return
        self.render_as_json(result)


class CompleteHandler(DeviceProvisionHandler):
    async def post(self):
        if not await self._require_operator():
            return
        body = _body(self)
        signed = body.get("signed_payload")
        if signed is None:
            signed = body.get("payload")
        if signed is None:
            self._error(400, "validation_error", "signed_payload is required")
            return
        try:
            result = await _maybe_await(
                service.complete_provisioning(
                    self.config,
                    signed,
                    request_id=body.get("request_id") or None,
                    broadcast=_parse_bool(body.get("broadcast"), True),
                )
            )
        except service.ProvisioningStateError as exc:
            self._error(404, "not_found", str(exc))
            return
        except Exception as exc:
            self._error(400, "provisioning_error", str(exc))
            return
        self.render_as_json(result)


class StatusHandler(DeviceProvisionHandler):
    async def get(self):
        if not await self._require_operator():
            return
        request_id = self.get_query_argument("request_id", "")
        try:
            if request_id:
                result = service.get_status(self.config, request_id)
                self.render_as_json(result)
            else:
                self.render_as_json({"requests": service.list_requests(self.config)})
        except service.ProvisioningStateError as exc:
            self._error(404, "not_found", str(exc))
        except Exception as exc:
            self._error(400, "provisioning_error", str(exc))


async def _maybe_await(value):
    import inspect

    if inspect.isawaitable(value):
        return await value
    return value


HANDLERS = DEVICEPROVISION_HANDLERS = [
    (r"/deviceprovision/?$", PageHandler),
    (r"/deviceprovision/backend", BackendHandler),
    (r"/deviceprovision/request", RequestHandler),
    (r"/deviceprovision/complete", CompleteHandler),
    (r"/deviceprovision/status", StatusHandler),
]

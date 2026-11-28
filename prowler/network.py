"""Adapter boundary. Browser input supplies an opaque ticket only."""
from abc import ABC, abstractmethod
from dataclasses import dataclass
from ipaddress import ip_address
import json
import logging
import re
from secrets import token_urlsafe
from threading import Lock
from time import monotonic, time
from uuid import uuid4


class NetworkError(Exception):
    pass


@dataclass(frozen=True)
class Client:
    controller_id: str
    ip: str
    mac: str
    ssid: str
    expires: float

    def __post_init__(self):
        object.__setattr__(self, "ip", str(ip_address(self.ip)))
        if not re.fullmatch(
            r"(?:[0-9a-fA-F]{12}|(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}|"
            r"(?:[0-9a-fA-F]{2}-){5}[0-9a-fA-F]{2})", self.mac
        ):
            raise ValueError("Invalid MAC")
        raw_mac = self.mac.replace("-", "").replace(":", "").lower()
        object.__setattr__(self, "mac", ":".join(raw_mac[i:i+2] for i in range(0, 12, 2)))
        if not 1 <= len(self.controller_id) <= 256 or not 1 <= len(self.ssid.encode()) <= 32:
            raise ValueError("Invalid controller identifier or SSID")


class NetworkAdapter(ABC):
    name = "adapter"

    def __init__(self):
        self.last_response = None

    @abstractmethod
    def resolve(self, ticket: str) -> Client: ...

    @abstractmethod
    def authorize(self, controller_id: str, expires: float) -> bool: ...

    @abstractmethod
    def reject(self, controller_id: str) -> bool: ...

    @abstractmethod
    def revoke(self, controller_id: str) -> bool: ...

    @abstractmethod
    def status(self, controller_id: str) -> str: ...

    @abstractmethod
    def diagnostics(self) -> dict: ...

    def record(self, operation, outcome, started):
        operations = {"resolve", "authorize", "reject", "revoke", "status"}
        outcomes = {"confirmed", "denied", "expired", "pending", "revoked", "active", "unknown",
                    "controller_error", "integration_unverified"}
        self.last_response = {
            "timestamp": int(time()),
            "operation": operation if operation in operations else "unknown",
            "outcome": outcome if outcome in outcomes else "unknown",
            "duration_ms": round((monotonic() - started) * 1000, 2),
            "correlation_id": uuid4().hex,
        }
        logging.getLogger("prowler.controller").info("%s", json.dumps(self.last_response))


class MockAdapter(NetworkAdapter):
    name = "mock"

    def __init__(self, settings, clock=time):
        super().__init__()
        self.settings = settings
        self.clock = clock
        self.lock = Lock()
        self.tickets = {}
        self.sessions = {}

    def issue(self, kind, device, reconnect=False, failure=False):
        ssid = {"student": self.settings.student_ssid, "personnel": self.settings.personnel_ssid}[kind]
        ticket = token_urlsafe(32)
        client = Client(token_urlsafe(24), f"192.0.2.{10 + device + 20 * reconnect}",
                        f"02:00:00:00:00:{device:02x}", ssid,
                        self.clock() + self.settings.flow_seconds)
        with self.lock:
            now = self.clock()
            stale = [key for key, row in self.sessions.items() if
                     (row["expires"] or row["client"].expires) + 86400 < now]
            for key in stale:
                del self.sessions[key]
            self.tickets = {key: cid for key, cid in self.tickets.items() if cid in self.sessions}
            self.tickets[ticket] = client.controller_id
            self.sessions[client.controller_id] = {
                "client": client, "status": "pending", "expires": None, "failure": failure,
            }
        return ticket

    def resolve(self, ticket):
        started = monotonic()
        with self.lock:
            row = self.sessions.get(self.tickets.get(ticket))
            if not row or row["status"] != "pending" or row["client"].expires <= self.clock():
                self.record("resolve", "denied", started)
                raise NetworkError()
            self.record("resolve", "confirmed", started)
            return row["client"]

    def authorize(self, controller_id, expires):
        started = monotonic()
        with self.lock:
            row = self.sessions.get(controller_id)
            if (not row or row["failure"] or row["status"] != "pending"
                    or row["client"].expires <= self.clock() or expires <= self.clock()):
                self.record("authorize", "controller_error", started)
                raise NetworkError()
            row.update(status="active", expires=expires)
            self.record("authorize", "confirmed", started)
            return True

    def _transition(self, operation, controller_id, status):
        started = monotonic()
        with self.lock:
            row = self.sessions.get(controller_id)
            if not row:
                self.record(operation, "unknown", started)
                return False
            row["status"] = status
            self.record(operation, "confirmed", started)
            return True

    def reject(self, controller_id):
        return self._transition("reject", controller_id, "denied")

    def revoke(self, controller_id):
        return self._transition("revoke", controller_id, "revoked")

    def status(self, controller_id):
        started = monotonic()
        with self.lock:
            row = self.sessions.get(controller_id)
            status = row["status"] if row else "unknown"
            if row and status in {"pending", "active"} and (
                row["expires"] or row["client"].expires
            ) <= self.clock():
                status = "expired"
            self.record("status", status, started)
            return status

    def diagnostics(self):
        return {"adapter": self.name, "status": "ready", "connectivity": "simulated",
                "last_response": self.last_response, "requirements": []}


class RuijieAdapter(NetworkAdapter):
    name = "ruijie"

    def __init__(self, settings):
        super().__init__()
        self.address = settings.controller_address

    def _unverified(self, operation):
        self.record(operation, "integration_unverified", monotonic())
        raise NetworkError()

    def resolve(self, ticket):
        self._unverified("resolve")

    def authorize(self, controller_id, expires):
        self._unverified("authorize")

    def reject(self, controller_id):
        self._unverified("reject")

    def revoke(self, controller_id):
        self._unverified("revoke")

    def status(self, controller_id):
        self._unverified("status")

    def diagnostics(self):
        return {"adapter": self.name, "status": "unverified", "connectivity": "probe unavailable",
                "last_response": self.last_response, "requirements": [
                    "Record the installed WS6008 firmware and supported external portal protocol.",
                    "Verify redirect authenticity, authoritative session lookup and client binding.",
                    "Verify authorization acknowledgment, retries, expiry and status.",
                    "Verify rejection and disconnect, including RADIUS attributes or CoA if applicable.",
                    "Verify pre-authentication DNS, TLS, Microsoft endpoints and callback reachability.",
                ] + ([] if self.address else ["Configure the controller address for the laboratory."])}

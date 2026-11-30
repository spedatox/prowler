"""Validated environment configuration."""
from dataclasses import dataclass, field
from ipaddress import ip_address
from os import environ
from urllib.parse import urlsplit
from uuid import UUID

import regex


@dataclass
class Settings:
    mode: str = "development"
    database: str = ""
    student_ssid: str = "OSTIM-Student"
    personnel_ssid: str = "OSTIM-Personnel"
    domain: str = "ostimteknik.edu.tr"
    student_rule: str = r"[0-9]+"
    personnel_rule: str = r"\p{L}+\.\p{L}+"
    flow_seconds: int = 300
    session_seconds: int = 3600
    admin_seconds: int = 1800
    retention_days: int = 90
    tenant: str = ""
    client_id: str = ""
    client_secret: str = field(default="", repr=False)
    portal_bind: str = "127.0.0.1"
    portal_port: int = 8080
    admin_port: int = 8081
    tls_directory: str = "./certs"
    portal_origin: str = "http://localhost:8080"
    admin_origin: str = "http://localhost:8081"
    admins: str = ""
    admin_role: str = "Prowler.Admin"
    controller_address: str = ""

    def __post_init__(self):
        if self.mode not in {"development", "integration"}:
            raise ValueError("Invalid operating mode")
        self.database = self.database or f"./{self.mode}.sqlite3"
        if self.mock and not ip_address(self.portal_bind).is_loopback:
            raise ValueError("Development requires a loopback portal bind address")
        if not all((self.domain, self.student_ssid, self.personnel_ssid)):
            raise ValueError("Domain and both SSIDs are required")
        if self.student_ssid == self.personnel_ssid:
            raise ValueError("SSID mappings must differ")
        if not 1 <= self.flow_seconds <= 900 or min(
            self.session_seconds, self.admin_seconds, self.retention_days
        ) < 1:
            raise ValueError("Invalid lifetime or retention")
        regex.compile(self.student_rule)
        regex.compile(self.personnel_rule)
        for origin in (self.portal_origin, self.admin_origin):
            url = urlsplit(origin)
            if (url.scheme not in {"http", "https"} or not url.hostname or url.path
                    or url.query or url.fragment or url.username or url.password):
                raise ValueError("Origins must be absolute HTTP(S) origins with no path")
            if not self.mock and url.scheme != "https":
                raise ValueError("Integration requires HTTPS")
        if self.portal_origin == self.admin_origin:
            raise ValueError("Separate portal and management origins are required")
        if not self.mock:
            self.tenant = str(UUID(self.tenant))
            self.client_id = str(UUID(self.client_id))
            if not self.client_secret:
                raise ValueError("Entra client secret is required")
        self.admin_ids = {
            (str(UUID(tenant)), str(UUID(oid)))
            for tenant, oid in (entry.strip().split(":") for entry in self.admins.split(",") if entry.strip())
        }

    @property
    def mock(self):
        return self.mode == "development"

    @classmethod
    def load(cls):
        values = {}
        for name, item in cls.__dataclass_fields__.items():
            key = f"PROWLER_{name.upper()}"
            if key in environ:
                values[name] = int(environ[key]) if item.type is int else environ[key]
        return cls(**values)

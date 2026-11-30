"""Descriptions and export for operator-managed Compose settings."""
from dataclasses import replace
from ipaddress import ip_address
from urllib.parse import urlsplit
from uuid import UUID

import regex


# Key, English label, Turkish label, input kind. The client secret is host-managed.
GROUPS = (
    ("Deployment", "Dağıtım", (
        ("mode", "Operating mode", "Çalışma modu", "mode"),
        ("portal_origin", "Portal address", "Portal adresi", "url"),
        ("admin_origin", "Management address", "Yönetim adresi", "url"),
        ("portal_bind", "Portal listen IP", "Portal dinleme IP adresi", "text"),
        ("portal_port", "Portal port", "Portal portu", "number"),
        ("admin_port", "Management port", "Yönetim portu", "number"),
        ("tls_directory", "TLS certificate directory", "TLS sertifika dizini", "text"),
    )),
    ("Microsoft Entra ID", "Microsoft Entra ID", (
        ("tenant", "Directory (tenant) ID", "Dizin (kiracı) kimliği", "text"),
        ("client_id", "Application (client) ID", "Uygulama (istemci) kimliği", "text"),
        ("admins", "Administrator identity pairs", "Yönetici kimlik çiftleri", "text"),
        ("admin_role", "Administrator app role", "Yönetici uygulama rolü", "text"),
    )),
    ("Wireless and identity policy", "Kablosuz ağ ve kimlik politikası", (
        ("student_ssid", "Student network name (SSID)", "Öğrenci ağ adı (SSID)", "text"),
        ("personnel_ssid", "Staff network name (SSID)", "Personel ağ adı (SSID)", "text"),
        ("domain", "Institutional email domain", "Kurum e-posta alan adı", "text"),
        ("student_rule", "Student username rule", "Öğrenci kullanıcı adı kuralı", "text"),
        ("personnel_rule", "Staff username rule", "Personel kullanıcı adı kuralı", "text"),
        ("controller_address", "Ruijie controller address", "Ruijie denetleyici adresi", "text"),
    )),
    ("Sessions and retention", "Oturumlar ve saklama süresi", (
        ("flow_seconds", "Sign-in time limit (seconds, max 900)", "Giriş süresi sınırı (saniye, en çok 900)", "number"),
        ("session_seconds", "Wi-Fi session duration (seconds)", "Wi-Fi oturum süresi (saniye)", "number"),
        ("admin_seconds", "Management session duration (seconds)", "Yönetim oturumu süresi (saniye)", "number"),
        ("retention_days", "History retention (days)", "Geçmişi saklama süresi (gün)", "number"),
    )),
)

FIELDS = tuple(field for _, _, fields in GROUPS for field in fields)


def setup_values(settings):
    return {key: getattr(settings, key) for key, *_ in FIELDS}


def compose_value(value):
    # Compose expands dollars even in double-quoted values. Escape them along
    # with the characters that Compose treats specially inside those quotes.
    escaped = str(value).replace("\\", "\\\\").replace('"', '\\"').replace("$", "$$")
    return f'"{escaped}"'


def export_settings(settings, form):
    values = {}
    for key, _, _, kind in FIELDS:
        value = form.get(key)
        if not isinstance(value, str) or len(value) > 4096 or any(
            ord(char) < 32 or ord(char) == 127 for char in value
        ):
            raise ValueError(key)
        if kind == "number":
            if not value.isascii() or not value.isdecimal() or len(value) > 9:
                raise ValueError(key)
            value = int(value)
        values[key] = value

    if values["mode"] not in {"development", "integration"}:
        raise ValueError("mode")
    integrating = values["mode"] == "integration"
    for key in ("flow_seconds", "session_seconds", "admin_seconds", "retention_days"):
        if values[key] < 1 or (key == "flow_seconds" and values[key] > 900):
            raise ValueError(key)
    for key in ("portal_port", "admin_port"):
        if not 1 <= values[key] <= 65535:
            raise ValueError(key)
    if values["portal_port"] == values["admin_port"]:
        raise ValueError("admin_port")

    for key in ("portal_origin", "admin_origin"):
        try:
            origin = urlsplit(values[key])
            port = origin.port
        except ValueError:
            raise ValueError(key) from None
        if (port == 0 or not origin.hostname or origin.path or origin.query or origin.fragment
                or origin.username is not None or origin.password is not None
                or origin.scheme not in ({"https"} if integrating else {"http", "https"})
                or any(char.isspace() for char in origin.netloc)):
            raise ValueError(key)
    if urlsplit(values["portal_origin"]).netloc.casefold() == urlsplit(values["admin_origin"]).netloc.casefold():
        raise ValueError("admin_origin")
    for key in ("tenant", "client_id"):
        if not integrating and not values[key]:
            continue
        try:
            UUID(values[key])
        except ValueError:
            raise ValueError(key)
    for key in ("student_ssid", "personnel_ssid"):
        if not 1 <= len(values[key].encode()) <= 32:
            raise ValueError(key)
    if values["student_ssid"] == values["personnel_ssid"]:
        raise ValueError("personnel_ssid")
    try:
        listen_ip = ip_address(values["portal_bind"])
    except ValueError:
        raise ValueError("portal_bind") from None
    if not integrating and not listen_ip.is_loopback:
        raise ValueError("portal_bind")
    if not values["tls_directory"].strip():
        raise ValueError("tls_directory")
    for entry in filter(None, (part.strip() for part in values["admins"].split(","))):
        try:
            tenant, object_id = entry.split(":")
            UUID(tenant)
            UUID(object_id)
        except ValueError:
            raise ValueError("admins") from None
    if not regex.fullmatch(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", values["domain"]):
        raise ValueError("domain")
    # The real secret is supplied on the host. A placeholder validates the
    # remaining integration requirements and is never exported.
    for key in ("student_rule", "personnel_rule"):
        try:
            regex.compile(values[key])
        except regex.error:
            raise ValueError(key) from None
    validated = replace(settings, **values, client_secret="validation-only")
    return "".join(f"PROWLER_{key.upper()}={compose_value(getattr(validated, key))}\n"
                   for key, *_ in FIELDS)

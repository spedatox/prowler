from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import logging
import re
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
import jwt
import pytest
from sqlalchemy import select

from prowler.config import Settings
from prowler.db import Audit, Device, Session, User
from prowler.identity import EntraIdentity, IdentityError, MOCK_TENANT
from prowler.main import BROWSER, create_app
from prowler.network import MockAdapter, NetworkError, RuijieAdapter


PORTAL = "http://localhost:8080"
ADMIN = "http://localhost:8081"


class Clock:
    value = 1_800_000_000

    def __call__(self):
        return self.value


@pytest.fixture
def setup(tmp_path):
    settings = Settings(database=str(tmp_path / "test.sqlite3"), flow_seconds=20, session_seconds=60)
    clock = Clock()
    app = create_app(settings, clock=clock)
    with TestClient(app, base_url=PORTAL) as client:
        yield app, client, clock


def field(response, name):
    return re.search(rf'name="{name}" value="([^"]*)"', response.text)[1]


def flow(client, kind="student", device=1, reconnect=False, failure=False, lang="en"):
    initial = client.get("/")
    connected = client.post("/mock/connect", data=dict(
        csrf_token=field(initial, "csrf_token"), kind=kind, device=device, reconnect=reconnect,
        failure=failure, lang=lang,
    ), follow_redirects=False)
    entry = client.get(connected.headers["location"])
    return client.post(f"/auth/start?lang={lang}", data={
        key: field(entry, key) for key in ("ticket", "csrf_token")
    })


def finish(client, started, account="student", **extra):
    return client.post("/mock/callback", data={
        "state": field(started, "state"), "csrf_token": field(started, "csrf_token"),
        "account": account, **extra,
    })


def admin(client, account="admin"):
    entry = client.get(ADMIN + "/admin/signin")
    started = client.post(ADMIN + "/admin/start", data={"csrf_token": field(entry, "csrf_token")})
    return client.post(ADMIN + "/admin/mock/callback", data={
        "state": field(started, "state"), "csrf_token": field(started, "csrf_token"), "account": account,
    }, follow_redirects=False)


def rows(app, model):
    with app.state.db() as db:
        return db.scalars(select(model)).all()


@pytest.mark.parametrize(("account", "network", "status", "message"), [
    ("student", "student", 200, "Access approved"),
    ("personnel", "personnel", 200, "Access approved"),
    ("student", "personnel", 403, "connect to <strong>OSTIM-Student"),
    ("personnel", "student", 403, "connect to <strong>OSTIM-Personnel"),
    ("external", "student", 403, "eligible student or personnel account"),
])
def test_policy_matrix(setup, account, network, status, message):
    app, client, _ = setup
    response = finish(client, flow(client, network), account)
    assert response.status_code == status
    assert message in response.text
    assert rows(app, Session)[0].status == ("active" if status == 200 else "denied")


def test_devices_and_historical_ips(setup):
    app, client, _ = setup
    for device, reconnect in [(1, False), (2, False), (1, True)]:
        assert finish(client, flow(client, device=device, reconnect=reconnect)).status_code == 200
    assert len(rows(app, User)) == 1
    assert len(rows(app, Device)) == 2
    sessions = rows(app, Session)
    assert {row.ip for row in sessions} == {"192.0.2.11", "192.0.2.12", "192.0.2.31"}
    assert sessions[0].device_id == sessions[2].device_id


def test_shared_mac_preserves_associations(setup):
    app, client, _ = setup
    finish(client, flow(client))
    finish(client, flow(client, "personnel"), "personnel")
    a, b = rows(app, Device)
    assert a.mac == b.mac and a.user_id != b.user_id


def test_state_expiry_and_forgery(setup):
    app, client, clock = setup
    started = flow(client)
    assert finish(client, started, state="a" * 43).status_code == 400
    clock.value += 21
    assert finish(client, started).status_code == 400
    assert rows(app, Session) == []


def test_cross_browser_and_concurrent_replay(setup):
    app, client, _ = setup
    started = flow(client)
    outsider = TestClient(app, base_url=PORTAL)
    outsider_csrf = field(outsider.get("/"), "csrf_token")
    assert finish(outsider, started, csrf_token=outsider_csrf).status_code == 400
    browser_token = client.cookies.get(BROWSER)

    def duplicate(_):
        other = TestClient(app, base_url=PORTAL, cookies={BROWSER: browser_token})
        return finish(other, started).status_code

    with ThreadPoolExecutor(max_workers=2) as executor:
        assert sorted(executor.map(duplicate, range(2))) == [200, 400]
    assert len(rows(app, Session)) == 1


def test_forged_ticket_and_browser_metadata(setup):
    app, client, _ = setup
    assert client.get("/portal", params={"ticket": "fake", "ssid": "OSTIM-Student"}).status_code == 503
    started = flow(client, "personnel")
    response = finish(client, started, ssid="OSTIM-Student", ip="192.0.2.100", mac="ff:ff:ff:ff:ff:ff")
    assert response.status_code == 403
    session = rows(app, Session)[0]
    assert (session.ssid, session.ip, session.mac) == ("OSTIM-Personnel", "192.0.2.11", "02:00:00:00:00:01")


def test_controller_failure(setup):
    app, client, _ = setup
    response = finish(client, flow(client, failure=True))
    assert response.status_code == 503
    assert "Access approved" not in response.text
    assert rows(app, Session)[0].status == "error"


def test_ambiguous_commit_gets_revoked(setup, monkeypatch):
    app, client, _ = setup
    adapter = app.state.adapter
    real_authorize = adapter.authorize

    def lost_ack(controller_id, expires):
        real_authorize(controller_id, expires)
        raise NetworkError()

    monkeypatch.setattr(adapter, "authorize", lost_ack)
    assert finish(client, flow(client)).status_code == 503
    session = rows(app, Session)[0]
    assert session.status == "error"
    assert adapter.status(session.controller_id) == "revoked"


def test_administration_boundary_and_csrf(setup):
    _, client, _ = setup
    assert client.get("/admin/diagnostics").status_code == 404
    assert client.get(ADMIN + "/admin/diagnostics").status_code == 401
    assert client.get(ADMIN + "/admin/export.csv").status_code == 401
    assert admin(client, "student").status_code == 403
    assert admin(client).status_code == 303
    assert client.post(ADMIN + "/admin/logout", data={"csrf_token": "bad"}).status_code == 403
    assert client.get(ADMIN + "/admin/diagnostics").status_code == 200


def test_session_expiration(setup):
    app, client, clock = setup
    finish(client, flow(client))
    session = rows(app, Session)[0]
    assert app.state.adapter.status(session.controller_id) == "active"
    clock.value += 61
    assert app.state.adapter.status(session.controller_id) == "expired"
    admin(client)
    dashboard = client.get(ADMIN + "/admin")
    assert re.search(r"Active sessions</span><strong>0", dashboard.text)


def test_revocation_and_admin_audit(setup):
    app, client, _ = setup
    finish(client, flow(client))
    session = rows(app, Session)[0]
    admin(client)
    detail = client.get(ADMIN + f"/admin/users/{session.user_id}")
    response = client.post(ADMIN + f"/admin/sessions/{session.id}/revoke",
                           data={"csrf_token": field(detail, "csrf_token")}, follow_redirects=False)
    assert response.status_code == 303
    assert rows(app, Session)[0].status == "revoked"
    assert app.state.adapter.status(session.controller_id) == "revoked"
    assert any(event.action == "admin_revoke" for event in rows(app, Audit))


def test_persistence_after_restart(tmp_path):
    settings = Settings(database=str(tmp_path / "persistent.sqlite3"))
    app = create_app(settings)
    with TestClient(app, base_url=PORTAL) as client:
        assert finish(client, flow(client)).status_code == 200
    restarted = create_app(settings)
    with TestClient(restarted, base_url=PORTAL) as client:
        assert client.get("/ready").status_code == 200
        assert len(rows(restarted, User)) == len(rows(restarted, Device)) == len(rows(restarted, Session)) == 1
        assert rows(restarted, Session)[0].status == "expired"


def integration_settings(tmp_path):
    return Settings(mode="integration", database=str(tmp_path / "integration.sqlite3"),
                    tenant=MOCK_TENANT, client_id="00000000-0000-4000-8000-000000000002",
                    client_secret="test-only", portal_origin="https://portal.example",
                    admin_origin="https://management.example")


def test_integration_mode_isolation(tmp_path):
    settings = integration_settings(tmp_path)
    with pytest.raises(ValueError):
        Settings(portal_bind="0.0.0.0")
    with pytest.raises(ValueError):
        create_app(settings, adapter=MockAdapter(settings))
    app = create_app(settings)
    assert isinstance(app.state.adapter, RuijieAdapter)
    with TestClient(app, base_url=settings.portal_origin) as client:
        assert client.get("/health").status_code == 200
        assert client.get("http://portal.example/").status_code == 426
        assert client.get("/ready").status_code == 503
        assert client.post("/mock/connect").status_code == 404
        assert client.post(settings.admin_origin + "/admin/mock/callback").status_code == 404
        assert client.get("/portal?ticket=abc").status_code == 503
        assert "Secure" in client.get("/").headers["set-cookie"]


@pytest.fixture
def signed(tmp_path):
    settings = integration_settings(tmp_path)
    service = EntraIdentity(settings)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    service.keys = SimpleNamespace(get_signing_key_from_jwt=lambda _: SimpleNamespace(key=key.public_key()))
    nonce = "expected-nonce"
    claims = dict(iss=service.authority + "/v2.0", aud=settings.client_id, tid=settings.tenant,
                  oid="00000000-0000-4000-8000-000000000003", exp=4_100_000_000,
                  nonce=sha256(nonce.encode()).hexdigest(), acct=0,
                  preferred_username="20260001@ostimteknik.edu.tr", name="Test Student")
    return service, key, claims, nonce


@pytest.mark.parametrize(("claim", "value"), [
    ("acct", None), ("acct", 1), ("nonce", "wrong"), ("exp", 1),
    ("tid", "00000000-0000-4000-8000-000000000009"), ("aud", "wrong"), ("iss", "https://evil.example"),
])
def test_invalid_entra_claims(signed, claim, value):
    service, key, claims, nonce = signed
    assert service.validate(jwt.encode(claims, key, algorithm="RS256"), nonce).username.startswith("20260001")
    if value is None:
        del claims[claim]
    else:
        claims[claim] = value
    with pytest.raises(IdentityError):
        service.validate(jwt.encode(claims, key, algorithm="RS256"), nonce)


def test_entra_callback_contract(signed, monkeypatch):
    service, key, claims, nonce = signed
    settings = service.settings
    adapter = MockAdapter(settings)

    from prowler.network import NetworkAdapter

    class FixtureAdapter(NetworkAdapter):
        name = "test"
        resolve = staticmethod(adapter.resolve)
        authorize = staticmethod(adapter.authorize)
        reject = staticmethod(adapter.reject)
        revoke = staticmethod(adapter.revoke)
        status = staticmethod(adapter.status)
        diagnostics = staticmethod(adapter.diagnostics)

    def begin(state, redirect):
        assert redirect == settings.portal_origin + "/auth/callback"
        return {"auth_uri": service.authority + "/oauth2/v2.0/authorize?state=" + state, "nonce": nonce,
                "code_verifier": "test-verifier", "state": state}

    def exchange(flow, response):
        assert response["state"] == flow["state"]
        assert response["code"] == "test-code"
        return {"id_token": jwt.encode(claims, key, algorithm="RS256")}

    monkeypatch.setattr(service, "begin", begin)
    monkeypatch.setattr(service, "client", lambda: SimpleNamespace(acquire_token_by_auth_code_flow=exchange))
    app = create_app(settings, adapter=FixtureAdapter(), identity=service)
    with TestClient(app, base_url=settings.portal_origin) as client:
        ticket = adapter.issue("student", 1)
        entry = client.get("/portal", params={"ticket": ticket, "lang": "tr"})
        next_step = client.post("/auth/start?lang=tr", data={
            "ticket": ticket, "csrf_token": field(entry, "csrf_token"),
        }, follow_redirects=False)
        state = parse_qs(urlsplit(next_step.headers["location"]).query)["state"][0]
        response = client.get("/auth/callback", params={"state": state, "code": "test-code"})
        assert response.status_code == 200
        assert "Bağlantınız hazır" in response.text


def test_diagnostic_logs_exclude_raw_data(setup, monkeypatch):
    app, client, _ = setup
    records = []
    monkeypatch.setattr(logging.getLogger("prowler.controller"), "info",
                        lambda template, value: records.append(template % value))
    finish(client, flow(client))
    assert records and "correlation_id" in records[-1] and "confirmed" in records[-1]
    assert all(value not in "".join(records) for value in ("192.0.2.11", "ostimteknik", "02:00:00"))
    admin(client)
    page = client.get(ADMIN + "/admin/diagnostics")
    assert "Operational" in page.text and "simulated" in page.text


def test_management_search_and_export(setup):
    _, client, _ = setup
    assert finish(client, flow(client, "personnel"), "personnel").status_code == 200
    assert admin(client).status_code == 303
    for query in ("AYŞE", "yılmaz@", "192.0.2.11", "02:00:00:00:00:01"):
        response = client.get(ADMIN + "/admin", params={"q": query})
        assert response.status_code == 200
        assert "Ayşe Yılmaz" in response.text
    export = client.get(ADMIN + "/admin/export.csv")
    assert export.status_code == 200
    assert "Ayşe Yılmaz" in export.text
    assert "attachment" in export.headers["content-disposition"]


def test_settings_are_protected_bilingual_and_export_only(setup):
    app, client, _ = setup
    app.state.settings.client_secret = "secret-must-not-appear"
    assert client.get("/admin/settings").status_code == 404
    assert client.get(ADMIN + "/admin/settings").status_code == 401
    assert client.post(ADMIN + "/admin/settings").status_code == 401
    assert admin(client).status_code == 303

    page = client.get(ADMIN + "/admin/settings?lang=tr")
    assert page.status_code == 200
    assert '<html lang="tr">' in page.text
    assert "Öğrenci ağ adı" in page.text
    assert "secret-must-not-appear" not in page.text
    assert "Entegrasyon tanılaması" in client.get(ADMIN + "/admin/diagnostics").text

    from prowler.setup import setup_values

    values = setup_values(app.state.settings)
    values.update(student_ssid="Yeni Öğrenci", csrf_token=field(page, "csrf_token"))
    endpoint = ADMIN + "/admin/settings"
    assert client.post(endpoint, data=values | {"csrf_token": "bad"}).status_code == 403
    invalid = client.post(endpoint, data=values | {"personnel_rule": "["})
    assert invalid.status_code == 422
    assert "Personel kullanıcı adı kuralı" in invalid.text
    assert client.post(endpoint, data=values | {"mode": "integration"}).status_code == 422

    export = client.post(endpoint, data=values)
    assert export.status_code == 200
    assert "attachment" in export.headers["content-disposition"]
    assert 'PROWLER_STUDENT_SSID="Yeni Öğrenci"' in export.text
    assert "PROWLER_CLIENT_SECRET" not in export.text
    assert "secret-must-not-appear" not in export.text
    assert app.state.settings.student_ssid == "OSTIM-Student"
    assert any(event.action == "admin_settings_export" for event in rows(app, Audit))
    assert '<html lang="en">' in client.get(endpoint + "?lang=en").text


def test_mac_inventory_search_and_export(setup):
    from csv import DictReader
    from io import StringIO

    app, client, _ = setup
    assert finish(client, flow(client, device=1)).status_code == 200
    assert finish(client, flow(client, device=2)).status_code == 200
    assert finish(client, flow(client, "personnel", device=1), "personnel").status_code == 200

    for path in ("/admin/macs", "/admin/macs.csv"):
        assert client.get(path).status_code == 404
        assert client.get(ADMIN + path).status_code == 401

    assert admin(client).status_code == 303
    page = client.get(ADMIN + "/admin/macs", params={"q": "02-00-00-00-00-01", "lang": "tr"})
    assert page.status_code == 200
    assert "MAC envanteri" in page.text
    assert "Deniz Kaya" in page.text and "Ayşe Yılmaz" in page.text
    assert "02:00:00:00:00:02" not in page.text

    export = client.get(ADMIN + "/admin/macs.csv", params={"q": "0200.0000.0001"})
    assert export.status_code == 200
    assert export.headers["cache-control"] == "no-store"
    assert 'filename="prowler-mac-inventory.csv"' in export.headers["content-disposition"]
    devices = list(DictReader(StringIO(export.text)))
    assert len(devices) == 2
    assert {row["name"] for row in devices} == {"Deniz Kaya", "Ayşe Yılmaz"}
    assert {row["mac"] for row in devices} == {"02:00:00:00:00:01"}
    assert all(row["first_seen_utc"].endswith("UTC") for row in devices)

    unfiltered = client.get(ADMIN + "/admin/macs.csv")
    assert len(list(DictReader(StringIO(unfiltered.text)))) == 3
    named = client.get(ADMIN + "/admin/macs", params={"q": "AYŞE"})
    assert "Ayşe Yılmaz" in named.text and "Deniz Kaya" not in named.text
    assert client.get(ADMIN + "/admin/macs", params={"page": 0}).status_code == 422
    assert {event.action for event in rows(app, Audit)} >= {
        "admin_mac_inventory_view", "admin_mac_inventory_export",
    }

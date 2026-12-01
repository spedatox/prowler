from contextlib import asynccontextmanager
from datetime import datetime, timezone
import asyncio
import csv
from hashlib import sha256
from hmac import compare_digest
from io import StringIO
import json
import logging
import re
from pathlib import Path
from secrets import token_urlsafe
from threading import Lock
from time import time
from urllib.parse import urlencode, urlsplit

from fastapi import FastAPI, Form, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import delete, exists, func, or_, select, text, update
from sqlalchemy.exc import IntegrityError
from starlette.concurrency import run_in_threadpool

from .config import Settings
from .db import AdminSession, Audit, Device, Flow, Session, User, database, migrate
from .identity import EntraIdentity, IdentityError, fixtures
from .network import MockAdapter, NetworkError, RuijieAdapter
from .policy import Policy
from .registry import Registry
from .setup import FIELDS, GROUPS, export_settings, setup_values
from .translations import translate

ROOT = Path(__file__).parent
LOG = logging.getLogger("prowler")
BROWSER = "prowler_browser"
ADMIN = "prowler_admin"
TOKEN_LENGTH = 43


def digest(value):
    return sha256(value.encode()).hexdigest()


def valid_token(value):
    return (isinstance(value, str) and len(value) == TOKEN_LENGTH and value.isascii()
            and all(c.isalnum() or c in "-_" for c in value))


def utc(value):
    return datetime.fromtimestamp(value, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC") if value else "—"


def cell(value):
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@", "\t", "\r", "\n")):
        return "'" + value
    if isinstance(value, str) and value.startswith(("\t", "\r", "\n")):
        return "'" + value
    return value


def create_app(settings=None, *, clock=time, adapter=None, identity=None):
    settings = settings or Settings.load()
    LOG.setLevel(logging.INFO)
    if not LOG.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(levelname)s %(name)s %(message)s"))
        LOG.addHandler(handler)
        LOG.propagate = False

    if not settings.mock and isinstance(adapter, MockAdapter):
        raise ValueError("Mock networking is disabled in integration mode")
    adapter = adapter if adapter is not None else (
        MockAdapter(settings, clock) if settings.mock else RuijieAdapter(settings))
    identity = identity if identity is not None else (None if settings.mock else EntraIdentity(settings))
    demo_users = fixtures(settings.domain) if settings.mock else {}
    db_factory = database(settings.database)
    registry = Registry(db_factory, clock)
    policy = Policy(settings)
    templates = Jinja2Templates(directory=ROOT / "templates")
    templates.env.filters["utc"] = utc
    admin_host = urlsplit(settings.admin_origin).netloc.casefold()
    portal_host = urlsplit(settings.portal_origin).netloc.casefold()
    limits = {}
    limiter_lock = Lock()

    def settle(session, expected):
        try:
            status = adapter.status(session.controller_id)
            safe = status in {"expired", "denied", "revoked"}
            if not safe:
                safe = adapter.revoke(session.controller_id) is True
        except Exception:
            safe = False
        registry.finish(session.id, "error" if safe else "uncertain", "controller_error", expected=expected)

    def maintenance():
        for session in registry.interrupted(settings.flow_seconds + 30):
            if session.expires <= clock() and session.status == "uncertain":
                # Retain unresolved grants for inspection until the configured history cutoff.
                registry.finish(session.id, "error", "controller_unconfirmed", expected="uncertain")
            else:
                settle(session, session.status)
        registry.cleanup(settings.retention_days)

    async def maintain():
        while True:
            await asyncio.sleep(30)
            try:
                await run_in_threadpool(maintenance)
            except Exception:
                LOG.error("maintenance_failed")

    @asynccontextmanager
    async def lifespan(_app):
        await run_in_threadpool(migrate, settings.database)
        if isinstance(adapter, MockAdapter):
            await run_in_threadpool(registry.reset_mock_sessions)
        await run_in_threadpool(maintenance)
        task = asyncio.create_task(maintain())
        try:
            yield
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            db_factory.kw["bind"].dispose()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.db = db_factory
    app.state.adapter = adapter
    app.state.settings = settings
    app.mount("/assets", StaticFiles(directory=ROOT / "static"), name="assets")

    @app.middleware("http")
    async def boundary(request, call_next):
        path = request.url.path
        management = path == "/admin" or path.startswith("/admin/")
        host = request.headers.get("host", "").casefold()
        if management and host != admin_host:
            return Response(status_code=404)
        if not management and host == admin_host and not path.startswith(("/assets/", "/health")):
            return Response(status_code=404)
        if not management and path not in {"/health", "/ready"} and host not in {portal_host, admin_host}:
            return Response(status_code=400)
        if (not settings.mock and path != "/health" and request.url.scheme != "https"
                and request.headers.get("x-prowler-ingress") != "tls"):
            return Response("HTTPS required.", status_code=426)
        if path.startswith(("/auth/", "/mock/", "/portal")) or management:
            now = int(clock() // 60)
            # A global bucket also bounds work when requests arrive through a shared proxy.
            peer = request.client.host if request.client else "unknown"
            key = (management, peer)
            with limiter_lock:
                if limits.get("window") != now:
                    limits.clear()
                    limits["window"] = now
                total = limits.get("total", 0)
                if limits.get(key, 0) >= 120 or total >= 600:
                    return Response(status_code=429, headers={"Retry-After": "60"})
                limits[key] = limits.get(key, 0) + 1
                limits["total"] = total + 1
        try:
            response = await call_next(request)
        except Exception as exc:
            LOG.error("request_failed error_type=%s", type(exc).__name__)
            response = Response("PROWLER could not complete the request.", status_code=503)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Content-Type-Options"] = "nosniff"
        microsoft = "" if settings.mock else " https://login.microsoftonline.com"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; "
            f"form-action 'self'{microsoft}; base-uri 'none'; frame-ancestors 'none'"
        )
        if (settings.admin_origin if management else settings.portal_origin).startswith("https://"):
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_request, _error):
        return Response("Invalid request.", status_code=422)

    def language_for(request):
        preferred = request.query_params.get("lang")
        if preferred not in {"en", "tr"}:
            preferred = request.cookies.get("prowler_language", "en")
        return "tr" if getattr(request.state, "language", preferred) == "tr" else "en"

    def view(request, template, status=200, **context):
        language = language_for(request)
        response = templates.TemplateResponse(
            request=request, name=template, status_code=status,
            context={"mock": settings.mock, "lang": language,
                     "t": lambda label: translate(language, label),
                     "student_ssid": settings.student_ssid, "personnel_ssid": settings.personnel_ssid,
                     "admin_url": settings.admin_origin + "/admin", **context},
        )

        if request.query_params.get("lang") in {"en", "tr"}:
            origin = settings.admin_origin if request.url.path.startswith("/admin") else settings.portal_origin
            cookie(response, "prowler_language", language, origin, 31536000)
        return response

    def portal_view(request, stage, status=200, **data):
        return view(request, "portal.html", status, stage=stage, **data)

    def browser(request):
        current = request.cookies.get(BROWSER)
        return current if valid_token(current) else token_urlsafe(32)

    def cookie(response, name, value, origin, max_age, path="/"):
        response.set_cookie(name, value, max_age=max_age, path=path,
                            httponly=True, samesite="lax", secure=origin.startswith("https://"))
        return response

    def csrf(request, submitted):
        current = request.cookies.get(BROWSER, "")
        origin = settings.admin_origin if request.url.path.startswith("/admin/") else settings.portal_origin
        if (not valid_token(current) or not submitted.isascii() or len(submitted) != 64
                or not compare_digest(digest(current), submitted)
                or request.headers.get("origin", origin) != origin):
            raise HTTPException(403, "Invalid request")
        return current

    def admin_actor(request):
        token = request.cookies.get(ADMIN)
        if not valid_token(token):
            raise HTTPException(401, "Administration sign-in required")
        with db_factory() as db:
            row = db.get(AdminSession, digest(token))
            if not row or row.expires <= clock():
                raise HTTPException(401, "Administration sign-in required")
            return row.actor

    def audit_error(purpose, outcome):
        registry.audit(purpose, outcome)

    def flow_error(request, purpose, stage="invalid", status=400):
        return (view(request, "admin_login.html", status, error=True) if purpose == "admin"
                else portal_view(request, stage, status))

    def begin(request, purpose, browser_token, ticket=None, client=None):
        state = token_urlsafe(32)
        expires = min(clock() + settings.flow_seconds, client.expires) if client else clock() + settings.flow_seconds
        origin = settings.admin_origin if purpose == "admin" else settings.portal_origin
        route = "/admin/callback" if purpose == "admin" else "/auth/callback"
        try:
            payload = {} if settings.mock else identity.begin(state, origin + route)
            stored = {"flow": payload, "language": language_for(request)}
            with db_factory.begin() as db:
                db.add(Flow(state=digest(state), browser=digest(browser_token), purpose=purpose,
                            ticket=ticket, network_key=digest(client.controller_id) if client else None,
                            request=json.dumps(stored), expires=expires, consumed=False))
        except IntegrityError:
            audit_error(purpose, "replay")
            return flow_error(request, purpose)
        except Exception:
            audit_error(purpose, "identity_error")
            return flow_error(request, purpose, "network_error", 503)
        if not settings.mock:
            return RedirectResponse(payload["auth_uri"], 303)
        return view(request, "mock_signin.html", state=state, purpose=purpose,
                    csrf=digest(browser_token), accounts=demo_users)

    def consume(purpose, state, browser_token):
        if not valid_token(state) or not valid_token(browser_token):
            return None
        with db_factory.begin() as db:
            row = db.execute(update(Flow).where(
                Flow.state == digest(state), Flow.browser == digest(browser_token), Flow.purpose == purpose,
                Flow.expires > clock(), Flow.consumed.is_(False),
            ).values(consumed=True).returning(Flow.ticket, Flow.request, Flow.network_key)).first()
            if row:
                db.execute(update(Flow).where(Flow.state == digest(state)).values(ticket=None, request="{}"))
            return row

    def complete(request, purpose, state, account=None):
        claimed = consume(purpose, state, request.cookies.get(BROWSER))
        if not claimed:
            audit_error(purpose, "invalid_state")
            return flow_error(request, purpose)
        stored = json.loads(claimed.request)
        request.state.language = stored["language"]
        try:
            if settings.mock:
                user = demo_users[account]
            else:
                if len(request.query_params.getlist("state")) != 1 or len(request.query_params.getlist("code")) != 1:
                    raise IdentityError()
                user = identity.exchange(stored["flow"], dict(request.query_params))
        except Exception:
            audit_error(purpose, "identity_rejected")
            return flow_error(request, purpose, "denied", 403)
        actor = f"{user.tenant}:{user.oid}"
        if purpose == "admin":
            allowed = (policy.classify(user) is not None and
                       ((user.tenant, user.oid) in settings.admin_ids
                        or settings.admin_role in user.roles
                        or (settings.mock and account == "admin")))
            registry.audit("admin_signin", "allowed" if allowed else "denied", actor=actor)
            if not allowed:
                return flow_error(request, purpose, status=403)
            token = token_urlsafe(32)
            with db_factory.begin() as db:
                previous = request.cookies.get(ADMIN)
                if valid_token(previous):
                    db.execute(delete(AdminSession).where(AdminSession.id == digest(previous)))
                db.add(AdminSession(id=digest(token), actor=actor, expires=clock() + settings.admin_seconds))
            return cookie(RedirectResponse("/admin", 303), ADMIN, token, settings.admin_origin,
                          settings.admin_seconds, "/admin")
        try:
            client = adapter.resolve(claimed.ticket)
            if client.expires <= clock() or digest(client.controller_id) != claimed.network_key:
                raise NetworkError()
        except Exception:
            audit_error("portal", "network_error")
            return portal_view(request, "network_error", 503)

        kind, target, allowed = policy.evaluate(user, client.ssid)
        expires = clock() + settings.session_seconds
        session = registry.start(user, kind, client, allowed, expires if allowed else clock())
        if not allowed:
            try:
                if adapter.reject(client.controller_id) is not True:
                    raise NetworkError()
            except Exception:
                registry.audit("portal", "reject_unconfirmed", actor, session.id)
            registry.audit("portal", "denied", actor, session.id)
            return portal_view(request, "denied", 403, ssid=client.ssid, target=target)
        try:
            if adapter.authorize(client.controller_id, expires) is not True:
                raise NetworkError()
            if expires <= clock() or not registry.finish(session.id, "active", "allowed", actor=actor):
                raise NetworkError()
        except Exception:
            settle(session, "pending")
            return portal_view(request, "network_error", 503, ssid=client.ssid)
        return portal_view(request, "success", ssid=client.ssid)

    @app.get("/health")
    def health():
        return {"status": "alive"}

    def db_health():
        try:
            with db_factory() as db:
                return db.scalar(text("SELECT version_num FROM alembic_version LIMIT 1")) is not None
        except Exception:
            return False

    @app.get("/ready")
    def ready():
        if not db_health() or adapter.diagnostics()["status"] != "ready":
            raise HTTPException(503, "Integration unavailable")
        return {"status": "ready"}

    @app.get("/")
    def home(request: Request):
        token = browser(request)
        response = portal_view(request, "home", csrf=digest(token))
        return cookie(response, BROWSER, token, settings.portal_origin, settings.flow_seconds * 2)

    @app.get("/portal")
    def entry(request: Request, ticket: str = ""):
        try:
            if not 1 <= len(ticket) <= 1024:
                raise NetworkError()
            client = adapter.resolve(ticket)
            if client.expires <= clock():
                raise NetworkError()
        except Exception:
            audit_error("portal", "network_error")
            return portal_view(request, "network_error", 503)
        token = browser(request)
        response = portal_view(request, "entry", ssid=client.ssid, ticket=ticket, csrf=digest(token))
        return cookie(response, BROWSER, token, settings.portal_origin, settings.flow_seconds * 2)

    @app.post("/auth/start")
    def start(request: Request, ticket: str = Form(), csrf_token: str = Form()):
        token = csrf(request, csrf_token)
        try:
            if not 1 <= len(ticket) <= 1024:
                raise NetworkError()
            client = adapter.resolve(ticket)
            if client.expires <= clock():
                raise NetworkError()
        except Exception:
            audit_error("portal", "network_error")
            return portal_view(request, "network_error", 503)
        return begin(request, "portal", token, ticket, client)

    @app.get("/auth/callback")
    def callback(request: Request, state: str = ""):
        if settings.mock:
            raise HTTPException(404)
        return complete(request, "portal", state)

    if settings.mock:
        @app.post("/mock/connect")
        def mock_connect(request: Request, csrf_token: str = Form(), kind: str = Form(),
                         device: int = Form(1, ge=1, le=10), reconnect: bool = Form(False),
                         failure: bool = Form(False), lang: str = Form("en")):
            csrf(request, csrf_token)
            if kind not in policy.ssids:
                raise HTTPException(422, "Unknown demo network")
            ticket = adapter.issue(kind, device, reconnect, failure)
            return RedirectResponse("/portal?" + urlencode({"ticket": ticket, "lang": lang}), 303)

        @app.post("/mock/callback")
        def mock_callback(request: Request, state: str = Form(), account: str = Form(), csrf_token: str = Form()):
            csrf(request, csrf_token)
            return complete(request, "portal", state, account)

        @app.post("/admin/mock/callback")
        def admin_mock_callback(request: Request, state: str = Form(), account: str = Form(), csrf_token: str = Form()):
            csrf(request, csrf_token)
            return complete(request, "admin", state, account)

    @app.get("/admin/signin")
    def admin_signin(request: Request):
        token = browser(request)
        response = view(request, "admin_login.html", csrf=digest(token))
        return cookie(response, BROWSER, token, settings.admin_origin, settings.admin_seconds)

    @app.post("/admin/start")
    def admin_start(request: Request, csrf_token: str = Form()):
        return begin(request, "admin", csrf(request, csrf_token))

    @app.get("/admin/callback")
    def admin_callback(request: Request, state: str = ""):
        if settings.mock:
            raise HTTPException(404)
        return complete(request, "admin", state)

    @app.post("/admin/logout")
    def admin_logout(request: Request, csrf_token: str = Form()):
        actor = admin_actor(request)
        csrf(request, csrf_token)
        with db_factory.begin() as db:
            db.execute(delete(AdminSession).where(AdminSession.id == digest(request.cookies[ADMIN])))
        registry.audit("admin_logout", "allowed", actor)
        response = RedirectResponse("/admin/signin", 303)
        response.delete_cookie(ADMIN, path="/admin")
        return response

    def search_users(query):
        rows = select(User)
        if query:
            pattern = query.casefold()
            historical = exists(select(Session.id).where(Session.user_id == User.id, or_(
                Session.ip.contains(pattern, autoescape=True), Session.mac.contains(pattern, autoescape=True))))
            devices = exists(select(Device.id).where(Device.user_id == User.id,
                                                     Device.mac.contains(pattern, autoescape=True)))
            rows = rows.where(or_(func.casefold(User.name).contains(pattern, autoescape=True),
                                  func.casefold(User.username).contains(pattern, autoescape=True), historical, devices))
        return rows.order_by(User.last_seen.desc())

    @app.get("/admin")
    def dashboard(request: Request, q: str = ""):
        try:
            actor = admin_actor(request)
        except HTTPException:
            return RedirectResponse("/admin/signin", 303)
        if len(q) > 254:
            raise HTTPException(422)
        registry.audit("admin_dashboard", "allowed", actor)
        with db_factory() as db:
            counts = {
                "Users": db.scalar(select(func.count(User.id))),
                "Students": db.scalar(select(func.count(User.id)).where(User.classification == "student")),
                "Personnel": db.scalar(select(func.count(User.id)).where(User.classification == "personnel")),
                "Devices": db.scalar(select(func.count(Device.id))),
                "Active sessions": db.scalar(select(func.count(Session.id)).where(
                    Session.status == "active", Session.expires > clock())),
                "Successful attempts": db.scalar(select(func.count(Audit.id)).where(
                    Audit.action == "portal", Audit.outcome == "allowed")),
                "Rejected attempts": db.scalar(select(func.count(Audit.id)).where(
                    Audit.action == "portal", Audit.outcome.in_(("denied", "identity_rejected")))),
            }
            users = db.scalars(search_users(q).limit(100)).all()
        return view(request, "dashboard.html", users=users, counts=counts, q=q,
                    csrf=digest(request.cookies[BROWSER]) if valid_token(request.cookies.get(BROWSER)) else "")

    def mac_inventory_query(query):
        statement = select(Device, User).join(User, Device.user_id == User.id)
        search = query.strip().casefold()
        if search:
            filters = [
                func.casefold(User.name).contains(search, autoescape=True),
                func.casefold(User.username).contains(search, autoescape=True),
            ]
            compact = re.sub(r"[:.\s-]", "", search)
            if re.fullmatch(r"[0-9a-f]{1,12}", compact):
                filters.append(func.replace(Device.mac, ":", "").contains(compact, autoescape=True))
            statement = statement.where(or_(*filters))
        return statement.order_by(Device.last_seen.desc(), Device.id.desc())

    @app.get("/admin/macs")
    def mac_inventory(request: Request, q: str = Query("", max_length=254),
                      page: int = Query(1, ge=1, le=100000)):
        actor = admin_actor(request)
        registry.audit("admin_mac_inventory_view", "allowed", actor)
        page_size = 50
        with db_factory() as db:
            records = db.execute(mac_inventory_query(q).offset((page - 1) * page_size)
                                 .limit(page_size + 1)).all()
        return view(request, "macs.html", q=q, records=records[:page_size], page=page,
                    has_next=len(records) > page_size and page < 100000)

    @app.get("/admin/macs.csv")
    def mac_inventory_export(request: Request, q: str = Query("", max_length=254)):
        actor = admin_actor(request)
        registry.audit("admin_mac_inventory_export", "allowed", actor)

        def csv_rows():
            data = StringIO()
            writer = csv.writer(data)
            writer.writerow(["mac", "name", "username", "classification", "first_seen_utc", "last_seen_utc"])
            yield data.getvalue()
            with db_factory() as db:
                for device, user in db.execute(mac_inventory_query(q).execution_options(yield_per=500)):
                    data.seek(0)
                    data.truncate()
                    values = (device.mac, user.name, user.username, user.classification,
                              utc(device.first_seen), utc(device.last_seen))
                    writer.writerow(cell(value) for value in values)
                    yield data.getvalue()

        return StreamingResponse(csv_rows(), media_type="text/csv", headers={
            "Content-Disposition": 'attachment; filename="prowler-mac-inventory.csv"',
        })

    @app.get("/admin/users/{user_id}")
    def user_detail(request: Request, user_id: int):
        actor = admin_actor(request)
        with db_factory() as db:
            user = db.get(User, user_id)
            if not user:
                raise HTTPException(404)
            devices = db.scalars(select(Device).where(Device.user_id == user_id).order_by(Device.last_seen.desc())).all()
            sessions = db.scalars(select(Session).where(Session.user_id == user_id)
                                  .order_by(Session.authenticated.desc())).all()
        registry.audit("admin_user_view", "allowed", actor, str(user_id))
        return view(request, "user.html", user=user, devices=devices, sessions=sessions,
                    csrf=digest(request.cookies.get(BROWSER, "")), now=clock())

    @app.post("/admin/sessions/{session_id}/revoke")
    def revoke(request: Request, session_id: str, csrf_token: str = Form()):
        actor = admin_actor(request)
        csrf(request, csrf_token)
        if len(session_id) != 36:
            raise HTTPException(404)
        with db_factory() as db:
            session = db.get(Session, session_id)
        if not session or session.status != "active" or session.expires <= clock():
            registry.audit("admin_revoke", "unavailable", actor, session_id)
            raise HTTPException(409, "No active session")
        try:
            confirmed = adapter.revoke(session.controller_id) is True
        except Exception:
            confirmed = False
        if not confirmed:
            registry.audit("admin_revoke", "controller_error", actor, session_id)
            raise HTTPException(503, "Controller did not confirm revocation")
        if not registry.finish(session_id, "revoked", session.result, expected="active",
                               actor=actor, action="admin_revoke"):
            raise HTTPException(409, "Session already changed")
        return RedirectResponse(f"/admin/users/{session.user_id}", 303)

    @app.get("/admin/export.csv")
    def export(request: Request):
        actor = admin_actor(request)
        registry.audit("admin_export", "allowed", actor)
        data = StringIO()
        writer = csv.writer(data)
        writer.writerow(["name", "username", "classification", "mac", "ip", "ssid",
                         "authenticated_utc", "authorized_utc", "expires_utc", "status", "result"])
        with db_factory() as db:
            rows = db.execute(select(User, Session).outerjoin(Session, Session.user_id == User.id)
                              .order_by(User.id, Session.authenticated))
            for user, session in rows:
                values = [user.name, user.username, user.classification]
                if session:
                    values.extend([session.mac, session.ip, session.ssid, utc(session.authenticated),
                                   utc(session.authorized), utc(session.expires), session.status, session.result])
                writer.writerow(cell(value) for value in values)
        return Response(data.getvalue(), media_type="text/csv",
                        headers={"Content-Disposition": 'attachment; filename="prowler.csv"'})

    @app.get("/admin/audit")
    def audit(request: Request, before: int = 0):
        actor = admin_actor(request)
        registry.audit("admin_audit_view", "allowed", actor)
        query = select(Audit).order_by(Audit.id.desc()).limit(100)
        if before > 0:
            query = query.where(Audit.id < before)
        with db_factory() as db:
            events = db.scalars(query).all()
        return view(request, "audit.html", events=events)

    @app.get("/admin/diagnostics")
    def diagnostics(request: Request):
        actor = admin_actor(request)
        healthy = db_health()
        if healthy:
            registry.audit("admin_diagnostics", "allowed", actor)
        network = adapter.diagnostics()
        entra = "Mock identity enabled" if settings.mock else "Configured · tenant login and acct claim require lab verification"
        return view(request, "diagnostics.html", entra=entra, db_ok=healthy, network=network)

    def settings_view(request, values, status=200, error_field="", browser_token=None):
        return view(
            request, "settings.html", status, groups=GROUPS, values=values,
            error=status == 422, error_field=error_field, secret_configured=bool(settings.client_secret),
            csrf=digest(browser_token or request.cookies.get(BROWSER, "")),
            callbacks=(settings.portal_origin + "/auth/callback", settings.admin_origin + "/admin/callback"),
        )

    @app.get("/admin/settings")
    def configuration(request: Request):
        actor = admin_actor(request)
        registry.audit("admin_settings_view", "allowed", actor)
        browser_token = browser(request)
        response = settings_view(request, setup_values(settings), browser_token=browser_token)
        return cookie(response, BROWSER, browser_token, settings.admin_origin, settings.admin_seconds)

    @app.post("/admin/settings")
    async def download_configuration(request: Request):
        actor = await run_in_threadpool(admin_actor, request)
        async with request.form(max_fields=len(FIELDS) + 1, max_files=0) as form:
            csrf(request, str(form.get("csrf_token", "")))
            try:
                exported = export_settings(settings, form)
            except ValueError as error:
                language = language_for(request)
                label = next((label_tr if language == "tr" else label_en
                              for key, label_en, label_tr, _ in FIELDS
                              if str(error) == key), "")
                values = {key: str(form.get(key, ""))[:4096] for key, *_ in FIELDS}
                return settings_view(request, values, 422, label)
        await run_in_threadpool(registry.audit, "admin_settings_export", "allowed", actor)
        return Response(exported, media_type="text/plain",
                        headers={"Content-Disposition": 'attachment; filename="prowler-settings.env"'})

    return app

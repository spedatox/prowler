from uuid import uuid4

from sqlalchemy import delete, select, update
from sqlalchemy.dialects.sqlite import insert

from .db import AdminSession, Audit, Device, Flow, Session, User


class Registry:
    def __init__(self, database, clock):
        self.database = database
        self.clock = clock

    def audit(self, action, outcome, actor=None, subject=None):
        with self.database.begin() as db:
            db.add(Audit(timestamp=self.clock(), action=action, outcome=outcome, actor=actor, subject=subject))

    def start(self, identity, kind, client, allowed, expires):
        now = self.clock()
        with self.database.begin() as db:
            user_id = device_id = None
            if kind:
                values = dict(tenant=identity.tenant, oid=identity.oid, name=identity.name,
                              username=identity.username, classification=kind, first_seen=now, last_seen=now)
                user_id = db.scalar(insert(User).values(values).on_conflict_do_update(
                    index_elements=[User.tenant, User.oid],
                    set_={key: values[key] for key in ("name", "username", "classification", "last_seen")},
                ).returning(User.id))
                device_id = db.scalar(insert(Device).values(
                    user_id=user_id, mac=client.mac, first_seen=now, last_seen=now,
                ).on_conflict_do_update(
                    index_elements=[Device.user_id, Device.mac], set_={"last_seen": now},
                ).returning(Device.id))
            session = Session(id=str(uuid4()), user_id=user_id, device_id=device_id, ip=client.ip,
                              mac=client.mac, ssid=client.ssid, controller_id=client.controller_id,
                              authenticated=now, expires=expires, status="pending" if allowed else "denied",
                              result="pending" if allowed else "denied")
            db.add(session)
        return session

    def finish(self, session_id, status, result, expected="pending", actor=None, action="portal"):
        with self.database.begin() as db:
            values = {"status": status, "result": result}
            if status == "active":
                values["authorized"] = self.clock()
            changed = db.execute(update(Session).where(
                Session.id == session_id, Session.status == expected,
            ).values(**values)).rowcount
            if changed:
                db.add(Audit(timestamp=self.clock(), action=action, outcome=result,
                             actor=actor, subject=session_id))
            return bool(changed)

    def reset_mock_sessions(self):
        with self.database.begin() as db:
            changed = db.execute(update(Session).where(
                Session.status == "active"
            ).values(status="expired")).rowcount
            if changed:
                db.add(Audit(timestamp=self.clock(), action="mock_controller_reset", outcome="expired"))

    def cleanup(self, days):
        now = self.clock()
        cutoff = now - days * 86400
        with self.database.begin() as db:
            db.execute(update(Session).where(Session.status == "active", Session.expires <= now).values(
                status="expired"))
            db.execute(delete(Session).where(Session.status.in_(["expired", "denied", "revoked", "error"]),
                                             Session.authenticated < cutoff))
            db.execute(delete(Audit).where(Audit.timestamp < cutoff))
            db.execute(update(Flow).where(
                Flow.expires <= now, Flow.consumed.is_(False)
            ).values(ticket=None, request="{}", consumed=True))
            db.execute(delete(Flow).where(Flow.expires < cutoff))
            db.execute(delete(AdminSession).where(AdminSession.expires <= now))

    def interrupted(self, age):
        with self.database() as db:
            return db.scalars(select(Session).where(
                Session.status.in_(["pending", "uncertain"]),
                Session.authenticated < self.clock() - age,
            ).limit(100)).all()

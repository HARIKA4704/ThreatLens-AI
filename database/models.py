"""Database tables: users, investigations, threat_indicators, activity_logs."""
import json
from datetime import datetime, timezone

from flask import has_request_context, request
from sqlalchemy import CheckConstraint
from werkzeug.security import check_password_hash, generate_password_hash

from .db import db


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(32), unique=True, nullable=False, index=True)
    email = db.Column(db.String(254), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(10), nullable=False, default="user")
    is_active_account = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    last_login = db.Column(db.DateTime)

    investigations = db.relationship("Investigation", back_populates="user", cascade="all, delete-orphan")
    __table_args__ = (CheckConstraint("role IN ('user','admin')", name="ck_users_role"),)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)  # salted PBKDF2/scrypt

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    @property
    def is_admin(self):
        return self.role == "admin"


class Investigation(db.Model):
    __tablename__ = "investigations"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    original_url = db.Column(db.String(2048), nullable=False)
    normalized_url = db.Column(db.String(2048), nullable=False)
    domain = db.Column(db.String(255), nullable=False, index=True)
    ml_label = db.Column(db.String(12), nullable=False)  # phishing | legitimate | official | unavailable
    ml_probability = db.Column(db.Float)  # P(phishing) 0..1, NULL if model unavailable
    heuristic_score = db.Column(db.Integer, nullable=False)
    risk_score = db.Column(db.Integer, nullable=False)
    risk_level = db.Column(db.String(10), nullable=False, index=True)
    explanation = db.Column(db.Text, nullable=False)
    features_json = db.Column(db.Text, nullable=False, default="{}")
    intel_json = db.Column(db.Text, nullable=False, default="{}")
    recommendations_json = db.Column(db.Text, nullable=False, default="[]")
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)

    user = db.relationship("User", back_populates="investigations")
    indicators = db.relationship(
        "ThreatIndicator", back_populates="investigation", cascade="all, delete-orphan",
        order_by="ThreatIndicator.severity.desc()",
    )
    __table_args__ = (CheckConstraint("risk_score BETWEEN 0 AND 100", name="ck_inv_score"),)

    features = property(lambda self: json.loads(self.features_json or "{}"))
    intel = property(lambda self: json.loads(self.intel_json or "{}"))
    recommendations = property(lambda self: json.loads(self.recommendations_json or "[]"))
    suspicious = property(lambda self: [i for i in self.indicators if i.category == "suspicious"])
    safe = property(lambda self: [i for i in self.indicators if i.category == "safe"])

    def to_dict(self):
        return {
            "id": self.id, "url": self.normalized_url, "domain": self.domain,
            "ml_prediction": self.ml_label, "ml_phishing_probability": self.ml_probability,
            "heuristic_score": self.heuristic_score, "risk_score": self.risk_score,
            "risk_level": self.risk_level, "explanation": self.explanation,
            "indicators": [{"name": i.name, "category": i.category, "severity": i.severity,
                            "description": i.description} for i in self.indicators],
            "recommendations": self.recommendations, "threat_intelligence": self.intel,
            "created_at_utc": self.created_at.isoformat() + "Z",
        }


class ThreatIndicator(db.Model):
    __tablename__ = "threat_indicators"
    id = db.Column(db.Integer, primary_key=True)
    investigation_id = db.Column(db.Integer, db.ForeignKey("investigations.id", ondelete="CASCADE"),
                                 nullable=False, index=True)
    name = db.Column(db.String(80), nullable=False)
    category = db.Column(db.String(12), nullable=False)  # suspicious | safe
    severity = db.Column(db.Integer, nullable=False, default=0)
    description = db.Column(db.String(300), nullable=False)
    investigation = db.relationship("Investigation", back_populates="indicators")
    __table_args__ = (CheckConstraint("category IN ('suspicious','safe')", name="ck_ind_cat"),)


class ActivityLog(db.Model):
    __tablename__ = "activity_logs"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), index=True)
    action = db.Column(db.String(40), nullable=False, index=True)
    details = db.Column(db.String(300), default="")
    ip_address = db.Column(db.String(45))
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)
    user = db.relationship("User")


def log_activity(action, details="", user_id=None):
    ip = request.remote_addr if has_request_context() else None
    db.session.add(ActivityLog(user_id=user_id, action=action, details=details[:300], ip_address=ip))
    db.session.commit()

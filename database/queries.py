"""Aggregate queries used by dashboards (real database records only)."""
from datetime import timedelta

from sqlalchemy import func

from .db import db
from .models import Investigation, User, utcnow

LEVELS = ["Low", "Medium", "High", "Critical"]


def username_taken(username):
    """Login ignores case, so 'Alice' and 'alice' must not both exist."""
    return db.session.query(User.id).filter(func.lower(User.username) == username.lower()).first() is not None


def get_stats(user_id=None, days=14):
    def base():
        q = db.session.query(Investigation)
        return q.filter(Investigation.user_id == user_id) if user_id else q

    total = base().count()
    phishing = base().filter(Investigation.ml_label == "phishing").count()
    legit = base().filter(Investigation.ml_label == "legitimate").count()
    official = base().filter(Investigation.ml_label == "official").count()  # recognised, so the model is not counted
    high = base().filter(Investigation.risk_level.in_(["High", "Critical"])).count()

    levels = {lv: 0 for lv in LEVELS}
    for lv, n in base().with_entities(Investigation.risk_level, func.count()).group_by(Investigation.risk_level):
        levels[lv] = n

    start = (utcnow() - timedelta(days=days - 1)).date()
    counts = {}
    rows = (base().with_entities(func.date(Investigation.created_at), func.count())
            .filter(Investigation.created_at >= start).group_by(func.date(Investigation.created_at)))
    for d, n in rows:
        counts[str(d)] = n
    labels = [(start + timedelta(days=i)).isoformat() for i in range(days)]

    top = (base().with_entities(Investigation.domain, func.count())
           .filter(Investigation.risk_level.in_(["High", "Critical"]))
           .group_by(Investigation.domain).order_by(func.count().desc()).limit(5).all())

    return {
        "total": total, "phishing": phishing, "legitimate": legit, "official": official,
        "unavailable": total - phishing - legit - official, "high_risk": high,
        "risk_levels": levels,
        "activity": {"labels": labels, "values": [counts.get(l, 0) for l in labels]},
        "top_risky_domains": [{"domain": d, "count": n} for d, n in top],
    }


def recent_investigations(user_id=None, limit=5):
    q = Investigation.query
    if user_id:
        q = q.filter(Investigation.user_id == user_id)
    return q.order_by(Investigation.created_at.desc()).limit(limit).all()

from datetime import datetime

from app import db


class Client(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), nullable=False)
    contact_name = db.Column(db.String(200), nullable=True)
    contact_email = db.Column(db.String(200), nullable=True)
    contact_phone = db.Column(db.String(50), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)


class Engagement(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    client_id = db.Column(db.Integer, db.ForeignKey("client.id"), nullable=False)
    title = db.Column(db.String(200), nullable=False)
    scope = db.Column(db.Text, nullable=True)
    authorized_by = db.Column(db.String(200), nullable=True)
    start_date = db.Column(db.String(20), nullable=True)
    end_date = db.Column(db.String(20), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

    client = db.relationship("Client", backref=db.backref("engagements", lazy=True))


class Finding(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    engagement_id = db.Column(db.Integer, db.ForeignKey("engagement.id"), nullable=False)
    title = db.Column(db.String(200), nullable=False)
    severity = db.Column(db.String(20), nullable=False, default="Média")
    description = db.Column(db.Text, nullable=True)
    evidence = db.Column(db.Text, nullable=True)
    recommendation = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

    engagement = db.relationship("Engagement", backref=db.backref("findings", lazy=True))


class DorkCategory(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), nullable=False, unique=True)
    description = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)


class Dork(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    category_id = db.Column(db.Integer, db.ForeignKey("dork_category.id"), nullable=True)
    engagement_id = db.Column(db.Integer, db.ForeignKey("engagement.id"), nullable=True)
    title = db.Column(db.String(200), nullable=False)
    query_text = db.Column("query", db.Text, nullable=False)
    purpose = db.Column(db.String(200), nullable=True)
    tags = db.Column(db.String(400), nullable=True)
    notes = db.Column(db.Text, nullable=True)
    status = db.Column(db.String(30), nullable=False, default="Rascunho")
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

    category = db.relationship("DorkCategory", backref=db.backref("dorks", lazy=True))
    engagement = db.relationship("Engagement", backref=db.backref("dorks", lazy=True))


class DorkTemplate(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    template = db.Column(db.Text, nullable=False)
    placeholders = db.Column(db.String(400), nullable=True)
    notes = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)


class AuditReport(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    target = db.Column(db.String(600), nullable=False)
    base_url = db.Column(db.String(600), nullable=False)
    mode = db.Column(db.String(30), nullable=False, default="standard")
    max_pages = db.Column(db.Integer, nullable=False, default=50)
    timeout_seconds = db.Column(db.Integer, nullable=False, default=10)
    report_json = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

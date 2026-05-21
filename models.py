from flask_sqlalchemy import SQLAlchemy

from flask_login import UserMixin

from datetime import datetime

db = SQLAlchemy()

# ==========================================
# USER MODEL
# ==========================================
class User(UserMixin, db.Model):

    id = db.Column(
        db.Integer,
        primary_key=True
    )

    username = db.Column(
        db.String(100),
        unique=True,
        nullable=False
    )

    email = db.Column(
        db.String(120),
        unique=True,
        nullable=False
    )

    password = db.Column(
        db.String(255),
        nullable=False
    )

    role = db.Column(
        db.String(20),
        default='user'
    )

    created_at = db.Column(
        db.DateTime,
        default=datetime.utcnow
    )

    files = db.relationship(
        'SecureFile',
        backref='owner',
        lazy=True
    )

    def __repr__(self):

        return f'<User {self.username}>'

# ==========================================
# SECURE FILE MODEL
# ==========================================
class SecureFile(db.Model):

    id = db.Column(
        db.Integer,
        primary_key=True
    )

    filename = db.Column(
        db.String(255),
        nullable=False
    )

    stored_filename = db.Column(
        db.String(255),
        nullable=False
    )

    sha256_hash = db.Column(
        db.String(255),
        nullable=False
    )

    uploaded_at = db.Column(
        db.DateTime,
        default=datetime.utcnow
    )

    user_id = db.Column(
        db.Integer,
        db.ForeignKey('user.id'),
        nullable=False
    )

# ==========================================
# AUDIT LOG MODEL
# ==========================================
class AuditLog(db.Model):

    id = db.Column(
        db.Integer,
        primary_key=True
    )

    action = db.Column(
        db.String(255),
        nullable=False
    )

    filename = db.Column(
        db.String(255)
    )

    username = db.Column(
        db.String(100)
    )

    timestamp = db.Column(
        db.DateTime,
        default=datetime.utcnow
    )

    def __repr__(self):

        return f'<AuditLog {self.action}>'

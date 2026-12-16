import base64
import hashlib
import hmac
import os
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from incident_platform_api.models.operator import AuthSession, User


SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 64
DEFAULT_SESSION_LIFETIME_SECONDS = 86400


class DuplicateEmailError(Exception):
    pass


class InvalidCredentialsError(Exception):
    pass


class InvalidTokenError(Exception):
    pass


class SignupNotAllowedError(Exception):
    pass


ROLES = ("viewer", "approver", "admin")
ROLE_RANK = {role: rank for rank, role in enumerate(ROLES)}


def role_allows(role: str | None, required: str) -> bool:
    return ROLE_RANK.get(role or "viewer", 0) >= ROLE_RANK[required]


def signup_role(db: Session, invite_code: str | None) -> str:
    """Decide whether self sign-up is allowed and which role it grants.

    - The very first account becomes ``admin`` (bootstrap).
    - Later accounts need ``OPERATOR_INVITE_CODE``; they get
      ``OPERATOR_INVITE_ROLE`` (default ``viewer``).
    - Otherwise an admin must create the account.
    """
    if db.query(User.id).first() is None:
        return "admin"
    expected = os.getenv("OPERATOR_INVITE_CODE", "").strip()
    if expected and invite_code and hmac.compare_digest(invite_code.strip(), expected):
        role = os.getenv("OPERATOR_INVITE_ROLE", "viewer").strip().lower()
        return role if role in ROLES and role != "admin" else "viewer"
    raise SignupNotAllowedError


def normalize_email(email: str) -> str:
    normalized = email.strip().casefold()
    local, separator, domain = normalized.partition("@")
    if not separator or not local or not domain or "@" in domain:
        raise ValueError("Invalid email address")
    return normalized


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    return "$".join(
        (
            "scrypt",
            str(SCRYPT_N),
            str(SCRYPT_R),
            str(SCRYPT_P),
            base64.urlsafe_b64encode(salt).decode("ascii"),
            base64.urlsafe_b64encode(digest).decode("ascii"),
        )
    )


def verify_password(password: str, encoded_hash: str) -> bool:
    try:
        algorithm, n, r, p, salt_value, digest_value = encoded_hash.split("$")
        if algorithm != "scrypt":
            return False
        salt = base64.urlsafe_b64decode(salt_value.encode("ascii"))
        expected = base64.urlsafe_b64decode(digest_value.encode("ascii"))
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=len(expected),
        )
    except (ValueError, TypeError, UnicodeError):
        return False
    return hmac.compare_digest(actual, expected)


def get_session_lifetime_seconds() -> int:
    raw_value = os.getenv(
        "AUTH_SESSION_LIFETIME_SECONDS",
        str(DEFAULT_SESSION_LIFETIME_SECONDS),
    )
    try:
        lifetime = int(raw_value)
    except ValueError as exc:
        raise ValueError("AUTH_SESSION_LIFETIME_SECONDS must be an integer") from exc
    if lifetime <= 0:
        raise ValueError("AUTH_SESSION_LIFETIME_SECONDS must be positive")
    return lifetime


def signup(
    db: Session,
    name: str,
    email: str,
    password: str,
    role: str = "viewer",
) -> User:
    if role not in ROLES:
        raise ValueError("Invalid role")
    normalized_name = name.strip()
    if not normalized_name:
        raise ValueError("Name is required")
    normalized_email = normalize_email(email)
    if db.query(User).filter(User.email == normalized_email).first() is not None:
        raise DuplicateEmailError
    user = User(
        name=normalized_name,
        email=normalized_email,
        password_hash=hash_password(password),
        role=role,
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise DuplicateEmailError from exc
    db.refresh(user)
    return user


def create_session(
    db: Session,
    user: User,
    lifetime_seconds: int | None = None,
) -> str:
    lifetime = (
        get_session_lifetime_seconds()
        if lifetime_seconds is None
        else lifetime_seconds
    )
    if lifetime <= 0:
        raise ValueError("Session lifetime must be positive")
    token = secrets.token_urlsafe(32)
    session = AuthSession(
        user_id=user.id,
        token_hash=_hash_token(token),
        expires_at=_utcnow() + timedelta(seconds=lifetime),
    )
    db.add(session)
    db.commit()
    return token


def login(
    db: Session,
    email: str,
    password: str,
    lifetime_seconds: int | None = None,
) -> tuple[User, str]:
    try:
        normalized_email = normalize_email(email)
    except ValueError:
        normalized_email = ""
    user = db.query(User).filter(User.email == normalized_email).first()
    stored_hash = user.password_hash if user is not None else _dummy_password_hash()
    if not verify_password(password, stored_hash) or user is None:
        raise InvalidCredentialsError
    return user, create_session(db, user, lifetime_seconds)


def authenticate_token(db: Session, token: str) -> User:
    session = (
        db.query(AuthSession)
        .filter(AuthSession.token_hash == _hash_token(token))
        .first()
    )
    if (
        session is None
        or session.revoked_at is not None
        or session.expires_at <= _utcnow()
    ):
        raise InvalidTokenError
    return session.user


def logout(db: Session, token: str) -> None:
    session = (
        db.query(AuthSession)
        .filter(AuthSession.token_hash == _hash_token(token))
        .first()
    )
    if (
        session is None
        or session.revoked_at is not None
        or session.expires_at <= _utcnow()
    ):
        raise InvalidTokenError
    session.revoked_at = _utcnow()
    db.commit()


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _dummy_password_hash() -> str:
    return (
        "scrypt$16384$8$1$"
        "MDAwMDAwMDAwMDAwMDAwMA==$"
        "dCHqVWLzRkc5fFEoSFiDmqYEcmYpKz97nKTSBnJxrBkvP4KqRYMHDc"
        "A0jvTQ6yBq4V0sYqWj-sgqY1RByIOqzQ=="
    )

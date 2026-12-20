"""Logging in, per-user tokens, and the current-user dependency.

Two layers protect the API:

* the X-API-Key header (mini_siem.security.require_api_key) on every request
  says which *application* is calling: the frontend, a collector, a script;
* a per-user bearer token, issued by POST /auth/login, says which *person*
  the request is for. Endpoints that show or change data depend on
  current_user; ingestion endpoints used by scripts only need the API key.
"""

import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlmodel import Session, col, delete, select

from mini_siem.db import get_session
from mini_siem.models import AuthToken, LoginRequest, LoginResponse, User, UserPublic
from mini_siem.ratelimit import LoginRateLimiter
from mini_siem.security import DUMMY_HASH, verify_password

TOKEN_LIFETIME = timedelta(hours=8)

# Header the frontend uses to pass on its user's address, so rate limiting
# applies per person rather than to the frontend as a whole. Only trusted
# because the caller has already presented a valid API key.
CLIENT_IP_HEADER = "X-Client-IP"

login_limiter = LoginRateLimiter()

router = APIRouter(prefix="/auth", tags=["auth"])

_bearer = HTTPBearer(auto_error=False)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: datetime) -> datetime:
    # SQLite hands datetimes back without a timezone; they're stored as UTC.
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def issue_token(session: Session, user: User) -> tuple[str, AuthToken]:
    """Creates a new login token for the user; returns (token, stored row)."""
    token = secrets.token_urlsafe(32)
    row = AuthToken(
        user_id=user.id,
        token_hash=hash_token(token),
        expires_at=_now() + TOKEN_LIFETIME,
    )
    session.add(row)
    session.commit()
    session.refresh(row)
    return token, row


def revoke_tokens(session: Session, user_id: int) -> None:
    """Logs a user out everywhere (on password change, disable or delete)."""
    session.exec(delete(AuthToken).where(col(AuthToken.user_id) == user_id))
    session.commit()


def _not_logged_in() -> HTTPException:
    return HTTPException(
        status_code=401,
        detail="Not logged in, or the session has expired.",
        headers={"WWW-Authenticate": "Bearer"},
    )


def _token_row(session: Session, credentials: HTTPAuthorizationCredentials | None):
    if credentials is None or credentials.scheme.lower() != "bearer":
        return None
    return session.exec(
        select(AuthToken).where(AuthToken.token_hash == hash_token(credentials.credentials))
    ).first()


def current_user(
    credentials: HTTPAuthorizationCredentials | None = Security(_bearer),
    session: Session = Depends(get_session),
) -> User:
    """FastAPI dependency: the user whose valid bearer token came with the request."""
    row = _token_row(session, credentials)
    if row is None or _as_utc(row.expires_at) <= _now():
        raise _not_logged_in()
    user = session.get(User, row.user_id)
    if user is None or not user.is_active:
        raise _not_logged_in()
    return user


def _client_address(request: Request) -> str:
    return request.headers.get(CLIENT_IP_HEADER) or (
        request.client.host if request.client else "unknown"
    )


@router.post(
    "/login",
    summary="Log in and get a token",
    response_model=LoginResponse,
    responses={
        401: {"description": "Wrong username or password"},
        429: {"description": "Too many failed attempts; see Retry-After"},
    },
)
def login(
    credentials: LoginRequest,
    request: Request,
    session: Session = Depends(get_session),
):
    client = _client_address(request)
    wait = login_limiter.retry_after(credentials.username, client)
    if wait:
        raise HTTPException(
            status_code=429,
            detail=f"Too many failed login attempts. Try again in {wait} seconds.",
            headers={"Retry-After": str(wait)},
        )

    user = session.exec(select(User).where(User.username == credentials.username)).first()
    # Hash even when the user doesn't exist, so timing doesn't reveal usernames.
    valid = verify_password(credentials.password, user.password_hash if user else DUMMY_HASH)
    if user is None or not valid or not user.is_active:
        login_limiter.record_failure(credentials.username, client)
        raise HTTPException(status_code=401, detail="Wrong username or password.")

    login_limiter.record_success(credentials.username)
    # Tidy up this user's expired tokens while we're here.
    session.exec(
        delete(AuthToken).where(
            col(AuthToken.user_id) == user.id, col(AuthToken.expires_at) <= _now()
        )
    )
    token, row = issue_token(session, user)
    return LoginResponse(
        user=UserPublic.model_validate(user, from_attributes=True),
        token=token,
        expires_at=_as_utc(row.expires_at),
    )


@router.post("/logout", summary="Revoke the current token", status_code=204)
def logout(
    credentials: HTTPAuthorizationCredentials | None = Security(_bearer),
    session: Session = Depends(get_session),
):
    row = _token_row(session, credentials)
    if row is None:
        raise _not_logged_in()
    session.delete(row)
    session.commit()
    return Response(status_code=204)


@router.get("/me", summary="The logged-in user", response_model=UserPublic)
def me(user: User = Depends(current_user)):
    return user

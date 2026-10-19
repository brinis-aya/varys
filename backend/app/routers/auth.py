"""First-run setup (F11) and login/session (F12)."""
from __future__ import annotations

import threading

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit import audit
from app.db import get_db
from app.deps import client_ip, get_current_user
from app.models import User, utcnow
from app.schemas import Credentials, NewAdmin, PasswordChange, SetupStatus, Token, UserOut
from app.security import (
    burn_password_check,
    create_access_token,
    hash_password,
    login_throttle,
    verify_password,
)

router = APIRouter(prefix="/api", tags=["setup & auth"])
_setup_lock = threading.Lock()


def _admin_exists(db: Session) -> bool:
    return db.scalar(select(func.count()).select_from(User)) > 0


def _token_for(user: User) -> Token:
    token, expires_in = create_access_token(user.id, user.username, user.role, user.token_version)
    return Token(access_token=token, expires_in=expires_in, user=UserOut.model_validate(user))


@router.get("/setup/status", response_model=SetupStatus)
def setup_status(db: Session = Depends(get_db)):
    """Public. Tells the frontend whether the first admin already exists."""
    return SetupStatus(admin_exists=_admin_exists(db))


@router.post("/setup/admin", response_model=Token, status_code=status.HTTP_201_CREATED)
def setup_admin(body: NewAdmin, request: Request, db: Session = Depends(get_db)):
    """Public, works once: creates the first admin while no account exists."""
    with _setup_lock:
        if _admin_exists(db):
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Setup already completed")
        user = User(username=body.username, password_hash=hash_password(body.password), role="admin",
                    last_login_at=utcnow())
        db.add(user)
        db.commit()
        db.refresh(user)
    audit(db, "setup.admin_created", username=user.username, ip=client_ip(request))
    return _token_for(user)


@router.post("/auth/login", response_model=Token)
def login(body: Credentials, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    wait = login_throttle.retry_after(ip, body.username)
    if wait:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            detail="Too many failed attempts, try again later",
                            headers={"Retry-After": str(wait)})
    user = db.scalars(select(User).where(User.username == body.username)).first()
    if user is None:
        burn_password_check(body.password)
        ok = False
    else:
        ok = verify_password(body.password, user.password_hash) and user.is_active
    if not ok:
        login_throttle.record_failure(ip, body.username)
        audit(db, "auth.login_failed", username=body.username[:64], ip=ip)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")
    login_throttle.reset(ip, body.username)
    user.last_login_at = utcnow()
    db.commit()
    audit(db, "auth.login", username=user.username, ip=ip)
    return _token_for(user)


@router.get("/auth/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return user


@router.post("/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Revokes every token issued to this user (token version bump)."""
    user.token_version += 1
    db.commit()
    audit(db, "auth.logout", username=user.username, ip=client_ip(request))


@router.post("/auth/change-password", response_model=Token)
def change_password(body: PasswordChange, request: Request, user: User = Depends(get_current_user),
                    db: Session = Depends(get_db)):
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect")
    user.password_hash = hash_password(body.new_password)
    user.token_version += 1
    db.commit()
    audit(db, "auth.password_changed", username=user.username, ip=client_ip(request))
    return _token_for(user)

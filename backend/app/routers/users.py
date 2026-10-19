"""User management (F19) - admin only, no self-signup."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit import audit
from app.db import get_db
from app.deps import client_ip, require_admin
from app.models import User
from app.schemas import NewUser, UserOut, UserUpdate
from app.security import hash_password

router = APIRouter(prefix="/api/users", tags=["users"])


def _active_admins(db: Session) -> int:
    return db.scalar(select(func.count()).select_from(User).where(User.role == "admin", User.is_active.is_(True)))


@router.get("", response_model=list[UserOut])
def list_users(_: User = Depends(require_admin), db: Session = Depends(get_db)):
    return db.scalars(select(User).order_by(User.id)).all()


@router.post("", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(body: NewUser, request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    if db.scalars(select(User).where(User.username == body.username)).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Username already exists")
    user = User(username=body.username, password_hash=hash_password(body.password), role=body.role)
    db.add(user)
    db.commit()
    db.refresh(user)
    audit(db, "users.created", username=admin.username, detail=f"{user.username} ({user.role})", ip=client_ip(request))
    return user


@router.patch("/{user_id}", response_model=UserOut)
def update_user(user_id: int, body: UserUpdate, request: Request, admin: User = Depends(require_admin),
                db: Session = Depends(get_db)):
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    demoting = (body.role == "viewer" or body.is_active is False) and user.role == "admin"
    if demoting and _active_admins(db) <= 1:
        raise HTTPException(status_code=400, detail="At least one active admin must remain")
    changes = []
    if body.role is not None and body.role != user.role:
        user.role = body.role
        changes.append(f"role={body.role}")
    if body.is_active is not None and body.is_active != user.is_active:
        user.is_active = body.is_active
        changes.append(f"active={body.is_active}")
    if body.password:
        user.password_hash = hash_password(body.password)
        changes.append("password reset")
    if changes:
        user.token_version += 1  # existing sessions must pick up the new rights
        db.commit()
        audit(db, "users.updated", username=admin.username, detail=f"{user.username}: {', '.join(changes)}",
              ip=client_ip(request))
    return user


@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_user(user_id: int, request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    if user.id == admin.id:
        raise HTTPException(status_code=400, detail="You cannot delete your own account")
    if user.role == "admin" and _active_admins(db) <= 1:
        raise HTTPException(status_code=400, detail="At least one active admin must remain")
    db.delete(user)
    db.commit()
    audit(db, "users.deleted", username=admin.username, detail=user.username, ip=client_ip(request))

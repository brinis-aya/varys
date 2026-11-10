"""Varys API entry point. Interactive docs at /docs."""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import select

from app.config import get_settings
from app.data.catalogue import catalogue_rows
from app.db import SessionLocal, run_migrations
from app.models import Check, EvidenceImmutableError
from app.routers import (admin, auth, devices, evidence, features, overview, reports, scans, share, users)
from app.services import remediation, scan_runner, scheduler

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("sentinelproof")

__version__ = "1.0.0"


def seed_catalogue() -> None:
    """Insert or refresh the built-in check catalogue (checks are reference data, not evidence)."""
    with SessionLocal() as db:
        existing = {c.check_id: c for c in db.scalars(select(Check))}
        for row in catalogue_rows():
            c = existing.get(row["check_id"])
            if c is None:
                db.add(Check(**row))
            else:
                for k, v in row.items():
                    setattr(c, k, v)
        db.commit()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    s = get_settings()
    run_migrations()
    seed_catalogue()
    with SessionLocal() as db:
        opened = remediation.backfill(db)
        if opened:
            log.info("created %s remediation tickets for current failures", opened)
    scan_runner.mark_interrupted_runs()
    if s.enable_scheduler:
        scheduler.start()
    log.info("Varys %s ready", __version__)
    yield
    scheduler.shutdown()


app = FastAPI(
    title="Varys API",
    version=__version__,
    description="Self-hosted network + server security checks with tamper-evident evidence.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=get_settings().cors_origin_list,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if request.url.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.exception_handler(EvidenceImmutableError)
async def immutable_handler(_request: Request, exc: EvidenceImmutableError):
    return JSONResponse(status_code=405, content={"detail": str(exc)})


@app.exception_handler(Exception)
async def unhandled(_request: Request, exc: Exception):
    # Log the details server-side, never send stack traces to the client.
    log.exception("unhandled error: %s", exc)
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


@app.get("/api/health", tags=["health"])
def health():
    return {"status": "ok", "version": __version__}


for r in (auth.router, users.router, devices.router, scans.router, evidence.router, overview.router,
          reports.router, admin.router, features.router, share.router):
    app.include_router(r)

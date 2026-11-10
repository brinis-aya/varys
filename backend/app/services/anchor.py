"""External anchoring of the evidence chain.

The hash chain proves that no record was changed *relative to the others*. Someone with
full database access could still rebuild the whole chain from a modified record onwards.
Anchoring closes that gap: the current chain head (SHA-256) is regularly placed outside
Varys, where the administrator cannot change it:

  * an RFC 3161 timestamp authority (e.g. freetsa.org) signs "this hash existed at time T"
    -- only the hash leaves the network, never evidence content;
  * an e-mail to the auditor with the head hash and the record count.

Verifying an anchor: the record it names must still exist with the same hash at the same
position. The .tsr file can be checked independently with
`openssl ts -verify -digest <hex> -in anchor.tsr -CAfile <tsa-ca.pem> -untrusted <tsa.crt>`.
"""
from __future__ import annotations

import logging
import secrets

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import ChainAnchor, Evidence
from app.services import alerts, settings_store

log = logging.getLogger(__name__)

SHA256_OID = bytes.fromhex("0609608648016503040201")  # 2.16.840.1.101.3.4.2.1


class AnchorError(RuntimeError):
    pass


# ----------------------------------------------------------------- minimal DER
def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _len(len(content)) + content


def _int(value: int) -> bytes:
    b = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return _tlv(0x02, b)


def build_tsa_request(digest: bytes, nonce: int) -> bytes:
    """DER TimeStampReq (RFC 3161 section 2.4.1) for a SHA-256 digest, asking for the TSA cert."""
    if len(digest) != 32:
        raise ValueError("SHA-256 digest expected")
    alg = _tlv(0x30, SHA256_OID + b"\x05\x00")
    imprint = _tlv(0x30, alg + _tlv(0x04, digest))
    return _tlv(0x30, _int(1) + imprint + _int(nonce) + b"\x01\x01\xff")


def _read(data: bytes, pos: int) -> tuple[int, int, int]:
    """Return (tag, content_start, content_end) of the element at `pos`."""
    tag = data[pos]
    first = data[pos + 1]
    if first < 0x80:
        return tag, pos + 2, pos + 2 + first
    n = first & 0x7F
    length = int.from_bytes(data[pos + 2:pos + 2 + n], "big")
    start = pos + 2 + n
    return tag, start, start + length


def tsa_status(resp: bytes) -> int:
    """PKIStatus of a TimeStampResp: 0 granted, 1 granted with modifications, >1 refused."""
    try:
        tag, s, _ = _read(resp, 0)
        if tag != 0x30:
            raise ValueError
        tag, s2, _ = _read(resp, s)  # PKIStatusInfo
        if tag != 0x30:
            raise ValueError
        tag, s3, e3 = _read(resp, s2)  # status INTEGER
        if tag != 0x02:
            raise ValueError
        return int.from_bytes(resp[s3:e3], "big")
    except (IndexError, ValueError):
        raise AnchorError("the timestamp authority returned an unreadable response") from None


# ----------------------------------------------------------------- anchoring
def chain_head(db: Session) -> tuple[Evidence, int]:
    head = db.scalars(select(Evidence).order_by(Evidence.id.desc()).limit(1)).first()
    if head is None:
        raise AnchorError("there is no evidence to anchor yet")
    count = db.scalar(select(func.count()).select_from(Evidence).where(Evidence.id <= head.id))
    return head, count


def digest_of(head_hash: str) -> bytes:
    return bytes.fromhex(head_hash.split(":", 1)[1])


def _anchor_tsa(url: str, head: Evidence) -> tuple[bytes, str]:
    if not url.startswith(("https://", "http://")):
        raise AnchorError("the timestamp authority URL must start with https://")
    digest = digest_of(head.content_hash)
    nonce = secrets.randbits(63)
    req = build_tsa_request(digest, nonce)
    try:
        r = httpx.post(url, content=req, headers={"Content-Type": "application/timestamp-query"}, timeout=30)
    except httpx.HTTPError as exc:
        raise AnchorError(f"timestamp authority unreachable: {exc.__class__.__name__}") from None
    if r.status_code != 200:
        raise AnchorError(f"timestamp authority returned HTTP {r.status_code}")
    status = tsa_status(r.content)
    if status > 1:
        raise AnchorError(f"timestamp authority refused the request (status {status})")
    if digest not in r.content:
        raise AnchorError("the timestamp token does not contain our hash")
    return r.content, url


def _anchor_email(db: Session, head: Evidence, count: int) -> str:
    cfg = settings_store.get_all(db)
    subject = f"[Varys] Evidence chain anchor: {count} records"
    body = (
        "This e-mail is an independent copy of the Varys evidence chain head.\n"
        "Keep it: it lets you prove later that no evidence recorded before this moment was changed.\n\n"
        f"Records in the chain : {count}\n"
        f"Last record          : {head.public_id} (collected {head.collected_at})\n"
        f"Chain head hash      : {head.content_hash}\n\n"
        "To check: Varys > Evidence > Anchors > Verify, or compare this hash with the record above.\n"
    )
    try:
        alerts.send_email(cfg, subject, body)
    except alerts.AlertError as exc:
        raise AnchorError(str(exc)) from None
    return str(cfg.get("smtp.to") or "")


def anchor_now(db: Session, triggered_by: str) -> list[ChainAnchor]:
    """Anchor the current head with every enabled method. Records failures too."""
    head, count = chain_head(db)
    cfg = settings_store.get_all(db)
    methods = []
    if cfg.get("anchor.tsa"):
        methods.append("tsa")
    if cfg.get("anchor.email"):
        methods.append("email")
    if not methods:
        raise AnchorError("no anchoring method is enabled (Settings > Evidence anchoring)")
    out = []
    for m in methods:
        a = ChainAnchor(head_hash=head.content_hash, head_evidence_id=head.id, record_count=count, method=m,
                        status="ok", triggered_by=triggered_by)
        try:
            if m == "tsa":
                a.token, a.detail = _anchor_tsa(str(cfg.get("anchor.tsa_url") or ""), head)
            else:
                a.detail = "sent to " + _anchor_email(db, head, count)
        except AnchorError as exc:
            a.status, a.detail = "failed", str(exc)[:1000]
            log.warning("anchor via %s failed: %s", m, exc)
        db.add(a)
        out.append(a)
    db.commit()
    return out


def verify_anchor(db: Session, a: ChainAnchor) -> dict:
    """Is the anchored record still there, unchanged, at the same position?"""
    ev = db.get(Evidence, a.head_evidence_id)
    problems = []
    if ev is None:
        problems.append("the anchored record no longer exists")
    elif ev.content_hash != a.head_hash:
        problems.append("the anchored record's hash has changed")
    count = db.scalar(select(func.count()).select_from(Evidence).where(Evidence.id <= a.head_evidence_id))
    if count != a.record_count:
        problems.append(f"{a.record_count} records were anchored up to this point, {count} exist now")
    if a.method == "tsa" and a.status == "ok":
        if not a.token or digest_of(a.head_hash) not in a.token:
            problems.append("the timestamp token does not match the anchored hash")
    return {"id": a.id, "valid": not problems, "problems": problems}

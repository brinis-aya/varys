"""Runs network scans and Wazuh collections in the background (F13) and turns every
result into evidence (F6), detects drift (F15) and triggers alerts (F16)."""
from __future__ import annotations

import ipaddress
import json
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import SessionLocal
from app.models import Check, Device, Evidence, OpenPort, ScanRun, utcnow
from app.services import alerts, remediation, settings_store
from app.services.evidence import EvidenceDraft, store_evidence
from app.services.scanner.nmap_runner import run_network_scan
from app.services.scanner.risk_rules import evaluate_rules, guess_device_type
from app.services.scanner.targets import parse_port_list, parse_target
from app.services.wazuh_client import (
    WazuhClient,
    WazuhConfig,
    cis_reference,
    describe_observation,
    normalise_result,
    sentinelproof_id,
)

log = logging.getLogger(__name__)

_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="scan")
_start_lock = threading.Lock()


class ScanBusyError(RuntimeError):
    def __init__(self, run_id: int):
        super().__init__(f"a scan of this kind is already running (run {run_id})")
        self.run_id = run_id


def mark_interrupted_runs() -> None:
    """Runs left 'running' by a crash or restart are closed as failed at startup."""
    with SessionLocal() as db:
        for run in db.scalars(select(ScanRun).where(ScanRun.status.in_(("queued", "running")))):
            run.status = "failed"
            run.error = "interrupted by an application restart"
            run.finished_at = utcnow()
        db.commit()


def start_scan(kind: str, target: str | None, triggered_by: str, *, wait: bool = False) -> ScanRun:
    """Create a scan run and execute it in the background. Refuses duplicates of the same kind."""
    if kind not in ("network", "wazuh"):
        raise ValueError("kind must be 'network' or 'wazuh'")
    if kind == "network":
        s = get_settings()
        target = str(parse_target(target or "", allow_public=s.scan_allow_public, max_hosts=s.scan_max_hosts))
    with _start_lock, SessionLocal() as db:
        busy = db.scalars(
            select(ScanRun).where(ScanRun.kind == kind, ScanRun.status.in_(("queued", "running")))
        ).first()
        if busy is not None:
            raise ScanBusyError(busy.id)
        run = ScanRun(kind=kind, target=target if kind == "network" else None, status="queued",
                      triggered_by=triggered_by)
        db.add(run)
        db.commit()
        db.refresh(run)
    job = _network_job if kind == "network" else _wazuh_job
    future = _executor.submit(job, run.id)
    if wait:
        future.result()
        with SessionLocal() as db:
            return db.get(ScanRun, run.id)
    return run


def _finish(db: Session, run: ScanRun, summary: dict) -> None:
    run.status = "finished"
    run.finished_at = utcnow()
    run.summary = json.dumps(summary)
    db.commit()


def _fail(run_id: int, exc: Exception) -> None:
    log.exception("scan run %s failed", run_id)
    with SessionLocal() as db:
        run = db.get(ScanRun, run_id)
        if run:
            run.status = "failed"
            run.finished_at = utcnow()
            # Message only: no stack trace leaves the server.
            run.error = f"{exc.__class__.__name__}: {exc}"[:2000]
            db.commit()


def _checks_by_id(db: Session, source: str) -> dict[str, Check]:
    return {c.check_id: c for c in db.scalars(select(Check).where(Check.source == source))}


def _previous_ports(db: Session, device_id: int, current_run: int, new_ports_check: Check) -> set[int] | None:
    """Open ports seen at the previous network scan of this device, None if never scanned."""
    prev_run = db.execute(
        select(func.max(Evidence.scan_run_id)).where(
            Evidence.device_id == device_id,
            Evidence.check_ref_id == new_ports_check.id,
            Evidence.scan_run_id != current_run,
        )
    ).scalar_one_or_none()
    if prev_run is None:
        return None
    return set(db.scalars(
        select(OpenPort.port).where(OpenPort.device_id == device_id, OpenPort.scan_run_id == prev_run)
    ))


# --------------------------------------------------------------------------- network
def _network_job(run_id: int) -> None:
    t0 = time.monotonic()
    try:
        with SessionLocal() as db:
            run = db.get(ScanRun, run_id)
            run.status = "running"
            db.commit()
            s = get_settings()
            net = ipaddress.ip_network(run.target, strict=False)
            ports = parse_port_list(s.scan_ports)
            hosts, raw = run_network_scan(
                net, ports, nmap_path=s.nmap_path, host_timeout=s.scan_host_timeout,
                service_detection=s.scan_service_detection,
            )
            allowed_ssh = {h.strip() for h in str(settings_store.get_value(db, "scan.ssh_allowed_hosts") or "").split(",")
                           if h.strip()}
            checks = _checks_by_id(db, "network")
            new_ports_check = checks["NET-NEW-PORTS"]
            now = utcnow()
            drafts: list[EvidenceDraft] = []
            found_ips: set[str] = set()
            total_ports = 0
            for h in hosts:
                found_ips.add(h.ip)
                device = db.scalars(select(Device).where(Device.ip == h.ip)).first()
                if device is None:
                    device = Device(ip=h.ip, first_seen=now)
                    db.add(device)
                device.mac = h.mac or device.mac
                device.vendor = h.vendor or device.vendor
                device.hostname = h.hostname or device.hostname
                device.os = h.os or device.os
                device.status = "up"
                device.last_seen = now
                port_set = {p.port for p in h.ports}
                guessed = guess_device_type(port_set, device.os, device.vendor)
                # Wazuh knows the OS better than a port-based guess, so only guess for non-agents.
                if guessed != "unknown" and (device.type in (None, "unknown") or not device.wazuh_agent_id):
                    device.type = guessed
                db.flush()

                previous = _previous_ports(db, device.id, run_id, new_ports_check)
                port_dicts = []
                for p in h.ports:
                    db.add(OpenPort(device_id=device.id, scan_run_id=run_id, port=p.port, protocol=p.protocol,
                                    state=p.state, service=p.service, product=p.product, version=p.version))
                    port_dicts.append({"port": p.port, "protocol": p.protocol, "service": p.service,
                                       "product": p.product, "version": p.version})
                total_ports += len(h.ports)
                host_raw = json.dumps({"engine": raw["engine"], "target": run.target, "host": h.to_dict()},
                                      sort_keys=True)
                for rr in evaluate_rules(h.ip, port_dicts, previous_ports=previous, ssh_allowed_hosts=allowed_ssh):
                    drafts.append(EvidenceDraft(device=device, check=checks[rr.check_id], result=rr.result,
                                                observed_value=rr.observed, expected_value=rr.expected,
                                                raw_output=host_raw))
            # Devices of this range that did not answer are marked down (no crash, no evidence).
            went_down = 0
            for d in db.scalars(select(Device).where(Device.status == "up")):
                try:
                    in_range = ipaddress.ip_address(d.ip) in net
                except ValueError:
                    continue
                if in_range and d.ip not in found_ips:
                    d.status = "down"
                    went_down += 1
            db.commit()

            stored = store_evidence(db, drafts, scan_run_id=run_id, source="network")
            fixes = remediation.sync(db, stored)
            regressions = [e for e in stored if e.drift == "pass_to_fail"]
            alerts_sent = alerts.notify_regressions(db, regressions)
            run = db.get(ScanRun, run_id)
            _finish(db, run, {
                "engine": raw["engine"],
                "note": raw.get("note"),
                "hosts_up": len(hosts),
                "hosts_down": went_down,
                "open_ports": total_ports,
                "evidence": len(stored),
                "passed": sum(1 for e in stored if e.result == "pass"),
                "failed": sum(1 for e in stored if e.result == "fail"),
                "regressions": len(regressions),
                "alerts_sent": alerts_sent,
                "tickets": fixes,
                "duration_seconds": round(time.monotonic() - t0, 1),
            })
    except Exception as exc:  # noqa: BLE001 - a scan must never crash the app
        _fail(run_id, exc)


# --------------------------------------------------------------------------- wazuh
def wazuh_config(db: Session) -> WazuhConfig:
    v = settings_store.get_all(db)
    return WazuhConfig(url=v["wazuh.url"], user=v["wazuh.user"], password=v["wazuh.password"],
                       verify_ssl=bool(v["wazuh.verify_ssl"]))


def _agent_device(db: Session, agent: dict) -> Device:
    agent_id = str(agent.get("id"))
    ip = str(agent.get("ip") or "")
    try:
        ipaddress.IPv4Address(ip)
    except ValueError:
        ip = f"wazuh-agent-{agent_id}"
    device = db.scalars(select(Device).where(Device.wazuh_agent_id == agent_id)).first()
    if device is None:
        device = db.scalars(select(Device).where(Device.ip == ip)).first()
    if device is None:
        device = Device(ip=ip, first_seen=utcnow())
        db.add(device)
    os_info = agent.get("os") or {}
    os_name = " ".join(x for x in (os_info.get("name"), os_info.get("version")) if x) or None
    device.wazuh_agent_id = agent_id
    device.wazuh_agent_name = agent.get("name")
    device.wazuh_status = agent.get("status")
    device.hostname = device.hostname or agent.get("name")
    device.os = os_name or device.os
    platform = (os_info.get("platform") or "").lower()
    if device.type in (None, "unknown"):  # None: new row, column default not applied yet
        device.type = "workstation" if platform == "windows" and "server" not in (os_name or "").lower() else "server"
    device.last_seen = utcnow()
    if agent.get("status") == "active":
        device.status = "up"
    elif agent.get("status") == "disconnected":
        device.status = "down"
    db.flush()
    return device


def _wazuh_job(run_id: int) -> None:
    t0 = time.monotonic()
    try:
        with SessionLocal() as db:
            run = db.get(ScanRun, run_id)
            run.status = "running"
            db.commit()
            s = get_settings()
            catalogue = _checks_by_id(db, "wazuh_sca")
            by_title = {c.title.lower(): c for c in catalogue.values()}
            drafts: dict[tuple[int, int], EvidenceDraft] = {}
            agents_seen = 0
            policies_seen: set[str] = set()
            agents_without_policy: list[str] = []
            with WazuhClient(wazuh_config(db)) as wc:
                for agent in wc.agents():
                    if str(agent.get("id")) == "000" and not s.wazuh_include_manager:
                        continue
                    agents_seen += 1
                    device = _agent_device(db, agent)
                    has_ours = False
                    try:
                        policies = wc.sca_policies(str(agent["id"]))
                    except Exception as exc:  # one agent failing must not stop the run
                        log.warning("SCA policies for agent %s failed: %s", agent.get("id"), exc)
                        continue
                    for pol in policies:
                        pid = pol.get("policy_id")
                        policies_seen.add(str(pid))
                        for c in wc.sca_checks(str(agent["id"]), pid):
                            sp = sentinelproof_id(c)
                            check = catalogue.get(sp) if sp else None
                            if check is None:
                                check = by_title.get(str(c.get("title", "")).lower())
                            if check is not None:
                                has_ours = True
                            elif s.wazuh_import_all:
                                check = _import_wazuh_check(db, pol, c, catalogue)
                            else:
                                continue
                            drafts[(device.id, check.id)] = EvidenceDraft(
                                device=device, check=check, result=normalise_result(c),
                                observed_value=describe_observation(c),
                                raw_output=json.dumps({"agent": agent, "policy": pid, "check": c}, sort_keys=True),
                            )
                    if not has_ours:
                        agents_without_policy.append(str(agent.get("name") or agent.get("id")))
            db.commit()
            stored = store_evidence(db, list(drafts.values()), scan_run_id=run_id, source="wazuh_sca")
            fixes = remediation.sync(db, stored)
            regressions = [e for e in stored if e.drift == "pass_to_fail"]
            alerts_sent = alerts.notify_regressions(db, regressions)
            run = db.get(ScanRun, run_id)
            _finish(db, run, {
                "agents": agents_seen,
                "policies": sorted(policies_seen),
                "agents_without_sentinelproof_policy": agents_without_policy,
                "evidence": len(stored),
                "passed": sum(1 for e in stored if e.result == "pass"),
                "failed": sum(1 for e in stored if e.result == "fail"),
                "not_applicable": sum(1 for e in stored if e.result == "not_applicable"),
                "regressions": len(regressions),
                "alerts_sent": alerts_sent,
                "tickets": fixes,
                "duration_seconds": round(time.monotonic() - t0, 1),
            })
    except Exception as exc:  # noqa: BLE001
        _fail(run_id, exc)


def _import_wazuh_check(db: Session, policy: dict, c: dict, catalogue: dict[str, Check]) -> Check:
    check_id = f"WZ-{policy.get('policy_id')}-{c.get('id')}"[:64]
    check = catalogue.get(check_id)
    if check is None:
        check = Check(
            check_id=check_id, title=str(c.get("title") or check_id)[:255],
            description=c.get("description"), rationale=c.get("rationale"), remediation=c.get("remediation"),
            standard_ref=str(policy.get("name") or "Wazuh SCA policy")[:128],
            standard_control=(cis_reference(c) or None) and cis_reference(c)[:64],
            severity="medium", source="wazuh_sca", platform="any",
        )
        db.add(check)
        db.flush()
        catalogue[check_id] = check
    return check

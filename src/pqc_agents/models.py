"""Shared data passed between the agents. Every agent reads and writes these types and nothing else."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


def now() -> datetime:
    return datetime.now(UTC)


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Exposure(StrEnum):
    PUBLIC = "public"  # reachable from other machines
    INTERNAL = "internal"  # meant for other services only (e.g. /internal/** or a peer call)
    LOCAL = "local"  # bound to loopback
    UNKNOWN = "unknown"


class Risk(StrEnum):
    PLAINTEXT = "plaintext"  # no encryption at all: readable today, no quantum computer needed
    HARVEST_NOW = "harvest_now"  # classical key exchange: traffic recorded today can be decrypted later
    FORGEABLE = "forgeable"  # classical signature: can be forged once a large quantum computer exists
    WEAK_CLASSICAL = "weak_classical"  # already broken or outdated without quantum (MD5, TLS 1.0, ...)
    OK = "ok"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Protocol(StrEnum):
    HTTP = "http"
    KAFKA = "kafka"
    POSTGRES = "postgres"
    TCP = "tcp"


class Evidence(Model):
    file: str  # path relative to the scanned root
    line: int
    snippet: str  # one line, secrets masked


class Endpoint(Model):
    """Something that listens on a port. Routes are the HTTP paths served there."""

    id: str  # stable, e.g. "payment-api:8081"
    service: str
    host: str = "127.0.0.1"
    port: int
    protocol: Protocol
    exposure: Exposure
    routes: list[str] = Field(default_factory=list)  # "POST /payments"
    evidence: list[Evidence] = Field(default_factory=list)


class TlsState(StrEnum):
    PROTECTED = "protected"  # hybrid group negotiated, classical-only clients refused
    FALLBACK = "fallback"  # hybrid works, but a classical-only client is still accepted
    CLASSICAL = "classical"  # TLS, but no post-quantum key exchange
    PLAINTEXT = "plaintext"
    UNKNOWN = "unknown"  # the port is open, but the answers don't prove any of the above
    DOWN = "down"  # nothing accepts connections there


class ProbeResult(Model):
    endpoint_id: str
    host: str
    port: int
    state: TlsState
    tls_version: str | None = None
    group: str | None = None  # group chosen when hybrid and classical are both offered
    classical_group: str | None = None  # group chosen when only classical is offered; None = refused
    certificate_algorithm: str | None = None  # e.g. "RSA-2048", "ECDSA-P256"
    detail: str = ""
    checked_at: datetime = Field(default_factory=now)


class Finding(Model):
    id: str
    rule: str  # e.g. "java-rsa-keygen", "http-plaintext"
    title: str
    risk: Risk
    severity: Severity
    algorithm: str | None = None
    endpoint_id: str | None = None
    evidence: list[Evidence] = Field(default_factory=list)
    why: str  # plain-language reason, written by code and not by a model
    recommendation: str

    @staticmethod
    def make_id(rule: str, *parts: object) -> str:
        """Same finding gives the same id on every scan, so before/after can be compared."""
        raw = "|".join([rule, *map(str, parts)])
        return f"{rule}-{hashlib.sha256(raw.encode()).hexdigest()[:10]}"


class ScanReport(Model):
    target: str
    started_at: datetime = Field(default_factory=now)
    endpoints: list[Endpoint] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    probes: list[ProbeResult] = Field(default_factory=list)
    files_scanned: int = 0
    notes: list[str] = Field(default_factory=list)  # what could not be checked


class ActionKind(StrEnum):
    GATEWAY = "gateway"  # put a hybrid TLS gateway in front of an HTTP endpoint
    EDIT_FILE = "edit_file"
    ADD_FILE = "add_file"
    MANUAL = "manual"  # a person has to do this; the agent only explains it


class Action(Model):
    id: str
    kind: ActionKind
    title: str
    reason: str
    finding_ids: list[str]
    path: str | None = None  # relative to the target root
    before: str | None = None  # exact text replaced (EDIT_FILE)
    after: str | None = None  # new text or full new file
    endpoint_id: str | None = None
    risk_note: str = ""  # what could break
    steps: list[str] = Field(default_factory=list)  # for MANUAL


class Plan(Model):
    target: str
    created_at: datetime = Field(default_factory=now)
    actions: list[Action] = Field(default_factory=list)


class ActionStatus(StrEnum):
    APPLIED = "applied"
    REJECTED = "rejected"  # the person said no
    MANUAL = "manual"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"


class AppliedAction(Model):
    action: Action
    status: ActionStatus
    detail: str = ""
    diff: str = ""  # unified diff of what was really written
    at: datetime = Field(default_factory=now)


class GatewayRoute(Model):
    """One gateway listener: hybrid TLS in, plain HTTP to a loopback upstream out."""

    endpoint_id: str
    listen: str  # "0.0.0.0:8443"
    upstream: str  # "http://127.0.0.1:8081"
    allow_classical: bool = False


class RemediationResult(Model):
    target: str
    workdir: str  # the copy that was changed; the original is never edited
    actions: list[AppliedAction] = Field(default_factory=list)
    routes: list[GatewayRoute] = Field(default_factory=list)


class Alert(Model):
    endpoint_id: str
    severity: Severity
    previous: TlsState | None
    current: TlsState
    message: str
    at: datetime = Field(default_factory=now)

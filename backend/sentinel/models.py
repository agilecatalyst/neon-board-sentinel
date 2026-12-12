"""Canonical Pydantic models for telemetry, rules, attack chains, judge verdicts, and LLM analysis."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

EventType = Literal[
    "process_start",
    "network_listen",
    "network_connect",
    "file_change",
    "persistence_change",
    "llm_access",
    "external_alert",
]

Severity = Literal["low", "medium", "high", "critical"]
JudgeMode = Literal["enforce", "heuristic_only", "off"]
ProposalStatus = Literal["pending", "approved", "rejected"]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class TelemetryEvent(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp: str = Field(default_factory=utc_now_iso)
    source: str = "macos_sensor"
    event_type: EventType
    host: str = "localhost"
    pid: Optional[int] = None
    ppid: Optional[int] = None
    process_name: Optional[str] = None
    parent_name: Optional[str] = None
    exe: Optional[str] = None
    cmdline: Optional[str] = None
    user: Optional[str] = None
    local_addr: Optional[str] = None
    local_port: Optional[int] = None
    remote_addr: Optional[str] = None
    remote_port: Optional[int] = None
    file_path: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)

    model_config = ConfigDict(extra="ignore")


class Alert(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp: str = Field(default_factory=utc_now_iso)
    rule_id: str
    title: str
    severity: Severity
    event_id: str
    chain_id: Optional[str] = None
    mitre_techniques: List[str] = Field(default_factory=list)
    threat_codes: List[str] = Field(default_factory=list)
    summary: str
    evidence: Dict[str, Any] = Field(default_factory=dict)


class JudgeVerdict(BaseModel):
    mode: JudgeMode
    flagged: bool
    score: float = Field(ge=0.0, le=1.0)
    engine: str
    latency_ms: float
    matched_signals: List[str] = Field(default_factory=list)
    sanitized_fields: List[str] = Field(default_factory=list)
    warning: Optional[str] = None


class AttackChain(BaseModel):
    id: str
    created_at: str = Field(default_factory=utc_now_iso)
    root_pid: Optional[int] = None
    root_process: str = "unknown"
    severity: Severity = "low"
    event_ids: List[str] = Field(default_factory=list)
    alert_ids: List[str] = Field(default_factory=list)
    nodes: List[Dict[str, Any]] = Field(default_factory=list)
    edges: List[Dict[str, Any]] = Field(default_factory=list)
    mermaid: str = ""


class ProposedThreat(BaseModel):
    name: str
    stride_category: str = "Tampering"
    description: str
    target: str
    source: str = "Local/External Attacker"
    likelihood: Literal["Low", "Medium", "High"] = "High"
    impact: str
    mitigations: List[str] = Field(min_length=1)
    prerequisites: List[str] = Field(default_factory=list)
    vector: str = "Runtime host activity"


class AnalysisResult(BaseModel):
    chain_id: str
    analyzed_at: str = Field(default_factory=utc_now_iso)
    model: str
    judge_verdict: JudgeVerdict
    plain_summary: str
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0, default=0.7)
    mitre_techniques: List[str] = Field(default_factory=list)
    matched_threat_codes: List[str] = Field(default_factory=list)
    recommended_actions: List[str] = Field(default_factory=list)
    proposed_rule_yaml: Optional[str] = None
    proposed_threat: Optional[ProposedThreat] = None
    warning: Optional[str] = None


class RuleProposal(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    created_at: str = Field(default_factory=utc_now_iso)
    chain_id: str
    rule_id: str
    title: str
    yaml_content: str
    status: ProposalStatus = "pending"
    validation_error: Optional[str] = None


class SentinelConfig(BaseModel):
    llm_base_url: str = "http://127.0.0.1:8080/v1"
    llm_model: str = "qwen4-35b-a3b-m4-64k"
    llm_api_key: str = ""
    llm_reasoning_effort: str = "low"
    judge_mode: JudgeMode = "enforce"
    judge_threshold: float = Field(default=0.75, ge=0.1, le=0.99)
    maestro_api_url: str = "http://127.0.0.1:8005"
    response_mode: Literal["observe_only"] = "observe_only"

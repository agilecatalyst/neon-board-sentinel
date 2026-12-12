"""Fast deterministic Sigma-style YAML rule matcher (millisecond path, zero LLM calls)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from sentinel.models import Alert, Severity, TelemetryEvent

DEFAULT_RULES_PATH = Path(__file__).resolve().parent / "default_rules.yaml"
_VALID_SEVERITIES = {"low", "medium", "high", "critical"}


class DetectionRule:
    def __init__(self, raw: Dict[str, Any]) -> None:
        self.id: str = str(raw["id"]).strip()
        self.title: str = str(raw["title"]).strip()
        sev = str(raw.get("severity", "medium")).strip().lower()
        self.severity: Severity = sev if sev in _VALID_SEVERITIES else "medium"  # type: ignore[assignment]
        self.description: str = str(raw.get("description", "")).strip()
        self.mitre_techniques: List[str] = [str(x) for x in raw.get("mitre_techniques", [])]
        self.threat_codes: List[str] = [str(x) for x in raw.get("threat_codes", [])]
        self.match: Dict[str, Any] = dict(raw.get("match") or {})
        regex = self.match.get("cmdline_regex")
        self._compiled_regex = re.compile(regex) if regex else None

    def matches(self, event: TelemetryEvent) -> bool:
        m = self.match
        if not m:
            return False

        if "event_type" in m:
            allowed = [str(x).lower() for x in m["event_type"]]
            if event.event_type.lower() not in allowed:
                return False

        if "local_port" in m:
            if event.local_port not in m["local_port"]:
                return False

        if "remote_port" in m:
            if event.remote_port not in m["remote_port"]:
                return False

        if "local_addr_not_in" in m:
            blocked = {str(x).lower() for x in m["local_addr_not_in"]}
            if (event.local_addr or "").lower() in blocked:
                return False

        proc = (event.process_name or "").lower()
        if "process_name_in" in m:
            allowed_procs = {str(x).lower() for x in m["process_name_in"]}
            if proc not in allowed_procs:
                return False

        if "process_name_not_in" in m:
            excluded_procs = {str(x).lower() for x in m["process_name_not_in"]}
            if proc in excluded_procs:
                return False

        if "file_path_contains" in m:
            fp = (event.file_path or "").lower()
            if not any(str(tok).lower() in fp for tok in m["file_path_contains"]):
                return False

        if "cmdline_or_path_contains" in m:
            haystack = f"{event.cmdline or ''} {event.file_path or ''}".lower()
            if not any(str(tok).lower() in haystack for tok in m["cmdline_or_path_contains"]):
                return False

        if self._compiled_regex is not None:
            if not self._compiled_regex.search(event.cmdline or ""):
                return False

        return True


def validate_rule_yaml(yaml_text: str) -> DetectionRule:
    """Safely parse and validate a single YAML rule proposal (yaml.safe_load only!)."""
    parsed = yaml.safe_load(yaml_text)
    if isinstance(parsed, dict) and "rules" in parsed and isinstance(parsed["rules"], list) and parsed["rules"]:
        parsed = parsed["rules"][0]
    if not isinstance(parsed, dict):
        raise ValueError("Rule YAML must be a mapping (or contain a 'rules' list).")
    for field in ("id", "title", "match"):
        if not parsed.get(field):
            raise ValueError(f"Rule YAML missing required field: {field}")
    if not isinstance(parsed["match"], dict) or not parsed["match"]:
        raise ValueError("Rule 'match' block must be a non-empty mapping.")
    # Guard against catastrophic regex backtracking by compiling cleanly
    if "cmdline_regex" in parsed["match"]:
        regex_str = str(parsed["match"]["cmdline_regex"])
        if len(regex_str) > 300:
            raise ValueError("cmdline_regex exceeds 300 characters.")
        re.compile(regex_str)
    return DetectionRule(parsed)


class RuleEngine:
    def __init__(self, rules_path: Optional[Path] = None) -> None:
        self._rules: Dict[str, DetectionRule] = {}
        self.load_file(rules_path or DEFAULT_RULES_PATH)

    def load_file(self, path: Path) -> None:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for raw in data.get("rules", []):
            rule = DetectionRule(raw)
            self._rules[rule.id] = rule

    def add_rule(self, rule: DetectionRule) -> None:
        self._rules[rule.id] = rule

    def list_rules(self) -> List[Dict[str, Any]]:
        return [
            {
                "id": r.id,
                "title": r.title,
                "severity": r.severity,
                "description": r.description,
                "mitre_techniques": r.mitre_techniques,
                "threat_codes": r.threat_codes,
            }
            for r in self._rules.values()
        ]

    def evaluate(self, event: TelemetryEvent) -> List[Alert]:
        alerts: List[Alert] = []
        for rule in self._rules.values():
            if rule.matches(event):
                alerts.append(
                    Alert(
                        rule_id=rule.id,
                        title=rule.title,
                        severity=rule.severity,
                        event_id=event.id,
                        mitre_techniques=list(rule.mitre_techniques),
                        threat_codes=list(rule.threat_codes),
                        summary=rule.description or rule.title,
                        evidence={
                            "event_type": event.event_type,
                            "pid": event.pid,
                            "ppid": event.ppid,
                            "process_name": event.process_name,
                            "cmdline": event.cmdline,
                            "local_addr": event.local_addr,
                            "local_port": event.local_port,
                            "remote_addr": event.remote_addr,
                            "remote_port": event.remote_port,
                            "file_path": event.file_path,
                        },
                    )
                )
        return alerts

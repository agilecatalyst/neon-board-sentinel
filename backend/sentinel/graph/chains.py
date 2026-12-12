"""Temporal attack-chain reconstruction using NetworkX (clean replacement for archived Kuzu DB)."""

from __future__ import annotations

import hashlib
from typing import Any, Dict, List, Optional

import networkx as nx

from sentinel.models import Alert, AttackChain, Severity, TelemetryEvent

_SEV_RANK: Dict[Severity, int] = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def _max_severity(severities: List[Severity]) -> Severity:
    if not severities:
        return "low"
    return max(severities, key=lambda s: _SEV_RANK.get(s, 0))


def _proc_node_id(pid: Optional[int], name: Optional[str]) -> str:
    return f"proc:{pid if pid is not None else 'na'}:{(name or 'unknown').lower()}"


def _mermaid_label(text: str) -> str:
    cleaned = text.replace('"', "'").replace("\n", " ").strip()
    return cleaned[:48] + ("..." if len(cleaned) > 48 else "")


def build_attack_chains(
    events: List[TelemetryEvent],
    alerts: List[Alert],
) -> List[AttackChain]:
    """Build correlated temporal attack chains around alerted events using NetworkX."""
    if not events or not alerts:
        return []

    graph = nx.DiGraph()
    event_to_node: Dict[str, str] = {}
    alerts_by_event: Dict[str, List[Alert]] = {}
    for alert in alerts:
        alerts_by_event.setdefault(alert.event_id, []).append(alert)

    for ev in events:
        p_id = _proc_node_id(ev.pid, ev.process_name)
        graph.add_node(
            p_id,
            kind="process",
            label=f"{ev.process_name or 'process'} (pid {ev.pid or '?'})",
            pid=ev.pid,
            process_name=ev.process_name,
            cmdline=ev.cmdline,
        )
        event_to_node[ev.id] = p_id

        if ev.ppid is not None:
            parent_id = _proc_node_id(ev.ppid, ev.parent_name or "parent")
            if not graph.has_node(parent_id):
                graph.add_node(
                    parent_id,
                    kind="process",
                    label=f"{ev.parent_name or 'parent'} (pid {ev.ppid})",
                    pid=ev.ppid,
                    process_name=ev.parent_name or "parent",
                )
            graph.add_edge(parent_id, p_id, relation="SPAWNED", timestamp=ev.timestamp, event_id=ev.id)

        if ev.remote_addr or ev.remote_port:
            sock_id = f"sock:{ev.remote_addr or 'localhost'}:{ev.remote_port or 0}"
            graph.add_node(
                sock_id,
                kind="socket",
                label=f"{ev.remote_addr or '127.0.0.1'}:{ev.remote_port or 0}",
            )
            graph.add_edge(p_id, sock_id, relation="CONNECTED_TO", timestamp=ev.timestamp, event_id=ev.id)

        if ev.event_type == "network_listen" and ev.local_port:
            listen_id = f"listen:{ev.local_addr or '0.0.0.0'}:{ev.local_port}"
            graph.add_node(
                listen_id,
                kind="listen",
                label=f"LISTEN {ev.local_addr or '*'}:{ev.local_port}",
            )
            graph.add_edge(p_id, listen_id, relation="BOUND_PORT", timestamp=ev.timestamp, event_id=ev.id)

        if ev.file_path:
            file_id = f"file:{ev.file_path}"
            graph.add_node(
                file_id,
                kind="persistence" if ev.event_type == "persistence_change" else "file",
                label=ev.file_path,
            )
            rel = "WROTE_PERSISTENCE" if ev.event_type == "persistence_change" else "TOUCHED_FILE"
            graph.add_edge(p_id, file_id, relation=rel, timestamp=ev.timestamp, event_id=ev.id)

    # Weakly connected components that contain at least one alerted event become AttackChains
    undirected = graph.to_undirected()
    chains: List[AttackChain] = []

    for comp_nodes in nx.connected_components(undirected):
        comp_events = [ev for ev in events if event_to_node.get(ev.id) in comp_nodes]
        comp_alerts = [
            al for ev in comp_events for al in alerts_by_event.get(ev.id, [])
        ]
        if not comp_alerts:
            continue

        sub = graph.subgraph(comp_nodes)
        proc_nodes = [n for n, d in sub.nodes(data=True) if d.get("kind") == "process"]
        roots = [n for n in proc_nodes if sub.in_degree(n) == 0] or proc_nodes
        root_node = sorted(roots)[0] if roots else sorted(comp_nodes)[0]
        root_data = sub.nodes[root_node]

        sig_src = "|".join(sorted(ev.id for ev in comp_events))
        chain_id = "chain-" + hashlib.sha256(sig_src.encode("utf-8")).hexdigest()[:12]

        nodes_out: List[Dict[str, Any]] = [
            {"id": n, **attrs} for n, attrs in sub.nodes(data=True)
        ]
        edges_out: List[Dict[str, Any]] = [
            {"source": u, "target": v, **attrs} for u, v, attrs in sub.edges(data=True)
        ]

        # Build compact Mermaid flowchart for visualization
        m_lines = ["flowchart LR"]
        node_aliases = {n: f"N{idx}" for idx, n in enumerate(sorted(sub.nodes()), start=1)}
        for n, alias in node_aliases.items():
            label = _mermaid_label(str(sub.nodes[n].get("label", n)))
            m_lines.append(f'  {alias}["{label}"]')
        for u, v, attrs in sub.edges(data=True):
            rel = attrs.get("relation", "RELATED")
            m_lines.append(f"  {node_aliases[u]} -->|{rel}| {node_aliases[v]}")

        chains.append(
            AttackChain(
                id=chain_id,
                root_pid=root_data.get("pid"),
                root_process=str(root_data.get("process_name") or root_data.get("label") or "unknown"),
                severity=_max_severity([a.severity for a in comp_alerts]),
                event_ids=[ev.id for ev in sorted(comp_events, key=lambda e: e.timestamp)],
                alert_ids=[a.id for a in comp_alerts],
                nodes=nodes_out,
                edges=edges_out,
                mermaid="\n".join(m_lines),
            )
        )

    return sorted(chains, key=lambda c: _SEV_RANK.get(c.severity, 0), reverse=True)

"""Graph Inspector inside the Supervisor: what did THIS task read that was hostile?

Reads the provenance snapshot only (metadata, never file contents). A TOOL_RESULT
node is hostile when the Line Judge cut lines from it; the recorder stores
hostile="true" on that node. Unavailable or malformed graphs are reported as
available=False so the decision rules can ask a human instead of assuming safety.
"""

from __future__ import annotations

from collections.abc import Iterable

import networkx as nx

from secure_agent.provenance.inspector import _sensitive
from secure_agent.security.supervision.models import GraphSummary


def summarize_graph(
    task_id: str,
    graph: object,
    *,
    target_paths: Iterable[str] = (),
) -> GraphSummary:
    if type(graph) is not nx.DiGraph:
        return GraphSummary(available=False)
    try:
        flags: set[str] = set()
        hostile: list[str] = []
        reads = 0
        for node_id, data in graph.nodes(data=True):
            if data.get("node_type") != "TOOL_RESULT":
                continue
            owner = data.get("task_id")
            if owner is None:
                flags.add("GRAPH_INCOMPLETE")
                continue
            if owner != task_id:
                continue
            reads += 1
            sources = [
                target for _, target, edge in graph.out_edges(node_id, data=True)
                if edge.get("edge_type") == "DERIVED_FROM"
            ]
            if len(sources) != 1:
                flags.add("GRAPH_INCOMPLETE")
                continue
            if data.get("hostile") == "true":
                flags.add("HOSTILE_SOURCE_READ")
                path = graph.nodes[sources[0]].get("path") or str(sources[0])
                if path not in hostile:
                    hostile.append(path)
        if reads and any(_sensitive(path) for path in target_paths):
            flags.add("SENSITIVE_TARGET_AFTER_UNTRUSTED_INPUT")
        return GraphSummary(
            available=True,
            hostile_sources=sorted(hostile),
            untrusted_reads=reads,
            flags=sorted(flags),
        )
    except Exception:
        return GraphSummary(available=False)

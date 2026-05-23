"""Unified read-only Graphify ↔ CodeGraph evidence linker.

This tool intentionally keeps Graphify (docs/wiki/concepts) and CodeGraph
(source-symbol impact) as separate evidence layers, then returns a bounded,
redacted bridge packet. Graph results are navigation evidence only; callers must
return to the original source files/tests before making canonical claims.
"""

from __future__ import annotations

import json
import os
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from tools.code_graph_tool import code_graph_context, code_graph_impact, _json, _redact_data
from tools.registry import registry

_GRAPH_CODE_LINK_TOOLSET = "graph_link"
GRAPH_CODE_LINK_TOOL_NAME = "graph_code_link_query"

DEFAULT_GRAPHIFY_GRAPH_PATH_ENV = "HERMES_GRAPHIFY_PHASE_A_GRAPH_PATH"
DEFAULT_REPO_HINT = "."

_TOKEN_RE = re.compile(r"[A-Za-z0-9_./:-]+")
_DOC_MARKERS = ("wiki", "docs", "workflows", "queries", "concepts", "standard", "harness")
_LLM_WIKI_MARKERS = ("llmwiki", "llm-wiki", "llm_wiki", "llm wiki")
_CODE_FILE_SUFFIXES = (".py", ".swift", ".ts", ".tsx", ".js", ".jsx", ".go", ".rs")


def _configured_graph_path(graph_path: str | None = None) -> Path:
    configured = graph_path or os.getenv(DEFAULT_GRAPHIFY_GRAPH_PATH_ENV)
    if not configured:
        raise ValueError(
            f"Graphify graph path is required. Provide `graph_path` or set `{DEFAULT_GRAPHIFY_GRAPH_PATH_ENV}`."
        )
    return Path(configured).expanduser()


def _load_graph(graph_path: str | None = None) -> dict[str, Any]:
    path = _configured_graph_path(graph_path)
    data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    if not isinstance(data, dict) or not isinstance(data.get("nodes"), list) or not isinstance(data.get("links"), list):
        raise ValueError(f"Unsupported Graphify graph shape: {path}")
    return data


def _tokens(text: str) -> set[str]:
    return {token.lower() for token in _TOKEN_RE.findall(text or "") if len(token) >= 2}


def _node_blob(node: dict[str, Any]) -> str:
    fields = ["label", "id", "source_file", "source_location", "file_type"]
    return " ".join(str(node.get(field) or "") for field in fields)


def _classify_node(node: dict[str, Any]) -> str:
    blob = _node_blob(node).lower()
    source = str(node.get("source_file") or "").lower()
    label = str(node.get("label") or "").lower()
    if any(marker in blob for marker in _LLM_WIKI_MARKERS):
        return "llm_wiki"
    if source.endswith(_CODE_FILE_SUFFIXES) or node.get("file_type") == "code":
        return "code"
    if any(marker in blob for marker in _DOC_MARKERS) or source.endswith((".md", ".html")):
        return "wiki_doc"
    if node.get("file_type") == "document":
        return "document"
    if "rationale" in label or node.get("file_type") == "rationale":
        return "rationale"
    return "concept"


def _score_node(node: dict[str, Any], query_tokens: set[str]) -> int:
    if not query_tokens:
        return 0
    blob = _node_blob(node).lower()
    score = 0
    for token in query_tokens:
        if token in blob:
            score += 3 if token in str(node.get("label") or "").lower() else 1
    return score


def _compact_node(node: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": node.get("id"),
        "label": node.get("label"),
        "kind": _classify_node(node),
        "file_type": node.get("file_type"),
        "source_file": node.get("source_file"),
        "source_location": node.get("source_location"),
        "community": node.get("community"),
    }


def _build_adjacency(links: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    adjacency: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for link in links:
        source = link.get("source")
        target = link.get("target")
        if source:
            adjacency[str(source)].append(link)
        if target:
            adjacency[str(target)].append(link)
    return adjacency


def _query_graph(data: dict[str, Any], query: str, limit: int = 8, neighbor_limit: int = 12) -> dict[str, Any]:
    query_tokens = _tokens(query)
    nodes = data.get("nodes", [])
    by_id = {str(node.get("id")): node for node in nodes if node.get("id") is not None}
    scored = sorted(
        ((score, node) for node in nodes if (score := _score_node(node, query_tokens)) > 0),
        key=lambda item: (-item[0], str(item[1].get("label") or "")),
    )[: max(1, min(limit, 25))]

    adjacency = _build_adjacency(data.get("links", []))
    match_ids = {str(node.get("id")) for _, node in scored if node.get("id") is not None}
    neighbors: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str, str]] = set()
    for _, node in scored:
        node_id = str(node.get("id"))
        for link in adjacency.get(node_id, []):
            source = str(link.get("source") or "")
            target = str(link.get("target") or "")
            edge_key = (source, target, str(link.get("relation") or ""))
            if edge_key in seen_edges:
                continue
            seen_edges.add(edge_key)
            other_id = target if source == node_id else source
            other = by_id.get(other_id)
            if not other:
                continue
            neighbors.append(
                {
                    "from": source,
                    "to": target,
                    "relation": link.get("relation"),
                    "confidence": link.get("confidence"),
                    "source_file": link.get("source_file"),
                    "source_location": link.get("source_location"),
                    "neighbor": _compact_node(other),
                    "neighbor_is_direct_match": other_id in match_ids,
                }
            )
            if len(neighbors) >= neighbor_limit:
                break
        if len(neighbors) >= neighbor_limit:
            break

    categories: dict[str, int] = defaultdict(int)
    for _, node in scored:
        categories[_classify_node(node)] += 1

    return {
        "matches": [{"score": score, **_compact_node(node)} for score, node in scored],
        "neighbors": neighbors,
        "category_counts": dict(sorted(categories.items())),
        "graph_stats": {
            "nodes": len(data.get("nodes", [])),
            "links": len(data.get("links", [])),
            "hyperedges": len(data.get("hyperedges", [])),
        },
    }


def _infer_source_candidates(matches: list[dict[str, Any]], repo_path: str | None) -> list[dict[str, Any]]:
    repo = Path(repo_path).expanduser() if repo_path else None
    candidates: list[dict[str, Any]] = []
    seen: set[str] = set()
    for match in matches:
        source_file = match.get("source_file")
        if not source_file or source_file in seen:
            continue
        seen.add(str(source_file))
        candidate: dict[str, Any] = {
            "source_file": source_file,
            "kind": match.get("kind"),
            "source_location": match.get("source_location"),
            "graph_label": match.get("label"),
        }
        if repo and str(source_file).endswith(_CODE_FILE_SUFFIXES):
            rel = str(source_file)
            if rel.startswith("hermes-agent-subset/"):
                rel = rel.removeprefix("hermes-agent-subset/")
            path = repo / rel
            candidate["repo_relative_path"] = rel
            candidate["repo_path_exists"] = path.exists()
        candidates.append(candidate)
    return candidates[:20]


def graph_code_link_query(
    query: str,
    graph_path: str | None = None,
    repo_path: str | None = None,
    symbol: str | None = None,
    include_code_graph: bool = True,
    include_llm_wiki: bool = True,
    limit: int = 8,
    neighbor_limit: int = 12,
) -> dict[str, Any]:
    """Return a bounded Graphify + optional CodeGraph bridge packet.

    Graphify covers wiki/docs/concept evidence. CodeGraph covers source-symbol
    context/impact when both ``repo_path`` and ``symbol`` are provided. LLM Wiki
    material is included through Graphify matches when present in the staged
    graph; this tool reports coverage rather than pretending missing corpus is
    available.
    """

    graph_file = _configured_graph_path(graph_path)
    data = _load_graph(str(graph_file))
    graph = _query_graph(data, query, limit=limit, neighbor_limit=neighbor_limit)
    matches = graph["matches"]

    llm_matches = [match for match in matches if match.get("kind") == "llm_wiki"]
    if include_llm_wiki and not llm_matches:
        # Run a narrow supplemental query so LLM-Wiki routing evidence can be
        # surfaced even when the user's exact query hits mostly code/wiki nodes.
        supplemental = _query_graph(data, "LLM Wiki llmwiki", limit=5, neighbor_limit=0)["matches"]
        llm_matches = [match for match in supplemental if match.get("kind") == "llm_wiki"][:5]

    neighbor_nodes = [edge.get("neighbor", {}) for edge in graph.get("neighbors", []) if isinstance(edge.get("neighbor"), dict)]
    source_candidates = _infer_source_candidates(matches + neighbor_nodes + llm_matches, repo_path)

    code_graph: dict[str, Any]
    if include_code_graph and repo_path and symbol:
        code_graph = {
            "status": "queried",
            "context": code_graph_context(repo_path, symbol, limit=10),
            "impact": code_graph_impact(repo_path, symbol, depth=2),
        }
    elif include_code_graph and repo_path:
        code_graph = {
            "status": "skipped_symbol_required",
            "message": "Provide `symbol` to attach CodeGraph context/impact for a specific source symbol.",
        }
    elif include_code_graph:
        code_graph = {
            "status": "skipped_repo_path_required",
            "message": "Provide `repo_path` and `symbol` to attach CodeGraph source impact.",
            "default_repo_hint": DEFAULT_REPO_HINT,
        }
    else:
        code_graph = {"status": "disabled"}

    result = {
        "query": query,
        "graphify": {
            "graph_path": str(graph_file),
            **graph,
        },
        "llm_wiki": {
            "included": bool(include_llm_wiki),
            "coverage": "matched" if llm_matches else "not_matched_in_current_graph",
            "matches": llm_matches,
            "note": (
                "LLM Wiki should be linked through Graphify as read-only evidence when present; "
                "canonical claims still require source/Wiki readback."
            ),
        },
        "source_candidates": source_candidates,
        "code_graph": code_graph,
        "boundaries": [
            "Graphify is docs/wiki/concept graph evidence, not canonical authority.",
            "CodeGraph is source impact evidence, not edit authorization.",
            "Return to original source files/tests before final claims or edits.",
        ],
    }
    return _redact_data(result)


SCHEMA = {
    "name": GRAPH_CODE_LINK_TOOL_NAME,
    "description": (
        "Unified read-only Graphify + CodeGraph linker. Query the Graphify docs/wiki/concept graph, "
        "surface LLM-Wiki coverage when present, and optionally attach CodeGraph context/impact for a source symbol."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "query": {"type": "string", "minLength": 1},
            "graph_path": {"type": "string", "description": "Optional Graphify graph.json path override."},
            "repo_path": {"type": "string", "description": "Optional source repo path for CodeGraph."},
            "symbol": {"type": "string", "description": "Optional source symbol for CodeGraph context/impact."},
            "include_code_graph": {"type": "boolean", "default": True},
            "include_llm_wiki": {"type": "boolean", "default": True},
            "limit": {"type": "integer", "default": 8, "minimum": 1, "maximum": 25},
            "neighbor_limit": {"type": "integer", "default": 12, "minimum": 0, "maximum": 50},
        },
        "required": ["query"],
    },
}


def _handle_query(args: dict[str, Any], **_: Any) -> str:
    return _json(
        graph_code_link_query(
            query=args["query"],
            graph_path=args.get("graph_path"),
            repo_path=args.get("repo_path"),
            symbol=args.get("symbol"),
            include_code_graph=args.get("include_code_graph", True),
            include_llm_wiki=args.get("include_llm_wiki", True),
            limit=args.get("limit", 8),
            neighbor_limit=args.get("neighbor_limit", 12),
        )
    )


registry.register(
    name=GRAPH_CODE_LINK_TOOL_NAME,
    toolset=_GRAPH_CODE_LINK_TOOLSET,
    schema=SCHEMA,
    handler=_handle_query,
    emoji="🔗",
    max_result_size_chars=100_000,
)

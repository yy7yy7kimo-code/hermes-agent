import json
import subprocess
import sys
from pathlib import Path

from model_tools import get_tool_definitions
from tools.graph_code_link_tool import graph_code_link_query


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _graph_fixture(path: Path) -> None:
    graph = {
        "directed": False,
        "multigraph": False,
        "graph": {},
        "nodes": [
            {
                "id": "doc_llm_wiki_policy",
                "label": "LLM Wiki update policy",
                "file_type": "document",
                "source_file": "ios-wiki-subset/workflows/HASOS_v2/llm-wiki-update-policy.md",
                "source_location": "L1",
                "community": 1,
            },
            {
                "id": "doc_graphify_gate",
                "label": "Graphify CodeGraph integration gate",
                "file_type": "document",
                "source_file": "ios-wiki-subset/workflows/graph-knowledge-integration-gate.md",
                "source_location": "L10",
                "community": 1,
            },
            {
                "id": "code_foo",
                "label": "foo",
                "file_type": "code",
                "source_file": "pkg/a.py",
                "source_location": "L1",
                "community": 2,
            },
        ],
        "links": [
            {
                "source": "doc_graphify_gate",
                "target": "code_foo",
                "relation": "references",
                "confidence": "EXTRACTED",
                "source_file": "ios-wiki-subset/workflows/graph-knowledge-integration-gate.md",
                "source_location": "L20",
            },
            {
                "source": "doc_graphify_gate",
                "target": "doc_llm_wiki_policy",
                "relation": "relates_to",
                "confidence": "EXTRACTED",
                "source_file": "ios-wiki-subset/workflows/graph-knowledge-integration-gate.md",
                "source_location": "L21",
            },
        ],
        "hyperedges": [],
    }
    path.write_text(json.dumps(graph), encoding="utf-8")


def test_graph_code_link_query_bridges_graphify_llm_wiki_and_codegraph(tmp_path):
    graph_path = tmp_path / "graph.json"
    _graph_fixture(graph_path)
    _write(tmp_path / "pyproject.toml", "[project]\nname = 'graph-code-link-fixture'\n")
    _write(tmp_path / "pkg" / "a.py", "def foo():\n    return 1\n\ndef caller():\n    return foo()\n")

    result = graph_code_link_query(
        "Graphify CodeGraph integration",
        graph_path=str(graph_path),
        repo_path=str(tmp_path),
        symbol="foo",
    )

    assert result["graphify"]["graph_stats"] == {"nodes": 3, "links": 2, "hyperedges": 0}
    assert any(match["label"] == "Graphify CodeGraph integration gate" for match in result["graphify"]["matches"])
    assert result["llm_wiki"]["coverage"] == "matched"
    assert any(match["label"] == "LLM Wiki update policy" for match in result["llm_wiki"]["matches"])
    assert result["code_graph"]["status"] == "queried"
    assert result["code_graph"]["context"]["query"]["symbol"] == "foo"
    assert any(candidate["source_file"] == "pkg/a.py" for candidate in result["source_candidates"])


def test_graph_code_link_requires_symbol_before_codegraph_impact(tmp_path):
    graph_path = tmp_path / "graph.json"
    _graph_fixture(graph_path)
    _write(tmp_path / "pyproject.toml", "[project]\nname = 'graph-code-link-fixture'\n")
    _write(tmp_path / "pkg" / "a.py", "def foo():\n    return 1\n")

    result = graph_code_link_query("Graphify", graph_path=str(graph_path), repo_path=str(tmp_path))

    assert result["code_graph"]["status"] == "skipped_symbol_required"
    assert result["llm_wiki"]["coverage"] == "matched"


def test_graph_link_toolset_is_opt_in_and_discovers_codegraph_linker():
    names = {tool["function"]["name"] for tool in get_tool_definitions(enabled_toolsets=["graph_link"], quiet_mode=True)}
    assert {"graph_code_link_query", "code_graph_index", "code_graph_context", "code_graph_impact"} <= names

    default_names = {tool["function"]["name"] for tool in get_tool_definitions(enabled_toolsets=["hermes-telegram"], quiet_mode=True)}
    assert "graph_code_link_query" not in default_names


def test_graph_link_toolset_is_discovered_without_prior_module_import():
    script = """
from model_tools import get_tool_definitions
names = {tool["function"]["name"] for tool in get_tool_definitions(enabled_toolsets=["graph_link"], quiet_mode=True)}
assert {"graph_code_link_query", "code_graph_index", "code_graph_context", "code_graph_impact"} <= names, names
"""
    subprocess.run([sys.executable, "-c", script], check=True)

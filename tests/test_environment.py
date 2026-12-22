"""Foundation verification tests — configs, docs, agents, gates.

No network, no secrets embedded, no feature code. These tests enforce that the
engineering foundation (AGENTS.md ground rules) actually exists and parses.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

REQUIRED_DOCS = ("AGENTS.md", "MEMORY.md", "DECISIONS.md", "WORKFLOWS.md")
REQUIRED_REFERENCES = ("spec.md", "apis.md", "environment-audit.md", "owasp-a11y-checklist.md")
ROLE_AGENTS = ("design", "architecture", "development", "qa", "deployment")
GATES = ("ruff format", "ruff check", "mypy", "bandit", "pytest")
EFFECTS = frozenset({"allow", "deny", "ask"})


def test_python_314_or_newer() -> None:
    assert sys.version_info >= (3, 14), f"requires Python >= 3.14, got {sys.version}"


def test_runtime_deps_importable() -> None:
    for module in ("httpx", "bs4", "lxml"):
        assert importlib.util.find_spec(module) is not None, f"missing runtime dependency: {module}"


def test_qa_tools_in_venv() -> None:
    for tool in ("ruff", "mypy", "pytest", "bandit"):
        venv_tool = ROOT / ".venv" / "bin" / tool
        assert venv_tool.is_file(), f"missing QA tool in venv: {tool}"


def test_core_docs_exist_and_substantial() -> None:
    for name in REQUIRED_DOCS:
        path = ROOT / name
        assert path.is_file(), f"missing foundation doc: {name}"
        assert len(path.read_text()) > 500, (
            f"{name} is a stub — foundation docs must be substantive"
        )


def test_references_exist() -> None:
    for name in REQUIRED_REFERENCES:
        path = ROOT / "references" / name
        assert path.is_file(), f"missing reference doc: references/{name}"
        assert path.stat().st_size > 0


def test_opencode_config_valid() -> None:
    data = json.loads((ROOT / "opencode.json").read_text())
    assert data["$schema"] == "https://opencode.ai/config.json"
    # least-privilege: sudo denied by permission AND hard policy (ADR-009)
    shell_rules = {
        p["resource"]: p["effect"] for p in data["permissions"] if p["action"] == "shell"
    }
    assert shell_rules.get("sudo *") == "deny"
    assert shell_rules.get("rm -rf *") == "deny"
    assert shell_rules.get("git push *") == "ask"
    assert any(p["resource"] == "shell:sudo *" and p["effect"] == "deny" for p in data["policies"])
    assert set(data["instructions"]) == {"MEMORY.md", "WORKFLOWS.md"}
    for entry in data["references"].values():
        assert (ROOT / str(entry["path"])).is_file(), f"references path missing: {entry['path']}"


def test_pyproject_valid_and_strict() -> None:
    with (ROOT / "pyproject.toml").open("rb") as handle:
        data = tomllib.load(handle)
    deps = data["project"]["dependencies"]
    assert any("httpx" in dep for dep in deps), "httpx must remain a declared dependency"
    assert data["tool"]["mypy"]["strict"] is True, "mypy must stay strict"
    assert "E" in data["tool"]["ruff"]["lint"]["select"], "ruff must keep pycodestyle rules"


def test_bandit_has_no_skips() -> None:
    import yaml

    data = yaml.safe_load((ROOT / "bandit.yaml").read_text())
    assert data.get("skips", []) == [], "bandit skips must stay empty (AGENTS.md security)"
    assert ".venv" in data["exclude_dirs"]


def test_role_agents_wellformed() -> None:
    import yaml

    for role in ROLE_AGENTS:
        path = ROOT / ".opencode" / "agents" / f"{role}.md"
        assert path.is_file(), f"missing role agent: {role}"
        text = path.read_text()
        assert text.startswith("---\n"), f"{role}: missing frontmatter"
        _, front, body = text.split("---", 2)
        meta = yaml.safe_load(front)
        assert isinstance(meta, dict), f"{role}: frontmatter not a mapping"
        assert isinstance(meta.get("description"), str) and meta["description"], (
            f"{role}: no description"
        )
        assert meta.get("mode") == "subagent", f"{role}: mode must be subagent"
        perms = meta.get("permissions")
        assert isinstance(perms, list) and perms, f"{role}: permissions missing"
        for rule in perms:
            assert {"action", "resource", "effect"} <= set(rule), f"{role}: malformed rule {rule}"
            assert rule["effect"] in EFFECTS, f"{role}: bad effect {rule['effect']}"
        assert len(body.strip()) > 200, f"{role}: system prompt body too short"


def test_role_permission_invariants() -> None:
    """Least-privilege guarantees per role (WORKFLOWS.md)."""
    import yaml

    def rules_of(role: str) -> list[dict[str, str]]:
        text = (ROOT / ".opencode" / "agents" / f"{role}.md").read_text()
        meta = yaml.safe_load(text.split("---", 2)[1])
        return list(meta["permissions"])

    def last_effect(rules: list[dict[str, str]], action: str, resource: str) -> str | None:
        hits = [r["effect"] for r in rules if r["action"] == action and r["resource"] == resource]
        return hits[-1] if hits else None

    qa = rules_of("qa")
    assert last_effect(qa, "edit", "*") == "deny", "QA must not edit"
    design = rules_of("design")
    assert last_effect(design, "shell", "*") == "deny", "Design must not shell"
    deployment = rules_of("deployment")
    assert last_effect(deployment, "edit", "*") == "deny", "Deployment must not edit source"
    assert last_effect(deployment, "edit", "MEMORY.md") == "allow", "Deployment records releases"
    dev = rules_of("development")
    # trailing re-assertions after blanket allow (last match wins, ADR-009)
    assert last_effect(dev, "shell", "sudo *") == "deny", "Dev must re-assert sudo deny"
    assert last_effect(dev, "shell", "git push *") == "ask", "Dev must re-assert push ask"


def test_check_sh_executable_and_complete() -> None:
    script = ROOT / "check.sh"
    assert script.is_file()
    assert script.stat().st_mode & 0o111, "check.sh must be executable"
    content = script.read_text()
    for gate in GATES:
        assert gate in content, f"check.sh missing gate: {gate}"


def test_no_credential_strings_in_repo() -> None:
    """No secret-shaped values in any project file (venv/.git excluded)."""
    pattern = re.compile(
        r"(?:api[_-]?key|password|passwd|secret)[\"']?\s*[:=]\s*[\"'][^\"']{6,}",
        re.IGNORECASE,
    )
    excluded_parts = {".venv", ".git", "__pycache__", "reports", ".mypy_cache", ".ruff_cache"}
    offenders: list[str] = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(part in excluded_parts for part in path.parts):
            continue
        if path.suffix in {".pyc", ".png", ".jpg"}:
            continue
        match = pattern.search(path.read_text(errors="ignore"))
        if match:
            offenders.append(f"{path.relative_to(ROOT)}: {match.group(0)[:40]}")
    assert not offenders, f"credential-like strings found: {offenders}"

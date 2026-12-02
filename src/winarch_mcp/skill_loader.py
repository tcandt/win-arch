"""Register Markdown workflows without leaking closure state into MCP schemas."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Callable

if TYPE_CHECKING:
    from fastmcp import FastMCP


@dataclass(frozen=True, slots=True)
class Skill:
    name: str
    path: Path
    content: str


def load_skills(directory: str | Path) -> list[Skill]:
    root = Path(directory)
    return [Skill(path.stem, path, path.read_text(encoding="utf-8-sig"))
            for path in sorted(root.glob("*.md"))]


def _reader(content: str) -> Callable[[], str]:
    def read() -> str:
        return content
    return read


def register_skills(mcp: FastMCP, directory: str | Path) -> list[Skill]:
    """Expose each skill as a no-argument prompt and static Markdown resource."""
    skills = load_skills(directory)
    for skill in skills:
        mcp.prompt(name=f"skill_{skill.name}", description=f"WinArch workflow: {skill.name}")(
            _reader(skill.content))
        mcp.resource(f"skill://{skill.name}", name=skill.name, mime_type="text/markdown")(
            _reader(skill.content))
    return skills

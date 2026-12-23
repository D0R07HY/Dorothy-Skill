#!/usr/bin/env python3
"""Rebuild the compact SKILLS_INDEX.tsv used for one-shot skill discovery.

The index contains one row per:
- core skill at the repository root (SKILL.md)
- core topic Markdown file under a core skill directory
- specialized SKILL.md under Dorothy-Hex-Skill/ (including nested skills)

Format: category<TAB>relative_filepath<TAB>title_or_short_keywords
"""

from __future__ import annotations

import argparse
import itertools
import re
import sys
from pathlib import Path
from typing import NamedTuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from generate_catalog import REPO_ROOT, discover_skills  # noqa: E402

INDEX_PATH = REPO_ROOT / "SKILLS_INDEX.tsv"
HEX_ROOT_NAME = "Dorothy-Hex-Skill"
MAX_KEYWORDS_LEN = 160

_FRONTMATTER_KEY_RE = re.compile(r"^([A-Za-z0-9_.-]+):\s*(.*)$")
_HEADING_RE = re.compile(r"^#{1,2}\s+(.+?)\s*#*$")


class IndexRow(NamedTuple):
    category: str
    path: str
    keywords: str


def _clean(value: str) -> str:
    """Collapse whitespace and remove TSV-breaking characters."""
    value = value.replace("\ufeff", "")
    value = value.replace("\t", " ")
    value = re.sub(r"\s+", " ", value).strip()
    return value


def _strip_markdown(value: str) -> str:
    """Convert a small amount of inline Markdown to searchable plain text."""
    value = re.sub(r"!\[([^\]]*)\]\([^)]+\)", r"\1", value)
    value = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", value)
    value = value.replace("`", "")
    value = re.sub(r"[*_]+", "", value)
    value = re.sub(r"^#+\s*", "", value)
    return _clean(value)


def _truncate(value: str, limit: int = MAX_KEYWORDS_LEN) -> str:
    value = _clean(value)
    if len(value) <= limit:
        return value
    return value[: limit - 3].rstrip() + "..."


def parse_frontmatter(text: str) -> dict[str, str]:
    """Parse flat YAML frontmatter without external dependencies.

    Handles UTF-8 BOMs, quoted values, and the folded/literal block scalars
    used by a small number of specialized skills.
    """
    text = text.lstrip("\ufeff")
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}

    end = None
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end = i
            break
    if end is None:
        return {}

    data: dict[str, str] = {}
    i = 1
    while i < end:
        line = lines[i]
        if not line.strip() or line[:1].isspace():
            i += 1
            continue

        match = _FRONTMATTER_KEY_RE.match(line)
        if not match:
            i += 1
            continue

        key, value = match.group(1), match.group(2).strip()
        i += 1

        if value in {"|", "|-", "|+", ">", ">-", ">+"}:
            block_lines: list[str] = []
            while i < end:
                nxt = lines[i]
                if nxt.startswith((" ", "\t")):
                    block_lines.append(nxt.strip())
                    i += 1
                elif not nxt.strip():
                    block_lines.append("")
                    i += 1
                else:
                    break
            joiner = " " if value.startswith(">") else "\n"
            data[key] = joiner.join(block_lines).strip()
        else:
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            data[key] = value

    return data


def _strip_frontmatter(text: str) -> str:
    text = text.lstrip("\ufeff")
    lines = text.splitlines()
    if lines and lines[0].strip() == "---":
        for i in range(1, len(lines)):
            if lines[i].strip() == "---":
                return "\n".join(lines[i + 1 :])
    return text


def _heading_and_summary(text: str) -> tuple[str, str]:
    """Extract the first Markdown heading and first prose paragraph."""
    lines = _strip_frontmatter(text).splitlines()
    heading = ""
    paragraph: list[str] = []
    in_fence = False

    for raw in lines:
        stripped = raw.strip()
        if stripped.startswith(("```", "~~~")):
            in_fence = not in_fence
            continue
        if in_fence:
            continue

        if not heading:
            match = _HEADING_RE.match(stripped)
            if match:
                heading = _strip_markdown(match.group(1))
            continue

        if not stripped:
            if paragraph:
                break
            continue
        if stripped.startswith(("#", "|", ">", "- [", "* [")):
            if paragraph:
                break
            continue

        paragraph.append(stripped)
        if len(" ".join(paragraph)) > 220:
            break

    summary = _strip_markdown(" ".join(paragraph))
    return heading, summary


def _skill_keywords(skill_dir: Path) -> str:
    skill_file = skill_dir / "SKILL.md"
    text = skill_file.read_text(encoding="utf-8-sig", errors="replace")
    frontmatter = parse_frontmatter(text)

    name = _clean(frontmatter.get("name") or skill_dir.name)
    description = _strip_markdown(frontmatter.get("description") or "")

    if not description:
        heading, summary = _heading_and_summary(text)
        description = summary or heading

    if description:
        return _truncate(f"{name}: {description}")
    return _truncate(name)


def _topic_keywords(topic_file: Path) -> str:
    text = topic_file.read_text(encoding="utf-8-sig", errors="replace")
    heading, summary = _heading_and_summary(text)
    if not heading:
        heading = topic_file.stem.replace("-", " ").replace("_", " ")
    heading = _clean(heading)

    if summary:
        return _truncate(f"{heading}: {summary}")
    return _truncate(heading)


def collect_rows() -> list[IndexRow]:
    """Collect core skills, core topic files, and specialized SKILL.md rows."""
    rows: list[IndexRow] = []
    all_skill_dirs = discover_skills()

    core_skill_dirs = sorted(
        skill_dir for skill_dir in all_skill_dirs if skill_dir.parent == REPO_ROOT
    )

    for skill_dir in core_skill_dirs:
        rel_path = (skill_dir / "SKILL.md").relative_to(REPO_ROOT).as_posix()
        rows.append(IndexRow(skill_dir.name, rel_path, _skill_keywords(skill_dir)))

        for topic_file in sorted(skill_dir.rglob("*.md")):
            if topic_file.name == "SKILL.md":
                continue
            rel_path = topic_file.relative_to(REPO_ROOT).as_posix()
            rows.append(IndexRow(skill_dir.name, rel_path, _topic_keywords(topic_file)))

    for skill_dir in sorted(all_skill_dirs):
        rel_to_repo = skill_dir.relative_to(REPO_ROOT)
        if rel_to_repo.parts[0] != HEX_ROOT_NAME:
            continue
        rel_path = (skill_dir / "SKILL.md").relative_to(REPO_ROOT).as_posix()
        rows.append(IndexRow("hex", rel_path, _skill_keywords(skill_dir)))

    rows.sort(key=lambda row: (row.category, row.path))
    return rows


def render_index(rows: list[IndexRow] | None = None) -> str:
    if rows is None:
        rows = collect_rows()
    lines = [
        f"{row.category}\t{row.path}\t{row.keywords}"
        for row in rows
    ]
    return "\n".join(lines) + "\n"


def build_index() -> tuple[list[IndexRow], str]:
    rows = collect_rows()
    return rows, render_index(rows)


def _format_counts(rows: list[IndexRow]) -> str:
    core_skills = sum(
        1
        for row in rows
        if row.category != "hex"
        and row.path.endswith("/SKILL.md")
        and row.path.count("/") == 1
    )
    hex_skills = sum(1 for row in rows if row.category == "hex")
    core_topics = len(rows) - core_skills - hex_skills
    return (
        f"{len(rows)} rows "
        f"(core skills {core_skills}, core topics {core_topics}, hex skills {hex_skills})"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Rebuild SKILLS_INDEX.tsv for fast skill discovery."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify that SKILLS_INDEX.tsv is up to date without writing it",
    )
    args = parser.parse_args(argv)

    rows, content = build_index()

    if args.check:
        if not INDEX_PATH.is_file():
            print(
                f"FAIL: {INDEX_PATH.name} is missing; run python3 scripts/rebuild_index.py",
                file=sys.stderr,
            )
            return 1

        existing = INDEX_PATH.read_text(encoding="utf-8")
        if existing == content:
            print(f"OK: {INDEX_PATH.name} is up to date ({_format_counts(rows)})")
            return 0

        existing_lines = existing.splitlines()
        new_lines = content.splitlines()
        for line_no, (old, new) in enumerate(
            itertools.zip_longest(existing_lines, new_lines), start=1
        ):
            if old != new:
                print(
                    f"FAIL: {INDEX_PATH.name} is stale at line {line_no}",
                    file=sys.stderr,
                )
                print(f"  existing: {old or '<missing>'}", file=sys.stderr)
                print(f"  expected: {new or '<missing>'}", file=sys.stderr)
                break
        print(
            "Run python3 scripts/rebuild_index.py to regenerate it.",
            file=sys.stderr,
        )
        return 1

    with INDEX_PATH.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)

    print(f"Wrote {INDEX_PATH.name}: {_format_counts(rows)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

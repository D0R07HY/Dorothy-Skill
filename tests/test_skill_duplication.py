"""Keep technique content from silently duplicating across topic files.

When skills are merged or expanded, the same section or code sample can end up
pasted into two topic files in the same skill. These checks catch that drift
without punishing intentional index/stub files:

1. The same ``##`` heading appearing as a *substantive* section in two or more
   technique files of one skill. A section is treated as a short pointer (and
   exempt) when it has at most 5 non-empty body lines or links to another
   markdown file in the same skill -- that is how ``field-notes.md`` and
   "see <file>.md for full details" stubs intentionally repeat technique names.
2. The same fenced code block (>= 8 non-empty lines, whitespace-normalized)
   appearing in two or more technique files of one skill.

Each skill is checked independently: shared ideas across categories are normal,
and ``SKILL.md`` is excluded because it is an index rather than a technique file.
"""

import hashlib
import re
import unittest
from collections import defaultdict
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

SECTION_RE = re.compile(r"^##\s+(.+?)\s*$")
FENCE_RE = re.compile(r"^```[^\n]*\n(.*?)```", re.S | re.M)
MD_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)#]+\.md)(?:#[^)]*)?\)")
GENERIC_HEADINGS = {"table of contents", "see also"}


def _normalize_heading(heading: str) -> str:
    heading = re.sub(r"[`*_]", "", heading).lower()
    return re.sub(r"\s+", " ", heading).strip()


def _parse_sections(text: str) -> list[tuple[str, list[str]]]:
    """Return (heading, body_lines) pairs, ignoring headings inside fences."""
    sections: list[tuple[str, list[str]]] = []
    heading: str | None = None
    body: list[str] = []
    in_fence = False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            if heading is not None:
                body.append(line)
            continue
        match = None if in_fence else SECTION_RE.match(line)
        if match:
            if heading is not None:
                sections.append((heading, body))
            heading = match.group(1)
            body = []
            continue
        if heading is not None:
            body.append(line)
    if heading is not None:
        sections.append((heading, body))
    return sections


def _is_pointer_section(file_name: str, body: list[str]) -> bool:
    non_empty = [line for line in body if line.strip()]
    if len(non_empty) <= 5:
        return True
    for target in MD_LINK_RE.findall("\n".join(body)):
        if target.strip() != file_name:
            return True
    return False


def _technique_files(skill_dir: Path) -> list[Path]:
    return sorted(p for p in skill_dir.glob("*.md") if p.name != "SKILL.md")


class TestTechniqueDuplication(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.skill_dirs = sorted(p.parent for p in REPO_ROOT.glob("*/SKILL.md"))

    def test_no_duplicate_substantive_section_headings(self):
        for skill_dir in self.skill_dirs:
            occurrences: dict[str, list[tuple[str, bool]]] = defaultdict(list)
            for md in _technique_files(skill_dir):
                for heading, body in _parse_sections(md.read_text(encoding="utf-8")):
                    key = _normalize_heading(heading)
                    if key in GENERIC_HEADINGS:
                        continue
                    occurrences[key].append((md.name, _is_pointer_section(md.name, body)))

            duplicated = {
                heading: files
                for heading, files in occurrences.items()
                if sum(1 for _, is_pointer in files if not is_pointer) >= 2
            }
            with self.subTest(skill=skill_dir.name):
                self.assertFalse(
                    duplicated,
                    f"{skill_dir.name} has substantive duplicate sections across "
                    f"files: {duplicated}. Keep one canonical section and turn "
                    "the other into a short pointer/link.",
                )

    def test_no_duplicate_long_code_fences(self):
        for skill_dir in self.skill_dirs:
            owners: dict[str, set[str]] = defaultdict(set)
            samples: dict[str, str] = {}
            for md in _technique_files(skill_dir):
                text = md.read_text(encoding="utf-8")
                for match in FENCE_RE.finditer(text):
                    lines = [line.rstrip() for line in match.group(1).splitlines()]
                    lines = [line for line in lines if line.strip()]
                    if len(lines) < 8:
                        continue
                    block = "\n".join(lines)
                    digest = hashlib.sha256(block.encode("utf-8")).hexdigest()
                    owners[digest].add(md.name)
                    samples.setdefault(digest, f"{md.name}: {lines[0][:80]}")

            duplicated = {
                samples[digest]: sorted(files)
                for digest, files in owners.items()
                if len(files) >= 2
            }
            with self.subTest(skill=skill_dir.name):
                self.assertFalse(
                    duplicated,
                    f"{skill_dir.name} has identical code blocks in multiple "
                    f"technique files: {duplicated}. Move the shared snippet to "
                    "one file and link it instead of copy-pasting.",
                )


if __name__ == "__main__":
    unittest.main()

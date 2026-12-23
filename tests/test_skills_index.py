"""Validate the compact skills index and its rebuild script."""

from __future__ import annotations

import contextlib
import io
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import generate_catalog  # noqa: E402
import rebuild_index  # noqa: E402


class SkillsIndexTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows, cls.content = rebuild_index.build_index()
        cls.index_path = REPO_ROOT / "SKILLS_INDEX.tsv"
        cls.lines = cls.content.splitlines()

    def test_index_file_exists_and_is_fresh(self) -> None:
        self.assertTrue(
            self.index_path.is_file(),
            "SKILLS_INDEX.tsv is missing; run python3 scripts/rebuild_index.py",
        )
        self.assertEqual(
            self.index_path.read_text(encoding="utf-8"),
            self.content,
            "SKILLS_INDEX.tsv is stale; run python3 scripts/rebuild_index.py",
        )

    def test_check_mode_passes(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            result = rebuild_index.main(["--check"])
        self.assertEqual(result, 0, stderr.getvalue())
        self.assertIn("up to date", stdout.getvalue())

    def test_three_column_tsv_format(self) -> None:
        for line_no, line in enumerate(self.lines, start=1):
            fields = line.split("\t")
            self.assertEqual(
                len(fields), 3, f"line {line_no} must have 3 TSV fields: {line!r}"
            )
            self.assertTrue(
                all(field.strip() for field in fields),
                f"line {line_no} has an empty field: {line!r}",
            )
            self.assertNotIn("\r", line)
            self.assertNotIn("\n", line)

    def test_paths_are_relative_unique_and_exist(self) -> None:
        paths = [row.path for row in self.rows]
        self.assertEqual(len(paths), len(set(paths)), "duplicate paths in index")

        for row in self.rows:
            path = Path(row.path)
            self.assertFalse(path.is_absolute(), row.path)
            self.assertTrue((REPO_ROOT / path).is_file(), row.path)

    def test_skill_md_coverage_matches_discovery(self) -> None:
        indexed_skills = {
            row.path for row in self.rows if row.path.endswith("/SKILL.md")
        }
        discovered_skills = {
            skill_dir.relative_to(REPO_ROOT).as_posix() + "/SKILL.md"
            for skill_dir in generate_catalog.discover_skills()
        }
        self.assertEqual(indexed_skills, discovered_skills)

    def test_core_topic_file_coverage(self) -> None:
        core_dirs = [
            path
            for path in REPO_ROOT.iterdir()
            if path.is_dir() and (path / "SKILL.md").is_file()
        ]
        expected_topics = {
            topic.relative_to(REPO_ROOT).as_posix()
            for skill_dir in core_dirs
            for topic in skill_dir.rglob("*.md")
            if topic.name != "SKILL.md"
        }
        indexed_topics = {
            row.path
            for row in self.rows
            if row.category != "hex" and not row.path.endswith("/SKILL.md")
        }
        self.assertEqual(indexed_topics, expected_topics)

    def test_hex_rows_are_skill_md_only(self) -> None:
        hex_rows = [row for row in self.rows if row.category == "hex"]
        self.assertTrue(hex_rows, "specialized skills were not indexed")
        for row in hex_rows:
            self.assertTrue(row.path.startswith("Dorothy-Hex-Skill/"), row.path)
            self.assertTrue(row.path.endswith("/SKILL.md"), row.path)

    def test_keyword_budget_and_nonempty(self) -> None:
        for row in self.rows:
            self.assertTrue(row.keywords.strip(), row.path)
            self.assertLessEqual(
                len(row.keywords), rebuild_index.MAX_KEYWORDS_LEN, row.path
            )
            self.assertNotIn("\t", row.keywords, row.path)


if __name__ == "__main__":
    unittest.main()

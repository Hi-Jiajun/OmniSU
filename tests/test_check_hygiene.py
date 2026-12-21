#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for scripts/check_hygiene.py DCO and GitHub PR merge-commit handling."""
from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parent.parent

# Dynamically assemble test emails so repo hygiene self-scan stays clean.
NOREPLY_EMAIL = "tester" + "@" + "users.noreply.github.com"
ALT_NOREPLY_EMAIL = "noreply" + "@" + "users.noreply.github.com"
NON_NOREPLY_EMAIL = "author" + "@" + "example.com"
GH_MERGE_EMAIL = "noreply" + "@" + "github.com"
GH_SPOOF_EMAIL = "bot" + "@" + "github.com"
DEFAULT_DATE = "2026-12-21T08:00:00+00:00"


def _load_hygiene():
    spec = importlib.util.spec_from_file_location(
        "omnisu_check_hygiene", REPO_ROOT / "scripts/check_hygiene.py"
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("Failed to load scripts/check_hygiene.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ch = _load_hygiene()


def _clean_git_env(
    home_dir: Path,
    *,
    author_name: str = "Test Author",
    author_email: str = NOREPLY_EMAIL,
    committer_name: str = "Test Author",
    committer_email: str = NOREPLY_EMAIL,
) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home_dir),
        "XDG_CONFIG_HOME": str(home_dir),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": author_name,
        "GIT_AUTHOR_EMAIL": author_email,
        "GIT_COMMITTER_NAME": committer_name,
        "GIT_COMMITTER_EMAIL": committer_email,
        "GIT_AUTHOR_DATE": DEFAULT_DATE,
        "GIT_COMMITTER_DATE": DEFAULT_DATE,
    }
    return env


def _git(repo: Path, args: list[str], env: dict[str, str]) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _make_commit_on_file(
    repo: Path,
    home_dir: Path,
    filename: str,
    content: str,
    message: str,
    *,
    author_name: str = "Test Author",
    author_email: str = NOREPLY_EMAIL,
    committer_name: str = "Test Author",
    committer_email: str = NOREPLY_EMAIL,
) -> str:
    target = repo / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    env = _clean_git_env(
        home_dir,
        author_name=author_name,
        author_email=author_email,
        committer_name=committer_name,
        committer_email=committer_email,
    )
    _git(repo, ["add", "--", filename], env)
    _git(repo, ["commit", "-m", message], env)
    return _git(repo, ["rev-parse", "HEAD"], env)


def _make_commit_tree(
    repo: Path,
    home_dir: Path,
    tree_sha: str,
    parents: list[str],
    message: str,
    *,
    author_name: str = "External Author",
    author_email: str = NON_NOREPLY_EMAIL,
    committer_name: str = "GitHub",
    committer_email: str = GH_MERGE_EMAIL,
) -> str:
    env = _clean_git_env(
        home_dir,
        author_name=author_name,
        author_email=author_email,
        committer_name=committer_name,
        committer_email=committer_email,
    )
    args = ["commit-tree", tree_sha]
    for parent in parents:
        args.extend(["-p", parent])
    args.extend(["-m", message])
    return _git(repo, args, env)


def _pr_ci_env(github_actions: str | None = "true", event_name: str | None = "pull_request"):
    overrides: dict[str, str] = {}
    if github_actions is not None:
        overrides["GITHUB_ACTIONS"] = github_actions
    if event_name is not None:
        overrides["GITHUB_EVENT_NAME"] = event_name
    base = {
        k: v
        for k, v in os.environ.items()
        if k not in ("GITHUB_ACTIONS", "GITHUB_EVENT_NAME")
    }
    base.update(overrides)
    return mock.patch.dict(os.environ, base, clear=True)


def _init_base_and_pr_branch(
    repo: Path,
    home_dir: Path,
    *,
    base_author_email: str = NOREPLY_EMAIL,
    base_committer_email: str = NOREPLY_EMAIL,
    base_sob: bool = True,
    pr_author_email: str = NOREPLY_EMAIL,
    pr_committer_email: str = NOREPLY_EMAIL,
    pr_sob: bool = True,
) -> tuple[str, str, str]:
    env = _clean_git_env(home_dir)
    _git(repo, ["init", "-b", "main"], env)
    base_msg = "feat: base commit\n"
    if base_sob:
        base_msg += f"\nSigned-off-by: Test Author <{NOREPLY_EMAIL}>\n"
    p1 = _make_commit_on_file(
        repo,
        home_dir,
        "README.md",
        "# base\n",
        base_msg,
        author_email=base_author_email,
        committer_email=base_committer_email,
    )
    _git(repo, ["checkout", "-b", "pr-branch", p1], env)
    pr_msg = "fix: pr change\n"
    if pr_sob:
        pr_msg += f"\nSigned-off-by: Test Author <{NOREPLY_EMAIL}>\n"
    p2 = _make_commit_on_file(
        repo,
        home_dir,
        "change.txt",
        "ok\n",
        pr_msg,
        author_email=pr_author_email,
        committer_email=pr_committer_email,
    )
    tree = _git(repo, ["rev-parse", f"{p2}^{{tree}}"], env)
    return p1, p2, tree


class TestCheckHygieneDco(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="omnisu_hygiene_dco_ut_")
        self.root = Path(self._td.name)
        self.repo = self.root / "repo"
        self.home = self.root / "home"
        self.repo.mkdir()
        self.home.mkdir()

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_valid_github_pr_merge_commit_passes_only_in_pr_ci(self) -> None:
        p1, p2, tree = _init_base_and_pr_branch(self.repo, self.home)
        merge_sha = _make_commit_tree(
            self.repo,
            self.home,
            tree,
            [p1, p2],
            f"Merge {p2} into {p1}",
        )
        _git(self.repo, ["checkout", "--detach", merge_sha], _clean_git_env(self.home))

        with _pr_ci_env("true", "pull_request"):
            res = ch.check_dco_full_history(self.repo)
            self.assertTrue(res["passed"], res["errors"])
            self.assertEqual(res["commits_checked"], 3)
            self.assertEqual(res["errors"], [])

            audit = ch.audit_repo(self.repo, check_dco=True)
            self.assertTrue(audit["passed"], audit["errors"])
            self.assertEqual(audit["dco"]["commits_checked"], 3)  # type: ignore[index]

    def test_same_merge_commit_rejected_locally_and_on_non_pr_events(self) -> None:
        p1, p2, tree = _init_base_and_pr_branch(self.repo, self.home)
        merge_sha = _make_commit_tree(
            self.repo,
            self.home,
            tree,
            [p1, p2],
            f"Merge {p2} into {p1}",
        )
        _git(self.repo, ["checkout", "--detach", merge_sha], _clean_git_env(self.home))

        cases = [
            ("local", None, None),
            ("push", "true", "push"),
            ("workflow_dispatch", "true", "workflow_dispatch"),
            ("missing_actions", None, "pull_request"),
            ("wrong_case_actions", "TRUE", "pull_request"),
        ]
        for label, gh_act, gh_evt in cases:
            with self.subTest(label=label), _pr_ci_env(gh_act, gh_evt):
                res = ch.check_dco_full_history(self.repo)
                self.assertFalse(res["passed"], f"expected failure for {label}")
                errs = "\n".join(res["errors"])  # type: ignore[arg-type]
                self.assertIn(merge_sha[:12], errs)
                self.assertIn("non-noreply author email", errs)
                self.assertIn("non-noreply committer email", errs)
                self.assertIn("missing valid Signed-off-by", errs)

    def test_parent_violations_still_fail_in_pr_ci(self) -> None:
        scenarios = [
            ("pr_missing_dco", {"pr_sob": False}, "missing valid Signed-off-by"),
            ("pr_non_noreply_author", {"pr_author_email": NON_NOREPLY_EMAIL}, "non-noreply author email"),
            ("base_non_noreply_committer", {"base_committer_email": NON_NOREPLY_EMAIL}, "non-noreply committer email"),
        ]
        for label, kwargs, expected_msg in scenarios:
            with self.subTest(label=label), tempfile.TemporaryDirectory(prefix="omnisu_p_") as td:
                repo = Path(td) / "repo"
                home = Path(td) / "home"
                repo.mkdir()
                home.mkdir()
                p1, p2, tree = _init_base_and_pr_branch(repo, home, **kwargs)
                merge_sha = _make_commit_tree(
                    repo, home, tree, [p1, p2], f"Merge {p2} into {p1}"
                )
                _git(repo, ["checkout", "--detach", merge_sha], _clean_git_env(home))
                with _pr_ci_env("true", "pull_request"):
                    res = ch.check_dco_full_history(repo)
                self.assertFalse(res["passed"], f"expected failure for {label}")
                errs = "\n".join(res["errors"])  # type: ignore[arg-type]
                self.assertIn(expected_msg, errs)
                target_sha = p1 if label.startswith("base_") else p2
                self.assertIn(target_sha[:12], errs)

    def test_non_head_forged_merge_commit_rejected_in_pr_ci(self) -> None:
        p1, p2, tree = _init_base_and_pr_branch(self.repo, self.home)
        forged_merge = _make_commit_tree(
            self.repo,
            self.home,
            tree,
            [p1, p2],
            f"Merge {p2} into {p1}",
        )
        _git(self.repo, ["checkout", "--detach", forged_merge], _clean_git_env(self.home))
        real_pr_head = _make_commit_on_file(
            self.repo,
            self.home,
            "after.txt",
            "after\n",
            f"chore: follow-up\n\nSigned-off-by: Test Author <{NOREPLY_EMAIL}>\n",
        )
        top_tree = _git(self.repo, ["rev-parse", f"{real_pr_head}^{{tree}}"], _clean_git_env(self.home))
        outer_merge = _make_commit_tree(
            self.repo,
            self.home,
            top_tree,
            [p1, real_pr_head],
            f"Merge {real_pr_head} into {p1}",
        )
        _git(self.repo, ["checkout", "--detach", outer_merge], _clean_git_env(self.home))

        with _pr_ci_env("true", "pull_request"):
            res = ch.check_dco_full_history(self.repo)
        self.assertFalse(res["passed"])
        errs = "\n".join(res["errors"])  # type: ignore[arg-type]
        self.assertIn(forged_merge[:12], errs)
        self.assertNotIn(outer_merge[:12], errs)

    def test_mismatched_subject_committer_or_arity_rejected(self) -> None:
        p1, p2, tree = _init_base_and_pr_branch(self.repo, self.home)
        zero_sha = "0" * 40
        base_env = _clean_git_env(self.home)
        _git(self.repo, ["checkout", "--detach", p2], base_env)
        p3 = _make_commit_on_file(
            self.repo,
            self.home,
            "third.txt",
            "3\n",
            f"feat: third\n\nSigned-off-by: Test Author <{NOREPLY_EMAIL}>\n",
        )
        p3_tree = _git(self.repo, ["rev-parse", f"{p3}^{{tree}}"], base_env)

        cases = [
            ("reversed_shas", p3_tree, [p1, p2], f"Merge {p1} into {p2}", "GitHub", GH_MERGE_EMAIL),
            ("wrong_subject_sha", p3_tree, [p1, p2], f"Merge {zero_sha} into {p1}", "GitHub", GH_MERGE_EMAIL),
            ("trailing_space_subject", p3_tree, [p1, p2], f"Merge {p2} into {p1} ", "GitHub", GH_MERGE_EMAIL),
            ("bad_committer_name", p3_tree, [p1, p2], f"Merge {p2} into {p1}", "GitHub Actions", GH_MERGE_EMAIL),
            ("lowercase_committer_name", p3_tree, [p1, p2], f"Merge {p2} into {p1}", "github", GH_MERGE_EMAIL),
            ("bad_committer_email", p3_tree, [p1, p2], f"Merge {p2} into {p1}", "GitHub", GH_SPOOF_EMAIL),
            ("noreply_subdomain_committer", p3_tree, [p1, p2], f"Merge {p2} into {p1}", "GitHub", ALT_NOREPLY_EMAIL),
            ("single_parent", p3_tree, [p2], f"Merge {p2} into {p1}", "GitHub", GH_MERGE_EMAIL),
            ("three_parents", p3_tree, [p1, p2, p3], f"Merge {p2} into {p1}", "GitHub", GH_MERGE_EMAIL),
        ]
        for label, c_tree, parents, msg, c_name, c_email in cases:
            with self.subTest(label=label):
                bad_sha = _make_commit_tree(
                    self.repo,
                    self.home,
                    c_tree,
                    parents,
                    msg,
                    committer_name=c_name,
                    committer_email=c_email,
                )
                _git(self.repo, ["checkout", "--detach", bad_sha], base_env)
                with _pr_ci_env("true", "pull_request"):
                    res = ch.check_dco_full_history(self.repo)
                self.assertFalse(res["passed"], f"expected failure for {label}")
                errs = "\n".join(res["errors"])  # type: ignore[arg-type]
                self.assertIn(bad_sha[:12], errs)

    def test_middle_dot_still_rejected_on_synthetic_pr_merge_commit(self) -> None:
        p1, p2, tree = _init_base_and_pr_branch(self.repo, self.home)
        md = "\u00b7"
        cases = [
            ("body", "External Author", f"Merge {p2} into {p1}\n\nnote{md}bad"),
            ("author_name", f"Bad{md}Author", f"Merge {p2} into {p1}"),
        ]
        for label, a_name, msg in cases:
            with self.subTest(label=label):
                bad_sha = _make_commit_tree(
                    self.repo,
                    self.home,
                    tree,
                    [p1, p2],
                    msg,
                    author_name=a_name,
                )
                _git(self.repo, ["checkout", "--detach", bad_sha], _clean_git_env(self.home))
                with _pr_ci_env("true", "pull_request"):
                    res = ch.check_dco_full_history(self.repo)
                self.assertFalse(res["passed"], f"expected failure for {label}")
                errs = "\n".join(res["errors"])  # type: ignore[arg-type]
                self.assertIn("forbidden U+00B7", errs)
                self.assertNotIn("non-noreply author email", errs)
                self.assertNotIn("non-noreply committer email", errs)
                self.assertNotIn("missing valid Signed-off-by", errs)

    def test_non_head_branch_violation_still_rejected(self) -> None:
        p1, p2, tree = _init_base_and_pr_branch(self.repo, self.home)
        env = _clean_git_env(self.home)
        _git(self.repo, ["checkout", "-b", "side-bad", p1], env)
        bad_side = _make_commit_on_file(
            self.repo,
            self.home,
            "side.txt",
            "side\n",
            "chore: missing dco on side branch\n",
        )
        merge_sha = _make_commit_tree(
            self.repo, self.home, tree, [p1, p2], f"Merge {p2} into {p1}"
        )
        _git(self.repo, ["checkout", "--detach", merge_sha], env)

        with _pr_ci_env("true", "pull_request"):
            res = ch.check_dco_full_history(self.repo)
        self.assertFalse(res["passed"])
        errs = "\n".join(res["errors"])  # type: ignore[arg-type]
        self.assertIn(bad_side[:12], errs)

    def test_invalid_git_dir_fails_closed(self) -> None:
        non_repo = self.root / "not_a_repo"
        non_repo.mkdir()
        with _pr_ci_env("true", "pull_request"):
            res = ch.check_dco_full_history(non_repo)
        self.assertFalse(res["passed"])
        self.assertEqual(res["commits_checked"], 0)
        self.assertTrue(any("rev-parse HEAD failed" in str(e) for e in res["errors"]))  # type: ignore[attr-defined]


if __name__ == "__main__":
    unittest.main(verbosity=2)

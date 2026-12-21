#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Public repository hygiene, SPDX, DCO 1.1, and leak-prevention gate for Hi-Jiajun/OmniSU."""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

BINARY_SUFFIXES = frozenset({
    ".ko", ".o", ".a", ".so", ".img", ".erofs", ".bin", ".fw", ".wmfw", ".mbn",
    ".ta", ".cpio", ".elf", ".dtb", ".dtbo", ".aml", ".gz", ".zst", ".xz", ".tar",
    ".zip", ".7z", ".rar", ".apk", ".hap", ".abc", ".pyc", ".pyo",
    ".key", ".keys", ".pem", ".der", ".p12", ".pfx", ".jks", ".keystore",
    ".ttf", ".otf", ".sdf", ".exe", ".dll",
})
SKIP_DIRS = frozenset({".git", "__pycache__", ".build_tmp", "out", "dist", "build"})

SPDX_REQUIRED_EXTS = frozenset({
    ".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh",
    ".py", ".sh", ".ets", ".ts", ".mjs", ".js", ".cil", ".S", ".ld", ".mk",
})
C_LIKE_CHMOD_EXTS = frozenset({".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh"})
SPDX_REQUIRED_NAMES = frozenset({"Makefile", "GNUmakefile", "Kbuild", "CMakeLists.txt"})
SPDX_RE = re.compile(r"SPDX-License-Identifier:\s*([^\r\n]+)")

HOST_ONLY_CHMOD_TEST_FILES = frozenset({"tests/test_omnisu_host_suite.c"})
GENERIC_HOME_USERS = frozenset({
    "runner", "ubuntu", "user", "debian", "builder", "dev", "yourname", "currentUser",
})

MIDDLE_DOT = "\u00b7"
HOST_USER_PATH_RE = re.compile(r"(?<![A-Za-z0-9_./-])/(home|Users)/([A-Za-z0-9._-]+)")

RX_SECRETS_AND_IDS = re.compile(
    r"(-----BEGIN\s+(?:RSA|EC|OPENSSH|DSA|PRIVATE|[A-Z0-9 ]*PRIVATE)\s+KEY-----|"
    + r"\b(?:gh" + r"[pous]_[A-Za-z0-9]{20,}|github_" + r"pat_[A-Za-z0-9_]{20,}|"
    + r"gl" + r"pat-[A-Za-z0-9_-]{20,}|AK" + r"IA[0-9A-Z]{16}|AI" + r"za[0-9A-Za-z_-]{35})\b|"
    + r"\b(?:IMEI|IMSI|ICCID|MEID)\s*[:=]\s*['\"]?\d{12,20}['\"]?|"
    + r"(?<![0-9])1[3-9][0-9]{9}(?![0-9]))",
    re.IGNORECASE,
)

# Dynamically assembled internal identifier regex so this script stays clean.
RX_INTERNAL_REFS = re.compile(
    r"("
    + r"dij" + r"un"
    + r"|KiLim" + r"inal"
    + r"|Uni" + r"OHOS"
    + r"|dsh-" + r"tmp"
    + r"|cmm115" + r"_ioctl_audit"
    + r"|silicon-" + r"5point"
    + r"|r206-" + r"sdk"
    + r"|xr171" + r"0g"
    + r"|o1" + r"asic"
    + r"|\bb0000" + r"\d{2}\b"
    + r"|location_" + r"keys"
    + r")",
    re.IGNORECASE,
)

LK_EXEMPT_FILES = frozenset({".gitignore"})

NOREPLY_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@users\.noreply\.github\.com$", re.IGNORECASE)
# Dynamically assembled so self-scan does not flag a non-noreply domain literal.
GITHUB_MERGE_EMAIL = "noreply" + "@" + "github.com"
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
PR_MERGE_SUBJECT_RE = re.compile(r"^Merge ([0-9a-f]{40}) into ([0-9a-f]{40})$")
EMAIL_IN_TEXT_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+)@"
    r"([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{2,59}))"
    r"(?![A-Za-z0-9.-])"
)
ASSET_DENSITY_DOMAIN_RE = re.compile(r"^\d+(?:\.\d+)?x\.(?:png|jpe?g|webp|svg)$", re.IGNORECASE)

SOB_ANY_RE = re.compile(r"^\s*signed-off-by\s*:", re.IGNORECASE)
SOB_CANON_RE = re.compile(r"^Signed-off-by:\s+\S(?:.*\S)?\s+<([^<>\s@]+@[^<>\s@]+)>\s*$")

CHMOD_IDENT_RE = re.compile(r"\b(?:chmod|fchmod|fchmodat|fchmodat2)\b")
CHMOD_DLSYM_RE = re.compile(
    r"\bdlv?sym\s*\([^;{}]*\"(?:chmod|fchmod|fchmodat|fchmodat2)\"",
    re.DOTALL,
)
CHMOD_SYSCALL_RE = re.compile(r"\b(?:SYS|__NR)_(?:chmod|fchmod|fchmodat|fchmodat2)\b")

MAKEFILE_LOCAL_REF_RE = re.compile(
    r"(?:^|[\s\"'=:,<>({]|\$[({]CURDIR[)}]/|\./)"
    r"((?:scripts|tests|selinux|include|kmod|userspace|spawnisk|arkposed|manager-app|configs)/[A-Za-z0-9_./-]+\.[A-Za-z0-9]+)"
)


def mask_email_domain(raw: str) -> str:
    s = raw.strip()
    if "@" not in s:
        return "@<invalid>"
    dom = s.rsplit("@", 1)[1].strip().lower()
    return f"@{dom}" if dom else "@<invalid>"


def is_noreply_email(addr: str) -> bool:
    return NOREPLY_EMAIL_RE.fullmatch(addr.strip()) is not None


def allowed_spdx_for(rel: str) -> set[str]:
    if rel == "Kbuild" or rel.startswith("kmod/"):
        return {"GPL-2.0-only"}
    if rel == "include/omnisu_uapi.h":
        return {"GPL-2.0 WITH Linux-syscall-note"}
    if rel in ("include/omnisu_core_logic.h", "include/omnisu_hap_crypto.h", "include/omnisu_hap_cms.h"):
        return {"GPL-2.0-only OR Apache-2.0"}
    return {"Apache-2.0"}


def needs_spdx(rel: str, name: str, suffix: str) -> bool:
    if rel.startswith("kmod/patches/") and suffix == ".patch":
        return True
    return name in SPDX_REQUIRED_NAMES or suffix in SPDX_REQUIRED_EXTS


def _unsplice_c_lines(src: str) -> tuple[str, list[int]]:
    out: list[str] = []
    lmap: list[int] = []
    line = 1
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if ch == "\\" and i + 1 < n and src[i + 1] == "\n":
            line += 1
            i += 2
            continue
        if ch == "\\" and i + 2 < n and src[i + 1] == "\r" and src[i + 2] == "\n":
            line += 1
            i += 3
            continue
        out.append(ch)
        lmap.append(line)
        if ch == "\n":
            line += 1
        i += 1
    return "".join(out), lmap


def strip_c_comments_and_strings(src: str, *, keep_strings: bool = False) -> str:
    out: list[str] = []
    i = 0
    n = len(src)
    in_sl = in_ml = in_str = in_chr = False
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if in_sl:
            in_sl = (ch != "\n")
            out.append("\n" if ch == "\n" else " ")
        elif in_ml:
            if ch == "*" and nxt == "/":
                in_ml = False
                out.append("  ")
                i += 1
            else:
                out.append("\n" if ch == "\n" else " ")
        elif in_str:
            if ch == "\\" and i + 1 < n:
                out.append((ch + nxt) if keep_strings else ((" " if nxt != "\n" else "\n") + " "))
                i += 1
            elif ch == '"':
                in_str = False
                out.append('"')
            elif ch == "\n":
                in_str = False
                out.append("\n")
            else:
                out.append(ch if keep_strings else " ")
        elif in_chr:
            if ch == "\\" and i + 1 < n:
                out.append((ch + nxt) if keep_strings else "  ")
                i += 1
            elif ch == "'":
                in_chr = False
                out.append("'")
            elif ch == "\n":
                in_chr = False
                out.append("\n")
            else:
                out.append(ch if keep_strings else " ")
        else:
            if ch == "/" and nxt == "/":
                in_sl = True
                out.append("  ")
                i += 1
            elif ch == "/" and nxt == "*":
                in_ml = True
                out.append("  ")
                i += 1
            elif ch == '"':
                in_str = True
                out.append('"')
            elif ch == "'":
                in_chr = True
                out.append("'")
            else:
                out.append(ch)
        i += 1
    return "".join(out)


def _is_member_access(code: str, start: int) -> bool:
    j = start - 1
    while j >= 0 and code[j] in " \t\r\n":
        j -= 1
    if j < 0:
        return False
    return code[j] == "." or (code[j] == ">" and j >= 1 and code[j - 1] == "-")


def check_c_no_chmod(rel: str, txt: str) -> list[str]:
    unspliced, lmap = _unsplice_c_lines(txt)
    cleaned = strip_c_comments_and_strings(unspliced, keep_strings=False)
    no_comments = strip_c_comments_and_strings(unspliced, keep_strings=True)
    hit_lines: set[int] = set()
    for rx, skip_member in ((CHMOD_IDENT_RE, True), (CHMOD_SYSCALL_RE, False)):
        for m in rx.finditer(cleaned):
            if skip_member and _is_member_access(cleaned, m.start()):
                continue
            hit_lines.add(lmap[m.start()] if m.start() < len(lmap) else 1)
    for m in CHMOD_DLSYM_RE.finditer(no_comments):
        hit_lines.add(lmap[m.start()] if m.start() < len(lmap) else 1)
    return [
        f"{rel}:{lineno}: forbidden chmod/fchmod/fchmodat/fchmodat2 reference"
        for lineno in sorted(hit_lines)
    ]


def _is_github_pr_merge_commit(
    full_sha: str,
    head_sha: str,
    parents: list[str],
    committer_name: str,
    committer_email: str,
    body: str,
) -> bool:
    if (
        os.environ.get("GITHUB_ACTIONS") != "true"
        or os.environ.get("GITHUB_EVENT_NAME") != "pull_request"
    ):
        return False
    if not SHA40_RE.fullmatch(head_sha) or full_sha != head_sha:
        return False
    if len(parents) != 2 or not all(SHA40_RE.fullmatch(p) for p in parents):
        return False
    if committer_name != "GitHub" or committer_email.lower() != GITHUB_MERGE_EMAIL:
        return False
    subject = body.split("\n", 1)[0].removesuffix("\r")
    m = PR_MERGE_SUBJECT_RE.fullmatch(subject)
    if not m:
        return False
    return m.group(1) == parents[1] and m.group(2) == parents[0]


def check_dco_full_history(root: Path) -> dict[str, object]:
    head_proc = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--verify", "HEAD"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if head_proc.returncode != 0:
        return {
            "passed": False,
            "commits_checked": 0,
            "errors": [f"git rev-parse HEAD failed: {head_proc.stderr.strip()}"],
        }
    head_sha = head_proc.stdout.strip()
    if not SHA40_RE.fullmatch(head_sha):
        return {
            "passed": False,
            "commits_checked": 0,
            "errors": ["git rev-parse HEAD returned invalid 40-char SHA"],
        }

    cmd = [
        "git", "-C", str(root), "log", "HEAD", "--branches", "--tags",
        "--format=%H%x1f%P%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1f%B%x1e",
    ]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        return {"passed": False, "commits_checked": 0, "errors": [f"git log failed: {proc.stderr.strip()}"]}
    errors: list[str] = []
    commits_checked = 0
    for rec in proc.stdout.split("\x1e"):
        if not rec.strip():
            continue
        parts = rec.split("\x1f", 6)
        if len(parts) != 7:
            errors.append("malformed git log record during DCO verification")
            continue
        full_sha = parts[0].strip()
        short_sha = full_sha[:12]
        if not SHA40_RE.fullmatch(full_sha):
            errors.append(f"commit {short_sha}: invalid 40-char commit SHA")
            continue
        parents = parts[1].split()
        author_name, author_email = parts[2].strip(), parts[3].strip()
        committer_name, committer_email = parts[4].strip(), parts[5].strip()
        body = parts[6]
        commits_checked += 1

        for label, val in (
            ("author name", author_name),
            ("author email", author_email),
            ("committer name", committer_name),
        ):
            if MIDDLE_DOT in val:
                errors.append(f"commit {short_sha}: forbidden U+00B7 in {label}")
        if MIDDLE_DOT in body:
            errors.append(f"commit {short_sha}: forbidden U+00B7 in commit message")

        if _is_github_pr_merge_commit(
            full_sha=full_sha,
            head_sha=head_sha,
            parents=parents,
            committer_name=committer_name,
            committer_email=committer_email,
            body=body,
        ):
            continue

        if not is_noreply_email(author_email):
            errors.append(f"commit {short_sha}: non-noreply author email '{mask_email_domain(author_email)}'")
        if not is_noreply_email(committer_email):
            errors.append(f"commit {short_sha}: non-noreply committer email '{mask_email_domain(committer_email)}'")

        valid_sob = 0
        for ln in body.splitlines():
            if not SOB_ANY_RE.match(ln):
                continue
            m = SOB_CANON_RE.match(ln)
            if not m:
                errors.append(f"commit {short_sha}: malformed Signed-off-by trailer")
                continue
            sob_email = m.group(1).strip()
            if not is_noreply_email(sob_email):
                errors.append(f"commit {short_sha}: non-noreply Signed-off-by '{mask_email_domain(sob_email)}'")
            else:
                valid_sob += 1
        if valid_sob == 0:
            errors.append(f"commit {short_sha}: missing valid Signed-off-by noreply DCO trailer")

    if commits_checked == 0:
        errors.append("no git commits found for DCO verification")
    return {"passed": len(errors) == 0, "commits_checked": commits_checked, "errors": errors}


def check_makefile_local_refs(root: Path) -> list[str]:
    mk = root / "Makefile"
    if not mk.is_file():
        return []
    errs: list[str] = []
    for lineno, ln in enumerate(mk.read_text(encoding="utf-8").splitlines(), 1):
        stripped = ln.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for m in MAKEFILE_LOCAL_REF_RE.finditer(ln):
            ref = m.group(1)
            if not (root / ref).is_file():
                errs.append(f"Makefile:{lineno}: dangling local file reference '{ref}'")
    return errs


def audit_repo(root: Path, *, check_dco: bool = False) -> dict[str, object]:
    root = root.resolve()
    errors: list[str] = []
    checked_files = 0
    spdx_checked = 0

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(dirpath)
        kept: list[str] = []
        for d in sorted(dirnames):
            if d in SKIP_DIRS:
                continue
            dp = base / d
            if dp.is_symlink():
                errors.append(f"{dp.relative_to(root).as_posix()}: forbidden directory symlink")
                continue
            drel = dp.relative_to(root).as_posix()
            if MIDDLE_DOT in drel:
                errors.append(f"{drel}: directory name contains forbidden U+00B7")
            kept.append(d)
        dirnames[:] = kept
        for fn in sorted(filenames):
            if fn in SKIP_DIRS:
                continue
            p = base / fn
            rel = p.relative_to(root).as_posix()
            checked_files += 1
            if MIDDLE_DOT in rel:
                errors.append(f"{rel}: filename contains forbidden U+00B7")
            if p.is_symlink():
                errors.append(f"{rel}: forbidden file symlink")
                continue
            if p.suffix.lower() in BINARY_SUFFIXES:
                errors.append(f"{rel}: forbidden binary artifact ({p.suffix})")
                continue
            raw = p.read_bytes()
            if b"\x00" in raw:
                errors.append(f"{rel}: contains NUL byte")
                continue
            try:
                txt = raw.decode("utf-8", errors="strict")
            except UnicodeDecodeError as exc:
                errors.append(f"{rel}: invalid UTF-8 ({exc})")
                continue

            if MIDDLE_DOT in txt:
                errors.append(f"{rel}: contains forbidden U+00B7")

            for m_hp in HOST_USER_PATH_RE.finditer(txt):
                user_tok = m_hp.group(2)
                if user_tok in GENERIC_HOME_USERS:
                    continue
                errors.append(f"{rel}: leaked host home path '/{m_hp.group(1)}/<redacted>'")
                break

            if RX_SECRETS_AND_IDS.search(txt):
                errors.append(f"{rel}: matched forbidden secret/token/phone/device-ID pattern")

            if rel not in LK_EXEMPT_FILES:
                m_int = RX_INTERNAL_REFS.search(txt)
                if m_int:
                    errors.append(f"{rel}: matched internal identifier '{m_int.group(0)}'")
            else:
                # Still check non-exempt internal markers in exempt files
                for ln in txt.splitlines():
                    if "location_" + "keys" in ln.lower():
                        continue
                    m_int = RX_INTERNAL_REFS.search(ln)
                    if m_int:
                        errors.append(f"{rel}: matched internal identifier '{m_int.group(0)}'")

            for m_em in EMAIL_IN_TEXT_RE.finditer(txt):
                domain = m_em.group(2)
                if ASSET_DENSITY_DOMAIN_RE.fullmatch(domain):
                    continue
                if domain.lower() != "users.noreply.github.com":
                    errors.append(f"{rel}: non-noreply email domain '@{domain.lower()}'")

            if needs_spdx(rel, p.name, p.suffix):
                spdx_checked += 1
                head = "\n".join(txt.splitlines()[:5])
                m_spdx = SPDX_RE.search(head)
                if not m_spdx:
                    errors.append(f"{rel}: missing SPDX-License-Identifier in first 5 lines")
                else:
                    lic = re.sub(r"\s*\*/\s*$", "", m_spdx.group(1)).strip()
                    allowed = allowed_spdx_for(rel)
                    if lic not in allowed:
                        errors.append(f"{rel}: unexpected SPDX '{lic}' (allowed: {sorted(allowed)})")

            if p.suffix.lower() in C_LIKE_CHMOD_EXTS and rel not in HOST_ONLY_CHMOD_TEST_FILES:
                errors.extend(check_c_no_chmod(rel, txt))

    errors.extend(check_makefile_local_refs(root))

    dco_res: dict[str, object] = {"checked": False, "commits_checked": 0, "passed": True}
    if check_dco:
        if not (root / ".git").exists():
            errors.append("--check-dco requested but .git metadata does not exist")
            dco_res = {"checked": True, "commits_checked": 0, "passed": False}
        else:
            raw_dco = check_dco_full_history(root)
            dco_res = {
                "checked": True,
                "commits_checked": raw_dco["commits_checked"],
                "passed": raw_dco["passed"],
            }
            errors.extend(raw_dco["errors"])  # type: ignore[arg-type]

    return {
        "passed": len(errors) == 0,
        "files": checked_files,
        "spdx_checked": spdx_checked,
        "dco": dco_res,
        "errors": errors,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="OmniSU public repository hygiene gate.")
    ap.add_argument("--root", default=".", help="Repository root path.")
    ap.add_argument("--check-dco", action="store_true", help="Verify DCO 1.1 noreply trailers in git history.")
    ap.add_argument("--json", action="store_true", help="Output JSON report.")
    args = ap.parse_args()

    res = audit_repo(Path(args.root), check_dco=args.check_dco)
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    if not res["passed"]:
        for err in res["errors"]:  # type: ignore[attr-defined]
            print(f"[HYGIENE_FAIL] {err}", file=sys.stderr)
        return 1
    if not args.json:
        print(
            f"OMNISU_HYGIENE_PASS: files={res['files']} "
            f"spdx={res['spdx_checked']} dco_checked={res['dco']['checked']}"  # type: ignore[index]
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

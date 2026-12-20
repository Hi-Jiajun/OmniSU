#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deterministic dual-pass OHOS AArch64 build + ELF security gates + 3-mode host sanitizer tests."""
from __future__ import annotations

import argparse
from concurrent.futures import Future, ThreadPoolExecutor
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True

FORBIDDEN_UNDEF_SYMS = frozenset({
    "abort",
    "__assert_fail",
    "__assert_rtn",
    "chmod",
    "fchmod",
    "fchmodat",
    "fchmodat2",
    "__emutls_get_address",
})

REQUIRED_OHOS_NAPI_SYMS = (
    "napi_module_register",
    "napi_create_string_utf8",
    "napi_create_int32",
    "napi_create_function",
    "napi_set_named_property",
    "napi_get_cb_info",
    "napi_get_value_uint32",
    "napi_get_value_int64",
    "napi_get_value_bool",
    "napi_get_value_string_utf8",
)

HOST_PATH_MARKERS = (b"/" + b"home/", b"/" + b"Users/")

BIND_NOW_EXACT_RE = re.compile(
    r"^\s*0x[0-9a-fA-F]+\s+(?:\(BIND_NOW\)(?:\s|$)|\(FLAGS\)\s+.*(?<!\S)BIND_NOW(?!\S)|\(FLAGS_1\)\s+.*(?<!\S)NOW(?!\S))"
)
TEXTREL_EXACT_RE = re.compile(
    r"^\s*0x[0-9a-fA-F]+\s+(?:\(TEXTREL\)(?:\s|$)|\(FLAGS\)\s+.*(?<!\S)TEXTREL(?!\S))"
)
PAC_PLT_EXACT_RE = re.compile(r"^\s*0x[0-9a-fA-F]+\s+\(AARCH64_PAC_PLT\)(?:\s|$)")
PHDR_SEG_LINE_RE = re.compile(
    r"^\s*(?:LOAD|DYNAMIC|INTERP|NOTE|SHLIB|PHDR|TLS|GNU_EH_FRAME|GNU_STACK|GNU_RELRO|GNU_PROPERTY|LOPROC\S*)\s+"
)
PHDR_RELRO_LINE_RE = re.compile(r"^\s*GNU_RELRO\s+")
RWX_PHDR_RE = re.compile(r"\bR?WE\b")
AARCH64_INSN_RE = re.compile(
    r"^\s*[0-9a-f]+:\s+([0-9a-f]{8})\s+"
    r"(bti|paciasp|autiasp|pacibsp|autibsp|paciaz|autiaz|pacibz|autibz|retaa|retab|autia1716|hint)(?:\s|$)"
)
BTI_HINT_OPCODES = frozenset({"d503241f", "d503245f", "d503249f", "d50324df"})
PAC_SIGN_MNEMONICS = frozenset({"paciasp", "pacibsp", "paciaz", "pacibz"})
PAC_AUTH_MNEMONICS = frozenset({"autiasp", "autibsp", "autiaz", "autibz", "retaa", "retab"})
PAC_SIGN_HINT_OPCODES = frozenset({"d503231f", "d503233f", "d503235f", "d503237f"})
PAC_AUTH_HINT_OPCODES = frozenset({"d503239f", "d50323bf", "d50323df", "d50323ff"})
AUTIA1716_OPCODE = "d503219f"
PAC_MNEMONICS = PAC_SIGN_MNEMONICS | PAC_AUTH_MNEMONICS
NOTE_AARCH64_FEAT_RE = re.compile(r"aarch64\s+feature\s*:\s*(.+)$", re.IGNORECASE)


def has_exact_bind_now(dyn_text: str) -> bool:
    """Return True iff PT_DYNAMIC carries DT_BIND_NOW, DF_BIND_NOW, or DF_1_NOW (no substring match)."""
    return any(BIND_NOW_EXACT_RE.search(ln) is not None for ln in dyn_text.splitlines())


def has_exact_textrel(dyn_text: str) -> bool:
    """Return True iff PT_DYNAMIC declares DT_TEXTREL or DF_TEXTREL."""
    return any(TEXTREL_EXACT_RE.search(ln) is not None for ln in dyn_text.splitlines())


def has_exact_pac_plt(dyn_text: str) -> bool:
    """Return True iff PT_DYNAMIC declares DT_AARCH64_PAC_PLT."""
    return any(PAC_PLT_EXACT_RE.search(ln) is not None for ln in dyn_text.splitlines())


def parse_readelf_bti_pac_notes(notes_text: str) -> tuple[bool, bool]:
    """Parse llvm-readelf -n output strictly for GNU AArch64 feature BTI and PAC flags."""
    has_bti = False
    has_pac = False
    for ln in notes_text.splitlines():
        m = NOTE_AARCH64_FEAT_RE.search(ln)
        if not m:
            continue
        feats = m.group(1)
        if re.search(r"\bBTI\b", feats):
            has_bti = True
        if re.search(r"\bPAC\b", feats):
            has_pac = True
    return has_bti, has_pac


def _parse_gnu_property_note_blob(note_blob: bytes, note_align: int = 8) -> list[int]:
    """Return all AArch64 FEATURE_1_AND (0xC0000000) masks in a note blob (0 on malformed size)."""
    align_mask = 7 if note_align >= 8 else 3
    masks: list[int] = []
    off = 0
    nlen = len(note_blob)
    while off + 12 <= nlen:
        namesz, descsz, ntype = struct.unpack_from("<III", note_blob, off)
        name_start = off + 12
        name_end = name_start + namesz
        desc_start = (name_end + align_mask) & ~align_mask
        desc_end = desc_start + descsz
        if desc_end > nlen:
            break
        if ntype == 5 and note_blob[name_start:name_end] == b"GNU\x00":
            poff = desc_start
            while poff + 8 <= desc_end:
                pr_type, pr_datasz = struct.unpack_from("<II", note_blob, poff)
                pdata_start = poff + 8
                pdata_end = pdata_start + pr_datasz
                if pdata_end > desc_end:
                    break
                if pr_type == 0xC0000000:
                    if pr_datasz == 4:
                        masks.append(struct.unpack_from("<I", note_blob, pdata_start)[0])
                    else:
                        masks.append(0)
                poff = (pdata_end + 7) & ~7
        off = (desc_end + align_mask) & ~align_mask
    return masks


def parse_elf64_binary_bti_pac_note(raw: bytes) -> tuple[bool, bool]:
    """Inspect ELF64 little-endian EM_AARCH64 PT_GNU_PROPERTY (authoritative) / PT_NOTE for BTI & PAC."""
    if len(raw) < 64 or raw[:4] != b"\x7fELF" or raw[4] != 2 or raw[5] != 1:
        return False, False
    e_machine = struct.unpack_from("<H", raw, 18)[0]
    if e_machine != 183:  # EM_AARCH64
        return False, False
    e_phoff = struct.unpack_from("<Q", raw, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", raw, 54)
    if e_phentsize < 56 or e_phoff + e_phentsize * e_phnum > len(raw):
        return False, False
    has_gnu_prop_phdr = False
    gnu_prop_masks: list[int] = []
    pt_note_masks: list[int] = []
    for i in range(e_phnum):
        pbase = e_phoff + i * e_phentsize
        p_type = struct.unpack_from("<I", raw, pbase)[0]
        if p_type not in (4, 0x6474E553):
            continue
        p_offset = struct.unpack_from("<Q", raw, pbase + 8)[0]
        p_filesz = struct.unpack_from("<Q", raw, pbase + 32)[0]
        p_align = struct.unpack_from("<Q", raw, pbase + 48)[0]
        if p_type == 0x6474E553:
            has_gnu_prop_phdr = True
        if p_offset + p_filesz > len(raw):
            if p_type == 0x6474E553:
                return False, False
            continue
        note_align = 8 if (p_type == 0x6474E553 or p_align >= 8) else 4
        found = _parse_gnu_property_note_blob(raw[p_offset : p_offset + p_filesz], note_align=note_align)
        if p_type == 0x6474E553:
            gnu_prop_masks.extend(found)
        else:
            pt_note_masks.extend(found)
    active = gnu_prop_masks if has_gnu_prop_phdr else pt_note_masks
    if not active:
        return False, False
    combined = active[0]
    for m in active[1:]:
        combined &= m
    return (combined & 0x1) != 0, (combined & 0x2) != 0


def check_elf64_phdr_security(raw: bytes, phdr_text: str, name: str) -> None:
    """Verify zero W+X segments and PT_GNU_RELRO via both binary ELF64 PHDRs and anchored readelf lines."""
    if len(raw) < 64 or raw[:4] != b"\x7fELF" or raw[4] != 2 or raw[5] != 1:
        raise AssertionError(f"{name}: invalid ELF64 little-endian header")
    e_phoff = struct.unpack_from("<Q", raw, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", raw, 54)
    if e_phentsize < 56 or e_phoff + e_phentsize * e_phnum > len(raw):
        raise AssertionError(f"{name}: truncated ELF64 program header table")
    bin_has_relro = False
    for i in range(e_phnum):
        p_type, p_flags = struct.unpack_from("<II", raw, e_phoff + i * e_phentsize)
        if (p_flags & 0x3) == 0x3:  # PF_X (1) | PF_W (2)
            raise AssertionError(f"{name}: binary W+X program header (idx={i}, p_type={p_type:#x}, p_flags={p_flags:#x})")
        if p_type == 0x6474E552:  # PT_GNU_RELRO
            bin_has_relro = True
    if not bin_has_relro:
        raise AssertionError(f"{name}: missing binary PT_GNU_RELRO segment")
    rwx_lines = [ln for ln in phdr_text.splitlines() if PHDR_SEG_LINE_RE.match(ln) and RWX_PHDR_RE.search(ln)]
    if rwx_lines:
        raise AssertionError(f"{name}: W+X segment in readelf output: {rwx_lines[0].strip()}")
    if not any(PHDR_RELRO_LINE_RE.match(ln) for ln in phdr_text.splitlines()):
        raise AssertionError(f"{name}: missing GNU_RELRO")


def count_aarch64_bti_pac_detail(dis_text: str) -> tuple[int, int, int, int]:
    """Count real AArch64 BTI, PAC-sign, PAC-auth, and forbidden autia1716 instructions."""
    bti = 0
    pac_sign = 0
    pac_auth = 0
    autia1716 = 0
    for ln in dis_text.splitlines():
        m = AARCH64_INSN_RE.match(ln)
        if not m:
            continue
        opcode = m.group(1)
        mnem = m.group(2)
        if mnem == "bti" or (mnem == "hint" and opcode in BTI_HINT_OPCODES):
            bti += 1
        elif mnem == "autia1716" or (mnem == "hint" and opcode == AUTIA1716_OPCODE):
            autia1716 += 1
        elif mnem in PAC_SIGN_MNEMONICS or (mnem == "hint" and opcode in PAC_SIGN_HINT_OPCODES):
            pac_sign += 1
        elif mnem in PAC_AUTH_MNEMONICS or (mnem == "hint" and opcode in PAC_AUTH_HINT_OPCODES):
            pac_auth += 1
    return bti, pac_sign, pac_auth, autia1716


def count_aarch64_bti_pac_insns(dis_text: str) -> tuple[int, int, int]:
    """Count real AArch64 BTI, total PAC (sign+auth), and forbidden autia1716 instruction mnemonics."""
    bti, pac_sign, pac_auth, autia1716 = count_aarch64_bti_pac_detail(dis_text)
    return bti, pac_sign + pac_auth, autia1716


def assert_bti_pac_dual(name: str, notes_text: str, dis_text: str, raw: bytes | None = None) -> tuple[bool, bool, int, int]:
    """Require BOTH ELF GNU property notes AND real paired AArch64 BTI/PAC instructions."""
    txt_bti, txt_pac = parse_readelf_bti_pac_notes(notes_text)
    if raw is not None:
        bin_bti, bin_pac = parse_elf64_binary_bti_pac_note(raw)
        bti_note = txt_bti and bin_bti
        pac_note = txt_pac and bin_pac
    else:
        bti_note = txt_bti
        pac_note = txt_pac
    bti, pac_sign, pac_auth, autia1716 = count_aarch64_bti_pac_detail(dis_text)
    pac = pac_sign + pac_auth
    if not (bti_note and bti > 0):
        raise AssertionError(f"{name}: missing dual BTI proof (bti_note={bti_note}, bti_insns={bti})")
    if not (pac_note and pac_sign > 0 and pac_auth > 0):
        raise AssertionError(
            f"{name}: missing dual paired PAC proof (pac_note={pac_note}, pac_sign={pac_sign}, pac_auth={pac_auth})"
        )
    if autia1716 != 0:
        raise AssertionError(f"{name}: forbidden autia1716 instruction count={autia1716}")
    return bti_note, pac_note, bti, pac


def check_host_path_leak(raw: bytes, name: str) -> None:
    for marker in HOST_PATH_MARKERS:
        if marker in raw:
            raise AssertionError(f"{name}: leaked host path marker {marker!r}")


def build_ohos_ace_napi_link_stub(clang: Path, strip: Path, stub_dir: Path, env: dict[str, str]) -> Path:
    """Synthesize an unversioned AArch64 libace_napi.z.so link stub (never shipped)."""
    stub_dir.mkdir(parents=True, exist_ok=True)
    stub_c = stub_dir / "libace_napi_stub.c"
    stub_so = stub_dir / "libace_napi.z.so"
    lines = ["/* Auto-generated unversioned OpenHarmony N-API link stub (build-time only). */"]
    for sym in REQUIRED_OHOS_NAPI_SYMS:
        lines.append(f'__attribute__((visibility("default"))) void {sym}(void) {{}}')
    stub_c.write_text("\n".join(lines) + "\n", encoding="utf-8")
    run_cmd([
        clang, "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-nostdlib", "-shared", "-fPIC",
        "-O2", "-fno-ident", "-g0", "-mbranch-protection=pac-ret+b-key+bti",
        "-Wl,-soname,libace_napi.z.so", "-Wl,--build-id=none", "-Wl,-z,noexecstack,-z,force-bti",
        stub_c, "-o", stub_so,
    ], env=env)
    run_cmd([strip, "--strip-unneeded", stub_so], env=env)
    return stub_so


def run_host_napi_namespace_test(
    repo_root: Path, clang: Path, flags: list[str], mdir: Path,
    env_dir: Path, extra_env: dict[str, str], allow_dlmopen: bool,
) -> str:
    """Verify isolated-namespace/RTLD_LOCAL N-API registration via DT_NEEDED libace_napi.z.so."""
    inc = repo_root / "include"
    mgr_inc = repo_root / "manager-app/entry/src/main/cpp"
    mgr_src = repo_root / "manager-app/entry/src/main/cpp/omnisu_mgr_napi.c"
    ndir = mdir / "napi_ns_test"
    ndir.mkdir(parents=True, exist_ok=True)

    mock_c = ndir / "mock_ace_napi.c"
    mock_c.write_text(
        '#define _GNU_SOURCE\n'
        '#include <stdbool.h>\n'
        '#include <stddef.h>\n'
        '#include <stdint.h>\n'
        '#include <stdio.h>\n'
        '#include <string.h>\n'
        'typedef struct napi_env__ *napi_env;\n'
        'typedef struct napi_value__ { int kind; uint32_t u32; int64_t i64; bool b; const char *s; } *napi_value;\n'
        'typedef struct napi_callback_info__ { size_t argc; struct napi_value__ *argv; } *napi_callback_info;\n'
        'typedef napi_value (*napi_reg_fn)(napi_env, napi_value);\n'
        'typedef napi_value (*napi_cb_fn)(napi_env, napi_callback_info);\n'
        'typedef struct napi_module { int v; unsigned f; const char *fn; napi_reg_fn reg; const char *name; void *priv; void *r[4]; } napi_module;\n'
        'static int g_reg_cnt = 0;\n'
        'static char g_mod_name[64];\n'
        'static napi_reg_fn g_reg_fn = NULL;\n'
        'static char g_ver[32];\n'
        'static struct { char name[48]; napi_cb_fn cb; } g_fns[16];\n'
        'static int g_fn_cnt = 0;\n'
        'static char g_last_str[1024];\n'
        'static int32_t g_last_i32 = 0;\n'
        'static struct napi_value__ g_ret;\n'
        'static uint32_t g_called_mask = 0U;\n'
        '__attribute__((visibility("default"))) void mock_napi_reset(void) {\n'
        '    g_reg_cnt = 0; g_mod_name[0] = 0; g_reg_fn = NULL; g_ver[0] = 0; g_fn_cnt = 0; g_last_str[0] = 0; g_last_i32 = 0; g_called_mask = 0U;\n'
        '}\n'
        '__attribute__((visibility("default"))) int mock_napi_reg_count(void) { return g_reg_cnt; }\n'
        '__attribute__((visibility("default"))) uint32_t mock_napi_called_mask(void) { return g_called_mask; }\n'
        '__attribute__((visibility("default"))) const char *mock_napi_modname(void) { return g_mod_name; }\n'
        '__attribute__((visibility("default"))) int mock_napi_run_init(void) {\n'
        '    if (!g_reg_fn) return -1; g_fn_cnt = 0; g_ver[0] = 0; (void)g_reg_fn(NULL, NULL); return g_fn_cnt;\n'
        '}\n'
        '__attribute__((visibility("default"))) const char *mock_napi_version(void) { return g_ver; }\n'
        'static napi_cb_fn find_cb(const char *name) {\n'
        '    for (int i = 0; i < g_fn_cnt; i++) if (strcmp(g_fns[i].name, name) == 0) return g_fns[i].cb;\n'
        '    return NULL;\n'
        '}\n'
        '__attribute__((visibility("default"))) const char *mock_napi_call_status(void) {\n'
        '    napi_cb_fn cb = find_cb("getStatusJson");\n'
        '    if (!cb) return "MISSING";\n'
        '    g_last_str[0] = 0; (void)cb(NULL, NULL); return g_last_str;\n'
        '}\n'
        '__attribute__((visibility("default"))) int32_t mock_napi_call_bad_hdc(void) {\n'
        '    napi_cb_fn cb = find_cb("setHdcMode");\n'
        '    if (!cb) return 0;\n'
        '    struct napi_value__ av[3] = { {.kind=3,.s="bad"}, {.kind=1,.u32=0}, {.kind=1,.u32=0} };\n'
        '    struct napi_callback_info__ ci = { .argc=3, .argv=av };\n'
        '    g_last_i32 = 0; (void)cb(NULL, &ci); return g_last_i32;\n'
        '}\n'
        '__attribute__((visibility("default"))) int mock_napi_exercise_all_callbacks(void) {\n'
        '    /* Exercise all remaining 5 JS callbacks and verify all 10/10 direct napi_* PLT symbols */\n'
        '    napi_cb_fn cb;\n'
        '    if (!(cb = find_cb("upsertProfile"))) return 1;\n'
        '    struct napi_value__ av_p[5] = { {.kind=1,.u32=2000}, {.kind=3,.s="..bad"}, {.kind=2,.b=false}, {.kind=2,.b=true}, {.kind=3,.s="0x0"} };\n'
        '    struct napi_callback_info__ ci_p = { .argc=5, .argv=av_p };\n'
        '    g_last_i32 = 0; (void)cb(NULL, &ci_p); if (g_last_i32 >= 0) return 2;\n'
        '    if (!(cb = find_cb("upsertProfileCert"))) return 3;\n'
        '    struct napi_value__ av_pc[6] = { {.kind=1,.u32=2000}, {.kind=3,.s="com.example.a"}, {.kind=2,.b=false}, {.kind=2,.b=true}, {.kind=3,.s="0x0"}, {.kind=3,.s="nothex"} };\n'
        '    struct napi_callback_info__ ci_pc = { .argc=6, .argv=av_pc };\n'
        '    g_last_i32 = 0; (void)cb(NULL, &ci_pc); if (g_last_i32 >= 0) return 4;\n'
        '    if (!(cb = find_cb("setModuleEnabled"))) return 5;\n'
        '    struct napi_value__ av_m[2] = { {.kind=3,.s="..bad"}, {.kind=2,.b=true} };\n'
        '    struct napi_callback_info__ ci_m = { .argc=2, .argv=av_m };\n'
        '    g_last_i32 = 0; (void)cb(NULL, &ci_m); if (g_last_i32 >= 0) return 6;\n'
        '    if (!(cb = find_cb("getModuleScope"))) return 12;\n'
        '    struct napi_value__ av_gs[1] = { {.kind=3,.s="..bad"} };\n'
        '    struct napi_callback_info__ ci_gs = { .argc=1, .argv=av_gs };\n'
        '    g_last_str[0] = 0; (void)cb(NULL, &ci_gs); if (!strstr(g_last_str, "\\"ok\\":false")) return 13;\n'
        '    if (!(cb = find_cb("mergeModuleScope"))) return 14;\n'
        '    struct napi_value__ av_ms[3] = { {.kind=3,.s="..bad"}, {.kind=3,.s="com.example.a\\n"}, {.kind=3,.s=""} };\n'
        '    struct napi_callback_info__ ci_ms = { .argc=3, .argv=av_ms };\n'
        '    g_last_i32 = 0; (void)cb(NULL, &ci_ms); if (g_last_i32 >= 0) return 15;\n'
        '    if (!(cb = find_cb("setModuleScope"))) return 7;\n'
        '    struct napi_value__ av_s[2] = { {.kind=3,.s="..bad"}, {.kind=3,.s="com.example.a\\n"} };\n'
        '    struct napi_callback_info__ ci_s = { .argc=2, .argv=av_s };\n'
        '    g_last_i32 = 0; (void)cb(NULL, &ci_s); if (g_last_i32 >= 0) return 8;\n'
        '    if (!(cb = find_cb("verifyHap"))) return 9;\n'
        '    struct napi_value__ av_v[4] = { {.kind=3,.s="relative/../bad.hap"}, {.kind=3,.s=""}, {.kind=2,.b=true}, {.kind=4,.i64=1796572800LL} };\n'
        '    struct napi_callback_info__ ci_v = { .argc=4, .argv=av_v };\n'
        '    g_last_str[0] = 0; (void)cb(NULL, &ci_v); if (strcmp(g_last_str, "{\\"ok\\":false}") != 0) return 10;\n'
        '    return (g_called_mask == 0x3FFU) ? 0 : 11;\n'
        '}\n'
        '__attribute__((visibility("default"))) int mock_napi_has_fn(const char *n) {\n'
        '    for (int i = 0; i < g_fn_cnt; i++) if (strcmp(g_fns[i].name, n) == 0) return 1;\n'
        '    return 0;\n'
        '}\n'
        '__attribute__((visibility("default"))) void napi_module_register(napi_module *m) {\n'
        '    g_called_mask |= (1U << 0);\n'
        '    if (!m || !m->name) return; g_reg_cnt++; snprintf(g_mod_name, sizeof(g_mod_name), "%s", m->name); g_reg_fn = m->reg;\n'
        '}\n'
        '__attribute__((visibility("default"))) int napi_create_string_utf8(napi_env e, const char *s, size_t l, napi_value *r) {\n'
        '    (void)e; g_called_mask |= (1U << 1); if (!s || !r) return 1;\n'
        '    size_t slen = (l == (size_t)-1) ? strlen(s) : l;\n'
        '    size_t c = slen < sizeof(g_last_str)-1 ? slen : sizeof(g_last_str)-1;\n'
        '    memcpy(g_last_str, s, c); g_last_str[c] = 0; g_ret.kind = 3; g_ret.s = g_last_str; *r = &g_ret; return 0;\n'
        '}\n'
        '__attribute__((visibility("default"))) int napi_create_int32(napi_env e, int32_t v, napi_value *r) {\n'
        '    (void)e; g_called_mask |= (1U << 2); if (!r) return 1; g_last_i32 = v; g_ret.kind = 1; g_ret.u32 = (uint32_t)v; *r = &g_ret; return 0;\n'
        '}\n'
        '__attribute__((visibility("default"))) int napi_create_function(napi_env e, const char *n, size_t l, napi_cb_fn cb, void *d, napi_value *r) {\n'
        '    (void)e; (void)l; (void)d; g_called_mask |= (1U << 3); if (!n || !cb || !r || g_fn_cnt >= 16) return 1;\n'
        '    snprintf(g_fns[g_fn_cnt].name, sizeof(g_fns[g_fn_cnt].name), "%s", n); g_fns[g_fn_cnt].cb = cb; g_fn_cnt++;\n'
        '    g_ret.kind = 0; *r = &g_ret; return 0;\n'
        '}\n'
        '__attribute__((visibility("default"))) int napi_set_named_property(napi_env e, napi_value o, const char *n, napi_value v) {\n'
        '    (void)e; (void)o; g_called_mask |= (1U << 4);\n'
        '    if (n && strcmp(n, "bridgeVersion") == 0 && v && v->kind == 3 && v->s)\n'
        '        snprintf(g_ver, sizeof(g_ver), "%s", v->s);\n'
        '    return 0;\n'
        '}\n'
        '__attribute__((visibility("default"))) int napi_get_cb_info(napi_env e, napi_callback_info ci, size_t *ac, napi_value *av, napi_value *th, void **d) {\n'
        '    (void)e; (void)th; (void)d; g_called_mask |= (1U << 5); if (!ci || !ac) return 1; size_t n = ci->argc < *ac ? ci->argc : *ac;\n'
        '    for (size_t i = 0; i < n; i++) av[i] = &ci->argv[i]; *ac = ci->argc; return 0;\n'
        '}\n'
        '__attribute__((visibility("default"))) int napi_get_value_uint32(napi_env e, napi_value v, uint32_t *r) {\n'
        '    (void)e; g_called_mask |= (1U << 6); if (!v || !r || v->kind != 1) return 1; *r = v->u32; return 0;\n'
        '}\n'
        '__attribute__((visibility("default"))) int napi_get_value_int64(napi_env e, napi_value v, int64_t *r) {\n'
        '    (void)e; g_called_mask |= (1U << 7); if (!v || !r || (v->kind != 4 && v->kind != 1)) return 1; *r = v->kind == 4 ? v->i64 : (int64_t)v->u32; return 0;\n'
        '}\n'
        '__attribute__((visibility("default"))) int napi_get_value_bool(napi_env e, napi_value v, bool *r) {\n'
        '    (void)e; g_called_mask |= (1U << 8); if (!v || !r || v->kind != 2) return 1; *r = v->b; return 0;\n'
        '}\n'
        '__attribute__((visibility("default"))) int napi_get_value_string_utf8(napi_env e, napi_value v, char *b, size_t cap, size_t *r) {\n'
        '    (void)e; g_called_mask |= (1U << 9); if (!v || v->kind != 3 || !v->s) return 1; size_t len = strlen(v->s);\n'
        '    if (!b && r) { *r = len; return 0; } if (!b || cap == 0) return 1;\n'
        '    size_t cp = len < cap - 1 ? len : cap - 1; memcpy(b, v->s, cp); b[cp] = 0; if (r) *r = cp; return 0;\n'
        '}\n',
        encoding="utf-8",
    )
    drv_c = ndir / "napi_ns_driver.c"
    drv_c.write_text(
        '#define _GNU_SOURCE\n'
        '#include <dirent.h>\n'
        '#include <dlfcn.h>\n'
        '#include <errno.h>\n'
        '#include <stdint.h>\n'
        '#include <stdio.h>\n'
        '#include <stdlib.h>\n'
        '#include <string.h>\n'
        'static int count_fds(void) {\n'
        '    DIR *d = opendir("/proc/self/fd"); int n = 0; if (!d) return -1;\n'
        '    struct dirent *e; while ((e = readdir(d)) != NULL) if (e->d_name[0] != \'.\') n++;\n'
        '    closedir(d); return n;\n'
        '}\n'
        'static int check_exports(void *hm) {\n'
        '    int (*rcnt)(void) = (int (*)(void))dlsym(hm, "mock_napi_reg_count");\n'
        '    const char *(*mname)(void) = (const char *(*)(void))dlsym(hm, "mock_napi_modname");\n'
        '    int (*rinit)(void) = (int (*)(void))dlsym(hm, "mock_napi_run_init");\n'
        '    const char *(*ver)(void) = (const char *(*)(void))dlsym(hm, "mock_napi_version");\n'
        '    const char *(*st)(void) = (const char *(*)(void))dlsym(hm, "mock_napi_call_status");\n'
        '    int32_t (*bh)(void) = (int32_t (*)(void))dlsym(hm, "mock_napi_call_bad_hdc");\n'
        '    int (*has)(const char *) = (int (*)(const char *))dlsym(hm, "mock_napi_has_fn");\n'
        '    int (*ex_all)(void) = (int (*)(void))dlsym(hm, "mock_napi_exercise_all_callbacks");\n'
        '    if (!rcnt || !mname || !rinit || !ver || !st || !bh || !has || !ex_all) return 10;\n'
        '    if (rcnt() != 1 || strcmp(mname(), "omnisu_mgr_napi") != 0) return 11;\n'
        '    if (rinit() != 9 || strcmp(ver(), "3.0.0") != 0) return 12;\n'
        '    const char *want[9] = {"getStatusJson","setHdcMode","upsertProfile","upsertProfileCert","setModuleEnabled","getModuleScope","mergeModuleScope","setModuleScope","verifyHap"};\n'
        '    for (int i = 0; i < 9; i++) if (!has(want[i])) return 13 + i;\n'
        '    const char *st_json = st();\n'
        '    if (!strstr(st_json, "\\"ok\\":false") || !strstr(st_json, "\\"status\\":\\"error\\"") || !strstr(st_json, "\\"error_stage\\":\\"open_ctl\\"")) return 25;\n'
        '    if (bh() != -EINVAL) return 26;\n'
        '    if (ex_all() != 0) return 27;\n'
        '    return 0;\n'
        '}\n'
        'int main(int argc, char **argv) {\n'
        '    if (argc < 5) return 1;\n'
        '    const char *mock_p = argv[1], *leg_p = argv[2], *dir_p = argv[3];\n'
        '    int test_dlmopen = atoi(argv[4]);\n'
        '    int fd0 = count_fds();\n'
        '    /* 1. RTLD_LOCAL hides libace_napi.z.so from RTLD_DEFAULT (models moduleNs_default isolation) */\n'
        '    void *hm = dlopen(mock_p, RTLD_NOW | RTLD_LOCAL);\n'
        '    if (!hm) { fprintf(stderr, "dlopen mock: %s\\n", dlerror()); return 2; }\n'
        '    void (*rst)(void) = (void (*)(void))dlsym(hm, "mock_napi_reset");\n'
        '    int (*rcnt)(void) = (int (*)(void))dlsym(hm, "mock_napi_reg_count");\n'
        '    rst();\n'
        '    void *hl = dlopen(leg_p, RTLD_NOW | RTLD_LOCAL);\n'
        '    if (!hl) { fprintf(stderr, "dlopen legacy: %s\\n", dlerror()); return 3; }\n'
        '    if (rcnt() != 0) { fprintf(stderr, "expected legacy dlsym(RTLD_DEFAULT) to miss RTLD_LOCAL mock\\n"); return 4; }\n'
        '    dlclose(hl);\n'
        '    /* 2. Direct DT_NEEDED libace_napi.z.so MUST register cleanly under RTLD_LOCAL */\n'
        '    void *hd = dlopen(dir_p, RTLD_NOW | RTLD_LOCAL);\n'
        '    if (!hd) { fprintf(stderr, "dlopen direct: %s\\n", dlerror()); return 5; }\n'
        '    int rc = check_exports(hm);\n'
        '    if (rc != 0) { fprintf(stderr, "direct RTLD_LOCAL check failed rc=%d\\n", rc); return rc; }\n'
        '    dlclose(hd);\n'
        '    dlclose(hm);\n'
        '    /* 3. Optional fresh glibc linker namespace dlmopen(LM_ID_NEWLM) check */\n'
        '    int ns_ok = 0;\n'
        '    if (test_dlmopen) {\n'
        '        /* Even with libace_napi.z.so RTLD_GLOBAL in LM_ID_BASE, legacy dlsym(RTLD_DEFAULT) in LM_ID_NEWLM must miss */\n'
        '        void *hg = dlopen(mock_p, RTLD_NOW | RTLD_GLOBAL);\n'
        '        if (!hg) { fprintf(stderr, "dlopen mock global: %s\\n", dlerror()); return 28; }\n'
        '        void (*grst)(void) = (void (*)(void))dlsym(hg, "mock_napi_reset");\n'
        '        int (*grcnt)(void) = (int (*)(void))dlsym(hg, "mock_napi_reg_count");\n'
        '        grst();\n'
        '        void *hln = dlmopen(LM_ID_NEWLM, leg_p, RTLD_NOW | RTLD_LOCAL);\n'
        '        if (!hln) { fprintf(stderr, "dlmopen legacy: %s\\n", dlerror()); return 29; }\n'
        '        if (grcnt() != 0) { fprintf(stderr, "expected legacy dlmopen to miss base RTLD_GLOBAL mock\\n"); return 31; }\n'
        '        dlclose(hln);\n'
        '        dlclose(hg);\n'
        '        void *hn = dlmopen(LM_ID_NEWLM, dir_p, RTLD_NOW | RTLD_LOCAL);\n'
        '        if (!hn) { fprintf(stderr, "dlmopen direct: %s\\n", dlerror()); return 30; }\n'
        '        rc = check_exports(hn);\n'
        '        if (rc != 0) { fprintf(stderr, "direct LM_ID_NEWLM check failed rc=%d\\n", rc); return 40 + rc; }\n'
        '        dlclose(hn);\n'
        '        ns_ok = 1;\n'
        '    }\n'
        '    int fd_delta = count_fds() - fd0;\n'
        '    if (fd_delta != 0) { fprintf(stderr, "fd leak: %d\\n", fd_delta); return 50; }\n'
        '    printf("OMNISU_NAPI_NS_TEST_PASS legacy_missed=1 direct_local=1 all10_syms=1 dlmopen=%d fd_delta=%d\\n", ns_ok, fd_delta);\n'
        '    return 0;\n'
        '}\n',
        encoding="utf-8",
    )

    mock_so = ndir / "libace_napi.z.so"
    leg_so = ndir / "libomnisu_mgr_napi_legacy.so"
    dir_so = ndir / "libomnisu_mgr_napi_direct.so"
    drv_bin = ndir / "napi_ns_driver"
    host_lib = clang.parent.parent / "lib/x86_64-unknown-linux-gnu"
    rpath = [f"-Wl,-rpath,{host_lib}"] if host_lib.is_dir() else []
    ndir_rpath = [f"-Wl,-rpath,{ndir}", *rpath]
    env = det_env(env_dir)
    z_defs = [] if any(f.startswith("-fsanitize=") for f in flags) else ["-Wl,-z,defs"]
    run_cmd([clang, "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
             "-Wl,-soname,libace_napi.z.so", "-Wl,-z,relro,-z,now",
             *flags, *rpath, mock_c, "-o", mock_so], env=env)
    run_cmd([clang, "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
             "-DOMNISU_MGR_DIRECT_NAPI=0", *z_defs, "-Wl,-z,relro,-z,now",
             f"-I{inc}", f"-I{mgr_inc}", *flags, *rpath, mgr_src, "-ldl", "-o", leg_so], env=env)
    run_cmd([clang, "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
             "-DOMNISU_MGR_DIRECT_NAPI=1", *z_defs, "-Wl,-z,relro,-z,now",
             f"-I{inc}", f"-I{mgr_inc}", *flags, *ndir_rpath, mgr_src, mock_so, "-o", dir_so], env=env)
    run_cmd([clang, "-std=c11", "-Wall", "-Wextra", "-Werror",
             *flags, *rpath, drv_c, "-ldl", "-o", drv_bin], env=env)
    out = run_cmd([drv_bin, mock_so, leg_so, dir_so, "1" if allow_dlmopen else "0"],
                  env=det_env(env_dir, extra_env)).strip()
    if "OMNISU_NAPI_NS_TEST_PASS" not in out or "fd_delta=0" not in out:
        raise AssertionError(f"NAPI namespace test failed: {out}")
    return out


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def det_env(tmp_dir: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    tmp_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    env["TZ"] = "UTC"
    env["TMPDIR"] = str(tmp_dir)
    env["ZERO_AR_DATE"] = "1"
    env["SOURCE_DATE_EPOCH"] = "1764547200"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra:
        env.update(extra)
    return env


def run_cmd(cmd: list[str | Path], *, env: dict[str, str] | None = None, allow_rc: tuple[int, ...] = (0,)) -> str:
    argv = [str(c) for c in cmd]
    proc = subprocess.run(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if proc.returncode not in allow_rc:
        raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(argv)}\n{proc.stdout}")
    return proc.stdout


def collect_dynamic_exports(elf_path: Path, readelf: Path, *, require_unversioned: bool = False) -> set[str]:
    """Read exported GLOBAL/WEAK DEFAULT/PROTECTED dynamic symbols from an AArch64 ELF64 ET_DYN."""
    hdr = run_cmd([readelf, "-h", elf_path])
    if "ELF64" not in hdr or "little endian" not in hdr:
        raise AssertionError(f"Library {elf_path.name} must be ELF64 little-endian")
    if "DYN (" not in hdr or "AArch64" not in hdr:
        raise AssertionError(f"Library {elf_path.name} must be AArch64 ET_DYN shared object")
    out = run_cmd([readelf, "--dyn-syms", "-W", elf_path])
    exports: set[str] = set()
    for ln in out.splitlines():
        parts = ln.split()
        if (
            len(parts) >= 8
            and parts[0].endswith(":")
            and parts[0][:-1].isdigit()
            and parts[6] not in ("UND", "ABS")
            and parts[4] in ("GLOBAL", "WEAK")
            and parts[5] in ("DEFAULT", "PROTECTED")
        ):
            raw_sym = parts[7]
            if require_unversioned and "@" in raw_sym:
                continue
            base = raw_sym.split("@")[0]
            if base:
                exports.add(base)
    return exports


def resolve_donor_napi_lib(explicit: str | None, *, require: bool = False, home: Path | None = None) -> Path | None:
    """Resolve real device libace_napi.z.so from explicit flag, env, or known host paths."""
    if explicit:
        p = Path(explicit).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"OHOS libace_napi.z.so not found at {p}")
        return p
    env_p = os.environ.get("OMNISU_OHOS_NAPI_LIB", "").strip()
    if env_p:
        p = Path(env_p).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"OMNISU_OHOS_NAPI_LIB not found at {p}")
        return p
    if require:
        raise FileNotFoundError("No donor libace_napi.z.so found; pass --ohos-napi-lib or set OMNISU_OHOS_NAPI_LIB")
    return None


def resolve_donor_musl(explicit: str | None, *, require: bool = False, home: Path | None = None) -> Path | None:
    """Resolve real device ld-musl-aarch64.so.1 from explicit flag, env, or known host paths."""
    if explicit:
        p = Path(explicit).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"OHOS donor ld-musl-aarch64.so.1 not found at {p}")
        return p
    env_p = os.environ.get("OMNISU_OHOS_LD_MUSL", "").strip()
    if env_p:
        p = Path(env_p).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"OMNISU_OHOS_LD_MUSL not found at {p}")
        return p
    if require:
        raise FileNotFoundError("No donor ld-musl-aarch64.so.1 found; pass --ohos-ld-musl or set OMNISU_OHOS_LD_MUSL")
    return None


def _run_host_suite_once(out_bin: Path, vm_so: Path, rt_so: Path, tmp_dir: Path, extra_env: dict[str, str], mname: str) -> str:
    run_env = dict(extra_env)
    run_env["ARKPOSED_DEMO_VM_SO"] = str(vm_so)
    run_env["ARKPOSED_DEMO_RT_SO"] = str(rt_so)
    out = run_cmd([out_bin], env=det_env(tmp_dir, run_env)).strip()
    if "OMNISU_HOST_SUITE_PASS" not in out and "ALL_PASS" not in out:
        raise AssertionError(f"Host test {mname} failed: {out}")
    if "fd_delta=0" not in out:
        raise AssertionError(f"Host test {mname} leaked FDs: {out}")
    return out


def schedule_host_3mode_compiles(
    repo_root: Path,
    llvm_root: Path,
    work_dir: Path,
    *,
    pool: ThreadPoolExecutor,
) -> dict[str, object]:
    """Queue 3-mode host sanitizer object compiles in critical-path order (TSan first)."""
    clang = llvm_root / "bin/clang"
    host_lib = llvm_root / "lib/x86_64-unknown-linux-gnu"
    host_srcs = [
        repo_root / "tests/test_omnisu_host_suite.c",
        repo_root / "arkposed/arkposed_runtime.c",
        repo_root / "arkposed/arkposed_dual_track.c",
        repo_root / "userspace/omnisu_stage_erofs.c",
        repo_root / "spawnisk/spawnisk_elf_plt.c",
        repo_root / "spawnisk/spawnisk_arm64_bridge.c",
        repo_root / "spawnisk/spawnisk_loader.c",
        repo_root / "manager-app/entry/src/main/cpp/omnisu_mgr_napi.c",
    ]
    demo_vm_src = repo_root / "tests/libarkposed_demo_vm.c"
    demo_rt_src = repo_root / "tests/libarkposed_demo_runtime.c"
    inc = repo_root / "include"
    spw_inc = repo_root / "spawnisk"
    mgr_inc = repo_root / "manager-app/entry/src/main/cpp"
    rpath = [f"-Wl,-rpath,{host_lib}"] if host_lib.is_dir() else []

    # Schedule TSan first (longest critical-path run); emit report keys in canonical order.
    # LLVM officially recommends -O2 -g -fno-omit-frame-pointer for ThreadSanitizer.
    modes = [
        ("tsan", ["-O2", "-g", "-fno-omit-frame-pointer", "-fsanitize=thread", "-pthread"],
         {"TSAN_OPTIONS": "halt_on_error=1"}),
        ("asan_ubsan_lsan", ["-O1", "-g", "-fno-omit-frame-pointer", "-fsanitize=address,undefined", "-pthread"],
         {"ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1", "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1"}),
        ("normal", ["-O2", "-D_FORTIFY_SOURCE=3", "-pthread"], {}),
    ]

    mode_meta: dict[str, dict[str, object]] = {}
    vm_futs: dict[str, Future[str]] = {}
    obj_futs: dict[str, list[tuple[Path, Future[str]]]] = {}
    ns_futs: dict[str, Future[str]] = {}

    for mname, flags, extra_env in modes:
        mdir = work_dir / f"host_{mname}"
        obj_d = mdir / "obj"
        env_d = mdir / "env"
        obj_d.mkdir(parents=True, exist_ok=True)
        env = det_env(env_d)
        vm_so = mdir / "libarkposed_demo_vm.so"
        rt_so = mdir / "libarkposed_demo_runtime.so"
        out_bin = mdir / f"test_omnisu_host_{mname}"
        dso_rpath = [f"-Wl,-rpath,{mdir}", *rpath]
        mode_meta[mname] = {
            "mdir": mdir,
            "env": env,
            "flags": flags,
            "extra_env": extra_env,
            "vm_so": vm_so,
            "rt_so": rt_so,
            "out_bin": out_bin,
            "dso_rpath": dso_rpath,
        }
        m_objs: list[tuple[Path, Future[str]]] = []
        for s_idx, sf in enumerate(host_srcs):
            op = obj_d / f"{s_idx:02d}_{sf.stem}.o"
            extra_defs = ["-DOMNISU_COMPILE_TEST=1"]
            fut = pool.submit(
                run_cmd,
                [clang, "-std=c11", "-Wall", "-Wextra", "-Werror",
                 f"-I{inc}", f"-I{spw_inc}", f"-I{mgr_inc}", *extra_defs, *flags, "-c", sf, "-o", op],
                env=env,
            )
            m_objs.append((op, fut))
        obj_futs[mname] = m_objs
        vm_futs[mname] = pool.submit(
            run_cmd,
            [clang, "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
             "-Wl,-soname,libarkposed_demo_vm.so", f"-I{inc}", *flags, *rpath, demo_vm_src, "-o", vm_so],
            env=env,
        )
        ns_futs[mname] = pool.submit(
            run_host_napi_namespace_test,
            repo_root, clang, flags, mdir, mdir / "env_ns", extra_env, mname == "normal",
        )

    return {
        "clang": clang,
        "inc": inc,
        "demo_rt_src": demo_rt_src,
        "modes": modes,
        "mode_meta": mode_meta,
        "vm_futs": vm_futs,
        "obj_futs": obj_futs,
        "ns_futs": ns_futs,
    }


def launch_host_3mode_runs(
    state: dict[str, object],
    *,
    pool: ThreadPoolExecutor,
    tsan_runs: int = 1,
) -> dict[str, list[Future[str]]]:
    """Link each mode as its objects complete and enqueue test runs immediately."""
    clang: Path = state["clang"]  # type: ignore[assignment]
    inc: Path = state["inc"]  # type: ignore[assignment]
    demo_rt_src: Path = state["demo_rt_src"]  # type: ignore[assignment]
    modes = state["modes"]  # type: ignore[assignment]
    mode_meta = state["mode_meta"]  # type: ignore[assignment]
    vm_futs = state["vm_futs"]  # type: ignore[assignment]
    obj_futs = state["obj_futs"]  # type: ignore[assignment]

    run_futs: dict[str, list[Future[str]]] = {}
    for mname, _, _ in modes:
        meta = mode_meta[mname]
        vm_futs[mname].result()
        rt_fut = pool.submit(
            run_cmd,
            [clang, "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
             "-Wl,-soname,libarkposed_demo_runtime.so", "-Wl,-z,relro,-z,now",
             f"-I{inc}", *meta["flags"], *meta["dso_rpath"], demo_rt_src, meta["vm_so"], "-o", meta["rt_so"]],
            env=meta["env"],
        )
        ordered_objs: list[Path] = []
        for op, fut in obj_futs[mname]:
            fut.result()
            ordered_objs.append(op)
        bin_fut = pool.submit(
            run_cmd,
            [clang, "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wl,--export-dynamic",
             *meta["flags"], *meta["dso_rpath"], *ordered_objs, "-ldl", "-o", meta["out_bin"]],
            env=meta["env"],
        )
        rt_fut.result()
        bin_fut.result()
        iters = tsan_runs if mname == "tsan" else 1
        futs: list[Future[str]] = []
        for idx in range(iters):
            tmp_run = meta["mdir"] / f"run_tmp_{idx}"
            futs.append(pool.submit(
                _run_host_suite_once,
                meta["out_bin"], meta["vm_so"], meta["rt_so"], tmp_run, meta["extra_env"], mname,
            ))
        run_futs[mname] = futs
    return run_futs


def collect_host_3mode_results(
    state: dict[str, object],
    run_futs: dict[str, list[Future[str]]],
    *,
    tsan_runs: int = 1,
) -> dict[str, str]:
    ns_futs = state["ns_futs"]  # type: ignore[assignment]
    results: dict[str, str] = {}
    for mname in ("normal", "asan_ubsan_lsan", "tsan"):
        outs = [f.result() for f in run_futs[mname]]
        ns_out = ns_futs[mname].result()
        if mname == "tsan" and tsan_runs > 1:
            results[mname] = f"{outs[0]} (runs={len(outs)}/{tsan_runs}) | {ns_out}"
        else:
            results[mname] = f"{outs[0]} | {ns_out}"
    return results


def audit_ohos_elf(
    name: str,
    elf_path: Path,
    unstripped_objs: list[Path],
    llvm_bin: Path,
    *,
    is_shared: bool,
    expected_needed: list[str],
    sdk_libc_syms: set[str] | None = None,
    donor_musl_syms: set[str] | None = None,
    extra_dep_syms: set[str] | None = None,
    ohos_napi_lib: Path | None = None,
) -> dict[str, object]:
    readelf = llvm_bin / "llvm-readelf"
    objdump = llvm_bin / "llvm-objdump"
    nm = llvm_bin / "llvm-nm"

    hdr = run_cmd([readelf, "-h", elf_path])
    phdr = run_cmd([readelf, "-Wl", elf_path])
    dyn = run_cmd([readelf, "-Wd", elf_path], allow_rc=(0, 1))
    notes = run_cmd([readelf, "-n", elf_path], allow_rc=(0, 1))
    dynsyms = run_cmd([readelf, "--dyn-syms", "-W", elf_path], allow_rc=(0, 1))
    dis = run_cmd([objdump, "-d", elf_path])
    raw = elf_path.read_bytes()

    if "ELF64" not in hdr or "little endian" not in hdr or "AArch64" not in hdr:
        raise AssertionError(f"{name}: not ELF64 little-endian AArch64")
    if has_exact_textrel(dyn):
        raise AssertionError(f"{name}: TEXTREL present")
    check_elf64_phdr_security(raw, phdr, name)
    if not has_exact_bind_now(dyn):
        raise AssertionError(f"{name}: missing exact whole-word BIND_NOW / FLAGS_1 NOW")
    if "NT_GNU_BUILD_ID" in notes:
        raise AssertionError(f"{name}: unexpected GNU build-id note (--build-id=none required)")
    bti_note, pac_note, bti, pac = assert_bti_pac_dual(name, notes, dis, raw)
    if has_exact_pac_plt(dyn):
        raise AssertionError(f"{name}: forbidden AARCH64_PAC_PLT")
    check_host_path_leak(raw, name)

    for obj_p in unstripped_objs:
        u_nm = run_cmd([nm, "-a", obj_p], allow_rc=(0, 1))
        for ln in u_nm.splitlines():
            if "__emutls" in ln:
                raise AssertionError(f"{name}: forbidden emutls symbol in {obj_p.name}: {ln.strip()}")
            parts = ln.split()
            if len(parts) >= 2 and parts[0] in ("U", "w"):
                sym_base = parts[1].split("@")[0]
                if sym_base in FORBIDDEN_UNDEF_SYMS:
                    raise AssertionError(
                        f"{name}: forbidden undefined symbol '{sym_base}' in object {obj_p.name}"
                    )

    undef_raw_syms: set[str] = set()
    undef_base_syms: set[str] = set()
    required_und_syms: set[str] = set()
    weak_und_syms: set[str] = set()
    undef_sym_meta: dict[str, tuple[str, str]] = {}
    for ln in dynsyms.splitlines():
        parts = ln.split()
        if len(parts) >= 8 and parts[0].endswith(":") and parts[0][:-1].isdigit() and parts[6] == "UND":
            raw_sym = parts[7]
            if "@GLIBC" in raw_sym:
                raise AssertionError(f"{name}: forbidden GLIBC-versioned UND symbol {raw_sym}")
            base = raw_sym.split("@")[0]
            if base in FORBIDDEN_UNDEF_SYMS:
                raise AssertionError(f"{name}: forbidden UND {base}")
            undef_raw_syms.add(raw_sym)
            undef_base_syms.add(base)
            undef_sym_meta[base] = (parts[3], parts[4])
            if parts[4] == "WEAK":
                weak_und_syms.add(base)
            else:
                required_und_syms.add(base)

    needed = re.findall(r"Shared library:\s*\[([^\]]+)\]", dyn)
    if sorted(needed) != sorted(expected_needed):
        raise AssertionError(
            f"{name}: unexpected DT_NEEDED {needed} (expected {expected_needed})"
        )

    interp_m = re.search(r"Requesting program interpreter:\s*([^\]]+)\]", phdr)
    interp = interp_m.group(1).strip() if interp_m else "none"
    if not is_shared and interp != "/lib/ld-musl-aarch64.so.1":
        raise AssertionError(f"{name}: unexpected interpreter '{interp}'")

    extra_pool = extra_dep_syms or set()
    sdk_missing: int | None = None
    if sdk_libc_syms is not None:
        miss_sdk = sorted(required_und_syms - (sdk_libc_syms | extra_pool))
        if miss_sdk:
            raise AssertionError(f"{name}: UND symbols missing from OHOS SDK libc.so + deps: {miss_sdk}")
        sdk_missing = 0

    donor_missing: int | None = None
    donor_missing_weak: int | None = None
    if donor_musl_syms is not None:
        allowed_donor = donor_musl_syms | extra_pool
        miss_dev = sorted(required_und_syms - allowed_donor)
        if miss_dev:
            raise AssertionError(f"{name}: UND symbols missing from donor ld-musl-aarch64.so.1 + deps: {miss_dev}")
        donor_missing = 0
        donor_missing_weak = len(weak_und_syms - allowed_donor)

    napi_extra: dict[str, object] = {}
    if is_shared:
        dyn_test_syms = sorted(
            s for s in collect_dynamic_exports(elf_path, readelf)
            if "test_set_" in s or "_test" in s
        )
        if dyn_test_syms:
            raise AssertionError(f"{name}: forbidden test symbols exported in production build: {dyn_test_syms}")
        nm_d_out = run_cmd([nm, "-D", "--defined-only", elf_path], allow_rc=(0, 1))
        nm_test_syms = [ln.strip() for ln in nm_d_out.splitlines() if "test_set_" in ln or "_test" in ln]
        if nm_test_syms:
            raise AssertionError(f"{name}: llvm-nm -D found test symbols in production build: {nm_test_syms}")

    if name == "libomnisu_mgr_napi.so":
        if needed != ["libace_napi.z.so", "libc.so"]:
            raise AssertionError(
                f"{name}: expected DT_NEEDED ['libace_napi.z.so', 'libc.so'], got {needed}"
            )
        if "dlsym" in undef_base_syms or "dlvsym" in undef_base_syms:
            raise AssertionError(
                f"{name}: forbidden UND dlsym/dlvsym (must directly link libace_napi.z.so, not dlsym(RTLD_DEFAULT))"
            )
        missing_napi = [s for s in REQUIRED_OHOS_NAPI_SYMS if s not in undef_base_syms]
        if missing_napi:
            raise AssertionError(f"{name}: missing direct N-API UND symbols: {missing_napi}")
        bad_napi = [
            f"{s}:{undef_sym_meta[s]}" for s in REQUIRED_OHOS_NAPI_SYMS
            if undef_sym_meta.get(s) != ("FUNC", "GLOBAL")
        ]
        if bad_napi:
            raise AssertionError(f"{name}: required N-API UND symbols must be FUNC GLOBAL: {bad_napi}")
        versioned_napi = [r for r in undef_raw_syms if r.split("@")[0] in REQUIRED_OHOS_NAPI_SYMS and "@" in r]
        if versioned_napi:
            raise AssertionError(f"{name}: unexpected versioned N-API UND symbols: {versioned_napi}")
        if ohos_napi_lib is not None:
            ref_dyn = run_cmd([readelf, "-Wd", ohos_napi_lib])
            soname_m = re.search(r"Library soname:\s*\[([^\]]+)\]", ref_dyn)
            if not (soname_m and soname_m.group(1) == "libace_napi.z.so"):
                raise AssertionError(
                    f"{name}: donor {ohos_napi_lib.name} unexpected SONAME: {soname_m.group(1) if soname_m else 'none'}"
                )
            exported_global = collect_dynamic_exports(ohos_napi_lib, readelf, require_unversioned=True)
            ref_syms = run_cmd([readelf, "--dyn-syms", "-W", ohos_napi_lib])
            exported_funcs: set[str] = set()
            for rln in ref_syms.splitlines():
                rp = rln.split()
                if (len(rp) >= 8 and rp[6] != "UND" and rp[3] == "FUNC"
                        and rp[4] in ("GLOBAL", "WEAK") and rp[5] in ("DEFAULT", "PROTECTED")
                        and "@" not in rp[7]):
                    exported_funcs.add(rp[7])
            missing_ref = [s for s in REQUIRED_OHOS_NAPI_SYMS if s not in (exported_global & exported_funcs)]
            if missing_ref:
                raise AssertionError(f"{name}: donor {ohos_napi_lib.name} missing unversioned exports: {missing_ref}")
        napi_extra = {
            "napi_direct_link": True,
            "napi_undef_syms": sorted(REQUIRED_OHOS_NAPI_SYMS),
            "napi_donor_closure_checked": ohos_napi_lib is not None,
        }

    return {
        "name": name,
        "kind": "shared_lib" if is_shared else "pie_exec",
        "bytes": len(raw),
        "sha256": sha256_file(elf_path),
        "interp": interp,
        "dt_needed": needed,
        "und_count": len(undef_base_syms),
        "chmod_und": 0,
        "fchmod_und": 0,
        "bti_note": bti_note,
        "pac_note": pac_note,
        "bti_insns": bti,
        "pac_insns": pac,
        "sdk_libc_missing_und": sdk_missing,
        "donor_musl_checked": donor_musl_syms is not None,
        "donor_musl_missing_und": donor_missing,
        "donor_musl_missing_weak_und": donor_missing_weak,
        "full_relro": True,
        "bind_now": True,
        "textrel": 0,
        "rwx": 0,
        **napi_extra,
    }


def resolve_toolchain(args: argparse.Namespace) -> tuple[Path, list[str], Path, Path]:
    llvm_root_raw = args.llvm_root or os.environ.get("OMNISU_LLVM_ROOT")
    if llvm_root_raw:
        llvm_root = Path(llvm_root_raw).expanduser().resolve()
    else:
        clang_bin = shutil.which("clang")
        if not clang_bin:
            raise FileNotFoundError("Clang not found; pass --llvm-root or set OMNISU_LLVM_ROOT")
        llvm_root = Path(clang_bin).resolve().parent.parent
    if not (llvm_root / "bin/clang").is_file():
        raise FileNotFoundError(f"Clang binary not found under llvm-root: {llvm_root}")

    sysroot_raw = args.ohos_sysroot or os.environ.get("OMNISU_OHOS_SYSROOT")
    if not sysroot_raw:
        raise FileNotFoundError(
            "OHOS sysroot not specified; pass --ohos-sysroot or set OMNISU_OHOS_SYSROOT"
        )
    sysroot = Path(sysroot_raw).expanduser().resolve()
    inc_flags: list[str] = []
    if (sysroot / "usr/include/aarch64-linux-ohos").is_dir():
        inc_flags.append(f"-isystem{sysroot / 'usr/include/aarch64-linux-ohos'}")
    if (sysroot / "usr/include").is_dir():
        inc_flags.append(f"-isystem{sysroot / 'usr/include'}")
    if not inc_flags:
        raise FileNotFoundError(
            f"OHOS musl headers not found under sysroot {sysroot}; pass --ohos-sysroot"
        )

    libc_so = Path(args.ohos_libc).expanduser().resolve() if args.ohos_libc else (
        sysroot / "usr/lib/aarch64-linux-ohos/libc.so"
    )
    if not libc_so.is_file():
        raise FileNotFoundError(f"OHOS libc.so not found at {libc_so}")

    builtins = llvm_root / "lib/clang/18/lib/aarch64-unknown-linux-musl/libclang_rt.builtins.a"
    if not builtins.is_file():
        builtins = llvm_root / "lib/clang/18/lib/linux/libclang_rt.builtins-aarch64.a"
    if not builtins.is_file():
        matches = sorted((llvm_root / "lib/clang").glob("*/lib/*/*builtins*aarch64*.a"))
        if not matches:
            matches = sorted((llvm_root / "lib/clang").glob("*/lib/aarch64*/*builtins*.a"))
        if not matches:
            raise FileNotFoundError(f"AArch64 compiler-rt builtins not found under {llvm_root}")
        builtins = matches[0]
    return llvm_root, inc_flags, libc_so, builtins


def _link_and_strip(
    link_cmd: list[str | Path],
    strip: Path,
    out_path: Path,
    env: dict[str, str],
) -> Path:
    run_cmd(link_cmd, env=env)
    run_cmd([strip, "--strip-unneeded", out_path], env=env)
    out_path.chmod(0o755)
    return out_path


def main() -> int:
    default_jobs = min(8, os.cpu_count() or 4)
    ap = argparse.ArgumentParser(description="Build OmniSU OHOS AArch64 binaries + run 3-mode host sanitizer gates.")
    ap.add_argument("--out-dir", required=True, help="Output directory for verified binaries and gate JSON.")
    ap.add_argument("--work-dir", help="Scratch directory on NVMe (defaults to <out-dir>/../.scratch/userspace_bld).")
    ap.add_argument("--llvm-root", help="Path to Clang/LLVM 18+ toolchain root.")
    ap.add_argument("--ohos-sysroot", help="Path to OpenHarmony native sysroot.")
    ap.add_argument("--ohos-libc", help="Optional explicit libc.so link stub/donor path.")
    ap.add_argument("--ohos-ld-musl", help="Optional explicit donor ld-musl-aarch64.so.1 path for live symbol closure.")
    ap.add_argument("--require-donor-musl", action="store_true", help="Fail if no donor ld-musl-aarch64.so.1 is found.")
    ap.add_argument("--ohos-napi-lib", help="Optional explicit OHOS libace_napi.z.so path to verify SONAME & unversioned export closure.")
    ap.add_argument("--require-donor-napi", action="store_true", help="Fail if no donor libace_napi.z.so is found.")
    ap.add_argument("--jobs", type=int, default=default_jobs, help=f"Parallel worker count (default: {default_jobs}).")
    ap.add_argument("--tsan-runs", type=int, default=1, help="Number of host TSan stress runs (default: 1).")
    args = ap.parse_args()

    if args.jobs < 1:
        ap.error("--jobs must be >= 1")
    if args.tsan_runs < 1:
        ap.error("--tsan-runs must be >= 1")

    t_start = time.monotonic()
    repo_root = Path(__file__).resolve().parent.parent
    out_dir = Path(args.out_dir).resolve()
    work_base = Path(args.work_dir).resolve() if args.work_dir else (out_dir.parent / ".scratch/userspace_bld")
    out_dir.mkdir(parents=True, exist_ok=True)
    work_base.mkdir(parents=True, exist_ok=True)

    llvm_root, musl_inc_flags, libc_so, builtins = resolve_toolchain(args)
    llvm_bin = llvm_root / "bin"
    clang = llvm_bin / "clang"
    strip = llvm_bin / "llvm-strip"
    readelf = llvm_bin / "llvm-readelf"
    clang_inc_matches = sorted((llvm_root / "lib/clang").glob("*/include"))
    if not clang_inc_matches:
        raise FileNotFoundError(f"Clang resource include directory not found under {llvm_root / 'lib/clang'}")
    clang_inc = clang_inc_matches[0]

    donor_musl = resolve_donor_musl(args.ohos_ld_musl, require=args.require_donor_musl)
    ohos_napi_lib = resolve_donor_napi_lib(args.ohos_napi_lib, require=args.require_donor_napi)

    shlib_targets = [
        ("libspawnisk_demo_target.z.so", [repo_root / "tests/libspawnisk_demo_target.c"], [], [], []),
        ("libappspawn_spawnisk.z.so", [
            repo_root / "spawnisk/spawnisk_elf_plt.c",
            repo_root / "spawnisk/spawnisk_arm64_bridge.c",
            repo_root / "spawnisk/spawnisk_loader.c",
        ], [f"-I{repo_root / 'spawnisk'}"], [], []),
        ("sample_spawnisk_entry.so", [repo_root / "tests/sample_spawnisk_mod.c"], [], [], []),
        ("libarkposed_core.z.so", [
            repo_root / "arkposed/arkposed_runtime.c",
            repo_root / "arkposed/arkposed_dual_track.c",
        ], [], [], []),
        ("libarkposed_demo_vm.z.so", [repo_root / "tests/libarkposed_demo_vm.c"], [], [], []),
        ("libarkposed_demo_runtime.z.so", [repo_root / "tests/libarkposed_demo_runtime.c"],
         ["-fno-optimize-sibling-calls"], ["libarkposed_demo_vm.z.so"], ["-Wl,--pack-dyn-relocs=android"]),
        ("libomnisu_mgr_napi.so", [
            repo_root / "manager-app/entry/src/main/cpp/omnisu_mgr_napi.c",
        ], [f"-I{repo_root / 'manager-app/entry/src/main/cpp'}", "-DOMNISU_MGR_DIRECT_NAPI=1"],
         [], ["__NAPI_STUB__"]),
    ]

    exe_targets = [
        ("omnisu", [
            repo_root / "userspace/ohos_crt_start.c",
            repo_root / "userspace/omnisu_stage_erofs.c",
            repo_root / "userspace/omnisu_phase2.c",
            repo_root / "userspace/omnisu.c",
        ], [], [], []),
        ("omnisud", [
            repo_root / "userspace/ohos_crt_start.c",
            repo_root / "userspace/omnisu_stage_erofs.c",
            repo_root / "userspace/omnisu_phase2.c",
            repo_root / "userspace/omnisu.c",
        ], ["-DOMNISU_BIN_IS_DAEMON=1"], [], []),
        ("omnisu_ondevice_test", [
            repo_root / "userspace/ohos_crt_start.c",
            repo_root / "userspace/omnisu_stage_erofs.c",
            repo_root / "tests/omnisu_ondevice_test.c",
        ], [], [], []),
        ("spawnisk_ondevice_test", [
            repo_root / "userspace/ohos_crt_start.c",
            repo_root / "tests/spawnisk_plugin_test.c",
        ], [f"-I{repo_root / 'spawnisk'}"], ["libspawnisk_demo_target.z.so"],
         ["-Wl,--export-dynamic", "-Wl,-rpath,$ORIGIN:/lib"]),
        ("arkposed_mgr_ondevice_test", [
            repo_root / "userspace/ohos_crt_start.c",
            repo_root / "tests/arkposed_mgr_ondevice_test.c",
        ], [], [], ["-Wl,--export-dynamic", "-Wl,-rpath,$ORIGIN:/lib"]),
    ]

    # Use unequal-length round directory names so any missing -ffile-prefix-map fails R1 == R2 immediately.
    round_dirs = {1: "r1", 2: "r2_det_verify"}

    td = Path(tempfile.mkdtemp(prefix="omnisu_det_", dir=str(work_base)))
    try:
        pool = ThreadPoolExecutor(max_workers=args.jobs)
        pool_failed = False
        try:
            # Queue host sanitizer compiles first (TSan is on the critical path) so they start at t=0.
            host_state = schedule_host_3mode_compiles(repo_root, llvm_root, td, pool=pool)

            # Submit OHOS cross-compile object builds and stub synthesis alongside export parsing.
            sdk_syms_fut = pool.submit(collect_dynamic_exports, libc_so, readelf)
            donor_syms_fut = (
                pool.submit(collect_dynamic_exports, donor_musl, readelf)
                if donor_musl is not None else None
            )
            napi_syms_fut = (
                pool.submit(collect_dynamic_exports, ohos_napi_lib, readelf, require_unversioned=True)
                if ohos_napi_lib is not None else None
            )

            round_envs: dict[int, dict[str, str]] = {}
            round_bins: dict[int, Path] = {}
            stub_futs: dict[int, Future[Path]] = {}
            shlib_obj_futs: dict[tuple[int, str], list[tuple[Path, Future[str]]]] = {}
            exe_obj_futs: dict[tuple[int, str], list[tuple[Path, Future[str]]]] = {}

            for r_idx, r_name in round_dirs.items():
                rd = td / r_name
                obj_d = rd / "obj"
                bin_d = rd / "bin"
                obj_d.mkdir(parents=True, exist_ok=True)
                bin_d.mkdir(parents=True, exist_ok=True)
                env = det_env(rd / "env")
                round_envs[r_idx] = env
                round_bins[r_idx] = bin_d

                stub_futs[r_idx] = pool.submit(
                    build_ohos_ace_napi_link_stub,
                    clang, strip, rd / "napi_stub", det_env(rd / "env_stub"),
                )

                pmaps = [
                    f"-ffile-prefix-map={rd}=/omnisu_bld",
                    f"-ffile-prefix-map={repo_root}=/omnisu_src",
                    f"-ffile-prefix-map={Path.home()}=/omnisu_ext",
                    "-fno-ident", "-g0",
                ]
                base_cf: list[str | Path] = [
                    clang, "--target=aarch64-linux-ohos",
                    "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-macro-redefined",
                    "-ffunction-sections", "-fdata-sections",
                    "-mbranch-protection=pac-ret+b-key+bti", "-fno-emulated-tls",
                    "-D__OHOS__=1", "-D_GNU_SOURCE", "-DNDEBUG",
                    "-nostdinc", f"-isystem{clang_inc}", *musl_inc_flags,
                    f"-I{repo_root / 'include'}", *pmaps,
                ]

                for sname, ssrcs, sex_cf, _, _ in shlib_targets:
                    entries: list[tuple[Path, Future[str]]] = []
                    for s_idx, sf in enumerate(ssrcs):
                        op = obj_d / f"{sname}_{s_idx:02d}_{sf.stem}.o"
                        fut = pool.submit(run_cmd, [*base_cf, "-fPIC", *sex_cf, "-c", sf, "-o", op], env=env)
                        entries.append((op, fut))
                    shlib_obj_futs[(r_idx, sname)] = entries

                for ename, esrcs, eex_cf, _, _ in exe_targets:
                    entries = []
                    for s_idx, sf in enumerate(esrcs):
                        op = obj_d / f"{ename}_{s_idx:02d}_{sf.stem}.o"
                        fut = pool.submit(run_cmd, [*base_cf, *eex_cf, "-fPIE", "-c", sf, "-o", op], env=env)
                        entries.append((op, fut))
                    exe_obj_futs[(r_idx, ename)] = entries

            # Link and launch 3-mode host sanitizer runs so they execute in parallel with OHOS linking/audits.
            host_run_futs = launch_host_3mode_runs(host_state, pool=pool, tsan_runs=args.tsan_runs)

            rounds: dict[int, dict[str, tuple[Path, list[Path]]]] = {1: {}, 2: {}}
            # Wave 1: shared libraries with no sibling dependencies.
            wave1_futs: dict[tuple[int, str], tuple[Future[Path], list[Path]]] = {}
            for r_idx in (1, 2):
                napi_stub = stub_futs[r_idx].result()
                env = round_envs[r_idx]
                bin_d = round_bins[r_idx]
                for sname, _, _, sdeps, sex_ld in shlib_targets:
                    if sdeps:
                        continue
                    ordered_objs = []
                    for op, fut in shlib_obj_futs[(r_idx, sname)]:
                        fut.result()
                        ordered_objs.append(op)
                    resolved_ld = [str(napi_stub) if x == "__NAPI_STUB__" else x for x in sex_ld]
                    sp = bin_d / sname
                    link_cmd: list[str | Path] = [
                        clang, "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-nostdlib", "-shared",
                        f"-Wl,-soname,{sname}",
                        "-Wl,--gc-sections", "-Wl,-z,max-page-size=4096",
                        "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
                        "-Wl,--build-id=none", *resolved_ld,
                        *ordered_objs, libc_so, builtins, "-o", sp,
                    ]
                    wave1_futs[(r_idx, sname)] = (
                        pool.submit(_link_and_strip, link_cmd, strip, sp, env),
                        ordered_objs,
                    )

            for (r_idx, sname), (lfut, ordered_objs) in wave1_futs.items():
                rounds[r_idx][sname] = (lfut.result(), ordered_objs)

            # Wave 2: dependent shared libraries + all PIE executables.
            wave2_futs: dict[tuple[int, str], tuple[Future[Path], list[Path]]] = {}
            for r_idx in (1, 2):
                env = round_envs[r_idx]
                bin_d = round_bins[r_idx]
                for sname, _, _, sdeps, sex_ld in shlib_targets:
                    if not sdeps:
                        continue
                    ordered_objs = []
                    for op, fut in shlib_obj_futs[(r_idx, sname)]:
                        fut.result()
                        ordered_objs.append(op)
                    dep_libs = [str(rounds[r_idx][d][0]) for d in sdeps]
                    sp = bin_d / sname
                    link_cmd = [
                        clang, "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-nostdlib", "-shared",
                        f"-Wl,-soname,{sname}",
                        "-Wl,--gc-sections", "-Wl,-z,max-page-size=4096",
                        "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
                        "-Wl,--build-id=none", *sex_ld,
                        *ordered_objs, *dep_libs, libc_so, builtins, "-o", sp,
                    ]
                    wave2_futs[(r_idx, sname)] = (
                        pool.submit(_link_and_strip, link_cmd, strip, sp, env),
                        ordered_objs,
                    )

                for ename, _, _, edeps, eex_ld in exe_targets:
                    ordered_objs = []
                    for op, fut in exe_obj_futs[(r_idx, ename)]:
                        fut.result()
                        ordered_objs.append(op)
                    dep_libs = [str(rounds[r_idx][d][0]) for d in edeps]
                    bp = bin_d / ename
                    link_cmd = [
                        clang, "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-nostdlib", "-pie",
                        "-Wl,-e,_start", "-Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1",
                        "-Wl,--gc-sections", "-Wl,-z,max-page-size=4096",
                        "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
                        "-Wl,--build-id=none",
                        *eex_ld, *dep_libs, *ordered_objs, libc_so, builtins, "-o", bp,
                    ]
                    wave2_futs[(r_idx, ename)] = (
                        pool.submit(_link_and_strip, link_cmd, strip, bp, env),
                        ordered_objs,
                    )

            for (r_idx, tname), (lfut, ordered_objs) in wave2_futs.items():
                rounds[r_idx][tname] = (lfut.result(), ordered_objs)

            # Verify R1 == R2 deterministically across unequal-length round dirs, then stage to out_dir.
            all_meta: list[tuple[str, bool, list[str]]] = []
            for sname, _, _, sdeps, sex_ld in shlib_targets:
                exp_needed = [*sdeps, "libc.so"]
                if "__NAPI_STUB__" in sex_ld:
                    exp_needed = ["libace_napi.z.so", *exp_needed]
                all_meta.append((sname, True, exp_needed))
            for ename, _, _, edeps, _ in exe_targets:
                all_meta.append((ename, False, [*edeps, "libc.so"]))

            for name, _, _ in all_meta:
                p1, objs1 = rounds[1][name]
                p2, objs2 = rounds[2][name]
                if len(objs1) != len(objs2):
                    raise AssertionError(f"Object count mismatch for {name}")
                for o1, o2 in zip(objs1, objs2):
                    ho1, ho2 = sha256_file(o1), sha256_file(o2)
                    if ho1 != ho2:
                        raise AssertionError(f"Clean R1 != Clean R2 for object {o1.name}: {ho1} vs {ho2}")
                h1, h2 = sha256_file(p1), sha256_file(p2)
                if h1 != h2:
                    raise AssertionError(f"Clean R1 != Clean R2 for {name}: {h1} vs {h2}")
                dst = out_dir / name
                stage_tmp = out_dir / f".{name}.tmp.{os.getpid()}"
                if stage_tmp.exists() or stage_tmp.is_symlink():
                    stage_tmp.unlink()
                shutil.copy2(p2, stage_tmp)
                stage_tmp.chmod(0o755)
                os.replace(stage_tmp, dst)

            sdk_libc_syms = sdk_syms_fut.result()
            donor_musl_syms = donor_syms_fut.result() if donor_syms_fut is not None else None
            napi_extra_syms = napi_syms_fut.result() if napi_syms_fut is not None else set(REQUIRED_OHOS_NAPI_SYMS)

            sibling_export_futs = {
                dep: pool.submit(collect_dynamic_exports, out_dir / dep, readelf)
                for dep in ("libarkposed_demo_vm.z.so", "libspawnisk_demo_target.z.so")
            }
            sibling_exports = {k: f.result() for k, f in sibling_export_futs.items()}

            audit_futs: dict[str, Future[dict[str, object]]] = {}
            for name, is_shared, exp_needed in all_meta:
                _, objs1 = rounds[1][name]
                extra_syms: set[str] = set()
                for dep in exp_needed:
                    if dep in sibling_exports:
                        extra_syms |= sibling_exports[dep]
                    elif dep == "libace_napi.z.so":
                        extra_syms |= napi_extra_syms
                audit_futs[name] = pool.submit(
                    audit_ohos_elf,
                    name,
                    out_dir / name,
                    objs1,
                    llvm_bin,
                    is_shared=is_shared,
                    expected_needed=exp_needed,
                    sdk_libc_syms=sdk_libc_syms,
                    donor_musl_syms=donor_musl_syms,
                    extra_dep_syms=extra_syms,
                    ohos_napi_lib=ohos_napi_lib,
                )

            elf_reports: dict[str, dict[str, object]] = {}
            for name, _, _ in all_meta:
                audit = audit_futs[name].result()
                audit["r1_eq_r2"] = True
                elf_reports[name] = audit

            host_ut = collect_host_3mode_results(host_state, host_run_futs, tsan_runs=args.tsan_runs)
        except BaseException:
            pool_failed = True
            raise
        finally:
            pool.shutdown(wait=True, cancel_futures=pool_failed)

        wall_sec = round(time.monotonic() - t_start, 3)
        summary = {
            "passed": True,
            "jobs": args.jobs,
            "tsan_runs": args.tsan_runs,
            "wall_seconds": wall_sec,
            "sdk_libc_exports": len(sdk_libc_syms),
            "donor_musl_checked": donor_musl_syms is not None,
            "donor_musl_exports": len(donor_musl_syms) if donor_musl_syms is not None else 0,
            "host_3mode_sanitizers": host_ut,
            "aarch64_ohos_binaries": elf_reports,
        }
        (out_dir / "userspace-gate-report.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(summary, indent=2))
        return 0
    finally:
        if td.exists():
            shutil.rmtree(td)


if __name__ == "__main__":
    raise SystemExit(main())

# Contributing to OmniSU

Thank you for contributing to `Hi-Jiajun/OmniSU`.

## License Boundary

Keep kernel and userspace licensing strictly separated:

- `Kbuild` and `kmod/` (including `kmod/patches/`): `GPL-2.0-only`
- `include/omnisu_uapi.h`: `GPL-2.0 WITH Linux-syscall-note`
- `include/omnisu_core_logic.h`, `include/omnisu_hap_crypto.h`, `include/omnisu_hap_cms.h`: `GPL-2.0-only OR Apache-2.0`
- `userspace/`, `spawnisk/`, `arkposed/`, `manager-app/`, `selinux/`, `scripts/`, `tests/`, and documentation: `Apache-2.0`

Every new source file must declare an `SPDX-License-Identifier` header within its first 5 lines.

## Developer Certificate of Origin (DCO 1.1)

All commits require a valid `Signed-off-by` trailer using a GitHub noreply email address:

```bash
git commit -s -m "fix(spawnisk): tighten scope validation"
```

Recommended local git config:

```bash
git config user.email "<id>+<username>@users.noreply.github.com"
```

## Source-Only & Privacy Rules

- Do not commit binaries (`.ko`, `.so`, `.img`, `.hap`, `.abc`, `.erofs`, `.o`, `.a`), signing keys, certificates, or local toolchain outputs.
- Do not commit host absolute paths, device serial numbers, IMEIs, real phone numbers, or proprietary vendor code.
- Keep production C/H code free of `chmod`/`fchmod`/`fchmodat`/`fchmodat2` calls.
- Avoid placing internal codenames or non-public lab references in code, comments, or commit messages.

## Verification Checklist

Run these checks before opening a pull request:

```bash
python3 -B scripts/check_hygiene.py --root . --check-dco
make CC=clang test
```

If you modify `manager-app/`, also run:

```bash
node tests/test_manager_arkts_ui.mjs
```

If you modify kernel build helpers, run:

```bash
python3 -B tests/test_build_kmod_618.py
```

If you modify HAP packaging scripts and have OpenHarmony SDK tools locally, run:

```bash
python3 -B tests/test_manager_hap_build.py --napi-so <path> --es2abc <path> --restool <path> --work-dir <dir>
```

## Pull Request Scope

- Keep each PR focused on a single concern (kernel, userspace, Spawnisk, ArkPosed, Manager, policy, or docs).
- Include tests for behavior changes and bug fixes.
- Describe verification commands and results in the PR summary; clearly separate host-verified changes from anything requiring physical hardware validation.

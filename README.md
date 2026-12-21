# OmniSU

[![CI](https://github.com/Hi-Jiajun/OmniSU/actions/workflows/ci.yml/badge.svg)](https://github.com/Hi-Jiajun/OmniSU/actions/workflows/ci.yml)
[![License: GPL-2.0-only / Apache-2.0](https://img.shields.io/badge/License-GPL--2.0--only%20%2F%20Apache--2.0-blue.svg)](LICENSE)

English | [简体中文](README.zh-CN.md)

A kernel-level root governance, Spawnisk app injection, and ArkPosed module framework monorepo for OpenHarmony and HarmonyOS.

OmniSU is maintained as a standalone, source-only repository independent of device trees or proprietary vendor binaries. `PaeoniaOS` serves as its first reference integrated distribution.

## Features

- **Kernel-backed root governance**: Linux 6.x companion module (`omnisu.ko`) using an anonymous-inode `prctl` control channel instead of a `/dev` device node, with RCU-backed policy tables and runtime SELinux domain bridging.
- **Minimal-leaf Systemless engine**: File-level bind mounts and read-only `stage_libs.erofs` library overlays with `.replace` masking, an anti-bootloop safe-mode fuse, and lock-free `/dev/__parameters__` `resetprop`.
- **Spawnisk app injection**: Native `AppSpawn` and `NWebSpawn` loader with per-bundle scope isolation, ELF PLT/GOT hooking, and ARM64 BTI/PAC-safe inline hooking.
- **ArkPosed dual-track framework**: Unified native (PLT/GOT) and ArkTS/Panda (`.abc`) runtime interception backed by the type-safe `@omnisu/arkposed-api` onion interceptor SDK.
- **Stage Manager app**: OpenHarmony Stage (API 26) manager (`org.omnisu.manager`) with N-API IPC, biometric confirmation for privileged debug modes, and per-module scope control.
- **Decoupled shell and HDC privileges**: Independent controls for interactive `su` and `HDC` root sessions (`OFF`, `TTL`, `BOOT`, `PERMANENT`), stored with HMAC-SHA256 integrity verification.

## Architecture & Components

```mermaid
flowchart TD
    MGR["OmniSUManager (Stage HAP / N-API)"] -->|"Unix Socket IPC"| BROKER["omnisud (u:r:omnisu_root:s0)"]
    CLI["omnisu CLI / Shell / HDC"] -->|"AF_UNIX + SO_PEERCRED"| BROKER
    APPSPAWN["AppSpawn / NWebSpawn"] -->|"AddAppSpawnHook"| SPAWN["Spawnisk Loader"]
    SPAWN -->|"Per-Bundle Scope"| ARK["ArkPosed Dual-Track"]
    ARK -->|"PLT/GOT + Panda .abc"| TARGET["Target App Process"]
    BROKER -->|"prctl -> anon_inode FD"| KMOD["kmod/omnisu.ko (Linux 6.x)"]
    BROKER -->|"Leaf Bind / stage_libs.erofs"| SYS["Systemless Mounts"]
    BROKER -->|"Seqlock"| PARAM["/dev/__parameters__ (resetprop)"]
    KMOD -->|"RCU Policy & SELinux Bridge"| KERNEL["Linux 6.x Kernel"]
```

| Directory | Role |
| :--- | :--- |
| [`kmod/`](kmod/) | Linux 6.x zero-GOT companion kernel module (`omnisu.ko`), runtime SELinux domain bridge, RCU policy store, and optional in-tree `prctl` thin-hook patch. |
| [`userspace/`](userspace/) | Concurrent `AF_UNIX` credential broker (`omnisud`), `omnisu` CLI, minimal-leaf Systemless engine, `stage_libs.erofs` runtime loader, and seqlock `resetprop`. |
| [`spawnisk/`](spawnisk/) | `AppSpawn` / `NWebSpawn` plugin loader (`libappspawn_spawnisk.z.so`), bundle-scoped module isolation, APS2 ELF decoder, and ARM64 BTI/PAC inline hook engine. |
| [`arkposed/`](arkposed/) | Dual-track runtime library (`libarkposed_core.z.so`) for ELF PLT/GOT and Panda `.abc` interception, plus the ArkTS SDK (`@omnisu/arkposed-api`). |
| [`manager-app/`](manager-app/) | OpenHarmony Stage (API 26) manager (`org.omnisu.manager`), N-API bridge (`libomnisu_mgr_napi.so`), and `ATL3` biometric authentication gate. |
| [`selinux/`](selinux/) | Least-privilege declarative SELinux policy (`omnisu_root.cil`) and file contexts (`omnisu_file_contexts`), paired with [`configs/init.omnisu.cfg`](configs/init.omnisu.cfg). |

## Build & Test

### Host Tests

Requires `clang` (or `cc`), `python3`, and `node`:

```bash
# Run host C test suite (FORTIFY_SOURCE=3), standalone SELinux CIL verification, and Manager UI tests
make CC=clang test

# Run kernel build helper unit tests
python3 -B tests/test_build_kmod_618.py
```

### Kernel Module (`omnisu.ko`)

```bash
python3 -B scripts/build_kmod_618.py --help
```

### ARM64 OpenHarmony Userspace

Pass your Clang toolchain and OpenHarmony native sysroot via CLI flags or environment variables (`OMNISU_LLVM_ROOT`, `OMNISU_OHOS_SYSROOT`, `OMNISU_OHOS_NAPI_LIB`, `OMNISU_OHOS_LD_MUSL`):

```bash
python3 -B scripts/build_userspace_and_tests.py \
  --llvm-root /path/to/clang-toolchain \
  --ohos-sysroot /path/to/openharmony/native/sysroot \
  --out-dir .build_tmp/out
```

### Manager HAP & Read-Only Library Image

```bash
# Build and sign OmniSUManager.hap (requires es2abc and restool)
python3 -B scripts/build_manager_hap.py --help

# Build read-only EROFS shared-library image (stage_libs.erofs)
python3 -B scripts/build_stage_libs_erofs.py --help
```

For contributor workflow, DCO 1.1 sign-off, and repository checks, see [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Security Model

- **Stealth kernel channel**: `omnisu.ko` exposes no `/dev` character device by default. Control descriptors are issued through `prctl` as `O_CLOEXEC` anonymous inodes bound to caller UID, PID, and SELinux context, and re-verified on every ioctl.
- **Least-privilege isolation**: `omnisud` runs in an isolated `u:r:omnisu_root:s0` domain. `selinux/omnisu_root.cil` contains zero `dontaudit` rules, zero `typepermissive` domains, and zero wildcard grants.
- **Strict identity and signature verification**: Manager IPC rejects `SCM_RIGHTS` file-descriptor passing and verifies `SO_PEERCRED`, `SO_PEERPIDFD`, `SO_PEERSEC`, `/proc/<pid>/cmdline`, and install-directory ownership. Non-off `HDC` mode changes require `@ohos.userIAM.userAuth` (`ATL3`) biometric confirmation. HAP v2/v3 signatures are checked with a zero-dependency C CMS/PKCS#7 verifier, and persisted configs are protected by HMAC-SHA256.
- **Default-deny boundaries**: Non-host user and PID namespaces fail closed by default. Core system services are protected against injection, and top-level partitions are shielded from blind OverlayFS mounts alongside an automatic boot-failure safe-mode fuse.

> Intended for development and research on unlocked, user-authorized devices. The previous repository `Hi-Jiajun/unisu` is archived; all ongoing development and issue tracking take place here.

## Credits

Design and architecture are inspired by the open-source work of:

- [KernelSU](https://github.com/tiann/KernelSU) for kernel-based root architecture and minimal-surface privilege design
- [Magisk](https://github.com/topjohnwu/Magisk) for Systemless mounting, `resetprop`, and Zygisk-style spawn injection
- [LSPosed](https://github.com/LSPosed/LSPosed) for scoped runtime hooking and modern interceptor API ergonomics

## Legal & Disclaimer

- **Non-Affiliation**: OmniSU is an independent community open-source project. It is not affiliated with, sponsored by, or endorsed by Huawei, OpenAtom Foundation, OpenHarmony, Xiaomi, KernelSU, Magisk, or LSPosed. All trademarks belong to their respective owners and are referenced solely for identification and compatibility.
- **Permitted Use & Boundaries**: OmniSU is intended solely for security research, development, and system customization on devices lawfully owned and unlocked by the user. Use of this project to bypass cloud activation locks, circumvent DRM content protection, or forge hardware attestation or integrity proofs is strictly prohibited.
- **No Warranty**: Provided "as is" without warranty of any kind; users assume full responsibility for compliance with applicable laws and device warranties. See [`NOTICE`](NOTICE) for dual-boundary attribution and clean-room reference notices.

## License

OmniSU maintains a strict kernel/userspace license boundary (see [`LICENSE`](LICENSE)):

| Scope | License |
| :--- | :--- |
| `Kbuild`, `kmod/` (including `kmod/patches/`) | [`GPL-2.0-only`](LICENSES/GPL-2.0-only.txt) |
| `include/omnisu_uapi.h` | `GPL-2.0 WITH Linux-syscall-note` |
| `include/omnisu_core_logic.h`, `include/omnisu_hap_crypto.h`, `include/omnisu_hap_cms.h` | `GPL-2.0-only OR Apache-2.0` |
| `userspace/`, `spawnisk/`, `arkposed/`, `manager-app/`, `configs/`, `selinux/`, `scripts/`, `tests/`, docs | [`Apache-2.0`](LICENSES/Apache-2.0.txt) |

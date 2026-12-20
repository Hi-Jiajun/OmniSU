# OmniSU

面向 OpenHarmony / HarmonyOS 生态的通用轻量 Root 与运行时扩展框架单仓（Monorepo），统一承载内核态策略模块 `omnisu.ko`、用户态凭证代理与 Systemless 引擎 `omnisu`/`omnisud`、孵化扩展加载器 `Spawnisk`、双轨模块框架 `ArkPosed` 与 Stage 管理器工程 `OmniSUManager`。

[English Summary](#english-summary) | [架构总览](#架构总览) | [编译与验证](#编译与验证) | [安全模型](#安全模型) | [开源许可](#开源许可)

> `PaeoniaOS` 是首个参考集成 `OmniSU` 的发行版；本仓库为独立通用源码仓，不绑定特定设备树或厂商闭源二进制。

---

## 仓库结构

| 目录 | 许可证 | 说明 |
| :--- | :--- | :--- |
| [`kmod/`](kmod/) | `GPL-2.0-only` | 零 GOT 的 Linux 6.x KMI 伴侣内核模块 `omnisu.ko`、实时 SELinux 域解析桥、纯 C HAP 密码学验签器、RCU 策略表与可选 SRCU 薄钩子补丁。 |
| [`include/`](include/) | 双许可 / 例外 | `omnisu_uapi.h`（`GPL-2.0 WITH Linux-syscall-note`）、`omnisu_core_logic.h` / `omnisu_hap_crypto.h` / `omnisu_hap_cms.h`（`GPL-2.0-only OR Apache-2.0`），以及用户态与扩展 ABI 头文件。 |
| [`userspace/`](userspace/) | `Apache-2.0` | `AF_UNIX` `SO_PEERCRED` 并发凭证代理、`omnisu` CLI、最小叶子 Systemless 引擎、`stage_libs.erofs` 运行态与 C11 无竞态 `/dev/__parameters__` seqlock `resetprop`。 |
| [`spawnisk/`](spawnisk/) | `Apache-2.0` | 对接 OpenHarmony `AddAppSpawnHook` 的插件加载器 `libappspawn_spawnisk.z.so`，含按包名作用域隔离、APS2 ELF 解码器与 ARM64 `BTI c + PACIBSP` Inline Hook 引擎。 |
| [`arkposed/`](arkposed/) | `Apache-2.0` | 双轨 `ArkPosed` 核心库 `libarkposed_core.z.so`（ELF PLT/GOT 拦截与 Panda `.abc` 字节码校验拼接）及 ArkTS SDK `@omnisu/arkposed-api`。 |
| [`manager-app/`](manager-app/) | `Apache-2.0` | Stage 模型（API 26，`org.omnisu.manager`）管理器工程、N-API 桥接库 `libomnisu_mgr_napi.so` 与 `ATL3` 生物识别鉴权门禁。 |
| [`configs/`](configs/) 与 [`selinux/`](selinux/) | `Apache-2.0` | `init.omnisu.cfg` 服务声明、最小权限策略 `omnisu_root.cil` 与 `omnisu_file_contexts`。 |
| [`scripts/`](scripts/) 与 [`tests/`](tests/) | `Apache-2.0` | 构建与离线打包脚本、SELinux CIL 校验器、合规门禁 `check_hygiene.py`、宿主机三模单测、ARM64 QEMU 回归与管理器 UI 单测。 |

---

## 架构总览

```mermaid
flowchart TD
    MGR["OmniSUManager (Stage HAP / N-API)"] -->|"OMSUMGR1 (zero SCM_RIGHTS)"| BROKER["omnisud (u:r:omnisu_root:s0)"]
    CLI["omnisu CLI / Shell / HDC"] -->|"AF_UNIX + SO_PEERCRED"| BROKER
    APPSPAWN["AppSpawn / NWebSpawn"] -->|"AddAppSpawnHook"| SPAWN["Spawnisk Loader (libappspawn_spawnisk.z.so)"]
    SPAWN -->|"BTI c + PACIBSP / scope.conf"| ARK["ArkPosed Dual-Track (libarkposed_core.z.so)"]
    ARK -->|"PLT/GOT + Panda .abc"| TARGET["Target App Process"]
    BROKER -->|"prctl -> anon_inode_getfd"| KMOD["kmod/omnisu.ko (Linux 6.x KMI, 0-GOT)"]
    BROKER -->|"MS_BIND / stage_libs.erofs"| SYS["Minimal Leaf Systemless Mounts"]
    BROKER -->|"seqlock"| PARAM["/dev/__parameters__ (resetprop)"]
    KMOD -->|"RCU Tables & SELinux Bridge"| KERNEL["Linux 6.x Kernel"]
```

---

## 编译与验证

### 1. 离线合规与宿主机全套检查

需要 `python3`、`cc`（GCC 或 Clang）以及 `node`：

```bash
# 合规、SPDX、敏感信息与 DCO 1.1 校验
python3 -B scripts/check_hygiene.py --root . --check-dco

# 运行宿主机 C 单测 (FORTIFY_SOURCE=3)、独立 SELinux CIL 校验与管理器 UI 单测
make CC=clang test

# 运行内核构建脚本单元测试
python3 -B tests/test_build_kmod_618.py

# 管理器 HAP 打包回归（需本地提供 libomnisu_mgr_napi.so、es2abc 与 restool）
python3 -B tests/test_manager_hap_build.py --help
```

### 2. 构建内核模块（Linux 6.x KMI）

```bash
python3 -B scripts/build_kmod_618.py --help
```

### 3. 构建 OpenHarmony ARM64 用户态（`omnisu` / `omnisud` / `Spawnisk` / `ArkPosed`）

通过命令行参数或环境变量显式指定工具链与 OpenHarmony sysroot，不依赖任何硬编码本机路径：

```bash
python3 -B scripts/build_userspace_and_tests.py \
  --llvm-root /path/to/clang-toolchain \
  --ohos-sysroot /path/to/openharmony/native/sysroot \
  --out-dir .build_tmp/out
```

可选环境变量：`OMNISU_LLVM_ROOT`、`OMNISU_OHOS_SYSROOT`、`OMNISU_OHOS_NAPI_LIB`、`OMNISU_OHOS_LD_MUSL`。

### 4. 构建管理器 HAP 与只读共享库镜像

```bash
# 构建并签名 OmniSUManager.hap（需本地提供 es2abc 与 restool）
python3 -B scripts/build_manager_hap.py --help

# 构建只读 EROFS 共享库镜像 stage_libs.erofs
python3 -B scripts/build_stage_libs_erofs.py --help
```

---

## 安全模型

1. **受控内核通道**：内核模块 `omnisu.ko` 默认不暴露 `/dev/omnisu_ctl` 字符设备，改由 `prctl -> anon_inode_getfd` 返回 `O_CLOEXEC` 匿名 FD，并绑定 `UID + PID + SELinux context`。
2. **最小权限独立域**：`omnisud` 运行于 `u:r:omnisu_root:s0` 隔离域；`selinux/omnisu_root.cil` 遵循零 `dontaudit`、零 `typepermissive`、零通配授权约束，可通过 `scripts/verify_selinux_cil.py --standalone` 离线验证。
3. **管理器强身份核验**：`OMSUMGR1` 协议禁止 `SCM_RIGHTS` FD 传递，服务端校验 `SO_PEERCRED`、`SO_PEERPIDFD`、`SO_PEERSEC`、`/proc/<pid>/cmdline` 与安装目录属主 UID；所有非关闭态 `HDC` 模式切换需经过 `@ohos.userIAM.userAuth`（`ATL3`）二次鉴权。
4. **纯 C 密码学验签**：内核与用户态复用零外部依赖的 `include/omnisu_hap_crypto.h` 与 `include/omnisu_hap_cms.h`，执行 HAP v2/v3 防填充解析、严格 DER CMS/PKCS#7 校验、ECDSA/RSA 签名验证与 Merkle 根核对。
5. **容器命名空间默认隔离**：非宿主 `user_ns` / `pid_ns` 调用默认 fail-closed 拒接并保持不可见，仅在 UAPI 中预留默认关闭的扩展槽 `OMNISU_IOC_NS_POLICY_OP`（返回 `-EOPNOTSUPP`）。
6. **Systemless 防砖保护**：禁止对顶层分区和核心共享库目录直接覆挂 OverlayFS，支持 `.replace` 遮蔽、只读 `stage_libs.erofs` 完整性校验与连续未完成启动熔断。
7. **调试特权解耦**：Shell 侧 `su` 提权与 `HDC` 直通 Root（支持 `OFF`、`TTL`、`BOOT`、`PERMANENT` 四档）彼此独立，配置文件采用 `HMAC-SHA256` 校验防篡改。

---

## 贡献与兼容说明

- 本仓库仅接受纯源码与声明式配置，所有提交需遵循 DCO 1.1（`git commit -s`）并使用 GitHub noreply 邮箱。详见 [`CONTRIBUTING.md`](CONTRIBUTING.md)。
- 仅在已解锁并获授权的设备上用于开发与研究目的。
- 历史迁移指引：旧公开仓库 `Hi-Jiajun/unisu` 已归档，后续源码发布与问题跟踪均在本仓库 `Hi-Jiajun/OmniSU` 进行。

---

## 开源许可

本仓库严格隔离内核态与用户态许可证边界，详情见 [`LICENSE`](LICENSE)：

- `Kbuild`、`kmod/`（不含 `kmod/patches/`）：[`GPL-2.0-only`](LICENSES/GPL-2.0-only.txt)
- `include/omnisu_uapi.h`：`GPL-2.0 WITH Linux-syscall-note`
- `include/omnisu_core_logic.h`、`include/omnisu_hap_crypto.h`、`include/omnisu_hap_cms.h`：`GPL-2.0-only OR Apache-2.0`
- `userspace/`、`spawnisk/`、`arkposed/`、`manager-app/`、`configs/`、`selinux/`、`scripts/`、`tests/` 与文档：[`Apache-2.0`](LICENSES/Apache-2.0.txt)

---

## English Summary

`Hi-Jiajun/OmniSU` is a standalone, source-only monorepo providing lightweight kernel-backed root governance and runtime extensions for OpenHarmony and HarmonyOS devices (`PaeoniaOS` serves as the first reference integrated distribution).

- **Components**: `kmod/` (`omnisu.ko`, zero-GOT Linux 6.x KMI module), `userspace/` (`omnisu`/`omnisud` `AF_UNIX` `SO_PEERCRED` broker, minimal leaf Systemless engine, `stage_libs.erofs`, seqlock `resetprop`), `spawnisk/` (`AddAppSpawnHook` loader with ARM64 `BTI c + PACIBSP` inline hooks), `arkposed/` (dual-track ELF PLT/GOT and Panda `.abc` runtime plus `@omnisu/arkposed-api`), and `manager-app/` (Stage API 26 Manager app with `ATL3` biometric gating).
- **Quick Start**: Run `python3 -B scripts/check_hygiene.py --root . --check-dco` and `make test` to execute the hygiene gate, host C suite (`FORTIFY_SOURCE=3`), standalone SELinux CIL verification, and Manager UI tests.
- **Security**: Uses a `prctl -> anon_inode_getfd` control channel instead of `/dev/omnisu_ctl`, isolated `u:r:omnisu_root:s0` CIL policy, zero-`SCM_RIGHTS` `OMSUMGR1` Manager IPC, pure-C HAP v2/v3 CMS cryptographic verification, HMAC-SHA256 persisted configs, and default fail-closed isolation for non-host container namespaces.
- **Licensing**: Strict kernel/userspace separation (`GPL-2.0-only` for `kmod/`, `GPL-2.0 WITH Linux-syscall-note` for `include/omnisu_uapi.h`, dual `GPL-2.0-only OR Apache-2.0` for shared validation/CMS headers, and `Apache-2.0` for userspace, extensions, Manager, scripts, tests, and docs). All commits require DCO 1.1 (`Signed-off-by`) with a GitHub noreply email.

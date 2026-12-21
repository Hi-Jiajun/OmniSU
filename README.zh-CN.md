# OmniSU

[![CI](https://github.com/Hi-Jiajun/OmniSU/actions/workflows/ci.yml/badge.svg)](https://github.com/Hi-Jiajun/OmniSU/actions/workflows/ci.yml)
[![License: GPL-2.0-only / Apache-2.0](https://img.shields.io/badge/License-GPL--2.0--only%20%2F%20Apache--2.0-blue.svg)](LICENSE)

[English](README.md) | 简体中文

面向 OpenHarmony / HarmonyOS 的内核级 Root 治理、Spawnisk 应用注入与 ArkPosed 模块框架单仓。

OmniSU 以独立纯源码仓库形式维护，不绑定特定设备树或厂商闭源二进制。`PaeoniaOS` 是首个参考集成 OmniSU 的发行版。

## 特性

- **内核级 Root 治理**：Linux 6.x 伴侣内核模块（`omnisu.ko`），通过 `prctl` 匿名 FD 替代 `/dev` 设备节点建立控制通道，内置 RCU 策略表与运行态 SELinux 域解析桥。
- **最小叶子 Systemless 引擎**：基于文件级绑定挂载与只读 `stage_libs.erofs` 共享库镜像，支持 `.replace` 遮蔽、连续启动失败熔断以及无锁 `/dev/__parameters__` `resetprop`。
- **Spawnisk 应用注入**：原生对接 `AppSpawn` 与 `NWebSpawn` 孵化钩子，提供按包名作用域隔离、ELF PLT/GOT 拦截与兼容 ARM64 BTI/PAC 的 Inline Hook 引擎。
- **ArkPosed 双轨框架**：统一支持原生（PLT/GOT）与 ArkTS/Panda（`.abc`）双轨运行时拦截，配套类型安全的洋葱拦截器 SDK（`@omnisu/arkposed-api`）。
- **Stage 管理器应用**：基于 OpenHarmony Stage 模型（API 26）的管理器（`org.omnisu.manager`），通过 N-API 与守护进程通信，支持高敏调试模式生物识别确认与模块作用域管理。
- **Shell 与 HDC 特权解耦**：交互式 `su` 与 `HDC` 直通 Root 会话（`OFF`、`TTL`、`BOOT`、`PERMANENT`）独立控制，持久化配置经 HMAC-SHA256 完整性校验。

## 架构与组件

```mermaid
flowchart TD
    MGR["OmniSUManager (Stage HAP / N-API)"] -->|"Unix Socket IPC"| BROKER["omnisud (u:r:omnisu_root:s0)"]
    CLI["omnisu CLI / Shell / HDC"] -->|"AF_UNIX + SO_PEERCRED"| BROKER
    APPSPAWN["AppSpawn / NWebSpawn"] -->|"AddAppSpawnHook"| SPAWN["Spawnisk 加载器"]
    SPAWN -->|"按包名作用域隔离"| ARK["ArkPosed 双轨核心"]
    ARK -->|"PLT/GOT + Panda .abc"| TARGET["目标应用进程"]
    BROKER -->|"prctl -> anon_inode FD"| KMOD["kmod/omnisu.ko (Linux 6.x)"]
    BROKER -->|"叶子挂载 / stage_libs.erofs"| SYS["Systemless 挂载"]
    BROKER -->|"Seqlock"| PARAM["/dev/__parameters__ (resetprop)"]
    KMOD -->|"RCU 策略表与 SELinux 桥"| KERNEL["Linux 6.x 内核"]
```

| 目录 | 职责 |
| :--- | :--- |
| [`kmod/`](kmod/) | Linux 6.x 零 GOT 伴侣内核模块（`omnisu.ko`）、运行态 SELinux 域解析桥、RCU 策略存储及可选树内 `prctl` 薄钩子补丁。 |
| [`userspace/`](userspace/) | `AF_UNIX` 并发凭证代理（`omnisud`）、`omnisu` 命令行工具、最小叶子 Systemless 引擎、`stage_libs.erofs` 运行态加载器与 seqlock `resetprop`。 |
| [`spawnisk/`](spawnisk/) | `AppSpawn` / `NWebSpawn` 插件加载器（`libappspawn_spawnisk.z.so`）、按包名作用域隔离、APS2 ELF 解码器与 ARM64 BTI/PAC Inline Hook 引擎。 |
| [`arkposed/`](arkposed/) | 双轨运行时核心库（`libarkposed_core.z.so`，覆盖 ELF PLT/GOT 与 Panda `.abc` 拦截）及 ArkTS SDK（`@omnisu/arkposed-api`）。 |
| [`manager-app/`](manager-app/) | OpenHarmony Stage 模型（API 26）管理器（`org.omnisu.manager`）、N-API 桥接库（`libomnisu_mgr_napi.so`）与 `ATL3` 生物识别鉴权门禁。 |
| [`selinux/`](selinux/) | 最小权限声明式 SELinux 策略（`omnisu_root.cil`）与文件上下文（`omnisu_file_contexts`），配合 [`configs/init.omnisu.cfg`](configs/init.omnisu.cfg) 启动。 |

## 构建与测试

### 宿主机测试

需要 `clang`（或 `cc`）、`python3` 与 `node`：

```bash
# 运行宿主机 C 单测 (FORTIFY_SOURCE=3)、独立 SELinux CIL 校验与管理器 UI 测试
make CC=clang test

# 运行内核构建脚本单元测试
python3 -B tests/test_build_kmod_618.py
```

### 内核模块（`omnisu.ko`）

```bash
python3 -B scripts/build_kmod_618.py --help
```

### ARM64 OpenHarmony 用户态

通过命令行参数或环境变量（`OMNISU_LLVM_ROOT`、`OMNISU_OHOS_SYSROOT`、`OMNISU_OHOS_NAPI_LIB`、`OMNISU_OHOS_LD_MUSL`）指定 Clang 工具链与 OpenHarmony native sysroot：

```bash
python3 -B scripts/build_userspace_and_tests.py \
  --llvm-root /path/to/clang-toolchain \
  --ohos-sysroot /path/to/openharmony/native/sysroot \
  --out-dir .build_tmp/out
```

### 管理器 HAP 与只读共享库镜像

```bash
# 构建并签名 OmniSUManager.hap（需本地提供 es2abc 与 restool）
python3 -B scripts/build_manager_hap.py --help

# 构建只读 EROFS 共享库镜像（stage_libs.erofs）
python3 -B scripts/build_stage_libs_erofs.py --help
```

贡献流程、DCO 1.1 签署规范与仓库自检命令请参见 [`CONTRIBUTING.md`](CONTRIBUTING.md)。

## 安全边界

- **隐蔽内核通道**：`omnisu.ko` 默认不创建 `/dev` 字符设备，控制句柄经由 `prctl` 返回 `O_CLOEXEC` 匿名 inode，严格绑定调用方 UID、PID 与 SELinux 上下文，并在每次 `ioctl` 时复验。
- **最小权限隔离**：`omnisud` 运行于独立隔离域 `u:r:omnisu_root:s0`；`selinux/omnisu_root.cil` 保持零 `dontaudit`、零 `typepermissive`、零通配授权。
- **强身份与签名校验**：管理器 IPC 禁止 `SCM_RIGHTS` FD 传递，服务端校验 `SO_PEERCRED`、`SO_PEERPIDFD`、`SO_PEERSEC`、`/proc/<pid>/cmdline` 及安装目录属主；所有非关闭态 `HDC` 模式切换均需 `@ohos.userIAM.userAuth`（`ATL3`）生物识别确认；HAP v2/v3 签名由零外部依赖的纯 C CMS/PKCS#7 验签器核验，持久化配置采用 HMAC-SHA256 防篡改。
- **默认拒绝原则**：非宿主 `user_ns` / `pid_ns` 命名空间调用默认 fail-closed 拒绝；核心系统服务默认禁止注入；顶层分区禁止盲目覆挂 OverlayFS，并配备连续启动失败自动熔断机制。

> 仅限在已解锁并获机主授权的设备上用于开发与研究。原旧仓库 `Hi-Jiajun/unisu` 已归档，后续源码发布与问题跟踪均在本仓库进行。

## 致谢

本项目在架构与交互设计上受到以下开源先驱项目的启发：

- [KernelSU](https://github.com/tiann/KernelSU)：内核态 Root 架构与最小攻击面特权治理思路
- [Magisk](https://github.com/topjohnwu/Magisk)：Systemless 挂载、`resetprop` 与 Zygisk 孵化注入范式
- [LSPosed](https://github.com/LSPosed/LSPosed)：按作用域隔离的运行时 Hook 架构与现代拦截器 API 设计

## 合规与免责声明

- **非官方隶属**：OmniSU 是独立社区开源项目，与华为、OpenAtom 基金会、OpenHarmony、小米、KernelSU、Magisk 及 LSPosed 不存在官方隶属、赞助或背书关系；文中涉及的商标与产品名称均归各自权利人所有，仅用于兼容说明。
- **使用边界**：本项目仅限在用户合法持有且已自行解锁的设备上用于安全研究、开发调试与系统定制，严禁用于绕过云激活锁、规避 DRM 内容保护或伪造硬件完整性证明。
- **免责条款**：本项目按“现状”提供，不作任何明示或默示担保，使用者须自行承担合规与设备风险。双边界许可归属与净室设计参考来源详见 [`NOTICE`](NOTICE)。

## 许可证

本仓库严格隔离内核态与用户态许可证边界（详情见 [`LICENSE`](LICENSE)）：

| 范围 | 许可证 |
| :--- | :--- |
| `Kbuild`、`kmod/`（含 `kmod/patches/`） | [`GPL-2.0-only`](LICENSES/GPL-2.0-only.txt) |
| `include/omnisu_uapi.h` | `GPL-2.0 WITH Linux-syscall-note` |
| `include/omnisu_core_logic.h`、`include/omnisu_hap_crypto.h`、`include/omnisu_hap_cms.h` | `GPL-2.0-only OR Apache-2.0` |
| `userspace/`、`spawnisk/`、`arkposed/`、`manager-app/`、`configs/`、`selinux/`、`scripts/`、`tests/` 与文档 | [`Apache-2.0`](LICENSES/Apache-2.0.txt) |

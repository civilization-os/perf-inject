# PerfInject

**面向 10 小时级长周期任务、局部 2~3 小时资源飙升剖析的 eBPF 热注入与 AI MCP 诊断平台。**

PerfInject 通过 **离线 `.tar.gz` 压缩包热部署**（如 Parca Agent / OTel eBPF Profiler），在不重启业务容器的前提下持续采集进程/线程级调用栈；同时针对长周期任务中的偶发飙升痛点，内置 **eBPFMessageBridge 采集桥接器**、**Agent 资源看护守卫（HealthGuard）**、**异常飙升窗口自动捕捉与基线对比（Baseline vs Spike Diff）**，并向 AI 开放 **MCP 工具集**，让 AI 能直接判别“代码热点畸变”还是“业务正常等比放大”。

---

## 核心模块架构

1. **分环境主机连接与容器两级探测 (`src/injector/ebpfInjector.ts`)**
   - **环境分组**：支持按 `prod` / `staging` / `test` / `local` 管理多节点 SSH 会话。
   - **容器两级探测**：
     - **1 级（容器层）**：探测宿主机 Docker / containerd / Podman 容器名称、镜像、PID 命名空间及运行时状态（同时支持宿主机裸进程）。
     - **2 级（线程层）**：探测容器内部进程及 `/proc/<pid>/task/*` 可监控线程（TID、线程名、CPU 占用），并**自动识别运行语言与符号化就绪度**。
2. **eBPF 三模式注入模块 (`src/injector/ebpfInjector.ts`)**
   - **AI 操作注入（`ai`）**：由 AI 调用 `perf_inject` MCP 工具自动执行 Preflight → 上传 `.tar.gz` → 解压 → 过滤 PID/容器/线程 → 启动采集。
   - **手动操作注入（`manual`）**：在 Electron 桌面端勾选环境、容器或指定线程，一键注入或停止清理。
   - **自动脚本注入（`auto_script`）**：支持配置定时/阈值触发脚本（如宿主机 CPU 超 75% 或特定进程拉起时自动注入并在窗口结束后安全卸载）。
3. **eBPFMessageBridge 信息收集桥接 (`src/bridge/ebpfMessageBridge.ts`)**
   - 统一接收远端 Agent 推送的 `.pprof.pb.gz`、折叠栈与状态心跳（支持开放本地 HTTP/pprof 接收端口或 SSH 隧道回传）。
   - 负责样本解析、时间片索引、环形缓冲留存与 WebSocket 实时推流。
4. **双维度监控模块**
   - **Part 1 — eBPF 自身健康度看护 (`src/guardrail/healthGuard.ts`)**：持续监控 Agent 自身的 CPU%、内存占用、采样丢包率与宿主机剩余资源；触发软阈值自动降频（`99Hz → 19Hz`），触发硬阈值立即熔断停采，确保绝不抢占业务资源。
   - **Part 2 — 目标程序长程健康监控与飙升归因 (`src/monitor/targetMonitor.ts`)**：针对 10 小时以上超长任务，低开销维持滑动基线；一旦检测到 2~3 小时的资源飙升，自动打标 `SpikeWindow` 异常窗口，并计算 **调用栈结构畸变度（Structural Skew）** 与 **Baseline vs Spike Diff**，辅助判断是**代码缺陷**（如死循环、锁竞争、正则回溯、GC 抖动）还是**业务流量等比放大**。
5. **AI MCP Server + Electron 桌面端 (`src/mcp.ts`, `desktop/`, `ui/`)**
   - Electron `utilityProcess` 托管核心后台服务（HTTP + WebSocket + MCP Bridge），与 React 看板共享同一份状态与采样数据。

---

## 支持 eBPF 注入的运行语言与符号还原能力

eBPF 采集器在内核态按频率抓取用户态/内核态调用栈，不同语言的可观测深度如下（PerfInject 在探测阶段会自动检测并提示缺失的运行参数）：

| 语言 / 运行时 | 支持程度 | 符号还原机制 | 常见生产要求 / 注意事项 |
| :--- | :--- | :--- | :--- |
| **Go** | ★★★★★ 原生级 | `.gopclntab` + 帧指针（Frame Pointer） | 即使 stripped 二进制通常也可还原 Go 函数名 |
| **C / C++ / Rust** | ★★★★☆ 原生级 | DWARF（`.eh_frame`）或 `-fno-omit-frame-pointer` | 需保留调试符号表（或分离 `.debug`），否则仅见偏移地址 |
| **Python (CPython)** | ★★★★☆ 解释器级 | Parca / OTel 解释器栈展开（3.8–3.12+） | 支持混合栈（Python 业务函数 + C 扩展），无需改业务代码 |
| **Java / Kotlin / Scala (JVM)** | ★★★☆☆ 需参数配合 | Frame Pointer + JIT `perf-map` | **强烈建议** JVM 启动带 `-XX:+PreserveFramePointer`，否则 JIT 内联栈易截断 |
| **Node.js (V8)** | ★★★☆☆ 需参数配合 | C++ 原生栈 + `--perf-basic-prof` | 开启 `--perf-basic-prof` 后生成 `/tmp/perf-<pid>.map` 才可还原 JS 函数名 |
| **Ruby / PHP** | ★★★☆☆ 解释器级 | 解释器版本适配 Unwinder | 依赖 Agent 对 MRI / Zend 版本的适配，未适配版本仅见解释器 C 栈 |
| **.NET (CoreCLR)** | ★★☆☆☆ 受限支持 | `COMPlus_PerfMapEnabled=1` + 禁用 W^X | 默认仅见 CoreCLR 运行时 C++ 栈，需开启 PerfMap 才可见托管方法 |

---

## 快速开始（Windows 开发环境）

```powershell
# 1. 安装依赖（根目录与 ui 前端）
npm run install:all

# 2. 运行类型检查与单元测试
npm run typecheck
npm test

# 3. 启动本地开发模式（编译服务端与前端并启动 Electron 桌面端）
npm run desktop:dev
```

> 本地无 Linux 宿主机时，可在桌面端右上角点击 **「模拟 10 小时任务演练」**，或通过 MCP 工具体验完整的“容器两级探测 → eBPF 注入 → 健康度看护 → 2~3 小时飙升窗口自动捕获 → 代码/业务归因对比”。

---

## 与 `ssh-mcp` 的架构协作关系

- PerfInject 与本地 `ssh-mcp` 在底层 SSH 会话管理、SFTP 传包、`/proc` 探针和 Electron `utilityProcess` 守护模式上采用同构理念。
- 针对长周期性能剖析场景，PerfInject 补充了 `ssh-mcp` 不擅长的 **持续低开销采样协议接收、Agent 防抢占熔断看护、10 小时异常飙升切片索引、调用栈 Diff 对比与交互式火焰图**。
- 详细架构说明请参阅 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

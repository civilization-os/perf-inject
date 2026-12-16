# PerfInject 架构设计说明文档

## 1. 设计背景与核心痛点

传统的基于 `ssh-mcp` 的远程交互模式适合**短平快的即时命令诊断**（如 `top`、`ps`、`ss`）。但在生产或压测环境中，常遇到以下场景：
- 一个批处理/训练/网关任务持续运行 **10 小时**，其中只有 **2~3 小时**出现了 CPU 或内存飙升；
- 问题发生时往往无人值守，事后无法复现现场；
- 即使拿到了系统 CPU 飙高曲线，也很难直接回答：**“这是代码某处出了 Bug（死循环/锁竞争/异常分配），还是业务流量正常增长导致的等比放大？”**

PerfInject 的核心目标就是用 **低侵入 eBPF 热注入 + 长程自动异常窗口索引 + AI MCP 闭环分析** 解决这一问题。

---

## 2. 核心模块拆解

### 2.1 eBPF 注入模块 (`src/injector/ebpfInjector.ts`)
统一调度三种注入入口，底层共享同一套 **Preflight + Transport + Guardrail** 校验链路：
1. **AI 操作注入 (`mode: "ai"`)**：AI 通过 MCP 工具 `perf_inject` 发起，携带目标环境/主机/容器/线程过滤条件及采样频率。
2. **手动操作注入 (`mode: "manual"`)**：工程师在 Electron 桌面端选中环境与容器/线程后手动点击注入、调频或卸载。
3. **自动脚本注入 (`mode: "auto_script"`)**：支持配置自动化规则（例如：`cpuPercent > 75` 持续 30 秒自动拉起 eBPF 采样，持续 15 分钟或回落后自动停止清理）。

**部署流程**：
1. **Preflight 检查**：探测目标机内核版本（推荐 `>= 5.4`，最低 `>= 4.19`）、`/sys/kernel/btf/vmlinux`、CPU 架构（`x86_64`/`aarch64`）及权限（`root` / `CAP_BPF` + `CAP_PERFMON`）。
2. **容器两级探测**：
   - **Level 1（容器）**：通过 Docker/crictl/nerdctl 或 cgroup 解析出容器 ID、名称、镜像与主 PID。
   - **Level 2（线程）**：扫描 `/proc/<pid>/task/<tid>/stat` 与 `comm`，展示容器内可监控进程及其所有工作线程，并结合 `/proc/<pid>/maps`、`cmdline` 识别编程语言与符号化参数完整度。
3. **压缩包热部署**：从本地 `bundles/` 通过 SFTP 上传对应架构的静态二进制 `.tar.gz` 到远端隔离目录（如 `/tmp/perf-inject/<session>`），解压并携带过滤参数拉起；支持开放本地调试端口（如 `:7071`）或通过 SSH 隧道安全回传。

---

### 2.2 `eBPFMessageBridge` 信息收集桥接 (`src/bridge/ebpfMessageBridge.ts`)
`eBPFMessageBridge` 是采集侧与分析/展示侧之间的唯一数据枢纽：
- **协议接入**：提供本地 HTTP/gRPC-friendly 接收端点（支持标准 gzip 压缩 `.pprof` 二进制包、折叠调用栈 JSON 以及 Agent 心跳指标）。
- **数据分层保留**：
  - **基线采样（低开销）**：常规时段（如 `19Hz`）每 10~30 秒记录一次轻量指标快照与 Top 函数指纹，内存与磁盘占用极低；
  - **高分辨率快照**：当飙升检测器触发异常窗口时，完整留存该窗口内的折叠调用栈与样本树，供火焰图和 Diff 使用。
- **事件广播**：通过内置事件总线与 WebSocket 实时向桌面看板推送最新指标、看护状态变化和异常窗口告警。

---

### 2.3 双维度监控模块

#### Part 1：eBPF 健康度看护 (`src/guardrail/healthGuard.ts`)
防止观测工具反过来拖垮生产业务，定义三级看护状态：
- **`healthy`（正常）**：Agent CPU <= 软阈值（默认 `2.5%`）、内存 <= `150 MB`、宿主机空闲 CPU 充足。
- **`throttled`（自动降频）**：Agent CPU 超过软阈值（如 `2.5%~4.5%`）或丢包率升高时，自动向采集端下发降频指令（如 `99Hz → 19Hz`）并缩短单次抓取窗口。
- **`tripped`（熔断停采）**：Agent CPU 超过硬阈值（默认 `5.0%`）或宿主机可用 CPU 低于安全水位（默认 `< 10%`）时，强制终止 Agent 进程、保留已采集数据，并向前端和 AI 发出熔断告警。

#### Part 2：目标程序长程健康监控与归因 (`src/monitor/targetMonitor.ts`)
1. **滑动基线与异常窗口（`SpikeWindow`）**：
   - 维护过去一段时间的目标进程/线程 CPU 与内存滑动基线（均值与 P95）。
   - 当指标突破基线阈值（例如相对基线放大 `>= 1.8x` 且绝对 CPU `>= 55%` 并持续达到设定窗口）时，自动开启一个 `SpikeWindow`；回落后自动闭合窗口。
2. **代码缺陷 vs 业务放大判别模型**：
   - 对比 **Baseline 窗口** 与 **Spike 窗口** 的归一化调用栈分布：
     - **结构畸变度（Skew Score / Jensen-Shannon 散度）**：若某少数函数在 Spike 期占比突增（例如从 `1.2%` 暴涨到 `68%`），畸变度高，判定倾向 **`code_anomaly`（代码异常热点，如锁竞争/死循环/正则回溯/GC 阻塞）**；
     - **等比放大（Proportional Scaling）**：若整体 CPU 上升，但各业务调用栈占比结构基本保持稳定（畸变度低、主处理链路等比变宽），判定倾向 **`business_scaling`（业务正常高峰等比放大）**。

---

### 2.4 Electron 桌面端与 AI MCP 协同 (`desktop/`, `src/mcp.ts`, `ui/`)
- **Electron 主进程 (`desktop/main.ts`)**：单实例管理、安全拉起 `utilityProcess` 托管后台服务、Windows 标题栏适配与托盘/关闭保护。
- **MCP Server (`src/mcp.ts`)**：通过 stdio 暴露 `perf_preflight`、`perf_discover_containers`、`perf_inject`、`perf_stop_inject`、`perf_agent_health`、`perf_list_anomaly_windows`、`perf_analyze_spike`、`perf_get_flamegraph_summary`、`perf_open_dashboard`，让 AI 无需盯守 10 小时，直接按异常窗口切片精准定位问题。

import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { Client } from "ssh2";
import type {
  AutoScriptRule,
  ContainerNode,
  EnvironmentTier,
  HostProfile,
  InjectionRequest,
  InjectionSession,
  OperationLogEntry,
  PreflightReport,
  ProcessInContainer,
  SessionProcessLanguage,
  ThreadInfo,
} from "../types.js";
import { detectProcessLanguage } from "./languageDetector.js";
import { BundleManager } from "../bundles/bundleManager.js";
import {
  loadPersistedAutoRules,
  loadPersistedHosts,
  loadPersistedSessions,
  savePersistedAutoRules,
  savePersistedHosts,
  savePersistedSessions,
} from "../settingsStore.js";

/**
 * eBPF 注入器：
 * - 统一支撑 AI 注入、手动 UI 注入、自动脚本策略注入
 * - 分环境管理主机连接（持久化真实主机，不再默认塞入假主机）
 * - 容器两级探测（1级容器 -> 2级进程与可监控线程 + 语言符号探测）
 * - 基于 SSH/SFTP 的离线压缩包热部署与反向隧道回传
 */
export class EbpfInjector {
  private hosts = new Map<string, HostProfile>();
  private clients = new Map<string, Client>();
  private connectingPromises = new Map<string, Promise<HostProfile>>();
  private sessions = new Map<string, InjectionSession>();
  private autoRules = new Map<string, AutoScriptRule>();
  private cachedContainers = new Map<string, ContainerNode[]>();
  private reverseTunnels = new Map<string, { hostId: string; remotePort: number }>();
  private remoteUids = new Map<string, number>();
  private remoteArches = new Map<string, string>();
  private opLogs: OperationLogEntry[] = [];
  private opLogListener?: (entry: OperationLogEntry) => void;
  private localBridgePort = 14580;
  private localBridgeToken = "";
  public readonly bundleManager: BundleManager;

  constructor(private readonly bundlesDir = process.env.PERF_INJECT_BUNDLES_DIR || path.resolve(process.cwd(), "bundles")) {
    this.bundleManager = new BundleManager(this.bundlesDir);
    for (const h of loadPersistedHosts()) {
      this.hosts.set(h.id, h);
    }
    for (const r of loadPersistedAutoRules()) {
      this.autoRules.set(r.id, r);
    }
    for (const s of loadPersistedSessions()) {
      this.sessions.set(s.id, s);
    }
  }

  public setLocalBridgeInfo(port: number, token: string) {
    this.localBridgePort = port;
    this.localBridgeToken = token;
  }

  public onOpLog(listener: (entry: OperationLogEntry) => void) {
    this.opLogListener = listener;
  }

  public listOpLogs(hostId?: string, limit = 120): OperationLogEntry[] {
    const filtered = hostId ? this.opLogs.filter((l) => l.hostId === hostId) : this.opLogs;
    return filtered.slice(-limit).reverse();
  }

  public clearOpLogs(hostId?: string) {
    if (!hostId) {
      this.opLogs = [];
      return;
    }
    this.opLogs = this.opLogs.filter((l) => l.hostId !== hostId);
  }

  private emitOpLog(entry: Omit<OperationLogEntry, "id" | "timestamp">): OperationLogEntry {
    const full: OperationLogEntry = {
      ...entry,
      id: `log_${crypto.randomBytes(3).toString("hex")}`,
      timestamp: Date.now(),
    };
    this.opLogs.push(full);
    if (this.opLogs.length > 400) this.opLogs.shift();
    this.opLogListener?.(full);
    return full;
  }

  public listHosts(environment?: EnvironmentTier): HostProfile[] {
    const list = Array.from(this.hosts.values());
    return environment ? list.filter((h) => h.environment === environment) : list;
  }

  public getHost(hostId: string): HostProfile | undefined {
    return this.hosts.get(hostId);
  }

  public ensureSimulatedHost(hostId = "prod-order-01"): HostProfile {
    const existing = this.hosts.get(hostId);
    if (existing) return existing;
    const isStaging = hostId === "staging-ml-02";
    const profile: HostProfile = {
      id: hostId,
      name: isStaging ? "异步批处理 Worker-02 (演练节点)" : "订单核心集群 Node-01 (演练节点)",
      environment: isStaging ? "staging" : "prod",
      host: isStaging ? "10.20.88.24" : "10.20.14.11",
      port: 22,
      username: isStaging ? "root" : "ops",
      authType: "simulated",
      tags: ["demo"],
      connected: true,
      lastCheckedAt: Date.now(),
    };
    this.hosts.set(profile.id, profile);
    return profile;
  }

  public deleteHost(hostId: string): boolean {
    const client = this.clients.get(hostId);
    if (client) {
      try { client.end(); } catch {}
      this.clients.delete(hostId);
    }
    this.cachedContainers.delete(hostId);
    for (const [id, session] of this.sessions.entries()) {
      if (session.hostId === hostId) this.sessions.delete(id);
    }
    for (const [id, rule] of this.autoRules.entries()) {
      if (rule.hostId === hostId) this.autoRules.delete(id);
    }
    const deleted = this.hosts.delete(hostId);
    savePersistedHosts(this.listHosts());
    return deleted;
  }

  public clearSimulatedHosts(): string[] {
    const removed: string[] = [];
    for (const [id, host] of this.hosts.entries()) {
      if (host.authType === "simulated") {
        this.deleteHost(id);
        removed.push(id);
      }
    }
    return removed;
  }

  public upsertHost(profile: Omit<HostProfile, "connected"> & { connected?: boolean }): HostProfile {
    const next: HostProfile = {
      ...profile,
      connected: profile.authType === "simulated" || profile.authType === "local" ? true : Boolean(profile.connected),
    };
    this.hosts.set(next.id, next);
    savePersistedHosts(this.listHosts());
    return next;
  }

  public listSessions(): InjectionSession[] {
    return Array.from(this.sessions.values()).sort((a, b) => b.startedAt - a.startedAt);
  }

  public getSession(sessionId: string): InjectionSession | undefined {
    return this.sessions.get(sessionId);
  }

  public listAutoRules(): AutoScriptRule[] {
    return Array.from(this.autoRules.values());
  }

  public upsertAutoRule(rule: AutoScriptRule): AutoScriptRule {
    this.autoRules.set(rule.id, rule);
    savePersistedAutoRules(this.listAutoRules());
    return rule;
  }

  private evictClient(hostId: string, client?: Client) {
    const current = this.clients.get(hostId);
    if (!current || (client && current !== client)) return;
    this.clients.delete(hostId);
    try {
      current.end();
    } catch {
      // ignore
    }
  }

  private isClientHealthy(client: Client | undefined): client is Client {
    if (!client) return false;
    const sock = (client as unknown as { _sock?: { destroyed?: boolean } })._sock;
    return !(sock && sock.destroyed);
  }

  public async connectHost(hostId: string): Promise<HostProfile> {
    const host = this.hosts.get(hostId);
    if (!host) throw new Error(`未找到主机配置: ${hostId}`);

    if (host.authType === "simulated" || host.authType === "local") {
      host.connected = true;
      host.lastCheckedAt = Date.now();
      return host;
    }

    const existing = this.clients.get(hostId);
    if (this.isClientHealthy(existing)) {
      host.connected = true;
      return host;
    }
    if (existing) {
      this.evictClient(hostId, existing);
    }

    const inflight = this.connectingPromises.get(hostId);
    if (inflight) return inflight;

    const connectTask = (async () => {
      const client = new Client();
      await new Promise<void>((resolve, reject) => {
        client
          .on("ready", () => resolve())
          .on("error", (err) => {
            this.evictClient(hostId, client);
            reject(err);
          })
          .connect({
            host: host.host,
            port: host.port,
            username: host.username,
            password: host.password,
            privateKey: host.privateKeyPath ? fs.readFileSync(host.privateKeyPath) : undefined,
            readyTimeout: 12_000,
            keepaliveInterval: 10_000,
            keepaliveCountMax: 3,
          });
      });

      client.on("close", () => this.evictClient(hostId, client));
      client.on("end", () => this.evictClient(hostId, client));
      client.on("error", () => this.evictClient(hostId, client));

      this.clients.set(hostId, client);
      host.connected = true;
      host.lastCheckedAt = Date.now();
      this.emitOpLog({
        hostId,
        actor: "system",
        stage: "SSH 通道连接",
        status: "ok",
        command: `ssh ${host.username}@${host.host}:${host.port}`,
        detail: `SSH 会话已建立（认证方式: ${host.authType}，Keepalive 已开启）`,
      });
      return host;
    })();

    this.connectingPromises.set(hostId, connectTask);
    try {
      return await connectTask;
    } finally {
      this.connectingPromises.delete(hostId);
    }
  }

  private async ensurePrivilegeWrapped(
    hostId: string,
    rawCmd: string,
    actor: OperationLogEntry["actor"],
    sessionId?: string
  ): Promise<{ execCmd: string; displayCmd: string; privilegeLabel: string }> {
    const host = this.hosts.get(hostId);
    if (!host || host.authType === "simulated") {
      return { execCmd: rawCmd, displayCmd: rawCmd, privilegeLabel: "simulated" };
    }

    let uid = this.remoteUids.get(hostId);
    if (uid === undefined) {
      const uidRaw = (await this.execRemote(hostId, "id -u", 10_000)).trim();
      uid = Number(uidRaw);
      if (Number.isFinite(uid)) this.remoteUids.set(hostId, uid);
    }

    const mode = host.privilegeMode ?? "auto";
    if (uid === 0 || mode === "direct_root") {
      return {
        execCmd: rawCmd,
        displayCmd: rawCmd,
        privilegeLabel: uid === 0 ? "root 直连 (uid=0)" : "直连执行",
      };
    }

    const b64 = Buffer.from(rawCmd, "utf-8").toString("base64");
    const runViaSh = `echo ${b64} | base64 -d | sh`;
    const pass = (host.rootPassword || host.password || "").replace(/'/g, "'\\''");

    if (mode === "su_root") {
      this.emitOpLog({
        hostId,
        sessionId,
        actor,
        stage: "切换 root 权限",
        status: "ok",
        command: `su - root -c "<payload>"`,
        detail: `登录用户 ${host.username} (uid=${uid}) → 使用 su - root 切换 root 执行（密码已脱敏）`,
      });
      return {
        execCmd: `printf '%s\\n' '${pass}' | su - root -c '${runViaSh}'`,
        displayCmd: `su - root -c "${rawCmd.slice(0, 120)}${rawCmd.length > 120 ? "..." : ""}"`,
        privilegeLabel: `su - root (来自 ${host.username})`,
      };
    }

    // sudo / auto 模式：优先试免密 sudo -n，否则走 sudo -S
    const canNoPass = (await this.execRemote(hostId, "sudo -n true 2>/dev/null && echo OK || echo NEED_PASS", 8_000)).trim() === "OK";
    if (canNoPass) {
      this.emitOpLog({
        hostId,
        sessionId,
        actor,
        stage: "sudo 免密提权",
        status: "ok",
        command: `sudo -n sh -c "<payload>"`,
        detail: `登录用户 ${host.username} (uid=${uid}) → 已通过 sudo -n 提权`,
      });
      return {
        execCmd: `sudo -n sh -c '${runViaSh}'`,
        displayCmd: `sudo -n ${rawCmd.slice(0, 120)}`,
        privilegeLabel: `sudo 免密 (来自 ${host.username})`,
      };
    }

    if (pass) {
      this.emitOpLog({
        hostId,
        sessionId,
        actor,
        stage: "sudo 密码提权",
        status: "ok",
        command: `printf '******' | sudo -S sh -c "<payload>"`,
        detail: `登录用户 ${host.username} (uid=${uid}) → 使用 sudo -S 提权（密码已脱敏）`,
      });
      return {
        execCmd: `printf '%s\\n' '${pass}' | sudo -S -p '' sh -c '${runViaSh}'`,
        displayCmd: `sudo -S ${rawCmd.slice(0, 120)}`,
        privilegeLabel: `sudo -S (来自 ${host.username})`,
      };
    }

    this.emitOpLog({
      hostId,
      sessionId,
      actor,
      stage: "权限提示",
      status: "warn",
      detail: `当前用户 ${host.username} (uid=${uid}) 非 root 且未配置 sudo/root 密码，以普通权限尝试执行`,
    });
    return { execCmd: rawCmd, displayCmd: rawCmd, privilegeLabel: `普通用户 uid=${uid}` };
  }

  private async execRemote(
    hostId: string,
    command: string,
    timeoutMs = 12_000,
    allowReconnectRetry = true
  ): Promise<string> {
    let client = this.clients.get(hostId);
    if (!this.isClientHealthy(client)) {
      await this.connectHost(hostId);
      client = this.clients.get(hostId);
    }
    if (!client) {
      throw new Error(`SSH 会话未连接: ${hostId}`);
    }

    try {
      return await new Promise<string>((resolve, reject) => {
        let activeStream: { destroy?: () => void } | null = null;
        const timer = setTimeout(() => {
          try {
            activeStream?.destroy?.();
          } catch {
            // ignore
          }
          reject(new Error(`远程命令超时 (${timeoutMs}ms)`));
        }, timeoutMs);

        client!.exec(command, (err, stream) => {
          if (err) {
            clearTimeout(timer);
            reject(err);
            return;
          }
          activeStream = stream;
          let stdout = "";
          let stderr = "";
          stream.on("data", (d: Buffer) => {
            stdout += d.toString("utf-8");
          });
          stream.stderr.on("data", (d: Buffer) => {
            stderr += d.toString("utf-8");
          });
          stream.on("close", (code: number) => {
            clearTimeout(timer);
            if (code !== 0 && !stdout.trim() && stderr.trim()) {
              reject(new Error(stderr.trim()));
            } else {
              resolve(stdout);
            }
          });
        });
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const isChannelOrTimeout =
        msg.includes("超时") ||
        msg.includes("Not connected") ||
        msg.includes("Channel open failure") ||
        msg.includes("ECONNRESET");
      if (allowReconnectRetry && isChannelOrTimeout) {
        this.evictClient(hostId, client);
        await this.connectHost(hostId);
        return await this.execRemote(hostId, command, Math.max(timeoutMs, 15_000), false);
      }
      throw err;
    }
  }

  /**
   * 宿主机 eBPF 环境预检（内核版本 >= 4.19、BTF、权限、CPU/内存、容器运行时）
   */
  public async runPreflight(hostId: string): Promise<PreflightReport> {
    const host = this.hosts.get(hostId);
    if (!host) throw new Error(`未找到主机配置: ${hostId}`);

    if (host.authType === "simulated") {
      return {
        hostId,
        ok: true,
        kernelVersion: host.environment === "prod" ? "5.15.0-112-generic" : "6.1.0-21-amd64",
        arch: "x86_64",
        btfSupported: true,
        hasPrivilege: true,
        privilegeDetail: "uid=0(root) + CAP_BPF + CAP_PERFMON",
        cpuCores: host.environment === "prod" ? 16 : 8,
        freeMemMb: host.environment === "prod" ? 18420 : 9640,
        availableRuntimes: ["docker", "containerd"],
        issues: [],
        checkedAt: Date.now(),
      };
    }

    if (!this.clients.has(hostId)) {
      await this.connectHost(hostId);
    }

    const probeCmd = [
      "uname -r",
      "uname -m",
      "test -e /sys/kernel/btf/vmlinux && echo BTF_OK || echo BTF_MISSING",
      "id -u",
      "nproc",
      "awk '/MemAvailable:/ {printf \"%d\", $2/1024}' /proc/meminfo",
      "command -v docker >/dev/null && echo docker; command -v crictl >/dev/null && echo containerd; command -v podman >/dev/null && echo podman",
    ].join("; echo '---SPLIT---'; ");

    const t0 = Date.now();
    this.emitOpLog({
      hostId,
      actor: "system",
      stage: "内核 Preflight 预检",
      status: "running",
      command: "uname -r; uname -m; test -e /sys/kernel/btf/vmlinux; id -u",
      detail: "检查 Linux 内核版本、CO-RE BTF 支持及权限",
    });

    const raw = await this.execRemote(hostId, probeCmd, 12_000);
    const parts = raw.split("---SPLIT---").map((s) => s.trim());
    const kernelVersion = parts[0] || "unknown";
    const arch = parts[1] || "unknown";
    const btfSupported = parts[2] === "BTF_OK";
    const uid = Number(parts[3] ?? "1000");
    this.remoteUids.set(hostId, uid);
    const mode = host.privilegeMode ?? "auto";
    const hasPrivilege = uid === 0 || mode === "sudo" || mode === "su_root" || Boolean(host.rootPassword);
    const cpuCores = Number(parts[4] || "1");
    const freeMemMb = Number(parts[5] || "0");
    const availableRuntimes = (parts[6] || "")
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);

    const issues: string[] = [];
    const verMatch = kernelVersion.match(/^(\d+)\.(\d+)/);
    if (verMatch) {
      const major = Number(verMatch[1]);
      const minor = Number(verMatch[2]);
      if (major < 4 || (major === 4 && minor < 19)) {
        issues.push(`内核版本 ${kernelVersion} 低于 eBPF Profiler 最低要求 4.19`);
      }
    }
    if (!btfSupported) {
      issues.push("缺少 /sys/kernel/btf/vmlinux，CO-RE 免编译运行可能受限");
    }
    if (uid !== 0 && !hasPrivilege) {
      issues.push("当前账号非 root，建议配置 sudo 或 su 切换 root");
    }

    const report: PreflightReport = {
      hostId,
      ok: issues.length === 0,
      kernelVersion,
      arch,
      btfSupported,
      hasPrivilege,
      privilegeDetail:
        uid === 0
          ? "uid=0(root 直连)"
          : `uid=${uid} (${host.username} · 提权模式: ${mode})`,
      cpuCores,
      freeMemMb,
      availableRuntimes,
      issues,
      checkedAt: Date.now(),
    };

    this.emitOpLog({
      hostId,
      actor: "system",
      stage: "内核 Preflight 预检",
      status: report.ok ? "ok" : "warn",
      detail: `Kernel ${kernelVersion} (${arch}) · ${btfSupported ? "BTF 就绪" : "缺 BTF"} · ${report.privilegeDetail}`,
      durationMs: Date.now() - t0,
    });
    return report;
  }

  /**
   * 容器两级探测：
   * Level 1: 容器信息（名称 / ID / 运行时 / 资源）
   * Level 2: 容器内可监控进程及线程（TID / 线程名 / CPU / 语言符号就绪度）
   */
  public async discoverContainers(hostId: string): Promise<ContainerNode[]> {
    const host = this.hosts.get(hostId);
    if (!host) throw new Error(`未找到主机配置: ${hostId}`);

    if (host.authType === "simulated") {
      const simulated = this.buildSimulatedContainers(hostId);
      this.cachedContainers.set(hostId, simulated);
      return simulated;
    }

    if (!this.clients.has(hostId)) {
      await this.connectHost(hostId);
    }

    const t0 = Date.now();
    // 精准按容器 PID Namespace + K8s Pod 标签 + 关键进程细节 (FD / 监听端口 / cmdline) 探测
    const rawScript = `
      ALL_SS=$(ss -lntp 2>/dev/null || true)
      ALL_NS=$(ls -l /proc/[0-9]*/ns/pid 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i~/^\\/proc\\/[0-9]+\\/ns\\/pid$/){split($i,a,"/"); print a[3], $NF; break}}' || true)

      find_ns_pids() {
        local tns="$1"
        [ -n "$tns" ] || return 0
        printf '%s\\n' "$ALL_NS" | awk -v ns="$tns" '$2==ns {print $1}' | paste -sd' ' -
      }

      emit_proc_details() {
        local pids="$1"
        for p in $pids; do
          [ -d "/proc/$p" ] || continue
          local pinfo=$(ps -p "$p" -o ppid=,user=,pcpu=,pmem=,rss=,etime=,comm= --no-headers 2>/dev/null)
          [ -n "$pinfo" ] || continue
          local cmd=$(tr '\\0' ' ' < "/proc/$p/cmdline" 2>/dev/null | tr '|' ' ')
          local fdc=$(ls -1 "/proc/$p/fd" 2>/dev/null | wc -l)
          local ports=$(printf '%s\\n' "$ALL_SS" | awk -v pid="pid=$p," '$0 ~ pid {print $4}' | paste -sd, -)
          echo "PROC_META|$p|$pinfo|$fdc|$ports|$cmd"
          ps -L -p "$p" -o tid=,pcpu=,stat=,comm= --no-headers 2>/dev/null | head -n 40 | awk -v pid="$p" '{print "THREAD|"pid"|"$1"|"$2"|"$3"|"$4}'
        done
      }

      if command -v docker >/dev/null 2>&1 && docker ps -q >/dev/null 2>&1; then
        docker ps --format '{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}' | while IFS='|' read -r cid cname cimg cstatus; do
          meta=$(docker inspect -f '{{.State.Pid}}|{{.RestartCount}}|{{.NetworkSettings.IPAddress}}|{{index .Config.Labels "io.kubernetes.pod.name"}}|{{index .Config.Labels "io.kubernetes.pod.namespace"}}|{{index .Config.Labels "io.kubernetes.container.name"}}|{{.HostConfig.NanoCpus}}|{{.HostConfig.Memory}}|{{.State.StartedAt}}' "$cid" 2>/dev/null)
          rootpid=$(echo "$meta" | cut -d'|' -f1)
          echo "CONTAINER|docker|$cid|$cname|$cimg|$cstatus|$meta"
          if [ -n "$rootpid" ] && [ "$rootpid" != "0" ]; then
            target_ns=$(ls -l "/proc/$rootpid/ns/pid" 2>/dev/null | awk '{print $NF}')
            cpids=$(find_ns_pids "$target_ns")
            emit_proc_details "$cpids"
          fi
        done
      fi

      if command -v crictl >/dev/null 2>&1 && crictl ps -q >/dev/null 2>&1; then
        crictl ps --output json 2>/dev/null | head -n 1 >/dev/null && crictl ps -o table 2>/dev/null | tail -n +2 | while read -r cid img created state cname attempt podid podname ns rest; do
          [ -n "$cid" ] || continue
          rootpid=$(crictl inspect --output go-template --template '{{.info.pid}}' "$cid" 2>/dev/null)
          echo "CONTAINER|containerd|$cid|$cname|$img|$state|$rootpid|$attempt||$podname|$ns|$cname|0|0|$created"
          if [ -n "$rootpid" ] && [ "$rootpid" != "0" ]; then
            target_ns=$(ls -l "/proc/$rootpid/ns/pid" 2>/dev/null | awk '{print $NF}')
            cpids=$(find_ns_pids "$target_ns")
            emit_proc_details "$cpids"
          fi
        done
      fi

      echo "CONTAINER|host|host-top|宿主机关键进程|linux-host|running|1|0|||||0|0|"
      hpids=$(ps -eo pid --sort=-pcpu --no-headers | head -n 12)
      emit_proc_details "$hpids"
    `;

    const wrapped = await this.ensurePrivilegeWrapped(hostId, rawScript, "system");
    const raw = await this.execRemote(hostId, wrapped.execCmd, 20_000);
    const containers = this.parseContainerProbeOutput(raw);
    this.cachedContainers.set(hostId, containers);

    this.emitOpLog({
      hostId,
      actor: "system",
      stage: "探测容器/Pod 与进程",
      status: "ok",
      command: `discover_containers (${wrapped.privilegeLabel})`,
      detail: `发现 ${containers.length} 个容器/分组，共 ${containers.reduce((a, b) => a + b.processes.length, 0)} 个可监控进程`,
      durationMs: Date.now() - t0,
    });
    return containers;
  }

  private parseContainerProbeOutput(raw: string): ContainerNode[] {
    const containers: ContainerNode[] = [];
    let current: ContainerNode | null = null;
    const procMap = new Map<number, ProcessInContainer>();

    for (const line of raw.split(/\r?\n/)) {
      if (!line.trim()) continue;
      const cols = line.split("|");
      if (cols[0] === "CONTAINER") {
        if (current) {
          current.processes = Array.from(procMap.values());
          current.cpuPercent = Number(current.processes.reduce((s, p) => s + p.cpuPercent, 0).toFixed(1));
          current.memMb = Number(current.processes.reduce((s, p) => s + p.rssMb, 0).toFixed(1));
          containers.push(current);
          procMap.clear();
        }
        const runtime = (cols[1] as ContainerNode["runtime"]) || "docker";
        const nanoCpus = Number(cols[12] || "0");
        const memBytes = Number(cols[13] || "0");
        current = {
          id: cols[2] || "unknown",
          name: cols[3] || "unknown",
          runtime,
          image: cols[4] || "",
          status: cols[5] || "running",
          rootPid: Number(cols[6] || "0") || undefined,
          restartCount: Number(cols[7] || "0") || 0,
          podIp: cols[8] || undefined,
          podName: cols[9] || undefined,
          podNamespace: cols[10] || undefined,
          podContainerName: cols[11] || undefined,
          cpuLimit: nanoCpus > 0 ? `${(nanoCpus / 1e9).toFixed(2)} cores` : undefined,
          memLimit: memBytes > 0 ? `${Math.round(memBytes / (1024 * 1024))} MB` : undefined,
          startedAt: cols[14] || undefined,
          cpuPercent: 0,
          memMb: 0,
          processes: [],
        };
      } else if (cols[0] === "PROC_META" && current) {
        const pid = Number(cols[1]);
        const psFields = (cols[2] || "").trim().split(/\s+/);
        const ppid = Number(psFields[0]) || 0;
        const user = psFields[1] || "root";
        const cpu = Number(psFields[2]) || 0;
        const mem = Number(psFields[3]) || 0;
        const rssMb = Number(((Number(psFields[4]) || 0) / 1024).toFixed(1));
        const uptime = psFields[5] || "";
        const comm = psFields.slice(6).join(" ") || "proc";
        const fdCount = Number(cols[3]) || 0;
        const listenPorts = (cols[4] || "").split(",").map((s) => s.trim()).filter(Boolean);
        const cmdline = (cols.slice(5).join("|") || "").trim() || comm;

        procMap.set(pid, {
          pid,
          ppid,
          user,
          comm,
          cmdline,
          cpuPercent: cpu,
          memPercent: mem,
          rssMb,
          fdCount,
          uptime,
          listenPorts,
          languageProbe: detectProcessLanguage({ comm, cmdline }),
          threads: [],
        });
      } else if (cols[0] === "THREAD" && current) {
        const pid = Number(cols[1]);
        const tid = Number(cols[2]);
        const cpu = Number(cols[3]) || 0;
        const state = cols[4] || "R";
        const name = cols[5] || "thread";
        const proc = procMap.get(pid);
        if (proc) {
          proc.threads.push({
            tid,
            name,
            state,
            cpuPercent: cpu,
            rssMb: proc.rssMb,
          });
        }
      }
    }
    if (current) {
      current.processes = Array.from(procMap.values());
      current.cpuPercent = Number(current.processes.reduce((s, p) => s + p.cpuPercent, 0).toFixed(1));
      current.memMb = Number(current.processes.reduce((s, p) => s + p.rssMb, 0).toFixed(1));
      containers.push(current);
    }
    return containers;
  }

  private buildSimulatedContainers(hostId: string): ContainerNode[] {
    if (hostId === "staging-ml-02") {
      return [
        {
          id: "c7e9a210f411",
          name: "etl-feature-worker",
          runtime: "containerd",
          image: "registry.internal/data/etl-worker:v2.4.1",
          status: "Up 14 hours",
          cpuPercent: 42.6,
          memMb: 2840,
          processes: [
            {
              pid: 21408,
              comm: "python3",
              cmdline: "python3 -m worker.pipeline --concurrency=8",
              cpuPercent: 41.2,
              memPercent: 18.4,
              rssMb: 2790,
              languageProbe: detectProcessLanguage({
                comm: "python3",
                cmdline: "python3 -m worker.pipeline --concurrency=8",
              }),
              threads: [
                { tid: 21408, name: "MainThread", state: "S", cpuPercent: 1.4, rssMb: 2790 },
                { tid: 21415, name: "regex-parser-0", state: "R", cpuPercent: 22.8, rssMb: 2790 },
                { tid: 21416, name: "arrow-encoder", state: "R", cpuPercent: 14.3, rssMb: 2790 },
                { tid: 21419, name: "grpc-flush", state: "S", cpuPercent: 2.7, rssMb: 2790 },
              ],
            },
          ],
        },
      ];
    }

    return [
      {
        id: "9a3f881d1c02",
        name: "order-settlement-engine",
        runtime: "docker",
        image: "registry.internal/core/order-engine:3.8.0",
        status: "Up 3 days",
        cpuPercent: 68.4,
        memMb: 4120,
        processes: [
          {
            pid: 10842,
            comm: "order-engine",
            cmdline: "/app/order-engine --port=8080 --workers=16",
            cpuPercent: 64.1,
            memPercent: 26.5,
            rssMb: 3890,
            languageProbe: detectProcessLanguage({
              comm: "order-engine",
              cmdline: "/app/order-engine --port=8080 --workers=16",
              hasGopclntab: true,
            }),
            threads: [
              { tid: 10842, name: "order-engine", state: "S", cpuPercent: 4.2, rssMb: 3890 },
              { tid: 10851, name: "matcher-loop-1", state: "R", cpuPercent: 31.8, rssMb: 3890 },
              { tid: 10852, name: "matcher-loop-2", state: "R", cpuPercent: 21.5, rssMb: 3890 },
              { tid: 10860, name: "gc-bg-mark", state: "S", cpuPercent: 6.6, rssMb: 3890 },
            ],
          },
          {
            pid: 10910,
            comm: "java",
            cmdline: "java -Xms2g -Xmx2g -jar /app/risk-gateway.jar",
            cpuPercent: 14.3,
            memPercent: 12.1,
            rssMb: 1920,
            languageProbe: detectProcessLanguage({
              comm: "java",
              cmdline: "java -Xms2g -Xmx2g -jar /app/risk-gateway.jar",
            }),
            threads: [
              { tid: 10910, name: "main", state: "S", cpuPercent: 0.4, rssMb: 1920 },
              { tid: 10924, name: "http-nio-exec-1", state: "R", cpuPercent: 8.9, rssMb: 1920 },
              { tid: 10929, name: "G1 Conc#0", state: "S", cpuPercent: 5.0, rssMb: 1920 },
            ],
          },
        ],
      },
      {
        id: "4b12e09c77a9",
        name: "gateway-bff-node",
        runtime: "docker",
        image: "registry.internal/edge/gateway-bff:1.19.2",
        status: "Up 6 days",
        cpuPercent: 19.2,
        memMb: 940,
        processes: [
          {
            pid: 14220,
            comm: "node",
            cmdline: "node --perf-basic-prof dist/server.js",
            cpuPercent: 19.2,
            memPercent: 6.0,
            rssMb: 940,
            languageProbe: detectProcessLanguage({
              comm: "node",
              cmdline: "node --perf-basic-prof dist/server.js",
              hasPerfMap: true,
            }),
            threads: [
              { tid: 14220, name: "node-main", state: "R", cpuPercent: 16.5, rssMb: 940 },
              { tid: 14224, name: "libuv-worker-0", state: "S", cpuPercent: 2.7, rssMb: 940 },
            ],
          },
        ],
      },
    ];
  }

  public getCachedContainers(hostId: string): ContainerNode[] {
    return this.cachedContainers.get(hostId) ?? [];
  }

  private buildReadableSessionId(
    req: InjectionRequest,
    targetProcesses: SessionProcessLanguage[]
  ): string {
    const slug = (raw: string | undefined, maxLen: number) =>
      (raw || "")
        .replace(/[^a-zA-Z0-9-]+/g, "-")
        .replace(/^-+|-+$/g, "")
        .slice(0, maxLen);

    const containerPart = slug(req.containerName, 18) || "host";
    const procComm = slug(targetProcesses[0]?.comm, 14);
    const scopePart =
      req.tids && req.tids.length > 0
        ? `tid${req.tids[0]}`
        : req.pids && req.pids.length === 1
          ? `pid${req.pids[0]}`
          : req.pids && req.pids.length > 1
            ? `${req.pids.length}pids`
            : "";

    const parts = [containerPart];
    if (procComm && procComm.toLowerCase() !== containerPart.toLowerCase()) {
      parts.push(procComm);
    }
    if (scopePart) {
      parts.push(scopePart);
    }
    parts.push(crypto.randomBytes(2).toString("hex"));
    return parts.join("_");
  }

  /**
   * 注入启动 eBPF Agent（支持 AI / 手动 / 自动脚本三种模式）
   */
  public async startInjection(req: InjectionRequest): Promise<InjectionSession> {
    const host = this.hosts.get(req.hostId);
    if (!host) throw new Error(`未找到主机配置: ${req.hostId}`);

    const targetProcesses = await this.resolveSessionProcessLanguages(req);
    const sessionId = this.buildReadableSessionId(req, targetProcesses);
    const sampleRateHz = req.sampleRateHz ?? 19;
    const reportIntervalSec = Math.max(1, Math.round(req.reportIntervalSec ?? 5));
    const sliceDurationSec = Math.max(10, Math.round(req.sliceDurationSec ?? 300));
    const listenPort = req.listenPort ?? 7071;
    const remoteWorkDir = `/tmp/perf-inject/${sessionId}`;

    let resolvedBundle = this.bundleManager.resolveBundlePath(req.bundleName);
    if (!resolvedBundle && host.authType !== "simulated") {
      throw new Error("未找到可用的 Agent 离线压缩包，请先在「应用设置 → Agent 离线包」下载或导入");
    }
    if (!resolvedBundle) {
      resolvedBundle = path.join(this.bundlesDir, "perf-inject-agent_linux_amd64.tar.gz");
    }

    const session: InjectionSession = {
      id: sessionId,
      hostId: req.hostId,
      mode: req.mode,
      containerId: req.containerId,
      containerName: req.containerName,
      pids: req.pids ?? [],
      tids: req.tids ?? [],
      targetProcesses,
      sampleRateHz,
      reportIntervalSec,
      sliceDurationSec,
      remoteWorkDir,
      listenPort,
      tunnelLocalPort: req.useSshTunnel !== false ? this.localBridgePort : undefined,
      status: "running",
      startedAt: Date.now(),
      triggeredBy: req.triggeredBy ?? req.mode,
      bundlePath: resolvedBundle,
    };

    if (host.authType !== "simulated") {
      await this.deployTarballOverSsh(req.hostId, session, req.bundleName, req.useSshTunnel !== false);
    } else {
      session.remoteAgentPid = 30000 + Math.floor(Math.random() * 9000);
    }

    this.sessions.set(session.id, session);
    savePersistedSessions(this.listSessions());
    return session;
  }

  public async restartInjection(
    sessionId: string,
    overrides?: { reportIntervalSec?: number; sliceDurationSec?: number }
  ): Promise<InjectionSession> {
    const existing = this.sessions.get(sessionId);
    if (!existing) throw new Error(`未找到注入会话: ${sessionId}`);
    const host = this.hosts.get(existing.hostId);
    if (!host) throw new Error(`未找到主机配置: ${existing.hostId}`);

    if (overrides?.reportIntervalSec && overrides.reportIntervalSec >= 1) {
      existing.reportIntervalSec = Math.round(overrides.reportIntervalSec);
    }
    if (overrides?.sliceDurationSec && overrides.sliceDurationSec >= 10) {
      existing.sliceDurationSec = Math.round(overrides.sliceDurationSec);
    }

    const bundleName = existing.bundlePath ? path.basename(existing.bundlePath) : undefined;
    let resolvedBundle = this.bundleManager.resolveBundlePath(bundleName) ?? this.bundleManager.resolveBundlePath();
    if (!resolvedBundle && host.authType !== "simulated") {
      throw new Error("未找到可用的 Agent 离线压缩包，请先在「应用设置 → Agent 离线包」下载或导入");
    }
    if (resolvedBundle) {
      existing.bundlePath = resolvedBundle;
    }

    existing.tunnelLocalPort = this.localBridgePort;
    existing.status = "running";
    existing.startedAt = Date.now();
    existing.stoppedAt = undefined;

    if (host.authType !== "simulated") {
      await this.deployTarballOverSsh(host.id, existing, bundleName, true);
    } else {
      existing.remoteAgentPid = 30000 + Math.floor(Math.random() * 9000);
    }

    this.sessions.set(existing.id, existing);
    savePersistedSessions(this.listSessions());
    return existing;
  }

  public deleteSession(sessionId: string): boolean {
    const deleted = this.sessions.delete(sessionId);
    if (deleted) {
      savePersistedSessions(this.listSessions());
    }
    return deleted;
  }

  public deleteStoppedSessions(hostId?: string): string[] {
    const removed: string[] = [];
    for (const [id, sess] of this.sessions.entries()) {
      if (hostId && sess.hostId !== hostId) continue;
      if (sess.status === "stopped" || sess.status === "tripped") {
        this.sessions.delete(id);
        removed.push(id);
      }
    }
    if (removed.length > 0) {
      savePersistedSessions(this.listSessions());
    }
    return removed;
  }

  private async resolveSessionProcessLanguages(req: InjectionRequest): Promise<SessionProcessLanguage[]> {
    const cached = this.cachedContainers.get(req.hostId) ?? [];
    const matched: SessionProcessLanguage[] = [];
    const seenPid = new Set<number>();

    for (const c of cached) {
      const containerMatches = !req.containerId || c.id === req.containerId || c.name === req.containerName;
      if (!containerMatches) continue;
      for (const p of c.processes) {
        if (req.pids && req.pids.length > 0 && !req.pids.includes(p.pid)) continue;
        if (seenPid.has(p.pid)) continue;
        seenPid.add(p.pid);
        matched.push({
          pid: p.pid,
          comm: p.comm,
          language: p.languageProbe.language,
          readiness: p.languageProbe.readiness,
          warnings: p.languageProbe.warnings,
        });
      }
    }

    const host = this.hosts.get(req.hostId);
    if (matched.length === 0 && host && host.authType !== "simulated" && req.pids && req.pids.length > 0) {
      try {
        if (!this.clients.has(req.hostId)) {
          await this.connectHost(req.hostId);
        }
        const p = req.pids[0];
        const raw = await this.execRemote(
          req.hostId,
          `comm=$(cat /proc/${p}/comm 2>/dev/null); cmd=$(tr '\\0' ' ' < /proc/${p}/cmdline 2>/dev/null); echo "$comm|$cmd"`,
          4_000
        );
        const [comm, ...rest] = raw.trim().split("|");
        if (comm) {
          const probe = detectProcessLanguage({ comm, cmdline: rest.join("|") });
          matched.push({
            pid: p,
            comm,
            language: probe.language,
            readiness: probe.readiness,
            warnings: probe.warnings,
          });
        }
      } catch {
        // ignore lightweight fallback failure
      }
    }
    return matched;
  }

  private async openReverseTunnel(client: Client, sessionId: string, hostId: string): Promise<number> {
    const boundPort = await new Promise<number>((resolve, reject) => {
      client.forwardIn("127.0.0.1", 0, (err, port) => {
        if (err) return reject(err);
        resolve(port);
      });
    });

    client.on("tcp connection", (info, accept, reject) => {
      if (info.destPort !== boundPort) return;
      const upstream = accept();
      const localSock = net.connect(this.localBridgePort, "127.0.0.1");
      upstream.pipe(localSock);
      localSock.pipe(upstream);
      localSock.on("error", () => upstream.destroy());
      upstream.on("error", () => localSock.destroy());
      void reject;
    });

    this.reverseTunnels.set(sessionId, { hostId, remotePort: boundPort });
    return boundPort;
  }

  private async deployTarballOverSsh(
    hostId: string,
    session: InjectionSession,
    preferredBundleName?: string,
    useReverseTunnel = true
  ): Promise<void> {
    const actor = session.mode;
    this.emitOpLog({
      hostId,
      sessionId: session.id,
      actor,
      stage: "发起注入请求",
      status: "running",
      detail: `触发源: ${session.triggeredBy} · 目标容器: ${session.containerName || "宿主机"} · PID: ${session.pids.join(",") || "自动锁定"}`,
    });

    if (!this.isClientHealthy(this.clients.get(hostId))) {
      await this.connectHost(hostId);
    }

    // 1. 探测远端架构并匹配压缩包（支持缓存命中免等）
    let archOut = this.remoteArches.get(hostId);
    if (!archOut) {
      archOut = (await this.execRemote(hostId, "uname -m", 12_000)).trim();
      if (archOut) this.remoteArches.set(hostId, archOut);
    }
    const archMatched = this.bundleManager.resolveBundlePath(preferredBundleName, archOut);
    if (!archMatched || !fs.existsSync(archMatched)) {
      this.emitOpLog({
        hostId,
        sessionId: session.id,
        actor,
        stage: "匹配 Agent 离线包",
        status: "error",
        detail: `未找到适配架构 ${archOut} 的 Agent 压缩包`,
      });
      throw new Error(`未找到适配远端架构 (${archOut}) 的 Agent 压缩包，请在「应用设置 → Agent 离线包」导入或下载`);
    }
    session.bundlePath = archMatched;
    const bundleSizeMb = (fs.statSync(archMatched).size / (1024 * 1024)).toFixed(2);
    this.emitOpLog({
      hostId,
      sessionId: session.id,
      actor,
      stage: "匹配 Agent 离线包",
      status: "ok",
      command: "uname -m",
      detail: `远端架构 ${archOut} → 匹配 ${path.basename(archMatched)} (${bundleSizeMb} MB)`,
    });

    // 2. SFTP 上传离线包 / 单文件二进制
    const tUpload = Date.now();
    const baseName = path.basename(archMatched).toLowerCase();
    const isZip = baseName.endsWith(".zip");
    const isTar = baseName.endsWith(".tar.gz") || baseName.endsWith(".tgz");
    const remoteArchiveName = isZip ? "agent.zip" : isTar ? "agent.tar.gz" : path.basename(archMatched);
    const remoteArchive = `${session.remoteWorkDir}/${remoteArchiveName}`;
    await this.execRemote(hostId, `mkdir -p ${session.remoteWorkDir}`);
    const activeClient = this.clients.get(hostId);
    if (!activeClient) {
      throw new Error(`SSH 会话未就绪: ${hostId}`);
    }

    await new Promise<void>((resolve, reject) => {
      activeClient.sftp((err, sftp) => {
        if (err) return reject(err);
        const readStream = fs.createReadStream(archMatched);
        const writeStream = sftp.createWriteStream(remoteArchive, { mode: 0o644 });
        writeStream.on("close", () => resolve());
        writeStream.on("error", (e: Error) => reject(e));
        readStream.on("error", (e: Error) => reject(e));
        readStream.pipe(writeStream);
      });
    });

    this.emitOpLog({
      hostId,
      sessionId: session.id,
      actor,
      stage: "SFTP 分发离线包",
      status: "ok",
      command: `sftp put -> ${remoteArchive}`,
      detail: `已上传 ${bundleSizeMb} MB 到远端目录 ${session.remoteWorkDir}`,
      durationMs: Date.now() - tUpload,
    });

    // 3. 建立 SSH 反向隧道
    let ingestUrl = `http://127.0.0.1:${this.localBridgePort}/api/bridge/ingest`;
    if (useReverseTunnel) {
      const remoteTunnelPort = await this.openReverseTunnel(activeClient, session.id, hostId);
      ingestUrl = `http://127.0.0.1:${remoteTunnelPort}/api/bridge/ingest`;
      this.emitOpLog({
        hostId,
        sessionId: session.id,
        actor,
        stage: "建立 SSH 反向隧道",
        status: "ok",
        command: `ssh -R 127.0.0.1:${remoteTunnelPort}:127.0.0.1:${this.localBridgePort}`,
        detail: `远端端口 :${remoteTunnelPort} → 本地 eBPFMessageBridge :${this.localBridgePort}`,
      });
    }

    // 4. 权限提权包装并拉起 Agent
    const extractCmd = isZip
      ? "unzip -o agent.zip"
      : isTar
        ? "tar -xzf agent.tar.gz"
        : `chmod +x '${remoteArchiveName}'`;
    const pidArg = session.pids.length > 0 ? `--pid=${session.pids[0]}` : "";
    const tokenArg = this.localBridgeToken ? `--token=${this.localBridgeToken}` : "";

    let startCmd = "";
    if (baseName.includes("parca-agent")) {
      const filterFlag = session.pids.length > 0 ? `--pid=${session.pids.join(",")}` : "";
      startCmd = `BIN=$(find . -maxdepth 2 -type f -name 'parca-agent*' ! -name '*.tar.gz' ! -name '*.zip' | head -n1); chmod +x "$BIN"; nohup "$BIN" --http-address=:${session.listenPort} --profiling-duration=10s ${filterFlag} > agent.log 2>&1 & echo $!`;
    } else if (baseName.includes("alloy")) {
      startCmd = `BIN=$(find . -maxdepth 2 -type f -name 'alloy*' ! -name '*.zip' ! -name '*.tar.gz' | head -n1); chmod +x "$BIN"; nohup "$BIN" run --server.http.listen-addr=127.0.0.1:${session.listenPort} . > agent.log 2>&1 & echo $!`;
    } else if (baseName.includes("beyla")) {
      startCmd = `BIN=$(find . -maxdepth 2 -type f -name 'beyla*' ! -name '*.tar.gz' ! -name '*.zip' | head -n1); chmod +x "$BIN"; nohup "$BIN" > agent.log 2>&1 & echo $!`;
    } else {
      startCmd = `chmod +x ./perf-inject-agent; nohup ./perf-inject-agent --session-id=${session.id} --host-id=${hostId} --ingest-url=${ingestUrl} ${tokenArg} ${pidArg} --http-address=:${session.listenPort} --interval=${session.reportIntervalSec} > agent.log 2>&1 & echo $!`;
    }

    const rawLaunch = [`cd ${session.remoteWorkDir}`, extractCmd, startCmd].join(" && ");
    const wrapped = await this.ensurePrivilegeWrapped(hostId, rawLaunch, actor, session.id);
    const tLaunch = Date.now();
    const pidOut = await this.execRemote(hostId, wrapped.execCmd, 15_000);
    const parsedPid = Number(pidOut.trim().split(/\r?\n/).pop());
    if (Number.isFinite(parsedPid) && parsedPid > 0) {
      session.remoteAgentPid = parsedPid;
    }

    const displaySafe = wrapped.displayCmd.replace(/--token=\S+/g, "--token=******");
    this.emitOpLog({
      hostId,
      sessionId: session.id,
      actor,
      stage: "解压并启动 Agent",
      status: session.remoteAgentPid ? "ok" : "warn",
      command: displaySafe,
      detail: session.remoteAgentPid
        ? `已通过 [${wrapped.privilegeLabel}] 启动远程进程 PID=${session.remoteAgentPid}，日志: ${session.remoteWorkDir}/agent.log`
        : `命令已下发 [${wrapped.privilegeLabel}]，但未解析到明确 PID，请查看远程 agent.log`,
      durationMs: Date.now() - tLaunch,
    });
  }

  public async stopInjection(sessionId: string, cleanup = true): Promise<InjectionSession> {
    const session = this.sessions.get(sessionId);
    if (!session) throw new Error(`未找到注入会话: ${sessionId}`);

    const tunnel = this.reverseTunnels.get(sessionId);
    if (tunnel) {
      const client = this.clients.get(tunnel.hostId);
      if (client) {
        try {
          client.unforwardIn("127.0.0.1", tunnel.remotePort);
        } catch {
          // ignore
        }
      }
      this.reverseTunnels.delete(sessionId);
    }

    const host = this.hosts.get(session.hostId);
    if (host && host.authType !== "simulated" && this.clients.has(host.id)) {
      const killCmd = session.remoteAgentPid ? `kill -TERM ${session.remoteAgentPid} 2>/dev/null || true` : "true";
      const cleanCmd = cleanup ? `rm -rf ${session.remoteWorkDir}` : "true";
      const wrapped = await this.ensurePrivilegeWrapped(host.id, `${killCmd}; ${cleanCmd}`, "manual", sessionId);
      await this.execRemote(host.id, wrapped.execCmd, 8_000);
      this.emitOpLog({
        hostId: host.id,
        sessionId,
        actor: "manual",
        stage: "停止采集并清理",
        status: "ok",
        command: `${killCmd}; ${cleanCmd}`,
        detail: `已终止远程 PID=${session.remoteAgentPid ?? "?"} 并${cleanup ? "删除临时目录" : "保留日志"}`,
      });
    }

    session.status = "stopped";
    session.stoppedAt = Date.now();
    savePersistedSessions(this.listSessions());
    return session;
  }

  public async getRemoteAgentLog(sessionId: string, tailLines = 80): Promise<{
    sessionId: string;
    logPath: string;
    content: string;
  }> {
    const session = this.sessions.get(sessionId);
    if (!session) throw new Error(`未找到注入会话: ${sessionId}`);
    const logPath = `${session.remoteWorkDir}/agent.log`;
    const host = this.hosts.get(session.hostId);
    if (!host || host.authType === "simulated") {
      return {
        sessionId,
        logPath,
        content: `[simulated] perf-inject-agent session=${session.id} status=${session.status} pid=${session.remoteAgentPid ?? 0}`,
      };
    }
    if (!this.clients.has(host.id)) {
      await this.connectHost(host.id);
    }
    const cmd = `test -f ${logPath} && tail -n ${tailLines} ${logPath} || echo "(agent.log 尚未生成或已被清理)"`;
    const wrapped = await this.ensurePrivilegeWrapped(host.id, cmd, "system", sessionId);
    const content = await this.execRemote(host.id, wrapped.execCmd, 6_000);
    return { sessionId, logPath, content: content.trim() };
  }

  public markSessionStatus(sessionId: string, status: InjectionSession["status"], newSampleRateHz?: number) {
    const session = this.sessions.get(sessionId);
    if (!session) return;
    session.status = status;
    if (newSampleRateHz !== undefined) {
      session.sampleRateHz = newSampleRateHz;
    }
    if (status === "stopped" || status === "tripped") {
      session.stoppedAt = Date.now();
    }
    savePersistedSessions(this.listSessions());
  }

  public clearSessions(onlySimulated = false) {
    if (!onlySimulated) {
      this.sessions.clear();
      savePersistedSessions([]);
      return;
    }
    for (const [id, session] of this.sessions.entries()) {
      const host = this.hosts.get(session.hostId);
      if (host?.authType === "simulated" || session.triggeredBy.includes("演练")) {
        this.sessions.delete(id);
      }
    }
    savePersistedSessions(this.listSessions());
  }

  public listBundles(): string[] {
    return this.bundleManager.listBundles().map((b) => b.name);
  }

  public getBundlesDir(): string {
    return this.bundlesDir;
  }
}

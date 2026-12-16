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
  PreflightReport,
  ProcessInContainer,
  ThreadInfo,
} from "../types.js";
import { detectProcessLanguage } from "./languageDetector.js";
import { BundleManager } from "../bundles/bundleManager.js";
import { loadPersistedHosts, savePersistedHosts } from "../settingsStore.js";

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
  private sessions = new Map<string, InjectionSession>();
  private autoRules = new Map<string, AutoScriptRule>();
  private cachedContainers = new Map<string, ContainerNode[]>();
  private reverseTunnels = new Map<string, { hostId: string; remotePort: number }>();
  private localBridgePort = 14580;
  private localBridgeToken = "";
  public readonly bundleManager: BundleManager;

  constructor(private readonly bundlesDir = process.env.PERF_INJECT_BUNDLES_DIR || path.resolve(process.cwd(), "bundles")) {
    this.bundleManager = new BundleManager(this.bundlesDir);
    for (const h of loadPersistedHosts()) {
      this.hosts.set(h.id, h);
    }
  }

  public setLocalBridgeInfo(port: number, token: string) {
    this.localBridgePort = port;
    this.localBridgeToken = token;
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
    return rule;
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
    if (existing) {
      host.connected = true;
      return host;
    }

    const client = new Client();
    await new Promise<void>((resolve, reject) => {
      client
        .on("ready", () => resolve())
        .on("error", (err) => reject(err))
        .connect({
          host: host.host,
          port: host.port,
          username: host.username,
          password: host.password,
          privateKey: host.privateKeyPath ? fs.readFileSync(host.privateKeyPath) : undefined,
          readyTimeout: 10_000,
        });
    });

    this.clients.set(hostId, client);
    host.connected = true;
    host.lastCheckedAt = Date.now();
    return host;
  }

  private execRemote(hostId: string, command: string, timeoutMs = 10_000): Promise<string> {
    const client = this.clients.get(hostId);
    if (!client) {
      throw new Error(`SSH 会话未连接: ${hostId}`);
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`远程命令超时 (${timeoutMs}ms)`)), timeoutMs);
      client.exec(command, (err, stream) => {
        if (err) {
          clearTimeout(timer);
          reject(err);
          return;
        }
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

    const raw = await this.execRemote(hostId, probeCmd, 12_000);
    const parts = raw.split("---SPLIT---").map((s) => s.trim());
    const kernelVersion = parts[0] || "unknown";
    const arch = parts[1] || "unknown";
    const btfSupported = parts[2] === "BTF_OK";
    const uid = Number(parts[3] ?? "1000");
    const hasPrivilege = uid === 0;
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
    if (!hasPrivilege) {
      issues.push("当前账号非 root，需要确认已授予 CAP_BPF 与 CAP_PERFMON 能力");
    }

    return {
      hostId,
      ok: issues.length === 0,
      kernelVersion,
      arch,
      btfSupported,
      hasPrivilege,
      privilegeDetail: hasPrivilege ? "uid=0(root)" : `uid=${uid} (非 root，需 CAP_BPF)`,
      cpuCores,
      freeMemMb,
      availableRuntimes,
      issues,
      checkedAt: Date.now(),
    };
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

    // 远程真实探测 Docker 容器及内部进程/线程
    const script = `
      if command -v docker >/dev/null 2>&1; then
        docker ps --format '{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}' | while IFS='|' read -r cid cname cimg cstatus; do
          pid=$(docker inspect -f '{{.State.Pid}}' "$cid" 2>/dev/null)
          echo "CONTAINER|$cid|$cname|$cimg|$cstatus|$pid"
          if [ -n "$pid" ] && [ "$pid" != "0" ]; then
            ps -eLo pid,tid,pcpu,pmem,rss,comm,args --no-headers | awk -v rootpid="$pid" 'NR<=200 {print "PROC|"$1"|"$2"|"$3"|"$4"|"$5"|"$6"|"$7}'
          fi
        done
      else
        echo "CONTAINER|host|host-processes|linux-host|running|1"
        ps -eLo pid,tid,pcpu,pmem,rss,comm,args --no-headers | head -n 80 | awk '{print "PROC|"$1"|"$2"|"$3"|"$4"|"$5"|"$6"|"$7}'
      fi
    `;
    const raw = await this.execRemote(hostId, script, 15_000);
    const containers = this.parseContainerProbeOutput(raw);
    this.cachedContainers.set(hostId, containers);
    return containers;
  }

  private parseContainerProbeOutput(raw: string): ContainerNode[] {
    const containers: ContainerNode[] = [];
    let current: ContainerNode | null = null;
    const procMap = new Map<number, ProcessInContainer>();

    for (const line of raw.split(/\r?\n/)) {
      const cols = line.split("|");
      if (cols[0] === "CONTAINER") {
        if (current) {
          current.processes = Array.from(procMap.values());
          containers.push(current);
          procMap.clear();
        }
        current = {
          id: cols[1] || "unknown",
          name: cols[2] || "unknown",
          runtime: cols[1] === "host" ? "host" : "docker",
          image: cols[3] || "",
          status: cols[4] || "running",
          cpuPercent: 0,
          memMb: 0,
          processes: [],
        };
      } else if (cols[0] === "PROC" && current) {
        const pid = Number(cols[1]);
        const tid = Number(cols[2]);
        const cpu = Number(cols[3]) || 0;
        const mem = Number(cols[4]) || 0;
        const rssMb = Number(((Number(cols[5]) || 0) / 1024).toFixed(1));
        const comm = cols[6] || "proc";
        const cmdline = cols.slice(7).join(" ") || comm;
        let proc = procMap.get(pid);
        if (!proc) {
          proc = {
            pid,
            comm,
            cmdline,
            cpuPercent: cpu,
            memPercent: mem,
            rssMb,
            languageProbe: detectProcessLanguage({ comm, cmdline }),
            threads: [],
          };
          procMap.set(pid, proc);
        }
        const thread: ThreadInfo = {
          tid,
          name: comm,
          state: "R",
          cpuPercent: cpu,
          rssMb,
        };
        proc.threads.push(thread);
      }
    }
    if (current) {
      current.processes = Array.from(procMap.values());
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

  /**
   * 注入启动 eBPF Agent（支持 AI / 手动 / 自动脚本三种模式）
   */
  public async startInjection(req: InjectionRequest): Promise<InjectionSession> {
    const host = this.hosts.get(req.hostId);
    if (!host) throw new Error(`未找到主机配置: ${req.hostId}`);

    const sessionId = `inj_${crypto.randomBytes(4).toString("hex")}`;
    const sampleRateHz = req.sampleRateHz ?? 19;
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
      sampleRateHz,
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
    return session;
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
    if (!this.clients.has(hostId)) {
      await this.connectHost(hostId);
    }
    const client = this.clients.get(hostId)!;

    // 按远端真实架构自动匹配对应架构的离线压缩包
    const archOut = (await this.execRemote(hostId, "uname -m", 5_000)).trim();
    const archMatched = this.bundleManager.resolveBundlePath(preferredBundleName, archOut);
    if (!archMatched || !fs.existsSync(archMatched)) {
      throw new Error(`未找到适配远端架构 (${archOut}) 的 Agent 压缩包，请在「应用设置 → Agent 离线包」导入或下载`);
    }
    session.bundlePath = archMatched;

    const isZip = archMatched.toLowerCase().endsWith(".zip");
    const remoteArchive = `${session.remoteWorkDir}/${isZip ? "agent.zip" : "agent.tar.gz"}`;
    await this.execRemote(hostId, `mkdir -p ${session.remoteWorkDir}`);

    await new Promise<void>((resolve, reject) => {
      client.sftp((err, sftp) => {
        if (err) return reject(err);
        const readStream = fs.createReadStream(archMatched);
        const writeStream = sftp.createWriteStream(remoteArchive, { mode: 0o644 });
        writeStream.on("close", () => resolve());
        writeStream.on("error", (e: Error) => reject(e));
        readStream.on("error", (e: Error) => reject(e));
        readStream.pipe(writeStream);
      });
    });

    let ingestUrl = `http://127.0.0.1:${this.localBridgePort}/api/bridge/ingest`;
    if (useReverseTunnel) {
      const remoteTunnelPort = await this.openReverseTunnel(client, session.id, hostId);
      ingestUrl = `http://127.0.0.1:${remoteTunnelPort}/api/bridge/ingest`;
    }

    const extractCmd = isZip ? "unzip -o agent.zip" : "tar -xzf agent.tar.gz";
    const baseName = path.basename(archMatched).toLowerCase();
    const pidArg = session.pids.length > 0 ? `--pid=${session.pids[0]}` : "";
    const tokenArg = this.localBridgeToken ? `--token=${this.localBridgeToken}` : "";

    let startCmd = "";
    if (baseName.includes("parca-agent")) {
      const filterFlag = session.pids.length > 0 ? `--pid=${session.pids.join(",")}` : "";
      startCmd = `nohup ./parca-agent --http-address=:${session.listenPort} --profiling-duration=10s ${filterFlag} > agent.log 2>&1 & echo $!`;
    } else if (baseName.includes("alloy")) {
      startCmd = `BIN=$(find . -maxdepth 2 -type f -name 'alloy*' | head -n1); chmod +x "$BIN"; nohup "$BIN" run --server.http.listen-addr=127.0.0.1:${session.listenPort} . > agent.log 2>&1 & echo $!`;
    } else {
      startCmd = `chmod +x ./perf-inject-agent; nohup ./perf-inject-agent --session-id=${session.id} --host-id=${hostId} --ingest-url=${ingestUrl} ${tokenArg} ${pidArg} --http-address=:${session.listenPort} --interval=5 > agent.log 2>&1 & echo $!`;
    }

    const launchCmd = [`cd ${session.remoteWorkDir}`, extractCmd, startCmd].join(" && ");
    const pidOut = await this.execRemote(hostId, launchCmd, 15_000);
    const parsedPid = Number(pidOut.trim().split(/\r?\n/).pop());
    if (Number.isFinite(parsedPid) && parsedPid > 0) {
      session.remoteAgentPid = parsedPid;
    }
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
      await this.execRemote(host.id, `${killCmd}; ${cleanCmd}`, 8_000);
    }

    session.status = "stopped";
    session.stoppedAt = Date.now();
    return session;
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
  }

  public clearSessions(onlySimulated = false) {
    if (!onlySimulated) {
      this.sessions.clear();
      return;
    }
    for (const [id, session] of this.sessions.entries()) {
      const host = this.hosts.get(session.hostId);
      if (host?.authType === "simulated" || session.triggeredBy.includes("演练")) {
        this.sessions.delete(id);
      }
    }
  }

  public listBundles(): string[] {
    return this.bundleManager.listBundles().map((b) => b.name);
  }

  public getBundlesDir(): string {
    return this.bundlesDir;
  }
}

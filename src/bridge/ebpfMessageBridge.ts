import { EventEmitter } from "node:events";
import type {
  AgentHealthSnapshot,
  BridgeIngestPayload,
  FoldedStackEntry,
  SpikeWindow,
  TargetMetricPoint,
} from "../types.js";
import { parsePprofBuffer } from "../profiler/pprofParser.js";
import { EbpfInjector } from "../injector/ebpfInjector.js";
import { HealthGuard } from "../guardrail/healthGuard.js";
import { TargetMonitor } from "../monitor/targetMonitor.js";

/**
 * eBPFMessageBridge 模块：
 * 统一收集来自远端 eBPF Agent（HTTP pprof 推送 / SSH 隧道 / 模拟演练）的数据包与心跳，
 * 经由 HealthGuard（自身防抢占）和 TargetMonitor（10小时异常窗口）处理后，
 * 通过事件总线向 WebSocket 看板与 MCP Server 分发实时状态。
 */
export class EbpfMessageBridge extends EventEmitter {
  constructor(
    private readonly injector: EbpfInjector,
    private readonly healthGuard: HealthGuard,
    private readonly targetMonitor: TargetMonitor
  ) {
    super();
    this.injector.onOpLog((entry) => {
      this.emit("opLog", entry);
    });
  }

  public ingest(payload: BridgeIngestPayload): {
    metric: TargetMetricPoint;
    health: AgentHealthSnapshot;
    openedSpike?: SpikeWindow;
    closedSpike?: SpikeWindow;
  } {
    const timestamp = payload.timestamp ?? Date.now();
    const session = this.injector.getSession(payload.sessionId);

    let stacks: FoldedStackEntry[] = payload.foldedStacks ?? [];
    if (payload.pprofBase64) {
      const buf = Buffer.from(payload.pprofBase64, "base64");
      const parsed = parsePprofBuffer(buf);
      if (parsed.length > 0) {
        stacks = parsed;
      }
    }

    // 1. 先由健康度看护守卫评估 eBPF Agent 自身开销
    const health = this.healthGuard.evaluate({
      sessionId: payload.sessionId,
      hostId: payload.hostId,
      agentCpuPercent: payload.agentCpuPercent,
      agentMemMb: payload.agentMemMb,
      hostIdlePercent: payload.hostIdlePercent,
      droppedSamples: payload.droppedSamples ?? 0,
      currentSampleRateHz: session?.sampleRateHz ?? 19,
      timestamp,
    });

    if (session) {
      if (health.status === "tripped") {
        this.injector.markSessionStatus(session.id, "tripped", 0);
        void this.injector.stopInjection(session.id, false).catch(() => {});
      } else if (health.status === "throttled") {
        this.injector.markSessionStatus(session.id, "throttled", health.currentSampleRateHz);
      }
    }

    // 2. 再由目标监控器更新长程指标与本地时间分片
    if (session?.sliceDurationSec) {
      this.targetMonitor.configureSessionSlice(session.id, session.sliceDurationSec);
    }
    const matchedLang =
      session?.targetProcesses?.find((p) => p.pid === payload.pid) ?? session?.targetProcesses?.[0];
    const { metric, openedSpike, closedSpike } = this.targetMonitor.record({
      timestamp,
      hostId: payload.hostId,
      sessionId: payload.sessionId,
      pid: payload.pid,
      processName: payload.processName,
      language: matchedLang?.language,
      readiness: matchedLang?.readiness,
      cpuPercent: payload.cpuPercent,
      memMb: payload.memMb,
      activeThreads: payload.activeThreads,
      stacks,
    });

    this.emit("ingested", { metric, health, openedSpike, closedSpike });
    return { metric, health, openedSpike, closedSpike };
  }

  /**
   * 生成“10小时长周期任务 + 其中 2.5 小时异常飙升”演练数据。
   * 支持两种模式：
   * - code_anomaly：特定函数（如正则回溯 / 锁竞争 / GC 死循环）占比骤增
   * - business_scaling：整体业务处理链路等比放大
   */
  public async simulateTenHourScenario(options?: {
    hostId?: string;
    scenario?: "code_anomaly" | "business_scaling";
  }): Promise<{
    sessionId: string;
    totalPoints: number;
    spikes: SpikeWindow[];
  }> {
    const hostId = options?.hostId ?? "prod-order-01";
    const scenario = options?.scenario ?? "code_anomaly";

    this.injector.ensureSimulatedHost(hostId);
    this.targetMonitor.resetHost(hostId);
    const session = await this.injector.startInjection({
      hostId,
      mode: "auto_script",
      containerId: "9a3f881d1c02",
      containerName: "order-settlement-engine",
      pids: [10842],
      sampleRateHz: 19,
      reportIntervalSec: 5,
      sliceDurationSec: 3600,
      triggeredBy: `10h-演练脚本(${scenario})`,
    });
    this.targetMonitor.configureSessionSlice(session.id, session.sliceDurationSec);

    const totalPoints = 60; // 以 60 个切片代表 10 小时（每点约 10 分钟）
    const endTs = Date.now();
    const stepMs = 10 * 60 * 1000;
    const startTs = endTs - totalPoints * stepMs;

    // 在第 22 ~ 36 个点（约 2.5 小时）发生资源飙升
    const spikeStartIdx = 22;
    const spikeEndIdx = 36;

    for (let i = 0; i < totalPoints; i++) {
      const ts = startTs + i * stepMs;
      const inSpike = i >= spikeStartIdx && i <= spikeEndIdx;
      const jitter = (Math.sin(i * 1.7) + 1) * 2.1;

      const cpuPercent = inSpike ? 78 + jitter * 3.2 : 22 + jitter * 1.8;
      const memMb = inSpike ? 3980 + i * 6 : 3120 + i * 2;
      const activeThreads = inSpike && scenario === "business_scaling" ? 48 : inSpike ? 26 : 16;

      // 模拟健康度看护：飙升期间假设第 28 点 Agent CPU 略高触发一次软降频但未熔断
      const agentCpuPercent = i === 28 ? 2.9 : inSpike ? 1.4 : 0.7;
      const agentMemMb = inSpike ? 84 : 52;
      const hostIdlePercent = inSpike ? 19 : 74;

      const foldedStacks = this.buildScenarioStacks(scenario, inSpike);

      this.ingest({
        sessionId: session.id,
        hostId,
        pid: 10842,
        processName: "order-engine",
        timestamp: ts,
        cpuPercent,
        memMb,
        activeThreads,
        agentCpuPercent,
        agentMemMb,
        hostIdlePercent,
        droppedSamples: i === 28 ? 12 : 0,
        foldedStacks,
      });
    }

    return {
      sessionId: session.id,
      totalPoints,
      spikes: this.targetMonitor.listSpikeWindows(hostId),
    };
  }

  private buildScenarioStacks(
    scenario: "code_anomaly" | "business_scaling",
    inSpike: boolean
  ): FoldedStackEntry[] {
    if (!inSpike) {
      return [
        { stack: "runtime.goexit;net/http.(*conn).serve;order/api.HandleSubmit;order/repo.SaveOrder;database/sql.(*DB).Exec", value: 38 },
        { stack: "runtime.goexit;order/matcher.RunLoop;order/matcher.MatchBucket;order/calc.ApplyDiscount", value: 32 },
        { stack: "runtime.goexit;order/risk.VerifyRule;regexp.(*Regexp).MatchString", value: 8 },
        { stack: "runtime.goexit;encoding/json.Marshal;order/dto.EncodeOrderResponse", value: 14 },
        { stack: "runtime.systemstack;runtime.gcBgMarkWorker;runtime.gcDrain", value: 8 },
      ];
    }

    if (scenario === "business_scaling") {
      // 业务等比放大：整体数量翻 3 倍，但各栈比例分布几乎不变
      return [
        { stack: "runtime.goexit;net/http.(*conn).serve;order/api.HandleSubmit;order/repo.SaveOrder;database/sql.(*DB).Exec", value: 118 },
        { stack: "runtime.goexit;order/matcher.RunLoop;order/matcher.MatchBucket;order/calc.ApplyDiscount", value: 96 },
        { stack: "runtime.goexit;order/risk.VerifyRule;regexp.(*Regexp).MatchString", value: 26 },
        { stack: "runtime.goexit;encoding/json.Marshal;order/dto.EncodeOrderResponse", value: 44 },
        { stack: "runtime.systemstack;runtime.gcBgMarkWorker;runtime.gcDrain", value: 26 },
      ];
    }

    // 代码异常：正则回溯 + 锁竞争自旋占比暴涨
    return [
      { stack: "runtime.goexit;order/risk.VerifyRule;order/risk.EvalPromoRegex;regexp.(*Regexp).backtrack", value: 196 },
      { stack: "runtime.goexit;order/matcher.RunLoop;sync.(*Mutex).Lock;runtime.semacquire1", value: 78 },
      { stack: "runtime.goexit;net/http.(*conn).serve;order/api.HandleSubmit;order/repo.SaveOrder;database/sql.(*DB).Exec", value: 24 },
      { stack: "runtime.systemstack;runtime.gcBgMarkWorker;runtime.gcDrain", value: 18 },
    ];
  }
}

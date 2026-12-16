import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { afterAll, describe, expect, it } from "vitest";
import { WebSocket } from "ws";
import { createPerfInjectContext } from "./runtime.js";
import { PRESET_AGENT_SOURCES } from "./bundles/bundleManager.js";
import { loadAppSettings, saveAppSettings } from "./settingsStore.js";
import { detectProcessLanguage } from "./injector/languageDetector.js";
import { parsePprofBuffer } from "./profiler/pprofParser.js";
import { startPerfHttpServer } from "./server.js";
import {
  clearDesktopRuntimeState,
  readActiveDesktopRuntime,
  writeDesktopRuntimeState,
} from "./desktopRuntime.js";

function encodeVarint(n: number | bigint): Buffer {
  let v = BigInt(n);
  const bytes: number[] = [];
  while (v >= 0x80n) {
    bytes.push(Number((v & 0x7fn) | 0x80n));
    v >>= 7n;
  }
  bytes.push(Number(v));
  return Buffer.from(bytes);
}

function encodeField(fieldNum: number, wireType: number, payload: Buffer): Buffer {
  const tag = encodeVarint((fieldNum << 3) | wireType);
  if (wireType === 2) {
    return Buffer.concat([tag, encodeVarint(payload.length), payload]);
  }
  return Buffer.concat([tag, payload]);
}

function buildMinimalGzippedPprof(): Buffer {
  const strings = ["", "main.go", "runtime.main", "order/risk.Verify"];
  const strFields = strings.map((s) => encodeField(6, 2, Buffer.from(s, "utf-8")));

  const fn1 = Buffer.concat([
    encodeField(1, 0, encodeVarint(1)),
    encodeField(2, 0, encodeVarint(2)),
    encodeField(4, 0, encodeVarint(1)),
  ]);
  const fn2 = Buffer.concat([
    encodeField(1, 0, encodeVarint(2)),
    encodeField(2, 0, encodeVarint(3)),
    encodeField(4, 0, encodeVarint(1)),
  ]);

  const loc1 = Buffer.concat([
    encodeField(1, 0, encodeVarint(1)),
    encodeField(4, 2, encodeField(1, 0, encodeVarint(1))),
  ]);
  const loc2 = Buffer.concat([
    encodeField(1, 0, encodeVarint(2)),
    encodeField(4, 2, encodeField(1, 0, encodeVarint(2))),
  ]);

  // pprof location_id 顺序为 leaf -> root: [2, 1]
  const sample = Buffer.concat([
    encodeField(1, 0, encodeVarint(2)),
    encodeField(1, 0, encodeVarint(1)),
    encodeField(2, 0, encodeVarint(42)),
  ]);

  const rawProfile = Buffer.concat([
    encodeField(2, 2, sample),
    encodeField(4, 2, loc1),
    encodeField(4, 2, loc2),
    encodeField(5, 2, fn1),
    encodeField(5, 2, fn2),
    ...strFields,
  ]);

  return zlib.gzipSync(rawProfile);
}

const tmpSliceDirs: string[] = [];
const tmpDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "perf-inject-test-data-"));
process.env.PERF_INJECT_DATA_DIR = tmpDataDir;

function createTestContext() {
  const sliceDir = fs.mkdtempSync(path.join(os.tmpdir(), "perf-inject-test-slices-"));
  tmpSliceDirs.push(sliceDir);
  return createPerfInjectContext(undefined, sliceDir);
}

afterAll(() => {
  for (const dir of tmpSliceDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  fs.rmSync(tmpDataDir, { recursive: true, force: true });
});

describe("PerfInject Core", () => {
  it("能够解码 gzip 压缩的标准 pprof protobuf 数据包", () => {
    const gz = buildMinimalGzippedPprof();
    const stacks = parsePprofBuffer(gz);
    expect(stacks).toEqual([{ stack: "runtime.main;order/risk.Verify", value: 42 }]);
  });

  it("能够识别常见语言运行时并给出符号化参数建议", () => {
    const goRes = detectProcessLanguage({
      comm: "order-engine",
      cmdline: "/app/order-engine",
      hasGopclntab: true,
    });
    expect(goRes.language).toBe("go");
    expect(goRes.readiness).toBe("full");

    const javaMissingFp = detectProcessLanguage({
      comm: "java",
      cmdline: "java -Xmx2g -jar app.jar",
    });
    expect(javaMissingFp.language).toBe("java");
    expect(javaMissingFp.readiness).toBe("partial");
    expect(javaMissingFp.recommendedFlags).toContain("-XX:+PreserveFramePointer");

    const nodeReady = detectProcessLanguage({
      comm: "node",
      cmdline: "node --perf-basic-prof server.js",
    });
    expect(nodeReady.language).toBe("nodejs");
    expect(nodeReady.readiness).toBe("full");
  });

  it("默认干净初始化不含假数据与假主机，且自带内置 Linux Agent 压缩包", () => {
    const ctx = createTestContext();
    expect(ctx.targetMonitor.getMetrics().length).toBe(0);
    expect(ctx.healthGuard.getLatest().length).toBe(0);
    const bundles = ctx.injector.bundleManager.listBundles();
    expect(bundles.some((b) => b.name === "perf-inject-agent_linux_amd64.tar.gz")).toBe(true);
    expect(bundles.some((b) => b.name === "perf-inject-agent_linux_arm64.tar.gz")).toBe(true);
    expect(PRESET_AGENT_SOURCES.filter((p) => p.arch === "amd64").length).toBeGreaterThanOrEqual(4);
    expect(PRESET_AGENT_SOURCES.filter((p) => p.arch === "arm64").length).toBeGreaterThanOrEqual(4);
  });

  it("HealthGuard 能在 eBPF 占用过高时自动降频并在超硬阈值时熔断停采", async () => {
    const ctx = createTestContext();
    ctx.injector.ensureSimulatedHost("prod-order-01");
    const session = await ctx.injector.startInjection({
      hostId: "prod-order-01",
      mode: "ai",
      sampleRateHz: 99,
    });

    const soft = ctx.bridge.ingest({
      sessionId: session.id,
      hostId: "prod-order-01",
      pid: 10842,
      processName: "order-engine",
      cpuPercent: 40,
      memMb: 2048,
      activeThreads: 16,
      agentCpuPercent: 3.1,
      agentMemMb: 70,
      hostIdlePercent: 55,
    });
    expect(soft.health.status).toBe("throttled");
    expect(soft.health.currentSampleRateHz).toBe(19);

    const hard = ctx.bridge.ingest({
      sessionId: session.id,
      hostId: "prod-order-01",
      pid: 10842,
      processName: "order-engine",
      cpuPercent: 45,
      memMb: 2048,
      activeThreads: 16,
      agentCpuPercent: 6.2,
      agentMemMb: 75,
      hostIdlePercent: 50,
    });
    expect(hard.health.status).toBe("tripped");
    expect(ctx.injector.getSession(session.id)?.status).toBe("stopped");
  });

  it("10小时演练能区分“代码异常热点”与“业务正常等比放大”", async () => {
    const ctx = createTestContext();

    const anomalySim = await ctx.bridge.simulateTenHourScenario({
      hostId: "prod-order-01",
      scenario: "code_anomaly",
    });
    expect(anomalySim.spikes.length).toBeGreaterThan(0);
    const anomalyReport = ctx.targetMonitor.analyzeSpikeWindow(anomalySim.spikes[0].id);
    expect(anomalyReport.verdict).toBe("code_anomaly");
    expect(anomalyReport.skewScore).toBeGreaterThan(0.4);

    const scalingSim = await ctx.bridge.simulateTenHourScenario({
      hostId: "prod-order-01",
      scenario: "business_scaling",
    });
    expect(scalingSim.spikes.length).toBeGreaterThan(0);
    const scalingReport = ctx.targetMonitor.analyzeSpikeWindow(scalingSim.spikes[0].id);
    expect(scalingReport.verdict).toBe("business_scaling");
    expect(scalingReport.skewScore).toBeLessThan(0.25);
  });

  it("支持容器两级探测（1级容器 -> 2级进程与线程）", async () => {
    const ctx = createTestContext();
    ctx.injector.ensureSimulatedHost("prod-order-01");
    const containers = await ctx.injector.discoverContainers("prod-order-01");
    expect(containers.length).toBeGreaterThan(0);
    expect(containers[0].processes[0].threads.length).toBeGreaterThan(0);
  });

  it("支持清空 Demo 与缓存采集数据，并支持删除演练主机", async () => {
    const ctx = createTestContext();
    await ctx.bridge.simulateTenHourScenario({ hostId: "prod-order-01", scenario: "code_anomaly" });
    expect(ctx.targetMonitor.getMetrics().length).toBeGreaterThan(0);
    expect(ctx.targetMonitor.listSpikeWindows().length).toBeGreaterThan(0);

    ctx.targetMonitor.resetHost();
    ctx.healthGuard.clearAll();
    ctx.injector.clearSessions(false);
    const removed = ctx.injector.clearSimulatedHosts();
    expect(removed).toContain("prod-order-01");

    expect(ctx.targetMonitor.getMetrics().length).toBe(0);
    expect(ctx.targetMonitor.listSpikeWindows().length).toBe(0);
    expect(ctx.healthGuard.getLatest().length).toBe(0);
    expect(ctx.injector.listSessions().length).toBe(0);
  });

  it("端口被占用时 startPerfHttpServer 能平滑回退而不会触发 WebSocket 未捕获异常", async () => {
    const ctx1 = createTestContext();
    const ctx2 = createTestContext();
    const s1 = await startPerfHttpServer(ctx1, { port: 14590 });
    const s2 = await startPerfHttpServer(ctx2, { port: 14590 });
    try {
      expect(s1.port).toBe(14590);
      expect(s2.port).toBeGreaterThan(14590);
    } finally {
      await s2.close();
      await s1.close();
    }
  });

  it("DesktopRuntimeState 支持写入、存活探测与按 PID 安全清理", () => {
    writeDesktopRuntimeState({
      pid: process.pid,
      port: 14580,
      token: "test-token",
      startedAt: Date.now(),
    });
    const rt = readActiveDesktopRuntime();
    expect(rt?.pid).toBe(process.pid);
    expect(rt?.port).toBe(14580);
    clearDesktopRuntimeState(process.pid);
    expect(readActiveDesktopRuntime()).toBeNull();
  });

  it("支持读取注入会话远程日志、操作审计日志与目标进程语言关联", async () => {
    const ctx = createTestContext();
    ctx.injector.ensureSimulatedHost("prod-order-01");
    await ctx.injector.discoverContainers("prod-order-01");
    const session = await ctx.injector.startInjection({
      hostId: "prod-order-01",
      mode: "ai",
      containerName: "order-settlement-engine",
      pids: [10842],
      tids: [10851],
      triggeredBy: "AI-MCP",
    });
    expect(session.id).toContain("order-settlement");
    expect(session.id).toContain("tid10851");
    expect(session.targetProcesses?.[0]?.language).toBe("go");
    const ingested = ctx.bridge.ingest({
      sessionId: session.id,
      hostId: "prod-order-01",
      pid: 10842,
      processName: "order-engine",
      cpuPercent: 32,
      memMb: 2048,
      activeThreads: 12,
      agentCpuPercent: 0.6,
      agentMemMb: 40,
      hostIdlePercent: 60,
    });
    expect(ingested.metric.language).toBe("go");
    const logRes = await ctx.injector.getRemoteAgentLog(session.id, 20);
    expect(logRes.sessionId).toBe(session.id);
    expect(logRes.content).toContain("perf-inject-agent");
    expect(Array.isArray(ctx.injector.listOpLogs("prod-order-01"))).toBe(true);
  });

  it("支持自定义注入时间分片配置、本机分片落盘翻页以及按 注入会话+分片/latest 查看火焰图", async () => {
    const sliceDir = fs.mkdtempSync(path.join(os.tmpdir(), "perf-inject-slices-persist-"));
    tmpSliceDirs.push(sliceDir);
    const ctx = createPerfInjectContext(undefined, sliceDir);
    ctx.injector.ensureSimulatedHost("prod-order-01");

    const session = await ctx.injector.startInjection({
      hostId: "prod-order-01",
      mode: "manual",
      pids: [10842],
      reportIntervalSec: 10,
      sliceDurationSec: 60,
    });
    expect(session.reportIntervalSec).toBe(10);
    expect(session.sliceDurationSec).toBe(60);
    ctx.targetMonitor.configureSessionSlice(session.id, session.sliceDurationSec);

    const t0 = 1_700_000_040_000;
    ctx.bridge.ingest({
      sessionId: session.id,
      hostId: "prod-order-01",
      pid: 10842,
      processName: "order-engine",
      cpuPercent: 18,
      memMb: 1200,
      activeThreads: 8,
      agentCpuPercent: 0.5,
      agentMemMb: 30,
      hostIdlePercent: 75,
      timestamp: t0,
      foldedStacks: [{ stack: "runtime.main;order.Handler", value: 15 }],
    });
    ctx.bridge.ingest({
      sessionId: session.id,
      hostId: "prod-order-01",
      pid: 10842,
      processName: "order-engine",
      cpuPercent: 48,
      memMb: 1350,
      activeThreads: 12,
      agentCpuPercent: 0.6,
      agentMemMb: 32,
      hostIdlePercent: 52,
      timestamp: t0 + 65_000,
      foldedStacks: [{ stack: "runtime.main;order.HotLoop", value: 45 }],
    });
    ctx.bridge.ingest({
      sessionId: session.id,
      hostId: "prod-order-01",
      pid: 10842,
      processName: "order-engine",
      cpuPercent: 25,
      memMb: 1300,
      activeThreads: 9,
      agentCpuPercent: 0.5,
      agentMemMb: 31,
      hostIdlePercent: 70,
      timestamp: t0 + 130_000,
      foldedStacks: [{ stack: "runtime.main;order.Flush", value: 25 }],
    });

    const page1 = ctx.targetMonitor.listTimeSlices({ hostId: "prod-order-01", sessionId: session.id, page: 1, pageSize: 2 });
    expect(page1.total).toBe(3);
    expect(page1.totalPages).toBe(2);
    expect(page1.slices.length).toBe(2);
    expect(page1.slices[0].sliceIndex).toBe(3);
    expect(page1.sessions.some((s) => s.sessionId === session.id && s.sliceCount === 3)).toBe(true);
    const page2 = ctx.targetMonitor.listTimeSlices({ hostId: "prod-order-01", sessionId: session.id, page: 2, pageSize: 2 });
    expect(page2.slices.length).toBe(1);
    expect(page2.slices[0].sliceIndex).toBe(1);

    const latestFlame = ctx.targetMonitor.getFlameGraph({
      hostId: "prod-order-01",
      sessionId: session.id,
      sliceId: "latest",
      mode: "normal",
    });
    expect(latestFlame.activeSliceId).toBe(page1.slices[0].id);
    expect(latestFlame.topFunctions.some((f) => f.functionName.includes("Flush"))).toBe(true);

    const slice2Id = page1.slices[1].id;
    const slice2Flame = ctx.targetMonitor.getFlameGraph({
      hostId: "prod-order-01",
      sessionId: session.id,
      sliceId: slice2Id,
      mode: "normal",
    });
    expect(slice2Flame.activeSliceId).toBe(slice2Id);
    expect(slice2Flame.topFunctions.some((f) => f.functionName.includes("HotLoop"))).toBe(true);

    const reloadedCtx = createPerfInjectContext(undefined, sliceDir);
    const reloadedSlices = reloadedCtx.targetMonitor.listTimeSlices({ hostId: "prod-order-01", sessionId: session.id });
    expect(reloadedSlices.total).toBe(3);

    // 跨分片整合分析（sliceId = "all"）应合并所有 3 个分片的指标与调用栈
    const allFlame = reloadedCtx.targetMonitor.getFlameGraph({
      hostId: "prod-order-01",
      sessionId: session.id,
      sliceId: "all",
      mode: "normal",
    });
    expect(allFlame.activeSliceId).toBe("all");
    expect(allFlame.sampleCount).toBe(85); // 15 + 45 + 25
    expect(allFlame.topFunctions.some((f) => f.functionName.includes("HotLoop"))).toBe(true);
    expect(allFlame.topFunctions.some((f) => f.functionName.includes("Flush"))).toBe(true);

    const consBefore = reloadedCtx.targetMonitor.getConsolidatedAnalysis({
      hostId: "prod-order-01",
      sessionId: session.id,
    });
    expect(consBefore.sliceCount).toBe(3);
    expect(consBefore.cpuPeak).toBe(48);
    expect(consBefore.conclusionSource).toBe("pending");

    // 自定义时间段动态拼接（手术刀精准勘探：仅切取第2片~第3片之间 [t0+60s, t0+135s]）
    const rangeStart = t0 + 60_000;
    const rangeEnd = t0 + 135_000;
    const rangeMetrics = reloadedCtx.targetMonitor.getMetrics({
      hostId: "prod-order-01",
      sessionId: session.id,
      sliceId: "range",
      startTime: rangeStart,
      endTime: rangeEnd,
    });
    expect(rangeMetrics.length).toBe(2);
    expect(rangeMetrics.every((m) => m.timestamp >= rangeStart && m.timestamp <= rangeEnd)).toBe(true);

    const rangeFlame = reloadedCtx.targetMonitor.getFlameGraph({
      hostId: "prod-order-01",
      sessionId: session.id,
      sliceId: "range",
      startTime: rangeStart,
      endTime: rangeEnd,
      mode: "normal",
    });
    expect(rangeFlame.activeSliceId).toBe("range(2片)");
    expect(rangeFlame.topFunctions.some((f) => f.functionName.includes("HotLoop"))).toBe(true);
    expect(rangeFlame.topFunctions.some((f) => f.functionName.includes("Handler"))).toBe(false);

    const rangeCons = reloadedCtx.targetMonitor.getConsolidatedAnalysis({
      hostId: "prod-order-01",
      sessionId: session.id,
      startTime: rangeStart,
      endTime: rangeEnd,
    });
    expect(rangeCons.sliceCount).toBe(2);
    expect(rangeCons.totalSamples).toBe(2);
    expect(rangeCons.cpuPeak).toBe(48);

    // AI 回写该手术刀时间窗专属结论
    reloadedCtx.targetMonitor.submitAiConclusion({
      hostId: "prod-order-01",
      sessionId: session.id,
      startTime: rangeStart,
      endTime: rangeEnd,
      verdict: "code_anomaly",
      summary: "手术刀窗 [t0+60s~t0+135s] 内 HotLoop 占比突增",
      author: "Antigravity-AI",
    });
    const rangeConsAfterAi = reloadedCtx.targetMonitor.getConsolidatedAnalysis({
      hostId: "prod-order-01",
      sessionId: session.id,
      startTime: rangeStart,
      endTime: rangeEnd,
    });
    expect(rangeConsAfterAi.conclusionSource).toBe("ai");
    expect(rangeConsAfterAi.summary).toContain("手术刀窗");
  });

  it("支持 AI MCP 回写飙升与整合结论（AI 已回写时锁定展示且不再自动覆盖）", async () => {
    const sliceDir = fs.mkdtempSync(path.join(os.tmpdir(), "perf-inject-ai-writeback-"));
    tmpSliceDirs.push(sliceDir);
    const ctx = createPerfInjectContext(undefined, sliceDir);

    const sim = await ctx.bridge.simulateTenHourScenario({
      hostId: "prod-order-01",
      scenario: "code_anomaly",
    });
    const spikeId = sim.spikes[0].id;

    // AI 回写前：仅展示低优先级规则初判
    const autoBefore = ctx.targetMonitor.analyzeSpikeWindow(spikeId);
    expect(autoBefore.conclusionSource).toBe("auto");

    // AI 通过 MCP 回写后：锁定 AI 结论，不再走自动规则生成
    ctx.targetMonitor.submitAiConclusion({
      spikeWindowId: spikeId,
      verdict: "code_anomaly",
      confidence: 0.97,
      summary: "AI确认为正则回溯热点：order/Matcher.Backtrack 锁竞争导致 CPU 飙升",
      diagnosis: [
        "核对源码发现 BatchValidate 使用了未编译的回溯正则。",
        "热点函数集中占用 >70% 自耗时，非流量等比放大。",
      ],
      recommendations: ["预编译 regexp.MustCompile 并限制最大输入长度"],
      author: "Antigravity-AI",
    });

    const afterAi = ctx.targetMonitor.analyzeSpikeWindow(spikeId);
    expect(afterAi.conclusionSource).toBe("ai");
    expect(afterAi.confidence).toBe(0.97);
    expect(afterAi.spikeWindow.summary).toContain("AI确认为正则回溯热点");
    expect(afterAi.recommendations?.[0]).toContain("regexp.MustCompile");

    // 同时测试整合分析的 AI 回写及跨重启持久化
    ctx.targetMonitor.submitAiConclusion({
      hostId: "prod-order-01",
      sessionId: sim.sessionId,
      verdict: "code_anomaly",
      summary: "10小时整合判定：前7小时平稳，第7~9.5小时为局部代码热路径问题",
      author: "Antigravity-AI",
    });
    const reloaded = createPerfInjectContext(undefined, sliceDir);
    const consAfter = reloaded.targetMonitor.getConsolidatedAnalysis({
      hostId: "prod-order-01",
      sessionId: sim.sessionId,
    });
    expect(consAfter.conclusionSource).toBe("ai");
    expect(consAfter.summary).toContain("10小时整合判定");
    expect(reloaded.targetMonitor.analyzeSpikeWindow(spikeId).conclusionSource).toBe("ai");
  });

  it("更新/重启时配置（主题偏好、分片默认参数、自动规则、历史会话）原子持久化不丢失", async () => {
    saveAppSettings({
      proxy: { mode: "fixed", url: "http://127.0.0.1:7890", bypassRules: "localhost", username: "", password: "" },
      ui: { theme: "daylight", reportIntervalSec: 15, sliceDurationSec: 600, flameMode: "normal", selectedHostId: "host-a" },
    });
    const loaded = loadAppSettings();
    expect(loaded.proxy.url).toBe("http://127.0.0.1:7890");
    expect(loaded.ui?.theme).toBe("daylight");
    expect(loaded.ui?.sliceDurationSec).toBe(600);

    const ctx1 = createTestContext();
    ctx1.injector.upsertAutoRule({
      id: "rule-cpu-85",
      name: "CPU>85自动采集",
      hostId: "host-a",
      enabled: true,
      cpuThresholdPercent: 85,
      sustainSeconds: 30,
      sampleRateHz: 19,
      durationMinutes: 15,
      targetPattern: "java",
    });

    const ctx2 = createTestContext();
    expect(ctx2.injector.listAutoRules().some((r) => r.id === "rule-cpu-85")).toBe(true);
  });

  it("WebSocket 支持 Bearer Header 与 ?token 鉴权并实时推送 bridge:ingested 事件流", async () => {
    const ctx = createTestContext();
    const token = "secret-ws-token";
    const srv = await startPerfHttpServer(ctx, { port: 14596, authToken: token });
    try {
      const events: string[] = [];
      await new Promise<void>((resolve, reject) => {
        const ws = new WebSocket(`ws://127.0.0.1:${srv.port}/ws?token=${token}`);
        ws.on("error", reject);
        ws.on("message", (raw) => {
          const parsed = JSON.parse(raw.toString("utf-8")) as { event: string };
          events.push(parsed.event);
          if (parsed.event === "bridge:hello") {
            ctx.bridge.emit("ingested", { test: true });
          } else if (parsed.event === "bridge:ingested") {
            ws.close();
            resolve();
          }
        });
      });
      expect(events).toContain("bridge:hello");
      expect(events).toContain("bridge:ingested");

      await new Promise<void>((resolve, reject) => {
        const ws2 = new WebSocket(`ws://127.0.0.1:${srv.port}/ws`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        ws2.on("error", reject);
        ws2.on("message", (raw) => {
          const parsed = JSON.parse(raw.toString("utf-8")) as { event: string };
          if (parsed.event === "bridge:hello") {
            ws2.close();
            resolve();
          }
        });
      });
    } finally {
      await srv.close();
    }
  });

  it("支持已停止会话原地重新启动 (restartInjection) 与删除记录", async () => {
    const ctx = createTestContext();
    ctx.injector.ensureSimulatedHost("prod-order-01");
    const session = await ctx.injector.startInjection({
      hostId: "prod-order-01",
      mode: "ai",
      pids: [10842],
      reportIntervalSec: 5,
      sliceDurationSec: 300,
    });
    await ctx.injector.stopInjection(session.id);
    expect(ctx.injector.getSession(session.id)?.status).toBe("stopped");

    const restarted = await ctx.injector.restartInjection(session.id, {
      reportIntervalSec: 10,
      sliceDurationSec: 600,
    });
    expect(restarted.id).toBe(session.id);
    expect(restarted.status).toBe("running");
    expect(restarted.reportIntervalSec).toBe(10);
    expect(restarted.sliceDurationSec).toBe(600);

    ctx.bridge.ingest({
      sessionId: session.id,
      hostId: "prod-order-01",
      pid: 10842,
      processName: "order-engine",
      cpuPercent: 22,
      memMb: 900,
      activeThreads: 4,
      agentCpuPercent: 0.4,
      agentMemMb: 20,
      hostIdlePercent: 75,
    });
    expect(ctx.targetMonitor.listTimeSlices({ hostId: "prod-order-01" }).sessions.length).toBe(1);

    await ctx.injector.stopInjection(session.id);
    expect(ctx.injector.deleteSession(session.id)).toBe(true);
    expect(ctx.targetMonitor.deleteSessionData(session.id, "prod-order-01")).toBe(1);
    expect(ctx.injector.getSession(session.id)).toBeUndefined();
    expect(ctx.targetMonitor.listTimeSlices({ hostId: "prod-order-01" }).sessions.length).toBe(0);
  });
});

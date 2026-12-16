import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { afterAll, describe, expect, it } from "vitest";
import { createPerfInjectContext } from "./runtime.js";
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

function createTestContext() {
  const sliceDir = fs.mkdtempSync(path.join(os.tmpdir(), "perf-inject-test-slices-"));
  tmpSliceDirs.push(sliceDir);
  return createPerfInjectContext(undefined, sliceDir);
}

afterAll(() => {
  for (const dir of tmpSliceDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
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
      pids: [10842],
      triggeredBy: "AI-MCP",
    });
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
  });
});

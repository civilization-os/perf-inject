import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type {
  FlameNode,
  FoldedStackEntry,
  SpikeAnalysisReport,
  SpikeWindow,
  TargetMetricPoint,
  TimeSliceSummary,
  TopFunctionStat,
} from "../types.js";
import {
  buildFlameGraphTree,
  compareProfiles,
  computeTopFunctions,
  mergeFoldedStacks,
} from "../profiler/pprofParser.js";
import { getDataDir } from "../settingsStore.js";

interface PersistedSliceFile {
  summary: TimeSliceSummary;
  metrics: TargetMetricPoint[];
  stacks: FoldedStackEntry[];
}

/**
 * 监控模块 Part 2：目标程序长程健康监控 + 本地时间分片磁盘存储。
 * - 所有采集数据仅落盘在本地电脑 (~/.perf-inject/slices/)，不在目标服务器留存数据
 * - 支持按注入会话自定义的 sliceDurationSec 切分时间片并按页查询
 * - 支持按「注入会话 + 指定时间分片 / latest」渲染火焰图与 Diff 对比
 */
export class TargetMonitor {
  private metrics: TargetMetricPoint[] = [];
  private spikeWindows = new Map<string, SpikeWindow>();
  private activeSpikeByKey = new Map<string, string>();
  private slicesById = new Map<string, PersistedSliceFile>();
  private sliceOrder: string[] = [];
  private sessionSliceDurationSec = new Map<string, number>();
  private readonly slicesRootDir: string;

  constructor(slicesRootDir?: string) {
    this.slicesRootDir = slicesRootDir ?? path.join(getDataDir(), "slices");
    this.loadExistingSlicesFromDisk();
  }

  public configureSessionSlice(sessionId: string, sliceDurationSec: number) {
    if (Number.isFinite(sliceDurationSec) && sliceDurationSec >= 10) {
      this.sessionSliceDurationSec.set(sessionId, Math.round(sliceDurationSec));
    }
  }

  private getSliceDurationSec(sessionId: string): number {
    return this.sessionSliceDurationSec.get(sessionId) ?? 300;
  }

  private getSliceFilePath(hostId: string, sessionId: string, sliceId: string): string {
    const safeHost = hostId.replace(/[^a-zA-Z0-9._-]/g, "_");
    const safeSess = sessionId.replace(/[^a-zA-Z0-9._-]/g, "_");
    return path.join(this.slicesRootDir, safeHost, safeSess, `${sliceId}.json`);
  }

  private loadExistingSlicesFromDisk() {
    if (!fs.existsSync(this.slicesRootDir)) return;
    try {
      const hostDirs = fs.readdirSync(this.slicesRootDir);
      for (const hDir of hostDirs) {
        const hPath = path.join(this.slicesRootDir, hDir);
        if (!fs.statSync(hPath).isDirectory()) continue;
        for (const sDir of fs.readdirSync(hPath)) {
          const sPath = path.join(hPath, sDir);
          if (!fs.statSync(sPath).isDirectory()) continue;
          for (const file of fs.readdirSync(sPath)) {
            if (!file.endsWith(".json")) continue;
            try {
              const raw = JSON.parse(fs.readFileSync(path.join(sPath, file), "utf-8")) as PersistedSliceFile;
              if (raw?.summary?.id) {
                this.slicesById.set(raw.summary.id, raw);
                this.sliceOrder.push(raw.summary.id);
                this.metrics.push(...(raw.metrics ?? []));
              }
            } catch {
              // ignore corrupted slice file
            }
          }
        }
      }
      this.sliceOrder.sort((a, b) => {
        const sa = this.slicesById.get(a)?.summary.startTime ?? 0;
        const sb = this.slicesById.get(b)?.summary.startTime ?? 0;
        return sa - sb;
      });
      this.metrics.sort((a, b) => a.timestamp - b.timestamp);
      if (this.metrics.length > 5000) {
        this.metrics = this.metrics.slice(-5000);
      }
    } catch {
      // ignore initial disk scan issues
    }
  }

  private persistSliceToDisk(slice: PersistedSliceFile) {
    try {
      const filePath = this.getSliceFilePath(slice.summary.hostId, slice.summary.sessionId, slice.summary.id);
      fs.mkdirSync(path.dirname(filePath), { recursive: true });
      fs.writeFileSync(filePath, JSON.stringify(slice), "utf-8");
    } catch {
      // ignore disk errors so monitoring never stops
    }
  }

  public record(input: {
    timestamp: number;
    hostId: string;
    sessionId: string;
    pid: number;
    processName: string;
    language?: TargetMetricPoint["language"];
    readiness?: TargetMetricPoint["readiness"];
    cpuPercent: number;
    memMb: number;
    activeThreads: number;
    stacks: FoldedStackEntry[];
  }): { metric: TargetMetricPoint; openedSpike?: SpikeWindow; closedSpike?: SpikeWindow; slice: TimeSliceSummary } {
    const key = `${input.hostId}:${input.pid}`;
    const baselineCpu = this.computeRollingBaselineCpu(key, input.timestamp);

    const isSpike =
      (baselineCpu > 0 && input.cpuPercent >= baselineCpu * 1.75 && input.cpuPercent >= 55) ||
      input.cpuPercent >= 80;

    let activeWindowId = this.activeSpikeByKey.get(key);
    let openedSpike: SpikeWindow | undefined;
    let closedSpike: SpikeWindow | undefined;

    if (isSpike) {
      if (!activeWindowId) {
        activeWindowId = `spk_${crypto.randomBytes(3).toString("hex")}`;
        const win: SpikeWindow = {
          id: activeWindowId,
          hostId: input.hostId,
          sessionId: input.sessionId,
          pid: input.pid,
          processName: input.processName,
          startTime: input.timestamp,
          peakCpuPercent: Number(input.cpuPercent.toFixed(1)),
          baselineCpuPercent: Number((baselineCpu || input.cpuPercent * 0.45).toFixed(1)),
          peakMemMb: Number(input.memMb.toFixed(1)),
          status: "active",
        };
        this.spikeWindows.set(activeWindowId, win);
        this.activeSpikeByKey.set(key, activeWindowId);
        openedSpike = win;
      } else {
        const win = this.spikeWindows.get(activeWindowId)!;
        win.peakCpuPercent = Number(Math.max(win.peakCpuPercent, input.cpuPercent).toFixed(1));
        win.peakMemMb = Number(Math.max(win.peakMemMb, input.memMb).toFixed(1));
      }
    } else if (activeWindowId) {
      const win = this.spikeWindows.get(activeWindowId);
      if (win) {
        win.endTime = input.timestamp;
        win.status = "closed";
        this.enrichSpikeSummary(win);
        closedSpike = win;
      }
      this.activeSpikeByKey.delete(key);
      activeWindowId = undefined;
    }

    const topFns = computeTopFunctions(input.stacks, 1);
    const metric: TargetMetricPoint = {
      timestamp: input.timestamp,
      hostId: input.hostId,
      sessionId: input.sessionId,
      pid: input.pid,
      processName: input.processName,
      language: input.language,
      readiness: input.readiness,
      cpuPercent: Number(input.cpuPercent.toFixed(1)),
      memMb: Number(input.memMb.toFixed(1)),
      activeThreads: input.activeThreads,
      topFunction: topFns[0]?.functionName ?? "idle",
      isSpike,
      spikeWindowId: activeWindowId,
    };

    this.metrics.push(metric);
    if (this.metrics.length > 5000) {
      this.metrics.shift();
    }

    // 写入本地时间分片
    const durationSec = this.getSliceDurationSec(input.sessionId);
    const bucketMs = durationSec * 1000;
    const bucketStart = Math.floor(input.timestamp / bucketMs) * bucketMs;
    const bucketEnd = bucketStart + bucketMs;
    const sliceId = `slc_${input.sessionId}_${bucketStart}`;

    let sliceObj = this.slicesById.get(sliceId);
    if (!sliceObj) {
      const existingForSession = this.sliceOrder.filter(
        (id) => this.slicesById.get(id)?.summary.sessionId === input.sessionId
      ).length;
      sliceObj = {
        summary: {
          id: sliceId,
          hostId: input.hostId,
          sessionId: input.sessionId,
          sliceIndex: existingForSession + 1,
          startTime: bucketStart,
          endTime: bucketEnd,
          durationSec,
          sampleCount: 0,
          cpuAvg: 0,
          cpuPeak: 0,
          memAvgMb: 0,
          hasSpike: false,
          topFunction: metric.topFunction,
        },
        metrics: [],
        stacks: [],
      };
      this.slicesById.set(sliceId, sliceObj);
      this.sliceOrder.push(sliceId);
    }

    sliceObj.metrics.push(metric);
    if (input.stacks.length > 0) {
      sliceObj.stacks = mergeFoldedStacks([sliceObj.stacks, input.stacks]);
    }
    const cnt = sliceObj.metrics.length;
    sliceObj.summary.sampleCount = cnt;
    sliceObj.summary.cpuAvg = Number(
      (sliceObj.metrics.reduce((s, m) => s + m.cpuPercent, 0) / cnt).toFixed(1)
    );
    sliceObj.summary.cpuPeak = Number(
      Math.max(...sliceObj.metrics.map((m) => m.cpuPercent)).toFixed(1)
    );
    sliceObj.summary.memAvgMb = Number(
      (sliceObj.metrics.reduce((s, m) => s + m.memMb, 0) / cnt).toFixed(1)
    );
    sliceObj.summary.hasSpike = sliceObj.summary.hasSpike || isSpike;
    const sliceTop = computeTopFunctions(sliceObj.stacks, 1);
    if (sliceTop[0]) {
      sliceObj.summary.topFunction = sliceTop[0].functionName;
    }

    // 真实会话或未批量演练时即时落盘；高频演练循环外也持久化
    this.persistSliceToDisk(sliceObj);

    return { metric, openedSpike, closedSpike, slice: sliceObj.summary };
  }

  private computeRollingBaselineCpu(key: string, nowTs: number): number {
    const [hostId, pidStr] = key.split(":");
    const pid = Number(pidStr);
    const baselineSamples = this.metrics.filter(
      (m) =>
        m.hostId === hostId &&
        m.pid === pid &&
        !m.isSpike &&
        nowTs - m.timestamp <= 12 * 3600 * 1000
    );
    if (baselineSamples.length < 3) return 0;
    const recent = baselineSamples.slice(-40);
    const sum = recent.reduce((acc, m) => acc + m.cpuPercent, 0);
    return sum / recent.length;
  }

  private enrichSpikeSummary(win: SpikeWindow) {
    try {
      const report = this.analyzeSpikeWindow(win.id);
      win.verdict = report.verdict;
      win.skewScore = report.skewScore;
      win.summary = report.diagnosis[0];
    } catch {
      // ignore
    }
  }

  public listTimeSlices(filter?: {
    hostId?: string;
    sessionId?: string;
    page?: number;
    pageSize?: number;
  }): {
    slices: TimeSliceSummary[];
    total: number;
    page: number;
    pageSize: number;
    totalPages: number;
  } {
    let matched = this.sliceOrder
      .map((id) => this.slicesById.get(id)?.summary)
      .filter((s): s is TimeSliceSummary => Boolean(s));

    if (filter?.hostId) matched = matched.filter((s) => s.hostId === filter.hostId);
    if (filter?.sessionId) matched = matched.filter((s) => s.sessionId === filter.sessionId);

    // 按时间从新到旧排序（第 1 页即最新）
    matched.sort((a, b) => b.startTime - a.startTime);

    const total = matched.length;
    const pageSize = Math.max(1, Math.min(100, filter?.pageSize ?? 24));
    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    const page = Math.max(1, Math.min(totalPages, filter?.page ?? 1));
    const start = (page - 1) * pageSize;
    return {
      slices: matched.slice(start, start + pageSize),
      total,
      page,
      pageSize,
      totalPages,
    };
  }

  public getMetrics(filter?: {
    hostId?: string;
    sessionId?: string;
    sliceId?: string;
    pid?: number;
    limit?: number;
  }): TargetMetricPoint[] {
    if (filter?.sliceId && filter.sliceId !== "latest") {
      const slice = this.slicesById.get(filter.sliceId);
      return slice ? [...slice.metrics] : [];
    }
    let list = this.metrics;
    if (filter?.hostId) list = list.filter((m) => m.hostId === filter.hostId);
    if (filter?.sessionId) list = list.filter((m) => m.sessionId === filter.sessionId);
    if (filter?.pid !== undefined) list = list.filter((m) => m.pid === filter.pid);
    const limit = filter?.limit ?? 180;
    return list.slice(-limit);
  }

  public listSpikeWindows(hostId?: string): SpikeWindow[] {
    const list = Array.from(this.spikeWindows.values());
    const filtered = hostId ? list.filter((w) => w.hostId === hostId) : list;
    return filtered.sort((a, b) => b.startTime - a.startTime).map((w) => {
      if (!w.verdict) {
        try {
          const report = this.analyzeSpikeWindow(w.id);
          return {
            ...w,
            verdict: report.verdict,
            skewScore: report.skewScore,
            summary: report.diagnosis[0],
          };
        } catch {
          return w;
        }
      }
      return w;
    });
  }

  public getFlameGraph(params: {
    hostId?: string;
    sessionId?: string;
    sliceId?: string;
    pid?: number;
    spikeWindowId?: string;
    mode?: "normal" | "diff";
  }): {
    tree: FlameNode;
    topFunctions: TopFunctionStat[];
    sampleCount: number;
    activeSliceId?: string;
  } {
    let allSlices = this.sliceOrder
      .map((id) => this.slicesById.get(id))
      .filter((s): s is PersistedSliceFile => Boolean(s));

    if (params.hostId) allSlices = allSlices.filter((s) => s.summary.hostId === params.hostId);
    if (params.sessionId) allSlices = allSlices.filter((s) => s.summary.sessionId === params.sessionId);
    if (params.pid !== undefined) {
      allSlices = allSlices.filter((s) => s.metrics.some((m) => m.pid === params.pid));
    }

    if (params.spikeWindowId) {
      const win = this.spikeWindows.get(params.spikeWindowId);
      const spikeStacks = mergeFoldedStacks(
        allSlices
          .filter((s) => s.metrics.some((m) => m.spikeWindowId === params.spikeWindowId))
          .map((s) => s.stacks)
      );

      if (params.mode === "diff") {
        const baselineStacks = mergeFoldedStacks(
          allSlices
            .filter(
              (s) =>
                !s.summary.hasSpike &&
                (!win || s.summary.hostId === win.hostId)
            )
            .map((s) => s.stacks)
        );
        const { diffs } = compareProfiles(
          baselineStacks.length > 0 ? baselineStacks : spikeStacks,
          spikeStacks,
          200
        );
        const diffMap = new Map(diffs.map((d) => [d.functionName, d.deltaPercent]));
        return {
          tree: buildFlameGraphTree(spikeStacks, "spike-diff-root", diffMap),
          topFunctions: computeTopFunctions(spikeStacks, 15),
          sampleCount: spikeStacks.reduce((a, b) => a + b.value, 0),
        };
      }

      return {
        tree: buildFlameGraphTree(spikeStacks, "spike-root"),
        topFunctions: computeTopFunctions(spikeStacks, 15),
        sampleCount: spikeStacks.reduce((a, b) => a + b.value, 0),
      };
    }

    // 按指定 sliceId 或 latest 展示
    if (params.sliceId && params.sliceId !== "latest") {
      const targetSlice = this.slicesById.get(params.sliceId);
      const stacks = targetSlice?.stacks ?? [];
      if (params.mode === "diff" && targetSlice) {
        const baselineStacks = mergeFoldedStacks(
          allSlices
            .filter((s) => s.summary.id !== targetSlice.summary.id && !s.summary.hasSpike)
            .map((s) => s.stacks)
        );
        const { diffs } = compareProfiles(
          baselineStacks.length > 0 ? baselineStacks : stacks,
          stacks,
          200
        );
        const diffMap = new Map(diffs.map((d) => [d.functionName, d.deltaPercent]));
        return {
          tree: buildFlameGraphTree(stacks, `slice-${targetSlice.summary.sliceIndex}`, diffMap),
          topFunctions: computeTopFunctions(stacks, 15),
          sampleCount: stacks.reduce((a, b) => a + b.value, 0),
          activeSliceId: targetSlice.summary.id,
        };
      }
      return {
        tree: buildFlameGraphTree(stacks, targetSlice ? `slice-${targetSlice.summary.sliceIndex}` : "root"),
        topFunctions: computeTopFunctions(stacks, 15),
        sampleCount: stacks.reduce((a, b) => a + b.value, 0),
        activeSliceId: targetSlice?.summary.id,
      };
    }

    // latest：取最近 1 个时间分片（若只有一个最新分片则展示最新分片）
    const latestSlice = allSlices[allSlices.length - 1];
    const latestStacks = latestSlice?.stacks ?? [];
    return {
      tree: buildFlameGraphTree(latestStacks, latestSlice ? `latest-slice-${latestSlice.summary.sliceIndex}` : "root"),
      topFunctions: computeTopFunctions(latestStacks, 15),
      sampleCount: latestStacks.reduce((a, b) => a + b.value, 0),
      activeSliceId: latestSlice?.summary.id,
    };
  }

  public analyzeSpikeWindow(spikeWindowId: string): SpikeAnalysisReport {
    const win = this.spikeWindows.get(spikeWindowId);
    if (!win) {
      throw new Error(`未找到异常飙升窗口: ${spikeWindowId}`);
    }

    const allSlices = this.sliceOrder
      .map((id) => this.slicesById.get(id))
      .filter((s): s is PersistedSliceFile => Boolean(s))
      .filter((s) => s.summary.hostId === win.hostId);

    const spikeStacks = mergeFoldedStacks(
      allSlices
        .filter((s) => s.metrics.some((m) => m.spikeWindowId === spikeWindowId))
        .map((s) => s.stacks)
    );
    const baselineStacks = mergeFoldedStacks(
      allSlices
        .filter((s) => !s.summary.hasSpike)
        .map((s) => s.stacks)
    );

    const { diffs, skewScore, verdict, confidence } = compareProfiles(
      baselineStacks.length > 0 ? baselineStacks : spikeStacks,
      spikeStacks,
      10
    );

    const spikeMetrics = this.metrics.filter((m) => m.spikeWindowId === spikeWindowId);
    const baseMetrics = this.metrics.filter(
      (m) => m.hostId === win.hostId && m.pid === win.pid && !m.isSpike
    );

    const spikeCpuAvg =
      spikeMetrics.length > 0
        ? Number((spikeMetrics.reduce((a, b) => a + b.cpuPercent, 0) / spikeMetrics.length).toFixed(1))
        : win.peakCpuPercent;
    const baselineCpuAvg =
      baseMetrics.length > 0
        ? Number((baseMetrics.reduce((a, b) => a + b.cpuPercent, 0) / baseMetrics.length).toFixed(1))
        : win.baselineCpuPercent;

    const diagnosis: string[] = [];
    const topReg = diffs[0];
    if (verdict === "code_anomaly") {
      diagnosis.push(
        `判定为【代码异常热点】 (置信度 ${(confidence * 100).toFixed(0)}%，结构畸变度 ${skewScore})：CPU 从基线 ${baselineCpuAvg}% 飙升至均值 ${spikeCpuAvg}%（峰值 ${win.peakCpuPercent}%），调用栈比例发生剧烈偏移。`
      );
      if (topReg) {
        diagnosis.push(
          `核心异常函数 "${topReg.functionName}" 自耗时占比从 ${topReg.baselinePercent}% 暴涨至 ${topReg.spikePercent}% (${topReg.deltaPercent >= 0 ? "+" : ""}${topReg.deltaPercent}%)，疑似锁竞争、死循环或慢路径触发。`
        );
      }
    } else if (verdict === "business_scaling") {
      diagnosis.push(
        `判定为【业务流量正常等比放大】 (置信度 ${(confidence * 100).toFixed(0)}%，结构畸变度 ${skewScore})：CPU 从 ${baselineCpuAvg}% 升至 ${spikeCpuAvg}%，但调用栈结构几乎等比例保持稳定。`
      );
      diagnosis.push("未观测到单一函数异常垄断 CPU 的现象，建议结合 QPS/吞吐量监控确认是否为业务高峰扩容需求。");
    } else {
      diagnosis.push(
        `判定为【混合因素（业务增长叠加局部热点）】 (结构畸变度 ${skewScore})：既有主链路放大，也伴随局部函数占比升高。`
      );
      if (topReg) {
        diagnosis.push(`关注增幅最大函数 "${topReg.functionName}"（${topReg.baselinePercent}% → ${topReg.spikePercent}%）。`);
      }
    }

    return {
      spikeWindow: {
        ...win,
        verdict,
        skewScore,
        summary: diagnosis[0],
      },
      verdict,
      confidence,
      skewScore,
      baselineCpuAvg,
      spikeCpuAvg,
      topRegressions: diffs,
      topHotCallstacks: spikeStacks.slice(0, 8),
      diagnosis,
    };
  }

  public getSlicesRootDir(): string {
    return this.slicesRootDir;
  }

  public resetHost(hostId?: string) {
    if (!hostId) {
      this.metrics = [];
      this.slicesById.clear();
      this.sliceOrder = [];
      this.spikeWindows.clear();
      this.activeSpikeByKey.clear();
      if (fs.existsSync(this.slicesRootDir)) {
        fs.rmSync(this.slicesRootDir, { recursive: true, force: true });
      }
      return;
    }
    this.metrics = this.metrics.filter((m) => m.hostId !== hostId);
    for (const id of [...this.sliceOrder]) {
      const sl = this.slicesById.get(id);
      if (sl?.summary.hostId === hostId) {
        this.slicesById.delete(id);
      }
    }
    this.sliceOrder = this.sliceOrder.filter((id) => this.slicesById.has(id));
    for (const [id, win] of this.spikeWindows.entries()) {
      if (win.hostId === hostId) this.spikeWindows.delete(id);
    }
    for (const key of this.activeSpikeByKey.keys()) {
      if (key.startsWith(`${hostId}:`)) this.activeSpikeByKey.delete(key);
    }
    const safeHost = hostId.replace(/[^a-zA-Z0-9._-]/g, "_");
    const hostSliceDir = path.join(this.slicesRootDir, safeHost);
    if (fs.existsSync(hostSliceDir)) {
      fs.rmSync(hostSliceDir, { recursive: true, force: true });
    }
  }
}

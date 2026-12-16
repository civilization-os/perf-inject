import crypto from "node:crypto";
import type {
  FlameNode,
  FoldedStackEntry,
  SpikeAnalysisReport,
  SpikeWindow,
  TargetMetricPoint,
  TopFunctionStat,
} from "../types.js";
import {
  buildFlameGraphTree,
  compareProfiles,
  computeTopFunctions,
  mergeFoldedStacks,
} from "../profiler/pprofParser.js";

interface SampleSlice {
  timestamp: number;
  hostId: string;
  sessionId: string;
  pid: number;
  isSpike: boolean;
  spikeWindowId?: string;
  stacks: FoldedStackEntry[];
}

/**
 * 监控模块 Part 2：目标程序健康与长程异常窗口监控。
 * - 为 10 小时级长任务保留低开销指标时间线
 * - 自动识别 2~3 小时局部资源飙升并切片成 SpikeWindow
 * - 对比基线与飙升期调用栈，辅助 AI 判断“代码热点畸变”或“业务正常放大”
 */
export class TargetMonitor {
  private metrics: TargetMetricPoint[] = [];
  private slices: SampleSlice[] = [];
  private spikeWindows = new Map<string, SpikeWindow>();
  private activeSpikeByKey = new Map<string, string>();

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
  }): { metric: TargetMetricPoint; openedSpike?: SpikeWindow; closedSpike?: SpikeWindow } {
    const key = `${input.hostId}:${input.pid}`;
    const baselineCpu = this.computeRollingBaselineCpu(key, input.timestamp);

    // 判定是否处于飙升状态：相对基线放大 >= 1.75 倍且绝对 CPU >= 55%，或 CPU >= 80%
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

    if (input.stacks.length > 0) {
      this.slices.push({
        timestamp: input.timestamp,
        hostId: input.hostId,
        sessionId: input.sessionId,
        pid: input.pid,
        isSpike,
        spikeWindowId: activeWindowId,
        stacks: input.stacks,
      });
      if (this.slices.length > 2500) {
        // 优先裁剪非飙升期的老旧切片，保留异常飙升现场
        const dropIdx = this.slices.findIndex((s) => !s.isSpike);
        this.slices.splice(dropIdx >= 0 ? dropIdx : 0, 1);
      }
    }

    return { metric, openedSpike, closedSpike };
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
      // 样本不足时跳过预计算
    }
  }

  public getMetrics(filter?: { hostId?: string; pid?: number; limit?: number }): TargetMetricPoint[] {
    let list = this.metrics;
    if (filter?.hostId) list = list.filter((m) => m.hostId === filter.hostId);
    if (filter?.pid !== undefined) list = list.filter((m) => m.pid === filter.pid);
    const limit = filter?.limit ?? 300;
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
    pid?: number;
    spikeWindowId?: string;
    mode?: "normal" | "diff";
  }): {
    tree: FlameNode;
    topFunctions: TopFunctionStat[];
    sampleCount: number;
  } {
    let targetSlices = this.slices;
    if (params.hostId) targetSlices = targetSlices.filter((s) => s.hostId === params.hostId);
    if (params.pid !== undefined) targetSlices = targetSlices.filter((s) => s.pid === params.pid);

    if (params.spikeWindowId) {
      const spikeSlices = targetSlices.filter((s) => s.spikeWindowId === params.spikeWindowId);
      const mergedSpike = mergeFoldedStacks(spikeSlices.map((s) => s.stacks));

      if (params.mode === "diff") {
        const win = this.spikeWindows.get(params.spikeWindowId);
        const baselineSlices = this.slices.filter(
          (s) =>
            !s.isSpike &&
            (!win || (s.hostId === win.hostId && s.pid === win.pid))
        );
        const mergedBase = mergeFoldedStacks(baselineSlices.map((s) => s.stacks));
        const { diffs } = compareProfiles(mergedBase, mergedSpike, 200);
        const diffMap = new Map(diffs.map((d) => [d.functionName, d.deltaPercent]));
        return {
          tree: buildFlameGraphTree(mergedSpike, "spike-diff-root", diffMap),
          topFunctions: computeTopFunctions(mergedSpike, 15),
          sampleCount: mergedSpike.reduce((a, b) => a + b.value, 0),
        };
      }

      return {
        tree: buildFlameGraphTree(mergedSpike, "spike-root"),
        topFunctions: computeTopFunctions(mergedSpike, 15),
        sampleCount: mergedSpike.reduce((a, b) => a + b.value, 0),
      };
    }

    const recentSlices = targetSlices.slice(-80);
    const merged = mergeFoldedStacks(recentSlices.map((s) => s.stacks));
    return {
      tree: buildFlameGraphTree(merged, "root"),
      topFunctions: computeTopFunctions(merged, 15),
      sampleCount: merged.reduce((a, b) => a + b.value, 0),
    };
  }

  /**
   * 对比基线期与异常飙升窗口调用栈，输出“代码畸变 vs 业务放大”诊断报告。
   */
  public analyzeSpikeWindow(spikeWindowId: string): SpikeAnalysisReport {
    const win = this.spikeWindows.get(spikeWindowId);
    if (!win) {
      throw new Error(`未找到异常飙升窗口: ${spikeWindowId}`);
    }

    const spikeSlices = this.slices.filter((s) => s.spikeWindowId === spikeWindowId);
    const baselineSlices = this.slices.filter(
      (s) => s.hostId === win.hostId && s.pid === win.pid && !s.isSpike
    );

    const spikeStacks = mergeFoldedStacks(spikeSlices.map((s) => s.stacks));
    const baselineStacks = mergeFoldedStacks(baselineSlices.map((s) => s.stacks));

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

  public resetHost(hostId?: string) {
    if (!hostId) {
      this.metrics = [];
      this.slices = [];
      this.spikeWindows.clear();
      this.activeSpikeByKey.clear();
      return;
    }
    this.metrics = this.metrics.filter((m) => m.hostId !== hostId);
    this.slices = this.slices.filter((s) => s.hostId !== hostId);
    for (const [id, win] of this.spikeWindows.entries()) {
      if (win.hostId === hostId) this.spikeWindows.delete(id);
    }
    for (const key of this.activeSpikeByKey.keys()) {
      if (key.startsWith(`${hostId}:`)) this.activeSpikeByKey.delete(key);
    }
  }
}

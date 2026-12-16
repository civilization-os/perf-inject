import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type {
  AiConclusionPayload,
  AttributionVerdict,
  ConsolidatedAnalysisReport,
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
import { atomicWriteJson, getDataDir, readJsonWithBackup } from "../settingsStore.js";

interface PersistedSliceFile {
  summary: TimeSliceSummary;
  metrics: TargetMetricPoint[];
  stacks: FoldedStackEntry[];
}

interface PersistedAiConclusions {
  spikeConclusions: Record<string, AiConclusionPayload>;
  consolidatedConclusions: Record<string, AiConclusionPayload>;
}

/**
 * 监控模块 Part 2：目标程序长程健康监控 + 本地时间分片磁盘存储 + 跨分片整合分析 + AI 结论优先回写。
 */
export class TargetMonitor {
  private metrics: TargetMetricPoint[] = [];
  private spikeWindows = new Map<string, SpikeWindow>();
  private activeSpikeByKey = new Map<string, string>();
  private slicesById = new Map<string, PersistedSliceFile>();
  private sliceOrder: string[] = [];
  private sessionSliceDurationSec = new Map<string, number>();
  private spikeConclusions = new Map<string, AiConclusionPayload>();
  private consolidatedConclusions = new Map<string, AiConclusionPayload>();
  private readonly slicesRootDir: string;

  constructor(slicesRootDir?: string) {
    this.slicesRootDir = slicesRootDir ?? path.join(getDataDir(), "slices");
    this.loadExistingSlicesFromDisk();
    this.loadPersistedMetadata();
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

  private getConclusionsFilePath(): string {
    return path.join(this.slicesRootDir, "ai-conclusions.json");
  }

  private getSpikesFilePath(): string {
    return path.join(this.slicesRootDir, "spikes.json");
  }

  private loadPersistedMetadata() {
    const savedConclusions = readJsonWithBackup<PersistedAiConclusions>(this.getConclusionsFilePath(), {
      spikeConclusions: {},
      consolidatedConclusions: {},
    });
    for (const [k, v] of Object.entries(savedConclusions.spikeConclusions ?? {})) {
      this.spikeConclusions.set(k, v);
    }
    for (const [k, v] of Object.entries(savedConclusions.consolidatedConclusions ?? {})) {
      this.consolidatedConclusions.set(k, v);
    }

    const savedSpikes = readJsonWithBackup<SpikeWindow[]>(this.getSpikesFilePath(), []);
    if (Array.isArray(savedSpikes)) {
      for (const win of savedSpikes) {
        if (!win?.id) continue;
        const ai = this.spikeConclusions.get(win.id) ?? win.aiConclusion;
        if (ai) {
          win.conclusionSource = "ai";
          win.aiConclusion = ai;
          win.verdict = ai.verdict;
          win.summary = ai.summary;
        }
        this.spikeWindows.set(win.id, win);
      }
    }
  }

  private persistConclusionsToDisk() {
    try {
      atomicWriteJson(this.getConclusionsFilePath(), {
        spikeConclusions: Object.fromEntries(this.spikeConclusions.entries()),
        consolidatedConclusions: Object.fromEntries(this.consolidatedConclusions.entries()),
      });
    } catch {
      // ignore disk errors
    }
  }

  private persistSpikesToDisk() {
    try {
      const list = Array.from(this.spikeWindows.values()).slice(-200);
      atomicWriteJson(this.getSpikesFilePath(), list);
    } catch {
      // ignore disk errors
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
        this.persistSpikesToDisk();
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
        this.persistSpikesToDisk();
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
    // AI 已通过 MCP 回写过结论时，绝不用自动规则覆盖
    const ai = this.spikeConclusions.get(win.id) ?? win.aiConclusion;
    if (win.conclusionSource === "ai" || ai) {
      if (ai) {
        win.conclusionSource = "ai";
        win.aiConclusion = ai;
        win.verdict = ai.verdict;
        win.summary = ai.summary;
      }
      return;
    }
    try {
      const report = this.analyzeSpikeWindow(win.id);
      win.verdict = report.verdict;
      win.skewScore = report.skewScore;
      win.conclusionSource = report.conclusionSource;
      win.summary = report.diagnosis[0];
    } catch {
      // ignore
    }
  }

  public listTimeSlices(filter?: {
    hostId?: string;
    sessionId?: string;
    startTime?: number;
    endTime?: number;
    page?: number;
    pageSize?: number;
  }): {
    slices: TimeSliceSummary[];
    sessions: Array<{
      sessionId: string;
      sliceCount: number;
      sampleCount: number;
      startTime: number;
      endTime: number;
      processNames: string[];
      hasSpike: boolean;
    }>;
    total: number;
    page: number;
    pageSize: number;
    totalPages: number;
  } {
    const hostSlices = this.sliceOrder
      .map((id) => this.slicesById.get(id))
      .filter((s): s is PersistedSliceFile => Boolean(s))
      .filter((s) => !filter?.hostId || s.summary.hostId === filter.hostId);

    const sessionMap = new Map<
      string,
      {
        sessionId: string;
        sliceCount: number;
        sampleCount: number;
        startTime: number;
        endTime: number;
        processNames: string[];
        hasSpike: boolean;
      }
    >();

    for (const s of hostSlices) {
      const sid = s.summary.sessionId;
      const cur = sessionMap.get(sid) ?? {
        sessionId: sid,
        sliceCount: 0,
        sampleCount: 0,
        startTime: s.summary.startTime,
        endTime: s.summary.endTime,
        processNames: [],
        hasSpike: false,
      };
      cur.sliceCount += 1;
      cur.sampleCount += s.summary.sampleCount;
      cur.startTime = Math.min(cur.startTime, s.summary.startTime);
      cur.endTime = Math.max(cur.endTime, s.summary.endTime);
      cur.hasSpike = cur.hasSpike || s.summary.hasSpike;
      for (const m of s.metrics) {
        if (m.processName && !cur.processNames.includes(m.processName)) {
          cur.processNames.push(m.processName);
        }
      }
      sessionMap.set(sid, cur);
    }

    const sessions = Array.from(sessionMap.values()).sort((a, b) => b.endTime - a.endTime);

    let matched = hostSlices.map((s) => s.summary);
    if (filter?.sessionId) matched = matched.filter((s) => s.sessionId === filter.sessionId);
    if (typeof filter?.startTime === "number" && Number.isFinite(filter.startTime)) {
      const st = filter.startTime;
      matched = matched.filter((s) => s.endTime >= st);
    }
    if (typeof filter?.endTime === "number" && Number.isFinite(filter.endTime)) {
      const et = filter.endTime;
      matched = matched.filter((s) => s.startTime <= et);
    }

    // 按时间从新到旧排序（第 1 页即最新）
    matched.sort((a, b) => b.startTime - a.startTime);

    const total = matched.length;
    const pageSize = Math.max(1, Math.min(100, filter?.pageSize ?? 24));
    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    const page = Math.max(1, Math.min(totalPages, filter?.page ?? 1));
    const start = (page - 1) * pageSize;
    return {
      slices: matched.slice(start, start + pageSize),
      sessions,
      total,
      page,
      pageSize,
      totalPages,
    };
  }

  private downsampleMetrics(list: TargetMetricPoint[], limit: number): TargetMetricPoint[] {
    if (list.length <= limit) return list;
    const step = (list.length - 1) / (limit - 1);
    const picked: TargetMetricPoint[] = [];
    const used = new Set<number>();
    for (let i = 0; i < limit; i++) {
      const idx = Math.round(i * step);
      if (!used.has(idx)) {
        used.add(idx);
        picked.push(list[idx]);
      }
    }
    return picked;
  }

  private selectSlicesForQuery(params: {
    hostId?: string;
    sessionId?: string;
    sliceIds?: string[];
    startTime?: number;
    endTime?: number;
    pid?: number;
  }): {
    slices: PersistedSliceFile[];
    rangePoints: TargetMetricPoint[];
    rangeStacks: FoldedStackEntry[];
    hasCustomRange: boolean;
  } {
    let slices = this.sliceOrder
      .map((id) => this.slicesById.get(id))
      .filter((s): s is PersistedSliceFile => Boolean(s));

    if (params.hostId) slices = slices.filter((s) => s.summary.hostId === params.hostId);
    if (params.sessionId) slices = slices.filter((s) => s.summary.sessionId === params.sessionId);
    if (params.sliceIds && params.sliceIds.length > 0) {
      const set = new Set(params.sliceIds);
      slices = slices.filter((s) => set.has(s.summary.id));
    }

    const hasStart = typeof params.startTime === "number" && Number.isFinite(params.startTime);
    const hasEnd = typeof params.endTime === "number" && Number.isFinite(params.endTime);
    const hasCustomRange = hasStart || hasEnd;

    if (!hasCustomRange) {
      const rawPoints = slices.flatMap((s) => s.metrics);
      const rangePoints = (
        params.pid !== undefined ? rawPoints.filter((m) => m.pid === params.pid) : rawPoints
      ).sort((a, b) => a.timestamp - b.timestamp);
      const rangeStacks = mergeFoldedStacks(slices.map((s) => s.stacks));
      return { slices, rangePoints, rangeStacks, hasCustomRange: false };
    }

    const startMs = hasStart ? (params.startTime as number) : Number.NEGATIVE_INFINITY;
    const endMs = hasEnd ? (params.endTime as number) : Number.POSITIVE_INFINITY;

    const overlapping: PersistedSliceFile[] = [];
    const rangePoints: TargetMetricPoint[] = [];
    const stackGroups: FoldedStackEntry[][] = [];

    for (const sl of slices) {
      if (sl.summary.endTime < startMs || sl.summary.startTime > endMs) continue;
      const inBounds = sl.metrics.filter(
        (m) =>
          m.timestamp >= startMs &&
          m.timestamp <= endMs &&
          (params.pid === undefined || m.pid === params.pid)
      );
      if (inBounds.length === 0) continue;
      overlapping.push(sl);
      rangePoints.push(...inBounds);

      const ratio = sl.metrics.length > 0 ? inBounds.length / sl.metrics.length : 1;
      if (ratio >= 0.99 || sl.stacks.length === 0) {
        stackGroups.push(sl.stacks);
      } else {
        stackGroups.push(
          sl.stacks.map((st) => ({
            stack: st.stack,
            value: Math.max(1, Math.round(st.value * ratio)),
          }))
        );
      }
    }

    rangePoints.sort((a, b) => a.timestamp - b.timestamp);
    return {
      slices: overlapping,
      rangePoints,
      rangeStacks: mergeFoldedStacks(stackGroups),
      hasCustomRange: true,
    };
  }

  public getMetrics(filter?: {
    hostId?: string;
    sessionId?: string;
    sliceId?: string;
    sliceIds?: string[];
    startTime?: number;
    endTime?: number;
    pid?: number;
    limit?: number;
  }): TargetMetricPoint[] {
    const limit = filter?.limit ?? 180;
    const hasStart = typeof filter?.startTime === "number" && Number.isFinite(filter.startTime);
    const hasEnd = typeof filter?.endTime === "number" && Number.isFinite(filter.endTime);

    if (filter?.sliceId === "range" || hasStart || hasEnd) {
      const { rangePoints } = this.selectSlicesForQuery({
        hostId: filter?.hostId,
        sessionId: filter?.sessionId,
        sliceIds: filter?.sliceIds,
        startTime: filter?.startTime,
        endTime: filter?.endTime,
        pid: filter?.pid,
      });
      return this.downsampleMetrics(rangePoints, limit);
    }

    if (filter?.sliceIds && filter.sliceIds.length > 0) {
      const { rangePoints } = this.selectSlicesForQuery({
        hostId: filter.hostId,
        sessionId: filter.sessionId,
        sliceIds: filter.sliceIds,
        pid: filter.pid,
      });
      return this.downsampleMetrics(rangePoints, limit);
    }

    if (filter?.sliceId === "all") {
      const { rangePoints } = this.selectSlicesForQuery({
        hostId: filter.hostId,
        sessionId: filter.sessionId,
        pid: filter.pid,
      });
      return this.downsampleMetrics(rangePoints, limit);
    }

    if (filter?.sliceId && filter.sliceId !== "latest") {
      const slice = this.slicesById.get(filter.sliceId);
      return slice ? [...slice.metrics] : [];
    }

    let list = this.metrics;
    if (filter?.hostId) list = list.filter((m) => m.hostId === filter.hostId);
    if (filter?.sessionId) list = list.filter((m) => m.sessionId === filter.sessionId);
    if (filter?.pid !== undefined) list = list.filter((m) => m.pid === filter.pid);
    return list.slice(-limit);
  }

  public listSpikeWindows(hostId?: string): SpikeWindow[] {
    const list = Array.from(this.spikeWindows.values());
    const filtered = hostId ? list.filter((w) => w.hostId === hostId) : list;
    return filtered.sort((a, b) => b.startTime - a.startTime).map((w) => {
      const ai = this.spikeConclusions.get(w.id) ?? w.aiConclusion;
      if (w.conclusionSource === "ai" || ai) {
        return {
          ...w,
          conclusionSource: "ai" as const,
          aiConclusion: ai,
          verdict: ai?.verdict ?? w.verdict,
          summary: ai?.summary ?? w.summary,
        };
      }
      if (!w.verdict) {
        try {
          const report = this.analyzeSpikeWindow(w.id);
          return {
            ...w,
            verdict: report.verdict,
            skewScore: report.skewScore,
            conclusionSource: report.conclusionSource,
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
    sliceIds?: string[];
    startTime?: number;
    endTime?: number;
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

    // 自定义时间段动态拼接（手术刀精准勘探）
    const hasCustomTime =
      params.sliceId === "range" ||
      (typeof params.startTime === "number" && Number.isFinite(params.startTime)) ||
      (typeof params.endTime === "number" && Number.isFinite(params.endTime));

    if (hasCustomTime) {
      const { slices: hitSlices, rangeStacks } = this.selectSlicesForQuery({
        hostId: params.hostId,
        sessionId: params.sessionId,
        sliceIds: params.sliceIds,
        startTime: params.startTime,
        endTime: params.endTime,
        pid: params.pid,
      });

      if (params.mode === "diff" && allSlices.length > 0) {
        const hitIds = new Set(hitSlices.map((s) => s.summary.id));
        const outsideSlices = allSlices.filter((s) => !hitIds.has(s.summary.id) && !s.summary.hasSpike);
        const baselineStacks = mergeFoldedStacks(
          (outsideSlices.length > 0 ? outsideSlices : allSlices).map((s) => s.stacks)
        );
        const { diffs } = compareProfiles(
          baselineStacks.length > 0 ? baselineStacks : rangeStacks,
          rangeStacks,
          200
        );
        const diffMap = new Map(diffs.map((d) => [d.functionName, d.deltaPercent]));
        return {
          tree: buildFlameGraphTree(rangeStacks, "custom-range-diff", diffMap),
          topFunctions: computeTopFunctions(rangeStacks, 15),
          sampleCount: rangeStacks.reduce((a, b) => a + b.value, 0),
          activeSliceId: `range(${hitSlices.length}片)`,
        };
      }

      return {
        tree: buildFlameGraphTree(rangeStacks, "custom-range"),
        topFunctions: computeTopFunctions(rangeStacks, 15),
        sampleCount: rangeStacks.reduce((a, b) => a + b.value, 0),
        activeSliceId: `range(${hitSlices.length}片)`,
      };
    }

    // 跨分片整合视图（all 或指定 sliceIds）
    if (params.sliceId === "all" || (params.sliceIds && params.sliceIds.length > 0)) {
      const targetSlices =
        params.sliceIds && params.sliceIds.length > 0
          ? allSlices.filter((s) => params.sliceIds!.includes(s.summary.id))
          : allSlices;
      const mergedStacks = mergeFoldedStacks(targetSlices.map((s) => s.stacks));
      const label = params.sliceIds && params.sliceIds.length > 0 ? "custom" : "all";

      if (params.mode === "diff" && targetSlices.length > 1) {
        const avgCpu =
          targetSlices.reduce((acc, s) => acc + s.summary.cpuAvg, 0) / targetSlices.length;
        const highSlices = targetSlices.filter((s) => s.summary.hasSpike || s.summary.cpuPeak > avgCpu * 1.15);
        const baseSlices = targetSlices.filter((s) => !highSlices.includes(s));
        const highStacks = mergeFoldedStacks((highSlices.length > 0 ? highSlices : targetSlices).map((s) => s.stacks));
        const baseStacks = mergeFoldedStacks((baseSlices.length > 0 ? baseSlices : targetSlices).map((s) => s.stacks));
        const { diffs } = compareProfiles(baseStacks, highStacks, 200);
        const diffMap = new Map(diffs.map((d) => [d.functionName, d.deltaPercent]));
        return {
          tree: buildFlameGraphTree(mergedStacks, `consolidated-${label}`, diffMap),
          topFunctions: computeTopFunctions(mergedStacks, 15),
          sampleCount: mergedStacks.reduce((a, b) => a + b.value, 0),
          activeSliceId: label,
        };
      }

      return {
        tree: buildFlameGraphTree(mergedStacks, `consolidated-${label}`),
        topFunctions: computeTopFunctions(mergedStacks, 15),
        sampleCount: mergedStacks.reduce((a, b) => a + b.value, 0),
        activeSliceId: label,
      };
    }

    // 按指定 sliceId 展示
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

    // latest：取最近 1 个时间分片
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

    const { diffs, skewScore, verdict: autoVerdict, confidence: autoConfidence } = compareProfiles(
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

    // 优先使用 AI MCP 回写结论；若 AI 已写过，不再执行规则文本自动生成
    const ai = this.spikeConclusions.get(win.id) ?? win.aiConclusion;
    if (win.conclusionSource === "ai" || ai) {
      const verdict = ai?.verdict ?? win.verdict ?? autoVerdict;
      const confidence = ai?.confidence ?? 0.9;
      const diagnosis = ai?.diagnosis?.length ? ai.diagnosis : [ai?.summary ?? win.summary ?? "AI 已完成归因结论回写"];
      return {
        spikeWindow: {
          ...win,
          verdict,
          skewScore,
          conclusionSource: "ai",
          aiConclusion: ai,
          summary: ai?.summary ?? win.summary ?? diagnosis[0],
        },
        verdict,
        confidence,
        skewScore,
        baselineCpuAvg,
        spikeCpuAvg,
        topRegressions: diffs,
        topHotCallstacks: spikeStacks.slice(0, 8),
        diagnosis,
        recommendations: ai?.recommendations,
        conclusionSource: "ai",
        aiConclusion: ai,
      };
    }

    // 仅在 AI 尚未回写时提供低优先级规则初判兜底
    const diagnosis: string[] = [];
    const topReg = diffs[0];
    if (autoVerdict === "code_anomaly") {
      diagnosis.push(
        `[规则初判·待AI复核] 疑似代码异常热点 (畸变度 ${skewScore})：CPU 从 ${baselineCpuAvg}% 升至均值 ${spikeCpuAvg}%（峰值 ${win.peakCpuPercent}%）。`
      );
      if (topReg) {
        diagnosis.push(
          `关注函数 "${topReg.functionName}" 自耗时占比 ${topReg.baselinePercent}% → ${topReg.spikePercent}% (${topReg.deltaPercent >= 0 ? "+" : ""}${topReg.deltaPercent}%)，建议由 AI 结合源码做最终归因回写。`
        );
      }
    } else if (autoVerdict === "business_scaling") {
      diagnosis.push(
        `[规则初判·待AI复核] 疑似业务等比放大 (畸变度 ${skewScore})：CPU 从 ${baselineCpuAvg}% 升至 ${spikeCpuAvg}%，调用栈比例基本稳定。`
      );
    } else {
      diagnosis.push(
        `[规则初判·待AI复核] 疑似混合因素 (畸变度 ${skewScore})：主链路与局部函数占比均存在变化，建议由 AI MCP 进一步判定回写。`
      );
    }

    return {
      spikeWindow: {
        ...win,
        verdict: autoVerdict,
        skewScore,
        conclusionSource: "auto",
        summary: diagnosis[0],
      },
      verdict: autoVerdict,
      confidence: autoConfidence,
      skewScore,
      baselineCpuAvg,
      spikeCpuAvg,
      topRegressions: diffs,
      topHotCallstacks: spikeStacks.slice(0, 8),
      diagnosis,
      conclusionSource: "auto",
    };
  }

  public getConsolidatedAnalysis(params: {
    hostId: string;
    sessionId?: string;
    sliceIds?: string[];
    startTime?: number;
    endTime?: number;
  }): ConsolidatedAnalysisReport {
    const { slices: matched, rangePoints: allPoints, rangeStacks: mergedStacks, hasCustomRange } =
      this.selectSlicesForQuery({
        hostId: params.hostId,
        sessionId: params.sessionId,
        sliceIds: params.sliceIds,
        startTime: params.startTime,
        endTime: params.endTime,
      });

    const topFunctions = computeTopFunctions(mergedStacks, 12);
    const totalSamples = allPoints.length;
    const cpuAvg =
      totalSamples > 0
        ? Number((allPoints.reduce((a, b) => a + b.cpuPercent, 0) / totalSamples).toFixed(1))
        : 0;
    const cpuPeak =
      totalSamples > 0
        ? Number(Math.max(...allPoints.map((m) => m.cpuPercent)).toFixed(1))
        : 0;
    const memAvgMb =
      totalSamples > 0
        ? Number((allPoints.reduce((a, b) => a + b.memMb, 0) / totalSamples).toFixed(1))
        : 0;
    const memPeakMb =
      totalSamples > 0
        ? Number(Math.max(...allPoints.map((m) => m.memMb)).toFixed(1))
        : 0;
    const startMs =
      typeof params.startTime === "number" && Number.isFinite(params.startTime)
        ? params.startTime
        : (allPoints[0]?.timestamp ?? matched[0]?.summary.startTime ?? 0);
    const endMs =
      typeof params.endTime === "number" && Number.isFinite(params.endTime)
        ? params.endTime
        : (allPoints[allPoints.length - 1]?.timestamp ?? matched[matched.length - 1]?.summary.endTime ?? 0);

    const spikeCount = Array.from(this.spikeWindows.values()).filter(
      (w) =>
        w.hostId === params.hostId &&
        (!params.sessionId || w.sessionId === params.sessionId) &&
        (!hasCustomRange || ((w.endTime ?? w.startTime) >= startMs && w.startTime <= endMs))
    ).length;

    const rangeSuffix =
      hasCustomRange ? `::${params.startTime ?? 0}-${params.endTime ?? 0}` : "";
    const rangeKey = rangeSuffix ? `${params.hostId}::${params.sessionId || "*"}${rangeSuffix}` : "";
    const sessionKey = `${params.hostId}::${params.sessionId || "*"}`;
    const hostFallbackKey = `${params.hostId}::*`;
    const ai =
      (rangeKey ? this.consolidatedConclusions.get(rangeKey) : undefined) ??
      this.consolidatedConclusions.get(sessionKey) ??
      this.consolidatedConclusions.get(hostFallbackKey);

    if (ai) {
      return {
        hostId: params.hostId,
        sessionId: params.sessionId,
        sliceIds: matched.map((s) => s.summary.id),
        sliceCount: matched.length,
        startTime: startMs,
        endTime: endMs,
        totalSamples,
        cpuAvg,
        cpuPeak,
        memAvgMb,
        memPeakMb,
        spikeCount,
        topFunctions,
        topHotCallstacks: mergedStacks.slice(0, 10),
        conclusionSource: "ai",
        verdict: ai.verdict,
        confidence: ai.confidence,
        summary: ai.summary,
        diagnosis: ai.diagnosis,
        recommendations: ai.recommendations,
        author: ai.author,
        updatedAt: ai.updatedAt,
      };
    }

    const topFn = topFunctions[0];
    return {
      hostId: params.hostId,
      sessionId: params.sessionId,
      sliceIds: matched.map((s) => s.summary.id),
      sliceCount: matched.length,
      startTime: startMs,
      endTime: endMs,
      totalSamples,
      cpuAvg,
      cpuPeak,
      memAvgMb,
      memPeakMb,
      spikeCount,
      topFunctions,
      topHotCallstacks: mergedStacks.slice(0, 10),
      conclusionSource: "pending",
      summary:
        matched.length > 0
          ? hasCustomRange
            ? `已按自定义时间段动态拼接 ${matched.length} 个分片（精确命中 ${totalSamples} 条样本），等待 AI 通过 MCP perf_submit_ai_conclusion 回写结论。`
            : `已整合 ${matched.length} 个本地时间分片（共 ${totalSamples} 条样本），等待 AI 通过 MCP perf_submit_ai_conclusion 回写整合结论。`
          : "当前选定时间范围内暂无样本数据。",
      diagnosis:
        matched.length > 0
          ? [
              `范围统计：CPU 均值 ${cpuAvg}%（峰值 ${cpuPeak}%），内存均值 ${memAvgMb}MB（峰值 ${memPeakMb}MB），捕获飙升窗口 ${spikeCount} 个。`,
              ...(topFn
                ? [`合并调用栈最高热点函数：${topFn.functionName}（Self ${topFn.selfPercent}% / Total ${topFn.totalPercent}%）。`]
                : []),
            ]
          : [],
    };
  }

  public submitAiConclusion(input: {
    spikeWindowId?: string;
    hostId?: string;
    sessionId?: string;
    sliceIds?: string[];
    startTime?: number;
    endTime?: number;
    verdict: AttributionVerdict;
    confidence?: number;
    summary: string;
    diagnosis?: string[];
    recommendations?: string[];
    author?: string;
  }):
    | { target: "spike"; report: SpikeAnalysisReport }
    | { target: "consolidated"; report: ConsolidatedAnalysisReport } {
    const payload: AiConclusionPayload = {
      verdict: input.verdict,
      confidence:
        typeof input.confidence === "number" && input.confidence >= 0 && input.confidence <= 1
          ? Number(input.confidence.toFixed(2))
          : 0.92,
      summary: input.summary.trim(),
      diagnosis:
        Array.isArray(input.diagnosis) && input.diagnosis.length > 0
          ? input.diagnosis.filter((s) => typeof s === "string" && s.trim().length > 0)
          : [input.summary.trim()],
      recommendations: Array.isArray(input.recommendations)
        ? input.recommendations.filter((s) => typeof s === "string" && s.trim().length > 0)
        : undefined,
      author: input.author?.trim() || "AI-MCP",
      updatedAt: Date.now(),
    };

    if (input.spikeWindowId) {
      const win = this.spikeWindows.get(input.spikeWindowId);
      if (!win) {
        throw new Error(`未找到异常飙升窗口: ${input.spikeWindowId}`);
      }
      win.conclusionSource = "ai";
      win.aiConclusion = payload;
      win.verdict = payload.verdict;
      win.summary = payload.summary;
      this.spikeConclusions.set(win.id, payload);
      this.persistConclusionsToDisk();
      this.persistSpikesToDisk();
      return { target: "spike", report: this.analyzeSpikeWindow(win.id) };
    }

    if (!input.hostId) {
      throw new Error("submitAiConclusion 需要提供 spikeWindowId 或 hostId");
    }

    const rangeSuffix =
      typeof input.startTime === "number" || typeof input.endTime === "number"
        ? `::${input.startTime ?? 0}-${input.endTime ?? 0}`
        : "";
    const key = `${input.hostId}::${input.sessionId || "*"}${rangeSuffix}`;
    this.consolidatedConclusions.set(key, payload);
    this.persistConclusionsToDisk();
    return {
      target: "consolidated",
      report: this.getConsolidatedAnalysis({
        hostId: input.hostId,
        sessionId: input.sessionId,
        sliceIds: input.sliceIds,
        startTime: input.startTime,
        endTime: input.endTime,
      }),
    };
  }

  public getSlicesRootDir(): string {
    return this.slicesRootDir;
  }

  public deleteSessionData(sessionId: string, hostId?: string): number {
    let deletedSlices = 0;
    const affectedHosts = new Set<string>();

    for (const id of [...this.sliceOrder]) {
      const sl = this.slicesById.get(id);
      if (!sl) continue;
      if (sl.summary.sessionId !== sessionId) continue;
      if (hostId && sl.summary.hostId !== hostId) continue;
      this.slicesById.delete(id);
      affectedHosts.add(sl.summary.hostId);
      deletedSlices += 1;
    }
    this.sliceOrder = this.sliceOrder.filter((id) => this.slicesById.has(id));
    this.metrics = this.metrics.filter(
      (m) => !(m.sessionId === sessionId && (!hostId || m.hostId === hostId))
    );

    for (const [winId, win] of this.spikeWindows.entries()) {
      if (win.sessionId === sessionId && (!hostId || win.hostId === hostId)) {
        this.spikeWindows.delete(winId);
        this.spikeConclusions.delete(winId);
      }
    }
    for (const key of this.consolidatedConclusions.keys()) {
      if (key.endsWith(`::${sessionId}`) && (!hostId || key.startsWith(`${hostId}::`))) {
        this.consolidatedConclusions.delete(key);
      }
    }
    this.sessionSliceDurationSec.delete(sessionId);

    const safeSess = sessionId.replace(/[^a-zA-Z0-9._-]/g, "_");
    const hostsToScan = hostId ? [hostId] : Array.from(affectedHosts);
    if (hostsToScan.length === 0 && fs.existsSync(this.slicesRootDir)) {
      for (const hDir of fs.readdirSync(this.slicesRootDir)) {
        const sessDir = path.join(this.slicesRootDir, hDir, safeSess);
        if (fs.existsSync(sessDir)) {
          fs.rmSync(sessDir, { recursive: true, force: true });
        }
      }
    } else {
      for (const h of hostsToScan) {
        const safeHost = h.replace(/[^a-zA-Z0-9._-]/g, "_");
        const sessDir = path.join(this.slicesRootDir, safeHost, safeSess);
        if (fs.existsSync(sessDir)) {
          fs.rmSync(sessDir, { recursive: true, force: true });
        }
      }
    }

    this.persistConclusionsToDisk();
    this.persistSpikesToDisk();
    return deletedSlices;
  }

  public resetHost(hostId?: string) {
    if (!hostId) {
      this.metrics = [];
      this.slicesById.clear();
      this.sliceOrder = [];
      this.spikeWindows.clear();
      this.activeSpikeByKey.clear();
      this.spikeConclusions.clear();
      this.consolidatedConclusions.clear();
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
      if (win.hostId === hostId) {
        this.spikeWindows.delete(id);
        this.spikeConclusions.delete(id);
      }
    }
    for (const key of this.consolidatedConclusions.keys()) {
      if (key.startsWith(`${hostId}::`)) {
        this.consolidatedConclusions.delete(key);
      }
    }
    for (const key of this.activeSpikeByKey.keys()) {
      if (key.startsWith(`${hostId}:`)) this.activeSpikeByKey.delete(key);
    }
    const safeHost = hostId.replace(/[^a-zA-Z0-9._-]/g, "_");
    const hostSliceDir = path.join(this.slicesRootDir, safeHost);
    if (fs.existsSync(hostSliceDir)) {
      fs.rmSync(hostSliceDir, { recursive: true, force: true });
    }
    this.persistConclusionsToDisk();
    this.persistSpikesToDisk();
  }
}

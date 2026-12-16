import type {
  AgentHealthSnapshot,
  HealthGuardPolicy,
  HealthGuardStatus,
} from "../types.js";

const DEFAULT_POLICY: HealthGuardPolicy = {
  softAgentCpuPercent: 2.5,
  hardAgentCpuPercent: 5.0,
  maxAgentMemMb: 180,
  minHostIdlePercent: 10,
  downgradeSampleRateHz: 19,
  autoTripEnabled: true,
};

/**
 * 监控模块 Part 1：eBPF Agent 自身健康度看护（Guardrail）。
 * 确保 eBPF 采集绝不反过来抢占业务或宿主机资源：
 * - 超过软阈值 -> 自动降频 (throttled)
 * - 超过硬阈值或宿主机空闲不足 -> 自动熔断停采 (tripped)
 */
export class HealthGuard {
  private policy: HealthGuardPolicy = { ...DEFAULT_POLICY };
  private snapshots = new Map<string, AgentHealthSnapshot[]>();

  public getPolicy(): HealthGuardPolicy {
    return { ...this.policy };
  }

  public updatePolicy(patch: Partial<HealthGuardPolicy>): HealthGuardPolicy {
    this.policy = { ...this.policy, ...patch };
    return this.getPolicy();
  }

  public evaluate(input: {
    sessionId: string;
    hostId: string;
    agentCpuPercent: number;
    agentMemMb: number;
    hostIdlePercent: number;
    droppedSamples: number;
    currentSampleRateHz: number;
    timestamp?: number;
  }): AgentHealthSnapshot {
    const ts = input.timestamp ?? Date.now();
    let status: HealthGuardStatus = "healthy";
    let nextRate = input.currentSampleRateHz;
    let reason: string | undefined;

    const hitHardCpu = input.agentCpuPercent >= this.policy.hardAgentCpuPercent;
    const hitHardMem = input.agentMemMb >= this.policy.maxAgentMemMb;
    const hitHostStarve = input.hostIdlePercent <= this.policy.minHostIdlePercent;

    if (this.policy.autoTripEnabled && (hitHardCpu || hitHardMem || hitHostStarve)) {
      status = "tripped";
      nextRate = 0;
      const reasons: string[] = [];
      if (hitHardCpu) reasons.push(`Agent CPU ${input.agentCpuPercent.toFixed(1)}% >= 硬阈值 ${this.policy.hardAgentCpuPercent}%`);
      if (hitHardMem) reasons.push(`Agent 内存 ${input.agentMemMb.toFixed(0)}MB >= 上限 ${this.policy.maxAgentMemMb}MB`);
      if (hitHostStarve) reasons.push(`宿主机空闲 CPU 仅剩 ${input.hostIdlePercent.toFixed(1)}% <= ${this.policy.minHostIdlePercent}%`);
      reason = `触发健康度熔断停采：${reasons.join("；")}`;
    } else if (
      input.agentCpuPercent >= this.policy.softAgentCpuPercent ||
      input.droppedSamples > 50
    ) {
      status = "throttled";
      nextRate = Math.min(input.currentSampleRateHz, this.policy.downgradeSampleRateHz);
      reason = `Agent CPU (${input.agentCpuPercent.toFixed(1)}%) 或丢包 (${input.droppedSamples}) 达到软阈值，已降频至 ${nextRate}Hz`;
    }

    const snap: AgentHealthSnapshot = {
      sessionId: input.sessionId,
      hostId: input.hostId,
      status,
      agentCpuPercent: Number(input.agentCpuPercent.toFixed(2)),
      agentMemMb: Number(input.agentMemMb.toFixed(1)),
      hostIdlePercent: Number(input.hostIdlePercent.toFixed(1)),
      droppedSamples: input.droppedSamples,
      currentSampleRateHz: nextRate,
      reason,
      timestamp: ts,
    };

    const list = this.snapshots.get(input.sessionId) ?? [];
    list.push(snap);
    if (list.length > 500) list.shift();
    this.snapshots.set(input.sessionId, list);
    return snap;
  }

  public getLatest(sessionId?: string): AgentHealthSnapshot[] {
    if (sessionId) {
      const list = this.snapshots.get(sessionId) ?? [];
      return list.length > 0 ? [list[list.length - 1]] : [];
    }
    const latest: AgentHealthSnapshot[] = [];
    for (const list of this.snapshots.values()) {
      if (list.length > 0) latest.push(list[list.length - 1]);
    }
    return latest.sort((a, b) => b.timestamp - a.timestamp);
  }

  public getHistory(sessionId: string): AgentHealthSnapshot[] {
    return [...(this.snapshots.get(sessionId) ?? [])];
  }

  public clearSession(sessionId: string) {
    this.snapshots.delete(sessionId);
  }

  public clearByHost(hostId: string) {
    for (const [sessionId, list] of this.snapshots.entries()) {
      if (list.some((s) => s.hostId === hostId)) {
        this.snapshots.delete(sessionId);
      }
    }
  }

  public clearAll() {
    this.snapshots.clear();
  }
}

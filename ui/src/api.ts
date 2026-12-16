export type EnvironmentTier = "prod" | "staging" | "test" | "local";
export type InjectionMode = "ai" | "manual" | "auto_script";
export type ProxyMode = "system" | "direct" | "fixed";
export type PrivilegeMode = "auto" | "direct_root" | "sudo" | "su_root";

export interface OperationLogEntry {
  id: string;
  timestamp: number;
  hostId: string;
  sessionId?: string;
  actor: "ai" | "manual" | "auto_script" | "system";
  stage: string;
  status: "running" | "ok" | "warn" | "error";
  command?: string;
  detail: string;
  durationMs?: number;
}

export interface ProxySettings {
  mode: ProxyMode;
  url: string;
  bypassRules: string;
  username: string;
  password: string;
}

export interface UiPreferences {
  theme: "ocean" | "midnight" | "daylight";
  reportIntervalSec: number;
  sliceDurationSec: number;
  flameMode: "normal" | "diff";
  selectedHostId?: string;
}

export interface PersistedAppSettings {
  proxy: ProxySettings;
  healthPolicy?: Partial<HealthGuardPolicy>;
  ui?: Partial<UiPreferences>;
}

export interface BundleInfo {
  name: string;
  arch: "amd64" | "arm64" | "unknown";
  sizeBytes: number;
  sha256: string;
  source: "builtin" | "user";
  path: string;
}

export interface PresetBundleSource {
  id: string;
  name: string;
  arch: "amd64" | "arm64";
  description: string;
  url: string;
}

export interface HostProfile {
  id: string;
  name: string;
  environment: EnvironmentTier;
  host: string;
  port: number;
  username: string;
  authType: "password" | "privateKey" | "local" | "simulated";
  privilegeMode?: PrivilegeMode;
  tags: string[];
  connected: boolean;
}

export interface PreflightReport {
  hostId: string;
  ok: boolean;
  kernelVersion: string;
  arch: string;
  btfSupported: boolean;
  hasPrivilege: boolean;
  privilegeDetail: string;
  cpuCores: number;
  freeMemMb: number;
  availableRuntimes: string[];
  issues: string[];
}

export interface ThreadInfo {
  tid: number;
  name: string;
  state: string;
  cpuPercent: number;
  rssMb: number;
}

export interface ProcessInContainer {
  pid: number;
  ppid?: number;
  user?: string;
  comm: string;
  cmdline: string;
  cpuPercent: number;
  memPercent: number;
  rssMb: number;
  fdCount?: number;
  uptime?: string;
  listenPorts?: string[];
  languageProbe: {
    language: string;
    readiness: "full" | "partial" | "limited";
    mechanism: string;
    warnings: string[];
    recommendedFlags: string[];
  };
  threads: ThreadInfo[];
}

export interface ContainerNode {
  id: string;
  name: string;
  runtime: string;
  image: string;
  status: string;
  cpuPercent: number;
  memMb: number;
  podName?: string;
  podNamespace?: string;
  podContainerName?: string;
  podIp?: string;
  restartCount?: number;
  cpuLimit?: string;
  memLimit?: string;
  startedAt?: string;
  rootPid?: number;
  processes: ProcessInContainer[];
}

export interface SessionProcessLanguage {
  pid: number;
  comm: string;
  language: string;
  readiness: "full" | "partial" | "limited";
  warnings: string[];
}

export interface InjectionSession {
  id: string;
  hostId: string;
  mode: InjectionMode;
  containerName?: string;
  pids: number[];
  tids: number[];
  targetProcesses?: SessionProcessLanguage[];
  sampleRateHz: number;
  reportIntervalSec?: number;
  sliceDurationSec?: number;
  listenPort: number;
  tunnelLocalPort?: number;
  status: "running" | "throttled" | "tripped" | "stopped";
  startedAt: number;
  triggeredBy: string;
}

export interface AutoScriptRule {
  id: string;
  name: string;
  hostId: string;
  enabled: boolean;
  cpuThresholdPercent: number;
  sustainSeconds: number;
  sampleRateHz: number;
  durationMinutes: number;
  targetPattern: string;
}

export interface HealthGuardPolicy {
  softAgentCpuPercent: number;
  hardAgentCpuPercent: number;
  maxAgentMemMb: number;
  minHostIdlePercent: number;
  downgradeSampleRateHz: number;
  autoTripEnabled: boolean;
}

export interface AgentHealthSnapshot {
  sessionId: string;
  hostId: string;
  status: "healthy" | "throttled" | "tripped" | "stopped";
  agentCpuPercent: number;
  agentMemMb: number;
  hostIdlePercent: number;
  droppedSamples: number;
  currentSampleRateHz: number;
  reason?: string;
  timestamp: number;
}

export interface TargetMetricPoint {
  timestamp: number;
  hostId: string;
  sessionId: string;
  pid: number;
  processName: string;
  language?: string;
  readiness?: "full" | "partial" | "limited";
  cpuPercent: number;
  memMb: number;
  activeThreads: number;
  topFunction: string;
  isSpike: boolean;
  spikeWindowId?: string;
}

export interface SpikeWindow {
  id: string;
  hostId: string;
  sessionId?: string;
  pid: number;
  processName: string;
  startTime: number;
  endTime?: number;
  peakCpuPercent: number;
  baselineCpuPercent: number;
  peakMemMb: number;
  status: "active" | "closed";
  verdict?: "code_anomaly" | "business_scaling" | "mixed";
  skewScore?: number;
  summary?: string;
  conclusionSource?: "ai" | "auto" | "pending";
  aiConclusion?: {
    verdict: "code_anomaly" | "business_scaling" | "mixed";
    confidence: number;
    summary: string;
    diagnosis: string[];
    recommendations?: string[];
    author?: string;
    updatedAt: number;
  };
}

export interface SpikeAnalysisReport {
  spikeWindow: SpikeWindow;
  verdict: "code_anomaly" | "business_scaling" | "mixed";
  confidence: number;
  skewScore: number;
  baselineCpuAvg: number;
  spikeCpuAvg: number;
  topRegressions: Array<{
    functionName: string;
    baselinePercent: number;
    spikePercent: number;
    deltaPercent: number;
    ratio: number;
  }>;
  topHotCallstacks: Array<{ stack: string; value: number }>;
  diagnosis: string[];
  recommendations?: string[];
  conclusionSource?: "ai" | "auto" | "pending";
  aiConclusion?: {
    verdict: "code_anomaly" | "business_scaling" | "mixed";
    confidence: number;
    summary: string;
    diagnosis: string[];
    recommendations?: string[];
    author?: string;
    updatedAt: number;
  };
}

export interface ConsolidatedAnalysisReport {
  hostId: string;
  sessionId?: string;
  sliceIds: string[];
  sliceCount: number;
  startTime: number;
  endTime: number;
  totalSamples: number;
  cpuAvg: number;
  cpuPeak: number;
  memAvgMb: number;
  memPeakMb: number;
  spikeCount: number;
  topFunctions: TopFunctionStat[];
  topHotCallstacks: Array<{ stack: string; value: number }>;
  conclusionSource: "ai" | "auto" | "pending";
  verdict?: "code_anomaly" | "business_scaling" | "mixed";
  confidence?: number;
  summary: string;
  diagnosis: string[];
  recommendations?: string[];
  author?: string;
  updatedAt?: number;
}

export interface FlameNode {
  name: string;
  value: number;
  selfValue: number;
  diffPercent?: number;
  children: FlameNode[];
}

export interface TopFunctionStat {
  functionName: string;
  moduleName: string;
  selfValue: number;
  totalValue: number;
  selfPercent: number;
  totalPercent: number;
}

export interface TimeSliceSummary {
  id: string;
  hostId: string;
  sessionId: string;
  sliceIndex: number;
  startTime: number;
  endTime: number;
  durationSec: number;
  sampleCount: number;
  cpuAvg: number;
  cpuPeak: number;
  memAvgMb: number;
  hasSpike: boolean;
  topFunction: string;
}

export interface SliceSessionSummary {
  sessionId: string;
  sliceCount: number;
  sampleCount: number;
  startTime: number;
  endTime: number;
  processNames: string[];
  hasSpike: boolean;
}

export interface SystemInfo {
  port: number;
  bridgeIngestUrl: string;
  wsUrl: string;
  bundlesDir: string;
  userBundlesDir: string;
  slicesDir?: string;
  bundles: BundleInfo[];
  mcpEntry: string;
}

export interface DesktopBridgeState {
  desktop: boolean;
  packaged: boolean;
  port: number;
  version: string;
  bridgePath: string;
  mcpCommand: string;
  mcpArgs: string[];
  wsToken?: string;
}

declare global {
  interface Window {
    perfInjectDesktop?: {
      getState: () => Promise<DesktopBridgeState>;
      applyProxy: (proxy: { mode: ProxyMode; url: string; bypassRules: string }) => Promise<{ ok: boolean }>;
      pickBundleFile: () => Promise<string | null>;
      setTitleBarTheme: (overlay: { color: string; symbolColor: string }) => Promise<void>;
    };
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers || {}),
    },
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data as T;
}

export const api = {
  getSystemInfo: () => request<SystemInfo>("/api/system/info"),
  getSettings: () => request<PersistedAppSettings>("/api/settings"),
  saveProxy: (proxy: ProxySettings) =>
    request<{ settings: PersistedAppSettings }>("/api/settings/proxy", {
      method: "POST",
      body: JSON.stringify(proxy),
    }),
  saveUiSettings: (ui: Partial<UiPreferences>) =>
    request<{ settings: PersistedAppSettings }>("/api/settings/ui", {
      method: "POST",
      body: JSON.stringify(ui),
    }),
  testProxy: (proxy: ProxySettings) =>
    request<{ ok: boolean; latencyMs?: number; statusCode?: number; error?: string }>("/api/settings/proxy/test", {
      method: "POST",
      body: JSON.stringify({ proxy }),
    }),
  getBundles: () =>
    request<{
      bundles: BundleInfo[];
      presets: PresetBundleSource[];
      builtinDir: string;
      userDir: string;
    }>("/api/bundles"),
  downloadBundle: (url: string, filename: string, proxy: ProxySettings) =>
    request<{ bundle: BundleInfo }>("/api/bundles/download", {
      method: "POST",
      body: JSON.stringify({ url, filename, proxy }),
    }),
  importBundle: (filePath: string) =>
    request<{ bundle: BundleInfo }>("/api/bundles/import", {
      method: "POST",
      body: JSON.stringify({ filePath }),
    }),
  deleteBundle: (name: string) =>
    request<{ ok: boolean }>(`/api/bundles/${encodeURIComponent(name)}`, { method: "DELETE" }),
  getHosts: () => request<{ hosts: HostProfile[] }>("/api/hosts"),
  addHost: (host: Partial<HostProfile> & { password?: string; privateKeyPath?: string; rootPassword?: string }) =>
    request<{ host: HostProfile }>("/api/hosts", { method: "POST", body: JSON.stringify(host) }),
  getOpLogs: (hostId?: string) =>
    request<{ logs: OperationLogEntry[] }>(`/api/oplogs${hostId ? `?hostId=${encodeURIComponent(hostId)}` : ""}`),
  clearOpLogs: (hostId?: string) =>
    request<{ ok: boolean }>("/api/oplogs/clear", { method: "POST", body: JSON.stringify(hostId ? { hostId } : {}) }),
  getSessionLogs: (sessionId: string) =>
    request<{ sessionId: string; logPath: string; content: string }>(`/api/sessions/${encodeURIComponent(sessionId)}/logs`),
  deleteHost: (hostId: string) =>
    request<{ ok: boolean; hostId: string }>(`/api/hosts/${encodeURIComponent(hostId)}`, { method: "DELETE" }),
  runPreflight: (hostId: string) =>
    request<{ report: PreflightReport }>("/api/preflight", {
      method: "POST",
      body: JSON.stringify({ hostId }),
    }),
  getContainers: (hostId: string) =>
    request<{ containers: ContainerNode[] }>(`/api/containers?hostId=${encodeURIComponent(hostId)}`),
  getSessions: () => request<{ sessions: InjectionSession[] }>("/api/sessions"),
  startInject: (payload: Record<string, unknown>) =>
    request<{ session: InjectionSession }>("/api/inject", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  stopInject: (sessionId: string) =>
    request<{ session: InjectionSession }>("/api/inject/stop", {
      method: "POST",
      body: JSON.stringify({ sessionId, cleanup: true }),
    }),
  restartInject: (sessionId: string, opts?: { reportIntervalSec?: number; sliceDurationSec?: number }) =>
    request<{ session: InjectionSession }>("/api/inject/restart", {
      method: "POST",
      body: JSON.stringify({ sessionId, ...(opts ?? {}) }),
    }),
  deleteSession: (sessionId: string, hostId?: string) =>
    request<{ ok: boolean; deletedSlices?: number }>(
      `/api/sessions/${encodeURIComponent(sessionId)}${hostId ? `?hostId=${encodeURIComponent(hostId)}` : ""}`,
      { method: "DELETE" }
    ),
  cleanupStoppedSessions: (hostId?: string) =>
    request<{ ok: boolean; cleanedSessionIds: string[]; deletedSlices: number }>("/api/sessions/cleanup-stopped", {
      method: "POST",
      body: JSON.stringify(hostId ? { hostId } : {}),
    }),
  getAutoRules: () => request<{ rules: AutoScriptRule[] }>("/api/auto-rules"),
  getHealthGuard: () =>
    request<{ policy: HealthGuardPolicy; snapshots: AgentHealthSnapshot[] }>("/api/health-guard"),
  updateHealthPolicy: (policy: Partial<HealthGuardPolicy>) =>
    request<{ policy: HealthGuardPolicy }>("/api/health-guard/policy", {
      method: "POST",
      body: JSON.stringify(policy),
    }),
  getSlices: (params: {
    hostId?: string;
    sessionId?: string;
    startTime?: number;
    endTime?: number;
    page?: number;
    pageSize?: number;
  }) => {
    const q = new URLSearchParams();
    if (params.hostId) q.set("hostId", params.hostId);
    if (params.sessionId) q.set("sessionId", params.sessionId);
    if (params.startTime !== undefined) q.set("startTime", String(params.startTime));
    if (params.endTime !== undefined) q.set("endTime", String(params.endTime));
    if (params.page) q.set("page", String(params.page));
    if (params.pageSize) q.set("pageSize", String(params.pageSize));
    return request<{
      slices: TimeSliceSummary[];
      sessions?: SliceSessionSummary[];
      total: number;
      page: number;
      pageSize: number;
      totalPages: number;
    }>(
      `/api/slices?${q.toString()}`
    );
  },
  getMetrics: (params: {
    hostId: string;
    sessionId?: string;
    sliceId?: string;
    sliceIds?: string[];
    startTime?: number;
    endTime?: number;
    limit?: number;
  }) => {
    const q = new URLSearchParams({
      hostId: params.hostId,
      limit: String(params.limit ?? 180),
    });
    if (params.sessionId) q.set("sessionId", params.sessionId);
    if (params.sliceId) q.set("sliceId", params.sliceId);
    if (params.sliceIds && params.sliceIds.length > 0) q.set("sliceIds", params.sliceIds.join(","));
    if (params.startTime !== undefined) q.set("startTime", String(params.startTime));
    if (params.endTime !== undefined) q.set("endTime", String(params.endTime));
    return request<{ metrics: TargetMetricPoint[] }>(`/api/metrics?${q.toString()}`);
  },
  getSpikes: (hostId: string) =>
    request<{ spikes: SpikeWindow[] }>(`/api/spikes?hostId=${encodeURIComponent(hostId)}`),
  analyzeSpike: (spikeId: string) =>
    request<{ report: SpikeAnalysisReport }>(`/api/spikes/${encodeURIComponent(spikeId)}/analyze`),
  getConsolidatedAnalysis: (params: {
    hostId: string;
    sessionId?: string;
    sliceIds?: string[];
    startTime?: number;
    endTime?: number;
  }) => {
    const q = new URLSearchParams({ hostId: params.hostId });
    if (params.sessionId) q.set("sessionId", params.sessionId);
    if (params.sliceIds && params.sliceIds.length > 0) q.set("sliceIds", params.sliceIds.join(","));
    if (params.startTime !== undefined) q.set("startTime", String(params.startTime));
    if (params.endTime !== undefined) q.set("endTime", String(params.endTime));
    return request<{ report: ConsolidatedAnalysisReport }>(`/api/analysis/consolidated?${q.toString()}`);
  },
  submitAiConclusion: (payload: Record<string, unknown>) =>
    request<{ target: "spike" | "consolidated"; report: SpikeAnalysisReport | ConsolidatedAnalysisReport }>(
      "/api/analysis/ai-conclusion",
      {
        method: "POST",
        body: JSON.stringify(payload),
      }
    ),
  getFlameGraph: (params: {
    hostId: string;
    sessionId?: string;
    sliceId?: string;
    sliceIds?: string[];
    startTime?: number;
    endTime?: number;
    spikeWindowId?: string;
    mode: "normal" | "diff";
  }) => {
    const q = new URLSearchParams({ hostId: params.hostId, mode: params.mode });
    if (params.sessionId) q.set("sessionId", params.sessionId);
    if (params.sliceId) q.set("sliceId", params.sliceId);
    if (params.sliceIds && params.sliceIds.length > 0) q.set("sliceIds", params.sliceIds.join(","));
    if (params.startTime !== undefined) q.set("startTime", String(params.startTime));
    if (params.endTime !== undefined) q.set("endTime", String(params.endTime));
    if (params.spikeWindowId) q.set("spikeWindowId", params.spikeWindowId);
    return request<{ tree: FlameNode; topFunctions: TopFunctionStat[]; sampleCount: number; activeSliceId?: string }>(
      `/api/flamegraph?${q.toString()}`
    );
  },
  clearDemo: (hostId?: string) =>
    request<{ ok: boolean }>("/api/demo/clear", {
      method: "POST",
      body: JSON.stringify(hostId ? { hostId } : {}),
    }),
};

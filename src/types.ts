export type EnvironmentTier = "prod" | "staging" | "test" | "local";

export type InjectionMode = "ai" | "manual" | "auto_script";

export type SupportedLanguage =
  | "go"
  | "cpp"
  | "rust"
  | "python"
  | "java"
  | "nodejs"
  | "ruby"
  | "php"
  | "dotnet"
  | "unknown";

export type SymbolReadiness = "full" | "partial" | "limited";

export interface LanguageProbeResult {
  language: SupportedLanguage;
  runtimeVersion?: string;
  readiness: SymbolReadiness;
  mechanism: string;
  warnings: string[];
  recommendedFlags: string[];
}

export type PrivilegeMode = "auto" | "direct_root" | "sudo" | "su_root";

export interface HostProfile {
  id: string;
  name: string;
  environment: EnvironmentTier;
  host: string;
  port: number;
  username: string;
  authType: "password" | "privateKey" | "local" | "simulated";
  password?: string;
  privateKeyPath?: string;
  privilegeMode?: PrivilegeMode;
  rootPassword?: string;
  tags: string[];
  connected: boolean;
  lastCheckedAt?: number;
}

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
  checkedAt: number;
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
  languageProbe: LanguageProbeResult;
  threads: ThreadInfo[];
}

export interface ContainerNode {
  id: string;
  name: string;
  runtime: "docker" | "containerd" | "podman" | "host";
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
  lastTriggeredAt?: number;
}

export interface HealthGuardPolicy {
  softAgentCpuPercent: number;
  hardAgentCpuPercent: number;
  maxAgentMemMb: number;
  minHostIdlePercent: number;
  downgradeSampleRateHz: number;
  autoTripEnabled: boolean;
}

export type HealthGuardStatus = "healthy" | "throttled" | "tripped" | "stopped";

export interface AgentHealthSnapshot {
  sessionId: string;
  hostId: string;
  status: HealthGuardStatus;
  agentCpuPercent: number;
  agentMemMb: number;
  hostIdlePercent: number;
  droppedSamples: number;
  currentSampleRateHz: number;
  reason?: string;
  timestamp: number;
}

export interface InjectionRequest {
  hostId: string;
  mode: InjectionMode;
  containerId?: string;
  containerName?: string;
  pids?: number[];
  tids?: number[];
  sampleRateHz?: number;
  reportIntervalSec?: number;
  sliceDurationSec?: number;
  listenPort?: number;
  useSshTunnel?: boolean;
  bundleName?: string;
  triggeredBy?: string;
  policyOverride?: Partial<HealthGuardPolicy>;
}

export interface SessionProcessLanguage {
  pid: number;
  comm: string;
  language: SupportedLanguage;
  readiness: SymbolReadiness;
  warnings: string[];
}

export interface InjectionSession {
  id: string;
  hostId: string;
  mode: InjectionMode;
  containerId?: string;
  containerName?: string;
  pids: number[];
  tids: number[];
  targetProcesses?: SessionProcessLanguage[];
  sampleRateHz: number;
  reportIntervalSec: number;
  sliceDurationSec: number;
  remoteWorkDir: string;
  remoteAgentPid?: number;
  listenPort: number;
  tunnelLocalPort?: number;
  status: "running" | "throttled" | "tripped" | "stopped";
  startedAt: number;
  stoppedAt?: number;
  triggeredBy: string;
  bundlePath: string;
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

export interface FoldedStackEntry {
  stack: string;
  value: number;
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

export interface TargetMetricPoint {
  timestamp: number;
  hostId: string;
  sessionId: string;
  pid: number;
  processName: string;
  language?: SupportedLanguage;
  readiness?: SymbolReadiness;
  cpuPercent: number;
  memMb: number;
  activeThreads: number;
  topFunction: string;
  isSpike: boolean;
  spikeWindowId?: string;
}

export type AttributionVerdict = "code_anomaly" | "business_scaling" | "mixed";

export type ConclusionSource = "ai" | "auto" | "pending";

export interface AiConclusionPayload {
  verdict: AttributionVerdict;
  confidence: number;
  summary: string;
  diagnosis: string[];
  recommendations?: string[];
  author?: string;
  updatedAt: number;
}

export interface SpikeWindow {
  id: string;
  hostId: string;
  sessionId: string;
  pid: number;
  processName: string;
  startTime: number;
  endTime?: number;
  peakCpuPercent: number;
  baselineCpuPercent: number;
  peakMemMb: number;
  status: "active" | "closed";
  verdict?: AttributionVerdict;
  skewScore?: number;
  summary?: string;
  conclusionSource?: ConclusionSource;
  aiConclusion?: AiConclusionPayload;
}

export interface ProfileDiffEntry {
  functionName: string;
  baselinePercent: number;
  spikePercent: number;
  deltaPercent: number;
  ratio: number;
}

export interface SpikeAnalysisReport {
  spikeWindow: SpikeWindow;
  verdict: AttributionVerdict;
  confidence: number;
  skewScore: number;
  baselineCpuAvg: number;
  spikeCpuAvg: number;
  topRegressions: ProfileDiffEntry[];
  topHotCallstacks: FoldedStackEntry[];
  diagnosis: string[];
  recommendations?: string[];
  conclusionSource: ConclusionSource;
  aiConclusion?: AiConclusionPayload;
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
  topHotCallstacks: FoldedStackEntry[];
  conclusionSource: ConclusionSource;
  verdict?: AttributionVerdict;
  confidence?: number;
  summary: string;
  diagnosis: string[];
  recommendations?: string[];
  author?: string;
  updatedAt?: number;
}

export interface BridgeIngestPayload {
  sessionId: string;
  hostId: string;
  pid: number;
  processName: string;
  timestamp?: number;
  cpuPercent: number;
  memMb: number;
  activeThreads: number;
  agentCpuPercent: number;
  agentMemMb: number;
  hostIdlePercent: number;
  droppedSamples?: number;
  foldedStacks?: FoldedStackEntry[];
  pprofBase64?: string;
}

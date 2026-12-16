import { useCallback, useEffect, useMemo, useRef, useState, type CSSProperties } from "react";
import {
  Activity,
  AlertTriangle,
  Box,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Clock,
  Cpu,
  Layers,
  Play,
  Plus,
  RefreshCw,
  Server,
  Settings,
  ShieldCheck,
  Sparkles,
  Square,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ReferenceArea,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  api,
  type AgentHealthSnapshot,
  type AutoScriptRule,
  type ConsolidatedAnalysisReport,
  type ContainerNode,
  type DesktopBridgeState,
  type EnvironmentTier,
  type FlameNode,
  type HealthGuardPolicy,
  type HostProfile,
  type InjectionSession,
  type OperationLogEntry,
  type PreflightReport,
  type PrivilegeMode,
  type SliceSessionSummary,
  type SpikeAnalysisReport,
  type SpikeWindow,
  type SystemInfo,
  type TargetMetricPoint,
  type TimeSliceSummary,
  type TopFunctionStat,
} from "./api";
import { FlameGraph } from "./components/FlameGraph";
import { SettingsModal } from "./components/SettingsModal";
import { McpModal } from "./components/McpModal";
import { applyTheme, getSavedTheme, THEMES, type ThemeId } from "./themes";

type WorkspaceView = "monitor" | "containers";

const ENV_META: Record<EnvironmentTier, { label: string; color: string }> = {
  prod: { label: "PROD · 生产环境", color: "#f97316" },
  staging: { label: "STAGING · 预发环境", color: "#a855f7" },
  test: { label: "TEST · 测试环境", color: "#38bdf8" },
  local: { label: "LOCAL · 本机", color: "#10b981" },
};

function formatTime(ts: number) {
  const d = new Date(ts);
  return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}:${String(d.getSeconds()).padStart(2, "0")}`;
}

function toDateTimeLocalValue(ts: number): string {
  const d = new Date(ts);
  const yyyy = d.getFullYear();
  const mm = String(d.getMonth() + 1).padStart(2, "0");
  const dd = String(d.getDate()).padStart(2, "0");
  const hh = String(d.getHours()).padStart(2, "0");
  const mi = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  return `${yyyy}-${mm}-${dd}T${hh}:${mi}:${ss}`;
}

function parseDateTimeLocalValue(val: string): number | undefined {
  if (!val || !val.trim()) return undefined;
  const parsed = Date.parse(val.trim());
  return Number.isFinite(parsed) ? parsed : undefined;
}

export default function App() {
  const [themeId, setThemeId] = useState<ThemeId>(getSavedTheme);
  const [view, setView] = useState<WorkspaceView>("monitor");
  const [hosts, setHosts] = useState<HostProfile[]>([]);
  const [selectedHostId, setSelectedHostId] = useState<string>("");
  const [containers, setContainers] = useState<ContainerNode[]>([]);
  const [expandedContainers, setExpandedContainers] = useState<Record<string, boolean>>({});
  const [sessions, setSessions] = useState<InjectionSession[]>([]);
  const [autoRules, setAutoRules] = useState<AutoScriptRule[]>([]);
  const [policy, setPolicy] = useState<HealthGuardPolicy | null>(null);
  const [healthSnapshots, setHealthSnapshots] = useState<AgentHealthSnapshot[]>([]);
  const [metrics, setMetrics] = useState<TargetMetricPoint[]>([]);
  const [spikes, setSpikes] = useState<SpikeWindow[]>([]);
  const [selectedSpikeId, setSelectedSpikeId] = useState<string | undefined>(undefined);
  const [spikeReport, setSpikeReport] = useState<SpikeAnalysisReport | null>(null);
  const [consolidatedReport, setConsolidatedReport] = useState<ConsolidatedAnalysisReport | null>(null);
  const uiPrefsLoadedRef = useRef(false);
  const [flameTree, setFlameTree] = useState<FlameNode | null>(null);
  const [topFunctions, setTopFunctions] = useState<TopFunctionStat[]>([]);
  const [activeFlameSliceId, setActiveFlameSliceId] = useState<string | undefined>(undefined);
  const [flameMode, setFlameMode] = useState<"normal" | "diff">("diff");
  const [reportIntervalSec, setReportIntervalSec] = useState<number>(5);
  const [sliceDurationSec, setSliceDurationSec] = useState<number>(300);
  const [selectedSessionFilter, setSelectedSessionFilter] = useState<string>("");
  const [selectedSliceId, setSelectedSliceId] = useState<string>("latest");
  const [slicePage, setSlicePage] = useState<number>(1);
  const [rangeStartInput, setRangeStartInput] = useState<string>("");
  const [rangeEndInput, setRangeEndInput] = useState<string>("");
  const [appliedRange, setAppliedRange] = useState<{ startTime: number; endTime: number } | null>(null);
  const [rangeError, setRangeError] = useState<string>("");
  const [sliceSessions, setSliceSessions] = useState<SliceSessionSummary[]>([]);
  const [sliceData, setSliceData] = useState<{
    slices: TimeSliceSummary[];
    total: number;
    page: number;
    totalPages: number;
  }>({ slices: [], total: 0, page: 1, totalPages: 1 });
  const [dataVersion, setDataVersion] = useState<number>(0);
  const [wsConnected, setWsConnected] = useState<boolean>(false);
  const [preflight, setPreflight] = useState<PreflightReport | null>(null);
  const selectedHostIdRef = useRef<string>("");
  const [systemInfo, setSystemInfo] = useState<SystemInfo | null>(null);
  const [desktopState, setDesktopState] = useState<DesktopBridgeState | null>(null);
  const [opLogs, setOpLogs] = useState<OperationLogEntry[]>([]);
  const [activeAgentLog, setActiveAgentLog] = useState<{ sessionId: string; logPath: string; content: string } | null>(null);

  const [settingsOpen, setSettingsOpen] = useState(false);
  const [mcpOpen, setMcpOpen] = useState(false);
  const [busyMsg, setBusyMsg] = useState("");
  const [errorMsg, setErrorMsg] = useState("");
  const [confirmDialog, setConfirmDialog] = useState<{
    title: string;
    message: string;
    confirmLabel: string;
    onConfirm: () => Promise<void>;
  } | null>(null);
  const [showAddHost, setShowAddHost] = useState(false);
  const [newHost, setNewHost] = useState({
    name: "",
    environment: "prod" as EnvironmentTier,
    host: "",
    port: 22,
    username: "root",
    authType: "password" as "password" | "privateKey",
    password: "",
    privateKeyPath: "",
    privilegeMode: "auto" as PrivilegeMode,
    rootPassword: "",
  });

  useEffect(() => {
    applyTheme(themeId);
  }, [themeId]);

  useEffect(() => {
    selectedHostIdRef.current = selectedHostId;
  }, [selectedHostId]);

  const syncTelemetry = useCallback(async (hostId: string) => {
    const hRes = await api.getHosts();
    const validHostId =
      hostId && hRes.hosts.some((h) => h.id === hostId)
        ? hostId
        : hRes.hosts[0]?.id ?? "";

    if (validHostId !== hostId) {
      setSelectedHostId(validHostId);
    }

    const [sRes, rRes, hgRes, spRes, sysRes, logRes, slMeta] = await Promise.all([
      api.getSessions(),
      api.getAutoRules(),
      api.getHealthGuard(),
      validHostId ? api.getSpikes(validHostId) : Promise.resolve({ spikes: [] }),
      api.getSystemInfo(),
      api.getOpLogs(validHostId || undefined),
      validHostId ? api.getSlices({ hostId: validHostId, page: 1, pageSize: 1 }) : Promise.resolve({ slices: [], sessions: [], total: 0, page: 1, pageSize: 1, totalPages: 1 }),
    ]);

    setHosts(hRes.hosts);
    setSessions(sRes.sessions);
    setSliceSessions(slMeta.sessions ?? []);
    setAutoRules(rRes.rules);
    setPolicy(hgRes.policy);
    setHealthSnapshots(hgRes.snapshots);
    setSpikes(spRes.spikes);
    setSystemInfo(sysRes);
    setOpLogs(logRes.logs);
    setSelectedSpikeId((prev) =>
      prev && spRes.spikes.some((s) => s.id === prev) ? prev : undefined
    );
    setDataVersion((v) => v + 1);
  }, []);

  const refreshHostData = useCallback(async (hostId: string) => {
    const hRes = await api.getHosts();
    const validHostId =
      hostId && hRes.hosts.some((h) => h.id === hostId)
        ? hostId
        : hRes.hosts[0]?.id ?? "";

    if (validHostId !== hostId) {
      setSelectedHostId(validHostId);
    }

    const [cRes, sRes, rRes, hgRes, spRes, sysRes, logRes, slMeta] = await Promise.all([
      validHostId ? api.getContainers(validHostId) : Promise.resolve({ containers: [] }),
      api.getSessions(),
      api.getAutoRules(),
      api.getHealthGuard(),
      validHostId ? api.getSpikes(validHostId) : Promise.resolve({ spikes: [] }),
      api.getSystemInfo(),
      api.getOpLogs(validHostId || undefined),
      validHostId ? api.getSlices({ hostId: validHostId, page: 1, pageSize: 1 }) : Promise.resolve({ slices: [], sessions: [], total: 0, page: 1, pageSize: 1, totalPages: 1 }),
    ]);

    setHosts(hRes.hosts);
    setContainers(cRes.containers);
    if (cRes.containers.length > 0) {
      setExpandedContainers((prev) => ({ [cRes.containers[0].id]: true, ...prev }));
    }
    setSessions(sRes.sessions);
    setSliceSessions(slMeta.sessions ?? []);
    setAutoRules(rRes.rules);
    setPolicy(hgRes.policy);
    setHealthSnapshots(hgRes.snapshots);
    setSpikes(spRes.spikes);
    setSystemInfo(sysRes);
    setOpLogs(logRes.logs);
    setSelectedSpikeId((prev) =>
      prev && spRes.spikes.some((s) => s.id === prev) ? prev : undefined
    );
    setDataVersion((v) => v + 1);
  }, []);

  useEffect(() => {
    void window.perfInjectDesktop?.getState().then(setDesktopState).catch(() => {});
    void api.getSettings().then((s) => {
      if (s.ui) {
        if (s.ui.theme) setThemeId(s.ui.theme);
        if (typeof s.ui.reportIntervalSec === "number") setReportIntervalSec(s.ui.reportIntervalSec);
        if (typeof s.ui.sliceDurationSec === "number") setSliceDurationSec(s.ui.sliceDurationSec);
        if (s.ui.flameMode) setFlameMode(s.ui.flameMode);
        if (s.ui.selectedHostId) setSelectedHostId(s.ui.selectedHostId);
      }
      uiPrefsLoadedRef.current = true;
    }).catch(() => {
      uiPrefsLoadedRef.current = true;
    });
  }, []);

  useEffect(() => {
    if (!uiPrefsLoadedRef.current) return;
    const t = setTimeout(() => {
      void api.saveUiSettings({
        theme: themeId,
        reportIntervalSec,
        sliceDurationSec,
        flameMode,
        selectedHostId: selectedHostId || undefined,
      }).catch(() => {});
    }, 250);
    return () => clearTimeout(t);
  }, [themeId, reportIntervalSec, sliceDurationSec, flameMode, selectedHostId]);

  useEffect(() => {
    setSelectedSessionFilter("");
    setSelectedSliceId("latest");
    setAppliedRange(null);
    setRangeStartInput("");
    setRangeEndInput("");
    setRangeError("");
    setSlicePage(1);
    setSelectedSpikeId(undefined);
    void refreshHostData(selectedHostId);
  }, [selectedHostId, refreshHostData]);

  const activeHost = hosts.find((h) => h.id === selectedHostId) ?? null;
  const sessionsForHost = useMemo(
    () => (activeHost ? sessions.filter((s) => s.hostId === activeHost.id) : []),
    [activeHost, sessions]
  );
  const activeSessionsForHost = useMemo(
    () => sessionsForHost.filter((s) => s.status === "running" || s.status === "throttled"),
    [sessionsForHost]
  );
  const sortedSessionsForHost = useMemo(() => {
    return [...sessionsForHost].sort((a, b) => {
      const aActive = a.status === "running" || a.status === "throttled" ? 1 : 0;
      const bActive = b.status === "running" || b.status === "throttled" ? 1 : 0;
      if (aActive !== bActive) return bActive - aActive;
      return b.startedAt - a.startedAt;
    });
  }, [sessionsForHost]);

  const monitorSessions = useMemo(() => {
    if (!activeHost) return [];
    const byId = new Map<
      string,
      {
        id: string;
        status: "running" | "throttled" | "tripped" | "stopped";
        isActive: boolean;
        label: string;
        language?: string;
        sliceCount: number;
        sampleCount: number;
        sortTs: number;
        inInjector: boolean;
      }
    >();

    for (const sl of sliceSessions) {
      byId.set(sl.sessionId, {
        id: sl.sessionId,
        status: "stopped",
        isActive: false,
        label: sl.processNames[0] || sl.sessionId,
        sliceCount: sl.sliceCount,
        sampleCount: sl.sampleCount,
        sortTs: sl.endTime,
        inInjector: false,
      });
    }

    for (const s of sessionsForHost) {
      const prev = byId.get(s.id);
      const isActive = s.status === "running" || s.status === "throttled";
      const targetName = s.containerName || s.targetProcesses?.[0]?.comm || prev?.label || "host";
      const tidSuffix = s.tids?.length ? ` · TID:${s.tids[0]}` : s.pids?.length === 1 ? ` · PID:${s.pids[0]}` : "";
      byId.set(s.id, {
        id: s.id,
        status: s.status,
        isActive,
        label: `${targetName}${tidSuffix}`,
        language: s.targetProcesses?.[0]?.language,
        sliceCount: prev?.sliceCount ?? 0,
        sampleCount: prev?.sampleCount ?? 0,
        sortTs: Math.max(s.startedAt, prev?.sortTs ?? 0),
        inInjector: true,
      });
    }

    return Array.from(byId.values()).sort((a, b) => {
      if (a.isActive !== b.isActive) return Number(b.isActive) - Number(a.isActive);
      return b.sortTs - a.sortTs;
    });
  }, [activeHost, sessionsForHost, sliceSessions]);

  const effectiveSessionId = useMemo(() => {
    if (selectedSessionFilter && monitorSessions.some((s) => s.id === selectedSessionFilter)) {
      return selectedSessionFilter;
    }
    return monitorSessions[0]?.id ?? "";
  }, [selectedSessionFilter, monitorSessions]);

  useEffect(() => {
    if (effectiveSessionId && selectedSessionFilter !== effectiveSessionId) {
      setSelectedSessionFilter(effectiveSessionId);
    }
  }, [effectiveSessionId, selectedSessionFilter]);

  const currentMonitorSession = monitorSessions.find((s) => s.id === effectiveSessionId) ?? null;

  // 严格按当前主机与当前选中会话匹配健康度快照与飙升窗口，绝不混合展示
  const latestHealth = activeHost
    ? (effectiveSessionId
        ? healthSnapshots.find((h) => h.sessionId === effectiveSessionId) ?? null
        : healthSnapshots.find((h) => h.hostId === activeHost.id) ?? null)
    : null;
  const visibleSpikes = useMemo(
    () => (effectiveSessionId ? spikes.filter((sp) => sp.sessionId === effectiveSessionId) : spikes),
    [spikes, effectiveSessionId]
  );

  useEffect(() => {
    const sessMeta = sliceSessions.find((s) => s.sessionId === effectiveSessionId);
    if (sessMeta && (!rangeStartInput || !rangeEndInput)) {
      setRangeStartInput(toDateTimeLocalValue(sessMeta.startTime));
      setRangeEndInput(toDateTimeLocalValue(sessMeta.endTime));
    }
  }, [effectiveSessionId, sliceSessions, rangeStartInput, rangeEndInput]);

  useEffect(() => {
    let cancelled = false;
    const loadTimeSlicedViews = async () => {
      if (!selectedHostId) {
        setSliceData({ slices: [], total: 0, page: 1, totalPages: 1 });
        setMetrics([]);
        setFlameTree(null);
        setTopFunctions([]);
        setActiveFlameSliceId(undefined);
        setSpikeReport(null);
        setConsolidatedReport(null);
        return;
      }

      try {
        const activeSid = effectiveSessionId || undefined;
        const isCustomRange = selectedSliceId === "range" && appliedRange !== null;
        const rangeStart = isCustomRange ? appliedRange.startTime : undefined;
        const rangeEnd = isCustomRange ? appliedRange.endTime : undefined;

        const [slRes, mRes, fgRes, consRes] = await Promise.all([
          api.getSlices({
            hostId: selectedHostId,
            sessionId: activeSid,
            page: slicePage,
            pageSize: 8,
          }),
          api.getMetrics({
            hostId: selectedHostId,
            sessionId: activeSid,
            sliceId: selectedSliceId,
            startTime: rangeStart,
            endTime: rangeEnd,
            limit: 180,
          }),
          api.getFlameGraph({
            hostId: selectedHostId,
            sessionId: activeSid,
            sliceId: selectedSliceId,
            startTime: rangeStart,
            endTime: rangeEnd,
            spikeWindowId: selectedSpikeId,
            mode: selectedSpikeId || selectedSliceId === "all" || isCustomRange ? flameMode : "normal",
          }),
          api.getConsolidatedAnalysis({
            hostId: selectedHostId,
            sessionId: activeSid,
            startTime: rangeStart,
            endTime: rangeEnd,
          }),
        ]);
        if (cancelled) return;
        setSliceData({
          slices: slRes.slices,
          total: slRes.total,
          page: slRes.page,
          totalPages: slRes.totalPages,
        });
        setMetrics(mRes.metrics);
        setFlameTree(fgRes.tree);
        setTopFunctions(fgRes.topFunctions);
        setActiveFlameSliceId(fgRes.activeSliceId);
        setConsolidatedReport(consRes.report);

        if (selectedSpikeId) {
          const rep = await api.analyzeSpike(selectedSpikeId);
          if (!cancelled) setSpikeReport(rep.report);
        } else {
          setSpikeReport(null);
        }
      } catch {
        if (!cancelled) setSpikeReport(null);
      }
    };
    void loadTimeSlicedViews();
    return () => {
      cancelled = true;
    };
  }, [
    selectedHostId,
    effectiveSessionId,
    selectedSliceId,
    appliedRange,
    slicePage,
    selectedSpikeId,
    flameMode,
    dataVersion,
  ]);

  useEffect(() => {
    if (window.perfInjectDesktop && !desktopState) {
      return;
    }
    let disposed = false;
    let ws: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let syncTimer: ReturnType<typeof setTimeout> | null = null;

    const scheduleSync = () => {
      if (syncTimer) return;
      syncTimer = setTimeout(() => {
        syncTimer = null;
        void syncTelemetry(selectedHostIdRef.current);
      }, 60);
    };

    const connect = () => {
      if (disposed) return;
      const proto = window.location.protocol === "https:" ? "wss" : "ws";
      const tokenQuery = desktopState?.wsToken ? `?token=${encodeURIComponent(desktopState.wsToken)}` : "";
      ws = new WebSocket(`${proto}://${window.location.host}/ws${tokenQuery}`);

      ws.onopen = () => {
        if (disposed) return;
        setWsConnected(true);
        void syncTelemetry(selectedHostIdRef.current);
      };

      ws.onmessage = (ev) => {
        try {
          const msg = JSON.parse(ev.data);
          if (msg.event === "bridge:ingested" || msg.event === "bridge:cleared") {
            scheduleSync();
          } else if (msg.event === "bridge:op_log" && msg.data) {
            const entry = msg.data as OperationLogEntry;
            setOpLogs((prev) => {
              if (prev.some((p) => p.id === entry.id)) return prev;
              return [entry, ...prev].slice(0, 120);
            });
          }
        } catch {
          // ignore
        }
      };

      ws.onclose = () => {
        setWsConnected(false);
        if (!disposed) {
          reconnectTimer = setTimeout(connect, 1500);
        }
      };

      ws.onerror = () => {
        try {
          ws?.close();
        } catch {
          // ignore
        }
      };
    };

    connect();
    return () => {
      disposed = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (syncTimer) clearTimeout(syncTimer);
      try {
        ws?.close();
      } catch {
        // ignore
      }
    };
  }, [desktopState?.wsToken, desktopState, syncTelemetry]);

  const groupedHosts = useMemo(() => {
    const groups: Record<EnvironmentTier, HostProfile[]> = {
      prod: [],
      staging: [],
      test: [],
      local: [],
    };
    for (const h of hosts) {
      groups[h.environment]?.push(h);
    }
    return groups;
  }, [hosts]);

  const chartData = useMemo(
    () =>
      metrics.map((m) => ({
        timeLabel: formatTime(m.timestamp),
        cpu: m.cpuPercent,
        mem: m.memMb,
      })),
    [metrics]
  );

  const spikeChartRange = useMemo(() => {
    if (!selectedSpikeId || metrics.length === 0) return null;
    const pts = metrics.filter((m) => m.spikeWindowId === selectedSpikeId);
    if (pts.length < 2) return null;
    return {
      x1: formatTime(pts[0].timestamp),
      x2: formatTime(pts[pts.length - 1].timestamp),
    };
  }, [selectedSpikeId, metrics]);

  const runAction = async (msg: string, fn: () => Promise<void>) => {
    setBusyMsg(msg);
    setErrorMsg("");
    try {
      await fn();
    } catch (e) {
      setErrorMsg(e instanceof Error ? e.message : String(e));
    } finally {
      setBusyMsg("");
    }
  };

  const handleClearDemo = async () => {
    await runAction("正在清空全部本地采集缓存数据...", async () => {
      await api.clearDemo();
      setSelectedSpikeId(undefined);
      setSelectedSessionFilter("");
      setSelectedSliceId("latest");
      setSlicePage(1);
      setSpikeReport(null);
      setFlameTree(null);
      setTopFunctions([]);
      setPreflight(null);
      await refreshHostData("");
    });
  };

  const handleDeleteHost = async (hostId: string) => {
    await runAction("正在移除主机...", async () => {
      await api.deleteHost(hostId);
      await refreshHostData(selectedHostId === hostId ? "" : selectedHostId);
    });
  };

  const handleClearEnvHosts = async (envHosts: HostProfile[]) => {
    await runAction("正在清空环境主机...", async () => {
      await Promise.all(envHosts.map((h) => api.deleteHost(h.id)));
      await refreshHostData("");
    });
  };

  const handleManualInject = async (container: ContainerNode, pid?: number, tids?: number[]) => {
    if (!activeHost) return;
    await runAction(`正在向 ${container.name} 上传并注入 Agent...`, async () => {
      const res = await api.startInject({
        hostId: activeHost.id,
        mode: "manual",
        containerId: container.id,
        containerName: container.name,
        pids: pid ? [pid] : container.processes.map((p) => p.pid),
        tids: tids ?? [],
        sampleRateHz: 19,
        reportIntervalSec: Math.max(1, Math.min(300, reportIntervalSec || 5)),
        sliceDurationSec: Math.max(10, Math.min(3600, sliceDurationSec || 300)),
        useSshTunnel: true,
        triggeredBy: "桌面端手动注入",
      });
      setSelectedSessionFilter(res.session.id);
      setSelectedSliceId("latest");
      setSlicePage(1);
      await refreshHostData(activeHost.id);
    });
  };

  const handlePreflight = async () => {
    if (!activeHost) {
      setErrorMsg("请先在左侧添加或选择一个目标主机");
      return;
    }
    await runAction("正在执行内核 / BTF / 权限预检...", async () => {
      const res = await api.runPreflight(activeHost.id);
      setPreflight(res.report);
      setView("containers");
    });
  };

  const handleCreateHost = async () => {
    if (!newHost.name.trim() || !newHost.host.trim()) {
      setErrorMsg("请填写主机别名与 IP / Hostname");
      return;
    }
    const id = `${newHost.environment}-${Date.now().toString(36)}`;
    await runAction("正在保存并接入主机...", async () => {
      await api.addHost({
        id,
        name: newHost.name.trim(),
        environment: newHost.environment,
        host: newHost.host.trim(),
        port: Number(newHost.port) || 22,
        username: newHost.username.trim() || "root",
        authType: newHost.authType,
        password: newHost.authType === "password" ? newHost.password : undefined,
        privateKeyPath: newHost.authType === "privateKey" ? newHost.privateKeyPath.trim() : undefined,
        privilegeMode: newHost.privilegeMode,
        rootPassword: newHost.rootPassword.trim() || undefined,
        tags: ["ssh"],
      });
      setShowAddHost(false);
      setNewHost({
        name: "",
        environment: "prod",
        host: "",
        port: 22,
        username: "root",
        authType: "password",
        password: "",
        privateKeyPath: "",
        privilegeMode: "auto",
        rootPassword: "",
      });
      setSelectedHostId(id);
      await refreshHostData(id);
    });
  };

  const guardStatusLabel = !latestHealth
    ? "待命未注入"
    : latestHealth.status === "healthy"
      ? "运行健康"
      : latestHealth.status === "throttled"
        ? "已自动降频"
        : latestHealth.status === "tripped"
          ? "已触发熔断"
          : "已停止";

  return (
    <div className="app-shell">
      {/* 顶部统一 42px 无边框应用栏 */}
      <header className="desktop-titlebar">
        <div className="titlebar-left">
          <div className="titlebar-wordmark">
            <img src="/icon.svg" alt="" width={18} height={18} style={{ borderRadius: 4 }} />
            <span>PERF<i>/</i>INJECT</span>
            <em>{desktopState?.version ? `v${desktopState.version}` : "DEV"}</em>
          </div>
          <span className="titlebar-divider" />
          <div className="titlebar-context">
            <span className={`dot ${activeHost ? "green" : "muted"}`} />
            <span>
              {activeHost
                ? `${activeHost.name} · ${activeHost.username}@${activeHost.host}:${activeHost.port}`
                : "未选择主机 · 等待连接目标节点"}
            </span>
          </div>
        </div>

        <div className="titlebar-right">
          {busyMsg && (
            <span className="pill blue">
              <Sparkles size={11} /> {busyMsg}
            </span>
          )}
          <span className="pill green mono">
            Agent 包 {systemInfo?.bundles.length ?? 0}
          </span>
          <div className="theme-dots" title="切换界面主题">
            {THEMES.map((t) => (
              <button
                key={t.id}
                type="button"
                className={`theme-dot-btn ${themeId === t.id ? "active" : ""}`}
                style={{ background: t.swatch }}
                title={t.name}
                onClick={() => setThemeId(t.id)}
              />
            ))}
          </div>
        </div>
      </header>

      <div className="app-body">
        {/* 左侧 Command Rail */}
        <aside className="command-rail">
          <button
            className="btn btn-primary"
            onClick={() => setShowAddHost((v) => !v)}
            style={{ justifyContent: "center" }}
          >
            <Plus size={14} /> 新增主机连接
          </button>

          {showAddHost && (
            <div className="card" style={{ padding: 10, display: "flex", flexDirection: "column", gap: 7 }}>
              <input
                className="input"
                placeholder="主机别名（如 生产订单节点）"
                value={newHost.name}
                onChange={(e) => setNewHost({ ...newHost, name: e.target.value })}
              />
              <select
                className="input"
                value={newHost.environment}
                onChange={(e) => setNewHost({ ...newHost, environment: e.target.value as EnvironmentTier })}
              >
                <option value="prod">prod · 生产环境</option>
                <option value="staging">staging · 预发环境</option>
                <option value="test">test · 测试环境</option>
                <option value="local">local · 本机</option>
              </select>
              <input
                className="input mono"
                placeholder="IP / Hostname"
                value={newHost.host}
                onChange={(e) => setNewHost({ ...newHost, host: e.target.value })}
              />
              <div style={{ display: "flex", gap: 6 }}>
                <input
                  className="input mono"
                  placeholder="用户"
                  value={newHost.username}
                  onChange={(e) => setNewHost({ ...newHost, username: e.target.value })}
                  style={{ width: "56%" }}
                />
                <input
                  className="input mono"
                  type="number"
                  value={newHost.port}
                  onChange={(e) => setNewHost({ ...newHost, port: Number(e.target.value) })}
                  style={{ width: "44%" }}
                />
              </div>
              <select
                className="input"
                value={newHost.authType}
                onChange={(e) => setNewHost({ ...newHost, authType: e.target.value as "password" | "privateKey" })}
              >
                <option value="password">密码认证</option>
                <option value="privateKey">SSH 私钥文件</option>
              </select>
              {newHost.authType === "password" ? (
                <input
                  className="input"
                  type="password"
                  placeholder="SSH 密码"
                  value={newHost.password}
                  onChange={(e) => setNewHost({ ...newHost, password: e.target.value })}
                />
              ) : (
                <input
                  className="input mono"
                  placeholder="私钥路径（如 C:\Users\...\.ssh\id_ed25519）"
                  value={newHost.privateKeyPath}
                  onChange={(e) => setNewHost({ ...newHost, privateKeyPath: e.target.value })}
                />
              )}
              <select
                className="input"
                value={newHost.privilegeMode}
                onChange={(e) => setNewHost({ ...newHost, privilegeMode: e.target.value as PrivilegeMode })}
              >
                <option value="auto">提权策略：自动（root直连 / sudo）</option>
                <option value="direct_root">root 直连执行</option>
                <option value="sudo">普通用户 sudo 提权</option>
                <option value="su_root">普通用户 su - root 切换</option>
              </select>
              {(newHost.username.trim() !== "root" || newHost.privilegeMode === "sudo" || newHost.privilegeMode === "su_root") && (
                <input
                  className="input"
                  type="password"
                  placeholder="Root / Sudo 提权密码（免密 sudo 可留空）"
                  value={newHost.rootPassword}
                  onChange={(e) => setNewHost({ ...newHost, rootPassword: e.target.value })}
                />
              )}
              <button className="btn btn-primary" onClick={() => void handleCreateHost()} style={{ justifyContent: "center" }}>
                保存并连接
              </button>
            </div>
          )}

          <div className="rail-list">
            {hosts.length === 0 ? (
              <div
                style={{
                  marginTop: 8,
                  padding: "16px 12px",
                  borderRadius: 8,
                  border: "1px dashed var(--border)",
                  color: "var(--muted)",
                  fontSize: 12,
                  textAlign: "center",
                }}
              >
                暂无目标主机
                <div style={{ fontSize: 11, marginTop: 4 }}>添加真实 Linux 主机即可开始探测与注入</div>
              </div>
            ) : (
              (["prod", "staging", "test", "local"] as EnvironmentTier[]).map((env) => {
                const list = groupedHosts[env];
                if (list.length === 0) return null;
                return (
                  <div key={env}>
                    <div className="env-group-title">
                      <span>{ENV_META[env].label}</span>
                      <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                        <span className="mono">{list.length}</span>
                        <button
                          className="host-delete-btn"
                          title={`清空 ${ENV_META[env].label}`}
                          onClick={() => void handleClearEnvHosts(list)}
                        >
                          <Trash2 size={11.5} />
                        </button>
                      </span>
                    </div>
                    {list.map((h) => (
                      <div
                        key={h.id}
                        className={`host-card ${h.id === selectedHostId ? "active" : ""}`}
                        style={{ "--env-color": ENV_META[env].color } as CSSProperties}
                        onClick={() => setSelectedHostId(h.id)}
                      >
                        <div style={{ fontWeight: 600, fontSize: 12.5, display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
                          <span style={{ display: "inline-flex", alignItems: "center", gap: 6, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                            <Server size={12.5} color={ENV_META[env].color} /> {h.name}
                          </span>
                          <button
                            className="host-delete-btn"
                            title={`删除 ${h.name}`}
                            onClick={(e) => {
                              e.stopPropagation();
                              void handleDeleteHost(h.id);
                            }}
                          >
                            <Trash2 size={12} />
                          </button>
                        </div>
                        <div className="mono" style={{ fontSize: 11, color: "var(--muted)", marginTop: 3 }}>
                          {h.username}@{h.host}:{h.port} · {h.authType}
                        </div>
                      </div>
                    ))}
                  </div>
                );
              })
            )}
          </div>

          {/* 左侧底部工具入口：对齐专业桌面工具 */}
          <div className="rail-footer-actions">
            <button className="rail-utility-btn" onClick={() => setMcpOpen(true)}>
              <Terminal size={16} color="var(--primary)" />
              <span>
                <strong style={{ fontSize: 12.5 }}>AI MCP 接入</strong>
                <small>桥接配置与可用工具列表</small>
              </span>
            </button>
            <button className="rail-utility-btn" onClick={() => setSettingsOpen(true)}>
              <Settings size={16} color="var(--accent-blue)" />
              <span>
                <strong style={{ fontSize: 12.5 }}>应用设置与 Agent 包</strong>
                <small>代理配置 · 离线包下载 · 看护阈值</small>
              </span>
            </button>
          </div>
        </aside>

        {/* 右侧主工作区 */}
        <main className="workspace-panel">
          <div className="workspace-toolbar">
            <div className="segmented">
              <button className={`seg-btn ${view === "monitor" ? "active" : ""}`} onClick={() => setView("monitor")}>
                <Activity size={13.5} /> 性能监控与火焰图
              </button>
              <button className={`seg-btn ${view === "containers" ? "active" : ""}`} onClick={() => setView("containers")}>
                <Box size={13.5} /> 容器两级探测与注入
              </button>
            </div>

            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              {errorMsg && (
                <span className="pill red" style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                  <span>{errorMsg}</span>
                  <button
                    onClick={() => setErrorMsg("")}
                    style={{ background: "transparent", border: "none", color: "inherit", cursor: "pointer", padding: 0, lineHeight: 1 }}
                    title="关闭提示"
                  >
                    ×
                  </button>
                </span>
              )}
              <span
                className={`pill ${wsConnected ? "green" : "amber"}`}
                title={wsConnected ? "WebSocket 实时事件流已连接，AI 操作与采集合并数据秒级自动推送" : "WebSocket 实时事件流重连中"}
              >
                <span className={`dot ${wsConnected ? "green" : "amber"}`} />
                {wsConnected ? "实时事件流" : "重连中"}
              </span>
              <button className="btn" onClick={() => void handlePreflight()}>
                <ShieldCheck size={13.5} color="var(--primary)" /> 内核预检
              </button>
              {(metrics.length > 0 || sliceData.total > 0 || hosts.some((h) => h.authType === "simulated")) && (
                <button className="btn btn-danger" onClick={() => void handleClearDemo()}>
                  <Trash2 size={13} /> 清空数据
                </button>
              )}
              <button className="btn" onClick={() => void refreshHostData(selectedHostId)} title="刷新">
                <RefreshCw size={13} />
              </button>
            </div>
          </div>

          <div className="workspace-scroll">
            {/* Hero 概览头 */}
            <section className="monitor-hero">
              <div>
                <div className="monitor-kicker">eBPF CONTINUOUS PROFILER · LONG-HORIZON ANOMALY ENGINE</div>
                <h2>{activeHost ? activeHost.name : "等待接入目标 Linux 主机"}</h2>
                <p title={systemInfo?.slicesDir ? `本机时间分片目录：${systemInfo.slicesDir}` : undefined}>
                  {activeHost
                    ? `${activeHost.username}@${activeHost.host}:${activeHost.port} · 活跃注入会话 ${activeSessionsForHost.length} 个 · 本机分片 ${sliceData.total} 片（服务器零落盘）`
                    : `已内置 ${systemInfo?.bundles.length ?? 0} 个 Linux Agent 离线包，添加主机后即可热部署采集`}
                </p>
              </div>

              <div className="monitor-stat-strip">
                <div className="monitor-stat-card">
                  <span>看护守卫状态</span>
                  <strong style={{ fontSize: 14 }}>{guardStatusLabel}</strong>
                </div>
                <div className="monitor-stat-card">
                  <span>Agent 资源开销</span>
                  <strong className="mono">
                    {latestHealth ? `${latestHealth.agentCpuPercent.toFixed(1)}% · ${latestHealth.agentMemMb.toFixed(0)}MB` : "—"}
                  </strong>
                </div>
                <div className="monitor-stat-card">
                  <span>捕获飙升窗口</span>
                  <strong className="mono">
                    {spikes.length > 0 ? `${spikes.length} 个` : activeHost ? "0" : "—"}
                  </strong>
                </div>
              </div>
            </section>

            {/* 空状态引导或监控/容器视图 */}
            {view === "monitor" && (!activeHost || (metrics.length === 0 && sliceData.total === 0 && monitorSessions.length === 0)) && (
              <section className="card" style={{ padding: 24 }}>
                <div style={{ maxWidth: 680 }}>
                  <div className="monitor-kicker">快速开始实机验证</div>
                  <h3 style={{ margin: "6px 0 8px", fontSize: 16 }}>
                    {activeHost ? "主机已连接，尚未开始 eBPF 采集" : "三步完成远程 eBPF 热注入与火焰图分析"}
                  </h3>
                  <p style={{ color: "var(--muted)", margin: "0 0 16px" }}>
                    软件已随包内置静态编译的 Linux 采集包（<span className="mono">perf-inject-agent_linux_amd64.tar.gz</span> / <span className="mono">arm64</span>），无需提前在服务器安装任何监控组件，通过 SSH 反向隧道即可安全回传数据。
                  </p>
                  <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
                    {!activeHost ? (
                      <button className="btn btn-primary" onClick={() => setShowAddHost(true)}>
                        <Plus size={14} /> 1. 添加真实 Linux 主机
                      </button>
                    ) : (
                      <button className="btn btn-primary" onClick={() => setView("containers")}>
                        <Box size={14} /> 探测容器/线程并注入 Agent
                      </button>
                    )}
                    <button className="btn" onClick={() => setSettingsOpen(true)}>
                      <Settings size={14} /> 配置网络代理 / 管理 Agent 包
                    </button>
                  </div>
                </div>
              </section>
            )}

            {view === "monitor" && activeHost && (metrics.length > 0 || sliceData.total > 0 || monitorSessions.length > 0) && (
              <>
                {monitorSessions.length > 0 && (
                  <section className="card" style={{ padding: "10px 14px" }}>
                    <div style={{ display: "flex", alignItems: "flex-start", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap", flex: 1, minWidth: 260 }}>
                        <span style={{ fontSize: 12, fontWeight: 600, whiteSpace: "nowrap" }}>注入会话隔离：</span>
                        <span className="pill green mono">活跃 {monitorSessions.filter((s) => s.isActive).length}</span>
                        <span className="pill blue mono">历史停止 {monitorSessions.filter((s) => !s.isActive).length}</span>
                        <div style={{ display: "flex", gap: 6, flexWrap: "wrap", maxHeight: 84, overflowY: "auto", paddingRight: 4 }}>
                          {monitorSessions.map((ms) => (
                            <button
                              key={ms.id}
                              className={`spike-chip ${ms.id === effectiveSessionId ? "active" : ""}`}
                              onClick={() => {
                                setSelectedSessionFilter(ms.id);
                                setSelectedSliceId("latest");
                                setAppliedRange(null);
                                setRangeStartInput("");
                                setRangeEndInput("");
                                setRangeError("");
                                setSelectedSpikeId(undefined);
                                setSlicePage(1);
                              }}
                              title={`${ms.id} · ${ms.label} · ${ms.sliceCount}片 / ${ms.sampleCount}样本`}
                            >
                              <span className={`dot ${ms.isActive ? "green" : "muted"}`} />
                              <span className="mono">{ms.id}</span>
                              <span>{ms.label}</span>
                              {ms.language && <span className="mono" style={{ color: "var(--primary)" }}>{ms.language.toUpperCase()}</span>}
                              <span className="mono" style={{ color: "var(--muted)" }}>
                                {ms.isActive ? "运行中" : "已停止"} · {ms.sliceCount}片
                              </span>
                            </button>
                          ))}
                        </div>
                      </div>
                      <div style={{ display: "inline-flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                        {currentMonitorSession && currentMonitorSession.isActive && currentMonitorSession.inInjector && (
                          <button
                            className="btn btn-danger"
                            style={{ padding: "3px 10px", whiteSpace: "nowrap" }}
                            onClick={() =>
                              void runAction(`正在停止会话 ${currentMonitorSession.id}...`, async () => {
                                await api.stopInject(currentMonitorSession.id);
                                await syncTelemetry(selectedHostId);
                              })
                            }
                          >
                            <Square size={11} /> 停止此会话
                          </button>
                        )}
                        {currentMonitorSession && !currentMonitorSession.isActive && currentMonitorSession.inInjector && (
                          <button
                            className="btn btn-primary"
                            style={{ padding: "3px 10px", whiteSpace: "nowrap" }}
                            onClick={() =>
                              void runAction(`正在重启会话 ${currentMonitorSession.id}...`, async () => {
                                await api.restartInject(currentMonitorSession.id, { reportIntervalSec, sliceDurationSec });
                                await syncTelemetry(selectedHostId);
                              })
                            }
                          >
                            <Play size={11} /> 重新启动
                          </button>
                        )}
                        {currentMonitorSession && !currentMonitorSession.isActive && (
                          <button
                            className="btn"
                            style={{ padding: "3px 9px", whiteSpace: "nowrap", color: "var(--danger)" }}
                            onClick={() =>
                              setConfirmDialog({
                                title: "确认删除此历史会话",
                                message: `确定删除会话 ${currentMonitorSession.id}（${currentMonitorSession.label}）吗？将同时清理本机已保存的 ${currentMonitorSession.sliceCount} 个时间分片与分析结论，不会影响目标 Linux 服务器。`,
                                confirmLabel: "确认删除",
                                onConfirm: async () => {
                                  await api.deleteSession(currentMonitorSession.id, selectedHostId);
                                  setSelectedSessionFilter("");
                                  setSelectedSliceId("latest");
                                  setSelectedSpikeId(undefined);
                                  await syncTelemetry(selectedHostId);
                                },
                              })
                            }
                          >
                            <Trash2 size={11} /> 删除此会话
                          </button>
                        )}
                        {monitorSessions.some((s) => !s.isActive) && (
                          <button
                            className="btn btn-danger"
                            style={{ padding: "3px 9px", whiteSpace: "nowrap" }}
                            onClick={() => {
                              const stoppedCount = monitorSessions.filter((s) => !s.isActive).length;
                              setConfirmDialog({
                                title: "确认清理全部已停止会话",
                                message: `当前主机共有 ${stoppedCount} 个已停止的历史会话。确认清理后，将一并删除这些历史会话的记录与本机时间分片（正在运行的活跃会话不受影响）。`,
                                confirmLabel: `清理 ${stoppedCount} 个已停会话`,
                                onConfirm: async () => {
                                  await api.cleanupStoppedSessions(selectedHostId);
                                  setSelectedSessionFilter("");
                                  setSelectedSliceId("latest");
                                  setSelectedSpikeId(undefined);
                                  await syncTelemetry(selectedHostId);
                                },
                              });
                            }}
                          >
                            <Trash2 size={11} /> 清理已停 ({monitorSessions.filter((s) => !s.isActive).length})
                          </button>
                        )}
                      </div>
                    </div>
                  </section>
                )}

                <div className="grid-2">
                  <section className="card">
                    <div className="card-title">
                      <span>任务 CPU 与内存趋势（自动切片异常飙升窗口）</span>
                      <span style={{ display: "inline-flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                        {metrics[metrics.length - 1] && (
                          <span className="pill green mono">
                            CPU {metrics[metrics.length - 1].cpuPercent.toFixed(1)}% · Mem {metrics[metrics.length - 1].memMb.toFixed(0)}MB
                          </span>
                        )}
                        {metrics[0]?.language && (
                          <span className={`pill ${metrics[0].readiness === "full" ? "green" : metrics[0].readiness === "partial" ? "amber" : "blue"} mono`}>
                            {metrics[0].language.toUpperCase()}
                          </span>
                        )}
                        <span className="pill blue mono">{metrics[0]?.processName ?? "agent"}</span>
                      </span>
                    </div>
                    <div style={{ width: "100%", height: 220 }}>
                      <ResponsiveContainer>
                        <AreaChart data={chartData}>
                          <defs>
                            <linearGradient id="cpuAreaGrad" x1="0" y1="0" x2="0" y2="1">
                              <stop offset="5%" stopColor="#38bdf8" stopOpacity={0.35} />
                              <stop offset="95%" stopColor="#38bdf8" stopOpacity={0.02} />
                            </linearGradient>
                            <linearGradient id="memAreaGrad" x1="0" y1="0" x2="0" y2="1">
                              <stop offset="5%" stopColor="#2dd4bf" stopOpacity={0.25} />
                              <stop offset="95%" stopColor="#2dd4bf" stopOpacity={0.01} />
                            </linearGradient>
                          </defs>
                          <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
                          <XAxis dataKey="timeLabel" stroke="var(--muted)" fontSize={11} tickLine={false} axisLine={false} minTickGap={18} />
                          <YAxis yAxisId="left" stroke="#38bdf8" fontSize={11} domain={[0, 100]} unit="%" tickLine={false} axisLine={false} width={38} />
                          <YAxis yAxisId="right" orientation="right" stroke="#2dd4bf" fontSize={11} domain={["auto", "auto"]} unit="MB" tickLine={false} axisLine={false} width={56} />
                          <Tooltip
                            contentStyle={{
                              background: "var(--card)",
                              border: "1px solid var(--border-strong)",
                              borderRadius: 8,
                              fontSize: 12,
                            }}
                          />
                          {spikeChartRange && (
                            <ReferenceArea yAxisId="left" x1={spikeChartRange.x1} x2={spikeChartRange.x2} fill="#f43f5e" fillOpacity={0.14} />
                          )}
                          <Area yAxisId="left" type="monotone" dataKey="cpu" name="CPU (%)" stroke="#38bdf8" strokeWidth={2} fill="url(#cpuAreaGrad)" isAnimationActive={false} />
                          <Area yAxisId="right" type="monotone" dataKey="mem" name="内存 (MB)" stroke="#2dd4bf" strokeWidth={2} fill="url(#memAreaGrad)" isAnimationActive={false} />
                        </AreaChart>
                      </ResponsiveContainer>
                    </div>
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginTop: 8, fontSize: 11, color: "var(--muted)" }}>
                      <div style={{ display: "flex", gap: 14 }}>
                        <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                          <span className="dot" style={{ background: "#38bdf8" }} /> CPU 占用 (%)
                        </span>
                        <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                          <span className="dot" style={{ background: "#2dd4bf" }} /> 内存 RSS (MB)
                        </span>
                      </div>
                      <span className="mono">共 {metrics.length} 个样本</span>
                    </div>

                    <div style={{ marginTop: 10, display: "flex", gap: 8, flexWrap: "wrap" }}>
                      {visibleSpikes.map((sp) => (
                        <button
                          key={sp.id}
                          className={`spike-chip ${selectedSpikeId === sp.id ? "active" : ""}`}
                          onClick={() => {
                            setSelectedSpikeId(sp.id);
                            setSelectedSliceId("latest");
                          }}
                        >
                          <AlertTriangle size={13} color={sp.verdict === "business_scaling" ? "var(--green)" : "var(--danger)"} />
                          <span className="mono">{formatTime(sp.startTime)}~{sp.endTime ? formatTime(sp.endTime) : "进行中"}</span>
                          <strong className="mono">Peak {sp.peakCpuPercent.toFixed(1)}%</strong>
                        </button>
                      ))}
                    </div>

                    {sliceData.total > 0 && (
                      <div style={{ marginTop: 12, paddingTop: 10, borderTop: "1px solid var(--border)" }}>
                        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap", marginBottom: 8 }}>
                          <span style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 11.5, color: "var(--muted)" }}>
                            <Clock size={12.5} color="var(--primary)" />
                            <span>本机时间分片历史（第 {sliceData.page}/{sliceData.totalPages} 页 · 共 {sliceData.total} 片）</span>
                          </span>
                          <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                            <button
                              className="btn"
                              style={{ padding: "2px 8px" }}
                              disabled={slicePage <= 1}
                              onClick={() => setSlicePage((p) => Math.max(1, p - 1))}
                            >
                              <ChevronLeft size={12} /> 上一页
                            </button>
                            <button
                              className="btn"
                              style={{ padding: "2px 8px" }}
                              disabled={slicePage >= sliceData.totalPages}
                              onClick={() => setSlicePage((p) => Math.min(sliceData.totalPages, p + 1))}
                            >
                              下一页 <ChevronRight size={12} />
                            </button>
                          </div>
                        </div>
                        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                          <button
                            className={`spike-chip ${selectedSliceId === "latest" && !selectedSpikeId ? "active" : ""}`}
                            onClick={() => {
                              setSelectedSliceId("latest");
                              setSelectedSpikeId(undefined);
                            }}
                          >
                            <Activity size={12.5} color="var(--primary)" />
                            <strong>最新实时 (latest)</strong>
                          </button>
                          <button
                            className={`spike-chip ${selectedSliceId === "all" && !selectedSpikeId ? "active" : ""}`}
                            onClick={() => {
                              setSelectedSliceId("all");
                              setSelectedSpikeId(undefined);
                            }}
                          >
                            <Layers size={12.5} color="var(--primary)" />
                            <strong>整合全部分片 (all)</strong>
                          </button>
                          {appliedRange && (
                            <button
                              className={`spike-chip ${selectedSliceId === "range" && !selectedSpikeId ? "active" : ""}`}
                              onClick={() => {
                                setSelectedSliceId("range");
                                setSelectedSpikeId(undefined);
                              }}
                              title="已应用自定义手术刀时间窗整合"
                            >
                              <Clock size={12.5} color="var(--amber)" />
                              <strong className="mono">
                                自定义勘探 {formatTime(appliedRange.startTime)}~{formatTime(appliedRange.endTime)}
                              </strong>
                            </button>
                          )}
                          {sliceData.slices.map((sl) => (
                            <button
                              key={sl.id}
                              className={`spike-chip ${selectedSliceId === sl.id && !selectedSpikeId ? "active" : ""}`}
                              onClick={() => {
                                setSelectedSliceId(sl.id);
                                setSelectedSpikeId(undefined);
                              }}
                              title={`会话 ${sl.sessionId} · 热点 ${sl.topFunction}`}
                            >
                              <span className="dot" style={{ background: sl.hasSpike ? "var(--danger)" : "var(--green)" }} />
                              <span className="mono">#{sl.sliceIndex} {formatTime(sl.startTime)}~{formatTime(sl.endTime)}</span>
                              <span className="mono" style={{ color: "var(--muted)" }}>Peak {sl.cpuPeak}% · {sl.sampleCount}样</span>
                            </button>
                          ))}
                        </div>

                        {/* 自定义手术刀时间段动态拼接栏 */}
                        <div
                          style={{
                            marginTop: 10,
                            padding: "8px 10px",
                            borderRadius: 8,
                            background: "var(--bg)",
                            border: "1px solid var(--border)",
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "space-between",
                            gap: 8,
                            flexWrap: "wrap",
                          }}
                        >
                          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                            <span style={{ fontSize: 11.5, fontWeight: 600, color: "var(--text-2)", whiteSpace: "nowrap" }}>
                              自定义时间整合（手术刀勘探）：
                            </span>
                            <input
                              type="datetime-local"
                              step="1"
                              className="input mono"
                              value={rangeStartInput}
                              onChange={(e) => {
                                setRangeStartInput(e.target.value);
                                setRangeError("");
                              }}
                              style={{ width: 178, padding: "3px 6px", fontSize: 11.5 }}
                              title="开始日期时间"
                            />
                            <span style={{ color: "var(--muted)", fontSize: 12 }}>~</span>
                            <input
                              type="datetime-local"
                              step="1"
                              className="input mono"
                              value={rangeEndInput}
                              onChange={(e) => {
                                setRangeEndInput(e.target.value);
                                setRangeError("");
                              }}
                              style={{ width: 178, padding: "3px 6px", fontSize: 11.5 }}
                              title="结束日期时间"
                            />
                          </div>
                          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                            <button
                              className="btn"
                              style={{ padding: "3px 8px", fontSize: 11.5, whiteSpace: "nowrap" }}
                              onClick={() => {
                                const sessMeta = sliceSessions.find((s) => s.sessionId === effectiveSessionId);
                                if (sessMeta) {
                                  setRangeStartInput(toDateTimeLocalValue(sessMeta.startTime));
                                  setRangeEndInput(toDateTimeLocalValue(sessMeta.endTime));
                                  setRangeError("");
                                }
                              }}
                              title="填入当前选中会话的起始与结束时间"
                            >
                              填入会话起止
                            </button>
                            <button
                              className="btn btn-primary"
                              style={{ padding: "3px 10px", fontSize: 11.5, whiteSpace: "nowrap" }}
                              onClick={() => {
                                const st = parseDateTimeLocalValue(rangeStartInput);
                                const et = parseDateTimeLocalValue(rangeEndInput);
                                if (st === undefined || et === undefined) {
                                  setRangeError("请填写完整的开始与结束日期时间");
                                  return;
                                }
                                if (st >= et) {
                                  setRangeError("结束时间必须晚于开始时间");
                                  return;
                                }
                                setRangeError("");
                                setAppliedRange({ startTime: st, endTime: et });
                                setSelectedSliceId("range");
                                setSelectedSpikeId(undefined);
                              }}
                            >
                              动态拼接勘探
                            </button>
                            {selectedSliceId === "range" && (
                              <button
                                className="btn"
                                style={{ padding: "3px 8px", fontSize: 11.5, whiteSpace: "nowrap" }}
                                onClick={() => {
                                  setSelectedSliceId("latest");
                                }}
                              >
                                退出自定义
                              </button>
                            )}
                          </div>
                          {rangeError && (
                            <div style={{ width: "100%", fontSize: 11, color: "var(--danger)" }}>{rangeError}</div>
                          )}
                        </div>
                      </div>
                    )}
                  </section>

                  <section className="card">
                    <div className="card-title" style={{ flexWrap: "wrap", gap: 6 }}>
                      <span>{spikeReport ? "AI 飙升归因结论" : "跨分片整合分析与 AI 结论"}</span>
                      {spikeReport ? (
                        <div style={{ display: "inline-flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                          <span className={`pill ${spikeReport.conclusionSource === "ai" ? "green" : "amber"}`}>
                            {spikeReport.conclusionSource === "ai"
                              ? `AI MCP 已归因${spikeReport.aiConclusion?.author ? ` · ${spikeReport.aiConclusion.author}` : ""}`
                              : "规则初判 · 待 AI MCP 复核"}
                          </span>
                          <span className={`pill ${spikeReport.verdict === "code_anomaly" ? "red" : spikeReport.verdict === "business_scaling" ? "green" : "amber"}`}>
                            {spikeReport.verdict === "code_anomaly" ? "代码异常热点" : spikeReport.verdict === "business_scaling" ? "业务正常等比放大" : "混合因素"}
                          </span>
                        </div>
                      ) : consolidatedReport ? (
                        <div style={{ display: "inline-flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                          <span className={`pill ${consolidatedReport.conclusionSource === "ai" ? "green" : "blue"}`}>
                            {consolidatedReport.conclusionSource === "ai"
                              ? `AI MCP 已回写${consolidatedReport.author ? ` · ${consolidatedReport.author}` : ""}`
                              : "整合汇总 · 待 AI 归因"}
                          </span>
                          {consolidatedReport.verdict && (
                            <span className={`pill ${consolidatedReport.verdict === "code_anomaly" ? "red" : consolidatedReport.verdict === "business_scaling" ? "green" : "amber"}`}>
                              {consolidatedReport.verdict === "code_anomaly" ? "代码异常热点" : consolidatedReport.verdict === "business_scaling" ? "业务正常等比放大" : "混合因素"}
                            </span>
                          )}
                        </div>
                      ) : null}
                    </div>
                    {spikeReport ? (
                      <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                        <div className="grid-3">
                          <div className="monitor-stat-card">
                            <span>基线 → 飙升</span>
                            <strong className="mono" style={{ fontSize: 14 }}>
                              {spikeReport.baselineCpuAvg.toFixed(1)}% → {spikeReport.spikeCpuAvg.toFixed(1)}%
                            </strong>
                          </div>
                          <div className="monitor-stat-card">
                            <span>结构畸变度</span>
                            <strong className="mono" style={{ fontSize: 14 }}>{spikeReport.skewScore}</strong>
                          </div>
                          <div className="monitor-stat-card">
                            <span>置信度</span>
                            <strong className="mono" style={{ fontSize: 14 }}>{(spikeReport.confidence * 100).toFixed(0)}%</strong>
                          </div>
                        </div>
                        <div style={{ background: "var(--bg)", border: "1px solid var(--border)", borderRadius: 8, padding: 10, fontSize: 12 }}>
                          {spikeReport.diagnosis.map((line, i) => <div key={i}>{line}</div>)}
                          {spikeReport.recommendations && spikeReport.recommendations.length > 0 && (
                            <div style={{ marginTop: 8, paddingTop: 8, borderTop: "1px dashed var(--border)", color: "var(--text-2)" }}>
                              <strong>AI 优化建议：</strong>
                              {spikeReport.recommendations.map((rec, i) => (
                                <div key={i}>• {rec}</div>
                              ))}
                            </div>
                          )}
                        </div>
                        <table className="data-table">
                          <thead>
                            <tr><th>热点函数</th><th>基线 → 飙升</th><th>变化 Δ</th></tr>
                          </thead>
                          <tbody>
                            {spikeReport.topRegressions.slice(0, 5).map((r) => (
                              <tr key={r.functionName}>
                                <td className="mono">{r.functionName}</td>
                                <td className="mono">{r.baselinePercent}% → <strong>{r.spikePercent}%</strong></td>
                                <td className="mono" style={{ color: r.deltaPercent > 5 ? "var(--danger)" : "var(--green)" }}>
                                  {r.deltaPercent >= 0 ? "+" : ""}{r.deltaPercent}%
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    ) : consolidatedReport && consolidatedReport.sliceCount > 0 ? (
                      <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                        <div className="grid-3">
                          <div className="monitor-stat-card">
                            <span>整合分片 / 样本</span>
                            <strong className="mono" style={{ fontSize: 14 }}>
                              {consolidatedReport.sliceCount} 片 · {consolidatedReport.totalSamples} 样
                            </strong>
                          </div>
                          <div className="monitor-stat-card">
                            <span>CPU 均值 / 峰值</span>
                            <strong className="mono" style={{ fontSize: 14 }}>
                              {consolidatedReport.cpuAvg}% / {consolidatedReport.cpuPeak}%
                            </strong>
                          </div>
                          <div className="monitor-stat-card">
                            <span>内存峰值 / 飙升</span>
                            <strong className="mono" style={{ fontSize: 14 }}>
                              {consolidatedReport.memPeakMb}MB · {consolidatedReport.spikeCount}窗
                            </strong>
                          </div>
                        </div>
                        <div style={{ background: "var(--bg)", border: "1px solid var(--border)", borderRadius: 8, padding: 10, fontSize: 12 }}>
                          <div style={{ fontWeight: 600, marginBottom: 4 }}>{consolidatedReport.summary}</div>
                          {consolidatedReport.diagnosis.map((line, i) => (
                            <div key={i} style={{ color: "var(--text-2)" }}>{line}</div>
                          ))}
                          {consolidatedReport.recommendations && consolidatedReport.recommendations.length > 0 && (
                            <div style={{ marginTop: 8, paddingTop: 8, borderTop: "1px dashed var(--border)", color: "var(--text-2)" }}>
                              <strong>AI 建议：</strong>
                              {consolidatedReport.recommendations.map((rec, i) => (
                                <div key={i}>• {rec}</div>
                              ))}
                            </div>
                          )}
                        </div>
                        {consolidatedReport.topFunctions.length > 0 && (
                          <table className="data-table">
                            <thead>
                              <tr><th>整合 Top 函数</th><th>Self%</th><th>Total%</th></tr>
                            </thead>
                            <tbody>
                              {consolidatedReport.topFunctions.slice(0, 5).map((f) => (
                                <tr key={f.functionName}>
                                  <td className="mono">{f.functionName}</td>
                                  <td className="mono">{f.selfPercent}%</td>
                                  <td className="mono">{f.totalPercent}%</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        )}
                      </div>
                    ) : (
                      <div style={{ color: "var(--muted)", padding: 24, textAlign: "center" }}>
                        当前采样稳定，暂无可整合的分片与异常窗口
                      </div>
                    )}
                  </section>
                </div>

                <section className="card">
                  <div className="card-title" style={{ flexWrap: "wrap", gap: 8 }}>
                    <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                      <span>调用栈火焰图</span>
                      {selectedSpikeId ? (
                        <span className="pill red mono">异常窗口 · {selectedSpikeId}</span>
                      ) : activeFlameSliceId ? (
                        <span className="pill blue mono">{activeFlameSliceId}</span>
                      ) : null}
                    </span>
                    <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                      <select
                        className="input"
                        style={{ width: "auto", minWidth: 185, padding: "4px 8px", fontSize: 12 }}
                        value={effectiveSessionId}
                        onChange={(e) => {
                          setSelectedSessionFilter(e.target.value);
                          setSelectedSliceId("latest");
                          setSelectedSpikeId(undefined);
                          setSlicePage(1);
                        }}
                        title="按注入会话严格隔离"
                      >
                        {monitorSessions.length === 0 ? (
                          <option value="">暂无注入会话</option>
                        ) : (
                          monitorSessions.map((ms) => (
                            <option key={ms.id} value={ms.id}>
                              [{ms.isActive ? "活跃" : "已停"}] {ms.id} · {ms.label} ({ms.sliceCount}片)
                            </option>
                          ))
                        )}
                      </select>

                      <select
                        className="input"
                        style={{ width: "auto", minWidth: 210, padding: "4px 8px", fontSize: 12 }}
                        value={selectedSliceId}
                        onChange={(e) => {
                          setSelectedSliceId(e.target.value);
                          setSelectedSpikeId(undefined);
                        }}
                        title="按时间分片查看火焰图"
                      >
                        <option value="latest">最新时间分片 (latest)</option>
                        <option value="all">整合全部分片 (all)</option>
                        {appliedRange && (
                          <option value="range">
                            自定义勘探 ({formatTime(appliedRange.startTime)}~{formatTime(appliedRange.endTime)})
                          </option>
                        )}
                        {sliceData.slices.map((sl) => (
                          <option key={sl.id} value={sl.id}>
                            分片 #{sl.sliceIndex} · {formatTime(sl.startTime)}~{formatTime(sl.endTime)} ({sl.sampleCount}样)
                          </option>
                        ))}
                      </select>

                      <div className="segmented">
                        <button className={`seg-btn ${flameMode === "diff" ? "active" : ""}`} onClick={() => setFlameMode("diff")}>
                          Diff 对比视图
                        </button>
                        <button className={`seg-btn ${flameMode === "normal" ? "active" : ""}`} onClick={() => setFlameMode("normal")}>
                          标准火焰图
                        </button>
                      </div>
                    </div>
                  </div>
                  <FlameGraph tree={flameTree} mode={flameMode} />
                  {topFunctions.length > 0 && (
                    <table className="data-table" style={{ marginTop: 12 }}>
                      <thead>
                        <tr><th>Top 热点函数</th><th>模块</th><th style={{ width: 170 }}>Self CPU%</th><th>Total%</th></tr>
                      </thead>
                      <tbody>
                        {topFunctions.slice(0, 6).map((fn) => (
                          <tr key={fn.functionName}>
                            <td className="mono">{fn.functionName}</td>
                            <td className="mono" style={{ color: "var(--muted)" }}>{fn.moduleName}</td>
                            <td>
                              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                                <span className="mono" style={{ width: 44 }}>{fn.selfPercent}%</span>
                                <div className="bar-track"><div className="bar-fill" style={{ width: `${Math.min(100, fn.selfPercent)}%`, background: "var(--primary)" }} /></div>
                              </div>
                            </td>
                            <td className="mono">{fn.totalPercent}%</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </section>
              </>
            )}

            {view === "containers" && (
              <>
                {preflight && (
                  <section className="card">
                    <div className="card-title">
                      <span>宿主机 Preflight 内核预检报告</span>
                      <span className={`pill ${preflight.ok ? "green" : "red"}`}>{preflight.ok ? "满足注入条件" : "存在风险项"}</span>
                    </div>
                    <div className="grid-3">
                      <div className="monitor-stat-card"><span>内核与架构</span><strong className="mono" style={{ fontSize: 13.5 }}>{preflight.kernelVersion} · {preflight.arch}</strong></div>
                      <div className="monitor-stat-card"><span>BTF 与权限</span><strong className="mono" style={{ fontSize: 13.5 }}>{preflight.btfSupported ? "BTF 就绪" : "无 BTF"} · {preflight.privilegeDetail}</strong></div>
                      <div className="monitor-stat-card"><span>宿主机规格</span><strong className="mono" style={{ fontSize: 13.5 }}>{preflight.cpuCores} 核 · 空闲 {preflight.freeMemMb}MB</strong></div>
                    </div>
                    {preflight.issues.length > 0 && (
                      <div style={{ marginTop: 10, color: "var(--amber)", fontSize: 12 }}>
                        提示：{preflight.issues.join("；")}
                      </div>
                    )}
                  </section>
                )}

                <div className="grid-2">
                  <section className="card">
                    <div className="card-title" style={{ flexWrap: "wrap", gap: 8 }}>
                      <span>容器两级探测（1级容器 → 2级进程与线程）</span>
                      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                        <label style={{ display: "inline-flex", alignItems: "center", gap: 4, fontSize: 11.5, color: "var(--muted)" }}>
                          <span>上报间隔(s)</span>
                          <input
                            className="input mono"
                            type="number"
                            min={1}
                            max={300}
                            value={reportIntervalSec}
                            onChange={(e) => setReportIntervalSec(Math.max(1, Number(e.target.value) || 5))}
                            style={{ width: 58, padding: "3px 6px", fontSize: 12 }}
                          />
                        </label>
                        <label style={{ display: "inline-flex", alignItems: "center", gap: 4, fontSize: 11.5, color: "var(--muted)" }} title="数据按时间分片保存在本机磁盘，服务器不落盘">
                          <span>分片时长(s)</span>
                          <select
                            className="input mono"
                            value={sliceDurationSec}
                            onChange={(e) => setSliceDurationSec(Number(e.target.value))}
                            style={{ width: 92, padding: "3px 6px", fontSize: 12 }}
                          >
                            <option value={60}>60s (1分)</option>
                            <option value={300}>300s (5分)</option>
                            <option value={600}>600s (10分)</option>
                            <option value={900}>900s (15分)</option>
                            <option value={1800}>1800s (30分)</option>
                            <option value={3600}>3600s (1时)</option>
                          </select>
                        </label>
                        <button className="btn" onClick={() => void refreshHostData(selectedHostId)} disabled={!activeHost}>
                          <RefreshCw size={12} /> 扫描目标主机
                        </button>
                      </div>
                    </div>

                    {!activeHost ? (
                      <div style={{ color: "var(--muted)", padding: 24, textAlign: "center" }}>
                        请先在左侧添加并选择一台目标主机
                      </div>
                    ) : containers.length === 0 ? (
                      <div style={{ color: "var(--muted)", padding: 24, textAlign: "center" }}>
                        未扫描到运行中的容器或进程，请检查 SSH 连通性后点击「扫描目标主机」
                      </div>
                    ) : (
                      <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                        {containers.map((c) => {
                          const open = Boolean(expandedContainers[c.id]);
                          return (
                            <div key={c.id} style={{ border: "1px solid var(--border)", borderRadius: 9, padding: 12, background: "var(--card-2)" }}>
                              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                                <div
                                  style={{ cursor: "pointer", display: "flex", alignItems: "center", gap: 8 }}
                                  onClick={() => setExpandedContainers((prev) => ({ ...prev, [c.id]: !open }))}
                                >
                                  {open ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
                                  <Layers size={15} color="var(--primary)" />
                                  <div>
                                    <div style={{ fontWeight: 600, display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                                      <span>{c.name}</span>
                                      <span className="pill blue">{c.runtime}</span>
                                      {c.podName && (
                                        <span className="pill green mono">
                                          Pod: {c.podNamespace ? `${c.podNamespace}/` : ""}{c.podName}
                                        </span>
                                      )}
                                      {(c.restartCount ?? 0) > 0 && (
                                        <span className="pill amber mono">重启 {c.restartCount}</span>
                                      )}
                                    </div>
                                    <div className="mono" style={{ fontSize: 11, color: "var(--muted)", marginTop: 2 }}>
                                      {c.image} · {c.processes.length} 进程 · CPU {c.cpuPercent}% · Mem {c.memMb}MB
                                      {c.podIp ? ` · IP ${c.podIp}` : ""}
                                      {c.cpuLimit || c.memLimit ? ` · 配额 ${c.cpuLimit ?? "-"}/${c.memLimit ?? "-"}` : ""}
                                    </div>
                                  </div>
                                </div>
                                <button className="btn btn-primary" onClick={() => void handleManualInject(c)}>
                                  <Play size={12} /> 注入容器
                                </button>
                              </div>

                              {open && (
                                <div style={{ marginTop: 10, paddingLeft: 12, borderLeft: "2px solid var(--border-strong)", display: "flex", flexDirection: "column", gap: 8 }}>
                                  {c.processes.length === 0 ? (
                                    <div style={{ color: "var(--muted)", fontSize: 11.5, padding: 6 }}>
                                      该容器当前未发现可附加的用户态进程（可能处于 Pause/Init 状态）
                                    </div>
                                  ) : (
                                    c.processes.map((p) => (
                                      <div key={p.pid} style={{ background: "var(--card)", borderRadius: 8, padding: 10, border: "1px solid var(--border)" }}>
                                        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                                          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                                            <span className="mono" style={{ fontWeight: 600 }}>PID {p.pid} · {p.comm}</span>
                                            <span className={`pill ${p.languageProbe.readiness === "full" ? "green" : p.languageProbe.readiness === "partial" ? "amber" : "red"}`}>
                                              {p.languageProbe.language.toUpperCase()} · {p.languageProbe.readiness}
                                            </span>
                                            <span className="pill blue mono">CPU {p.cpuPercent}% · {p.rssMb}MB</span>
                                          </div>
                                          <button className="btn" onClick={() => void handleManualInject(c, p.pid)}>
                                            仅注入此 PID
                                          </button>
                                        </div>
                                        <div className="mono" style={{ fontSize: 11, color: "var(--muted)", marginTop: 5, wordBreak: "break-all" }}>
                                          {p.cmdline}
                                        </div>
                                        <div className="mono" style={{ fontSize: 11, color: "var(--text-2)", marginTop: 4, display: "flex", gap: 12, flexWrap: "wrap" }}>
                                          <span>用户: {p.user ?? "root"}</span>
                                          {p.ppid !== undefined && <span>PPID: {p.ppid}</span>}
                                          {p.uptime && <span>运行时长: {p.uptime}</span>}
                                          {p.fdCount !== undefined && <span>FD: {p.fdCount}</span>}
                                          {p.listenPorts && p.listenPorts.length > 0 && (
                                            <span style={{ color: "var(--primary)" }}>监听: {p.listenPorts.join(", ")}</span>
                                          )}
                                        </div>
                                        <div style={{ fontSize: 11.5, color: "var(--muted)", marginTop: 4 }}>
                                          {p.languageProbe.mechanism}
                                          {p.languageProbe.warnings.length > 0 && (
                                            <span style={{ color: "var(--amber)" }}> · {p.languageProbe.warnings.join("；")}</span>
                                          )}
                                        </div>

                                      <table className="data-table" style={{ marginTop: 8 }}>
                                        <thead>
                                          <tr><th>TID</th><th>线程名</th><th>CPU%</th><th>操作</th></tr>
                                        </thead>
                                        <tbody>
                                          {p.threads.slice(0, 12).map((t) => (
                                            <tr key={t.tid}>
                                              <td className="mono">{t.tid}</td>
                                              <td className="mono">{t.name}</td>
                                              <td className="mono">{t.cpuPercent}%</td>
                                              <td>
                                                <button className="btn" style={{ padding: "2px 7px" }} onClick={() => void handleManualInject(c, p.pid, [t.tid])}>
                                                  <Cpu size={11.5} /> 盯防
                                                </button>
                                              </td>
                                            </tr>
                                          ))}
                                        </tbody>
                                      </table>
                                    </div>
                                  ))
                                  )}
                                </div>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </section>

                  <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
                    <section className="card">
                      <div className="card-title">
                        <span>注入会话管理</span>
                        <div style={{ display: "inline-flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}>
                          <span className="pill green mono">活跃 {activeSessionsForHost.length}</span>
                          <span className="pill blue mono">已停 {sortedSessionsForHost.length - activeSessionsForHost.length}</span>
                          {sortedSessionsForHost.length - activeSessionsForHost.length > 0 && (
                            <button
                              className="btn"
                              style={{ padding: "2px 8px", color: "var(--danger)", whiteSpace: "nowrap" }}
                              onClick={() => {
                                const stoppedCount = sortedSessionsForHost.length - activeSessionsForHost.length;
                                setConfirmDialog({
                                  title: "确认清理全部已停止会话",
                                  message: `将移除全部已停止的历史会话记录及其在本机保存的时间分片数据（共 ${stoppedCount} 条会话，活跃会话不受影响）。`,
                                  confirmLabel: "确认清理",
                                  onConfirm: async () => {
                                    await api.cleanupStoppedSessions(selectedHostId);
                                    setSelectedSessionFilter("");
                                    await syncTelemetry(selectedHostId);
                                  },
                                });
                              }}
                            >
                              <Trash2 size={11} /> 清理已停
                            </button>
                          )}
                        </div>
                      </div>
                      {sortedSessionsForHost.length === 0 ? (
                        <div style={{ color: "var(--muted)", padding: 18, textAlign: "center" }}>当前主机暂无注入会话</div>
                      ) : (
                        <table className="data-table">
                          <thead>
                            <tr><th>会话 / 目标语言</th><th>模式</th><th>状态</th><th>操作</th></tr>
                          </thead>
                          <tbody>
                            {sortedSessionsForHost.map((s) => (
                              <tr key={s.id}>
                                <td>
                                  <div className="mono" style={{ wordBreak: "break-all" }}>{s.id}</div>
                                  <div className="mono" style={{ fontSize: 10.5, color: "var(--muted)", marginTop: 2 }}>
                                    {s.containerName || "宿主机"} · {s.tids?.length ? `TID:${s.tids.join(",")}` : s.pids?.length ? `PID:${s.pids.join(",")}` : "全容器"} · 上报 {s.reportIntervalSec ?? 5}s / 分片 {s.sliceDurationSec ?? 300}s
                                  </div>
                                  {s.targetProcesses && s.targetProcesses.length > 0 ? (
                                    <div style={{ display: "flex", gap: 4, flexWrap: "wrap", marginTop: 3 }}>
                                      {s.targetProcesses.slice(0, 2).map((tp) => (
                                        <span
                                          key={tp.pid}
                                          className={`pill ${tp.readiness === "full" ? "green" : tp.readiness === "partial" ? "amber" : "red"} mono`}
                                          title={tp.warnings.join("；") || `PID ${tp.pid}`}
                                        >
                                          {tp.comm} · {tp.language.toUpperCase()}
                                        </span>
                                      ))}
                                    </div>
                                  ) : (
                                    <div className="mono" style={{ fontSize: 11, color: "var(--muted)", marginTop: 2 }}>
                                      {s.containerName || (s.pids.length > 0 ? `PID ${s.pids.join(",")}` : "宿主机采集")}
                                    </div>
                                  )}
                                </td>
                                <td><span className="pill blue">{s.mode}</span></td>
                                <td><span className={`pill ${s.status === "running" ? "green" : s.status === "stopped" ? "blue" : "amber"}`}>{s.status}</span></td>
                                <td>
                                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap", whiteSpace: "nowrap" }}>
                                    {(s.status === "stopped" || s.status === "tripped") ? (
                                      <button
                                        className="btn btn-primary"
                                        style={{ padding: "3px 8px", whiteSpace: "nowrap" }}
                                        onClick={() =>
                                          void runAction(`正在重新启动会话 ${s.id}...`, async () => {
                                            await api.restartInject(s.id, { reportIntervalSec, sliceDurationSec });
                                            await syncTelemetry(selectedHostId);
                                          })
                                        }
                                      >
                                        <Play size={11} /> 启动
                                      </button>
                                    ) : (
                                      <button
                                        className="btn btn-danger"
                                        style={{ padding: "3px 8px", whiteSpace: "nowrap" }}
                                        onClick={() =>
                                          void runAction(`正在停止会话 ${s.id}...`, async () => {
                                            await api.stopInject(s.id);
                                            await syncTelemetry(selectedHostId);
                                          })
                                        }
                                      >
                                        <Square size={11} /> 停止
                                      </button>
                                    )}
                                    <button
                                      className="btn"
                                      style={{ padding: "3px 8px", whiteSpace: "nowrap" }}
                                      onClick={() => {
                                        setSelectedSessionFilter(s.id);
                                        setSelectedSliceId("latest");
                                        setSelectedSpikeId(undefined);
                                        setSlicePage(1);
                                        setView("monitor");
                                      }}
                                    >
                                      火焰图
                                    </button>
                                    <button
                                      className="btn"
                                      style={{ padding: "3px 8px", whiteSpace: "nowrap" }}
                                      onClick={() => void api.getSessionLogs(s.id).then(setActiveAgentLog)}
                                    >
                                      日志
                                    </button>
                                    {(s.status === "stopped" || s.status === "tripped") && (
                                      <button
                                        className="btn"
                                        style={{ padding: "3px 7px", whiteSpace: "nowrap", color: "var(--danger)" }}
                                        title="删除此历史会话记录与分片"
                                        onClick={() =>
                                          setConfirmDialog({
                                            title: "确认删除注入会话",
                                            message: `确定删除会话 ${s.id} 吗？将同时清理该会话保存在本机的时间分片与归因结论（不会影响目标服务器）。`,
                                            confirmLabel: "确认删除",
                                            onConfirm: async () => {
                                              await api.deleteSession(s.id, s.hostId);
                                              if (selectedSessionFilter === s.id) {
                                                setSelectedSessionFilter("");
                                              }
                                              await syncTelemetry(selectedHostId);
                                            },
                                          })
                                        }
                                      >
                                        <Trash2 size={11} />
                                      </button>
                                    )}
                                  </div>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      )}

                      {activeAgentLog && (
                        <div style={{ marginTop: 10, borderTop: "1px solid var(--border)", paddingTop: 10 }}>
                          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
                            <span className="mono" style={{ fontSize: 11, color: "var(--primary)" }}>{activeAgentLog.logPath}</span>
                            <button className="btn" style={{ padding: "2px 7px" }} onClick={() => setActiveAgentLog(null)}>收起</button>
                          </div>
                          <pre className="mono" style={{ margin: 0, padding: 10, background: "var(--bg)", border: "1px solid var(--border)", borderRadius: 7, fontSize: 11, maxHeight: 160, overflowY: "auto", whiteSpace: "pre-wrap" }}>
                            {activeAgentLog.content || "(empty)"}
                          </pre>
                        </div>
                      )}
                    </section>

                    <section className="card">
                      <div className="card-title">
                        <span>实时通道与提权审计流（AI / 手动动作全可见）</span>
                        {opLogs.length > 0 && (
                          <button className="btn" style={{ padding: "2px 8px" }} onClick={() => void api.clearOpLogs(selectedHostId || undefined).then(() => setOpLogs([]))}>
                            清空
                          </button>
                        )}
                      </div>
                      {opLogs.length === 0 ? (
                        <div style={{ color: "var(--muted)", padding: 18, textAlign: "center" }}>
                          暂无通道动作记录；执行内核预检、探测或注入后将实时展示每一步提权与指令
                        </div>
                      ) : (
                        <div style={{ maxHeight: 280, overflowY: "auto", display: "flex", flexDirection: "column", gap: 8 }}>
                          {opLogs.map((log) => (
                            <div key={log.id} style={{ border: "1px solid var(--border)", borderRadius: 8, padding: "8px 10px", background: "var(--card-2)" }}>
                              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
                                <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                                  <span className={`dot ${log.status === "ok" ? "green" : log.status === "warn" ? "amber" : log.status === "error" ? "red" : "muted"}`} />
                                  <strong style={{ fontSize: 12 }}>{log.stage}</strong>
                                  <span className="pill blue">{log.actor}</span>
                                </div>
                                <span className="mono" style={{ fontSize: 10.5, color: "var(--muted)" }}>
                                  {formatTime(log.timestamp)}{log.durationMs !== undefined ? ` · ${log.durationMs}ms` : ""}
                                </span>
                              </div>
                              <div style={{ fontSize: 11.5, color: "var(--text-2)", marginTop: 4 }}>{log.detail}</div>
                              {log.command && (
                                <div className="mono" style={{ fontSize: 10.5, color: "var(--muted)", marginTop: 4, background: "var(--bg)", padding: "4px 7px", borderRadius: 5, wordBreak: "break-all" }}>
                                  $ {log.command}
                                </div>
                              )}
                            </div>
                          ))}
                        </div>
                      )}
                    </section>

                    <section className="card">
                      <div className="card-title"><span>自动触发规则</span></div>
                      {autoRules.length === 0 ? (
                        <div style={{ color: "var(--muted)", padding: 14, textAlign: "center" }}>暂无自动脚本规则</div>
                      ) : (
                        autoRules.map((r) => (
                          <div key={r.id} className="monitor-stat-card" style={{ marginBottom: 8 }}>
                            <strong>{r.name}</strong>
                            <span className="mono">CPU &gt; {r.cpuThresholdPercent}% · {r.sampleRateHz}Hz</span>
                          </div>
                        ))
                      )}
                    </section>
                  </div>
                </div>
              </>
            )}
          </div>
        </main>
      </div>

      <SettingsModal
        open={settingsOpen}
        onClose={() => setSettingsOpen(false)}
        appVersion={desktopState?.version}
        policy={policy}
        onPolicySaved={(p) => setPolicy(p)}
        onCleared={async () => {
          setSettingsOpen(false);
          await handleClearDemo();
        }}
        onBundlesChanged={() => void refreshHostData(selectedHostId)}
      />

      <McpModal
        open={mcpOpen}
        onClose={() => setMcpOpen(false)}
        desktopState={desktopState}
        systemInfo={systemInfo}
      />

      {confirmDialog && (
        <div className="modal-backdrop" onClick={() => setConfirmDialog(null)}>
          <section
            className="modal-dialog"
            style={{ width: "min(440px, 92vw)", maxHeight: "auto" }}
            role="dialog"
            aria-modal="true"
            onClick={(e) => e.stopPropagation()}
          >
            <header className="modal-header">
              <div style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                <AlertTriangle size={16} color="var(--danger)" />
                <strong style={{ fontSize: 14.5 }}>{confirmDialog.title}</strong>
              </div>
              <button className="btn" onClick={() => setConfirmDialog(null)} style={{ padding: 5 }}>
                <X size={15} />
              </button>
            </header>
            <div style={{ padding: "16px 18px", fontSize: 13, color: "var(--text-2)", lineHeight: 1.6 }}>
              {confirmDialog.message}
            </div>
            <footer
              style={{
                display: "flex",
                justifyContent: "flex-end",
                gap: 8,
                padding: "12px 18px",
                borderTop: "1px solid var(--border)",
              }}
            >
              <button className="btn" onClick={() => setConfirmDialog(null)}>
                取消
              </button>
              <button
                className="btn btn-danger"
                onClick={() => {
                  const job = confirmDialog.onConfirm;
                  setConfirmDialog(null);
                  void runAction("正在清理会话与本机分片...", job);
                }}
              >
                <Trash2 size={13} /> {confirmDialog.confirmLabel}
              </button>
            </footer>
          </section>
        </div>
      )}
    </div>
  );
}

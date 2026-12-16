import { exec } from "node:child_process";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import {
  CallToolRequestSchema,
  ErrorCode,
  ListResourcesRequestSchema,
  ListToolsRequestSchema,
  McpError,
  ReadResourceRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import type { PerfInjectContext } from "./runtime.js";
import type { AttributionVerdict } from "./types.js";

export const PERF_TOOL_DEFINITIONS = [
  {
    name: "perf_list_hosts",
    description: "列出按环境（prod/staging/test/local）分组的受管宿主机节点",
    inputSchema: {
      type: "object",
      properties: {
        environment: {
          type: "string",
          enum: ["prod", "staging", "test", "local"],
          description: "可选，按环境筛选主机",
        },
      },
    },
  },
  {
    name: "perf_preflight",
    description: "在注入 eBPF 前检查目标 Linux 宿主机内核版本(>=4.19)、BTF 支持、权限(root/CAP_BPF)与容器运行时",
    inputSchema: {
      type: "object",
      properties: {
        hostId: { type: "string", description: "目标主机 ID（如 prod-order-01）" },
      },
      required: ["hostId"],
    },
  },
  {
    name: "perf_discover_containers",
    description: "两级探测目标主机：1级返回容器列表，2级返回容器内可监控进程、线程(TID)以及运行语言符号就绪度",
    inputSchema: {
      type: "object",
      properties: {
        hostId: { type: "string", description: "目标主机 ID" },
      },
      required: ["hostId"],
    },
  },
  {
    name: "perf_inject",
    description: "以 AI 模式向目标主机/容器/线程热部署 eBPF 压缩包并启动低开销持续剖析；支持配置本地时间分片大小与上报间隔，数据仅落盘本地",
    inputSchema: {
      type: "object",
      properties: {
        hostId: { type: "string", description: "目标主机 ID" },
        containerId: { type: "string", description: "可选，限定采集的容器 ID" },
        containerName: { type: "string", description: "可选，限定采集的容器名称" },
        pids: { type: "array", items: { type: "number" }, description: "可选，限定采集的 PID 列表" },
        tids: { type: "array", items: { type: "number" }, description: "可选，限定关注的线程 TID 列表" },
        sampleRateHz: { type: "number", description: "采样频率，推荐 19Hz（默认 19）" },
        reportIntervalSec: { type: "number", description: "Agent 推送间隔秒数（默认 5 秒）" },
        sliceDurationSec: { type: "number", description: "本地存储时间分片秒数（默认 300 秒 / 5 分钟，最小 10 秒）" },
        useSshTunnel: { type: "boolean", description: "是否通过 SSH 反向隧道回传数据（默认 true）" },
      },
      required: ["hostId"],
    },
  },
  {
    name: "perf_stop_inject",
    description: "停止指定的 eBPF 采集会话并清理远端临时目录",
    inputSchema: {
      type: "object",
      properties: {
        sessionId: { type: "string", description: "注入会话 ID" },
        cleanup: { type: "boolean", description: "是否清理远端临时解压目录（默认 true）" },
      },
      required: ["sessionId"],
    },
  },
  {
    name: "perf_agent_health",
    description: "查看 eBPF Agent 自身健康度看护状态（CPU%、内存、丢包、是否发生自动降频或熔断停采）",
    inputSchema: {
      type: "object",
      properties: {
        sessionId: { type: "string", description: "可选，指定会话 ID" },
      },
    },
  },
  {
    name: "perf_update_health_policy",
    description: "动态调整 eBPF 健康度防抢占守卫阈值（软降频阈值、硬熔断阈值、宿主机最低保留空闲 CPU）",
    inputSchema: {
      type: "object",
      properties: {
        softAgentCpuPercent: { type: "number" },
        hardAgentCpuPercent: { type: "number" },
        maxAgentMemMb: { type: "number" },
        minHostIdlePercent: { type: "number" },
        autoTripEnabled: { type: "boolean" },
      },
    },
  },
  {
    name: "perf_list_anomaly_windows",
    description: "列出长周期任务（如 10 小时）中自动捕获到的资源飙升异常窗口 (SpikeWindow)，无需 AI 手动轮询",
    inputSchema: {
      type: "object",
      properties: {
        hostId: { type: "string", description: "可选，按主机筛选" },
      },
    },
  },
  {
    name: "perf_analyze_spike",
    description: "获取指定异常飙升窗口的量化指标、调用栈变化（Top regressions）及归因状态；若 AI 已回写结论则直接返回 AI 结论",
    inputSchema: {
      type: "object",
      properties: {
        spikeWindowId: { type: "string", description: "异常窗口 ID（如 spk_xxx）" },
      },
      required: ["spikeWindowId"],
    },
  },
  {
    name: "perf_get_consolidated_analysis",
    description: "跨时间分片动态整合分析（手术刀精准时间段勘探）：支持按时间分片或任意 startTime~endTime 窗口动态拼接 CPU/内存、Top 热点与 AI 整合结论",
    inputSchema: {
      type: "object",
      properties: {
        hostId: { type: "string", description: "目标主机 ID" },
        sessionId: { type: "string", description: "可选，限定注入会话 ID" },
        sliceIds: { type: "array", items: { type: "string" }, description: "可选，限定整合的指定时间分片 ID 列表" },
        startTime: { type: ["number", "string"], description: "可选，自定义勘探开始日期时间（ISO 字符串如 '2026-12-17T01:30:00' 或毫秒时间戳）" },
        endTime: { type: ["number", "string"], description: "可选，自定义勘探结束日期时间（ISO 字符串或毫秒时间戳）" },
      },
      required: ["hostId"],
    },
  },
  {
    name: "perf_submit_ai_conclusion",
    description: "由 AI 将源码结合调用栈的分析结论回写到 PerfInject 看板；AI 回写后优先级高于规则初判，系统将锁定展示 AI 结论且不再自动覆盖生成",
    inputSchema: {
      type: "object",
      properties: {
        spikeWindowId: { type: "string", description: "异常飙升窗口 ID（用于回写单个飙升窗口归因；与 hostId 二选一）" },
        hostId: { type: "string", description: "主机 ID（用于回写跨分片整合分析结论）" },
        sessionId: { type: "string", description: "可选，整合分析对应的注入会话 ID" },
        sliceIds: { type: "array", items: { type: "string" }, description: "可选，参与此次整合分析的时间分片 ID 列表" },
        startTime: { type: ["number", "string"], description: "可选，自定义勘探时间段起点（回写定向时间段结论）" },
        endTime: { type: ["number", "string"], description: "可选，自定义勘探时间段终点" },
        verdict: { type: "string", enum: ["code_anomaly", "business_scaling", "mixed"], description: "归因判定结论" },
        confidence: { type: "number", description: "置信度 0~1（默认 0.92）" },
        summary: { type: "string", description: "一句话核心归因结论" },
        diagnosis: { type: "array", items: { type: "string" }, description: "详细分点诊断依据" },
        recommendations: { type: "array", items: { type: "string" }, description: "可选，优化与排查建议列表" },
        author: { type: "string", description: "可选，回写模型/Agent 标识" },
      },
      required: ["verdict", "summary"],
    },
  },
  {
    name: "perf_list_time_slices",
    description: "按页查询本地电脑存储的时间分片摘要（支持按主机、注入会话及 startTime~endTime 过滤，服务器零持久化占用）",
    inputSchema: {
      type: "object",
      properties: {
        hostId: { type: "string", description: "可选，主机 ID" },
        sessionId: { type: "string", description: "可选，注入会话 ID" },
        startTime: { type: ["number", "string"], description: "可选，筛选重叠的开始时间（ISO 或毫秒时间戳）" },
        endTime: { type: ["number", "string"], description: "可选，筛选重叠的结束时间（ISO 或毫秒时间戳）" },
        page: { type: "number", description: "页码（从 1 开始，第 1 页为最新分片）" },
        pageSize: { type: "number", description: "每页分片数（默认 12）" },
      },
    },
  },
  {
    name: "perf_get_flamegraph_summary",
    description: "按「注入会话 + 时间分片(sliceId / 'latest' / 'all' / 'range')」、任意 startTime~endTime 或异常窗口动态拼接 Top-N 热点函数与调用栈摘要",
    inputSchema: {
      type: "object",
      properties: {
        hostId: { type: "string" },
        sessionId: { type: "string", description: "可选，限定注入会话 ID" },
        sliceId: { type: "string", description: "可选，指定时间分片 ID、'latest'（最新单片）、'all'（全部分片）或 'range'（按 startTime~endTime 动态拼接）" },
        sliceIds: { type: "array", items: { type: "string" }, description: "可选，整合指定的多个时间分片 ID" },
        startTime: { type: ["number", "string"], description: "可选，自定义勘探开始日期时间（ISO 或毫秒时间戳）" },
        endTime: { type: ["number", "string"], description: "可选，自定义勘探结束日期时间（ISO 或毫秒时间戳）" },
        pid: { type: "number" },
        spikeWindowId: { type: "string" },
        mode: { type: "string", enum: ["normal", "diff"] },
      },
    },
  },
  {
    name: "perf_clear_demo",
    description: "清空当前演示或历史采集数据（指标时间线、飙升窗口、火焰图缓存及健康快照）",
    inputSchema: {
      type: "object",
      properties: {
        hostId: { type: "string", description: "可选，仅清空指定主机数据；不传则全部清空" },
      },
    },
  },
  {
    name: "perf_get_operation_logs",
    description: "查看最近执行的远程通道与提权审计日志（SSH连接、root/sudo/su切换、SFTP传包、隧道、Agent启动）",
    inputSchema: {
      type: "object",
      properties: {
        hostId: { type: "string", description: "可选，按主机过滤" },
        limit: { type: "number", description: "返回条数，默认 50" },
      },
    },
  },
  {
    name: "perf_get_session_logs",
    description: "读取指定注入会话远端 /tmp/perf-inject/<sessionId>/agent.log 运行日志",
    inputSchema: {
      type: "object",
      properties: {
        sessionId: { type: "string", description: "注入会话 ID" },
        tailLines: { type: "number", description: "尾部行数，默认 80" },
      },
      required: ["sessionId"],
    },
  },
  {
    name: "perf_open_dashboard",
    description: "打开本地 PerfInject 可视化火焰图看板 URL",
    inputSchema: {
      type: "object",
      properties: {
        spikeWindowId: { type: "string", description: "可选，直接定位到指定飙升窗口" },
      },
    },
  },
] as const;

export const PERF_RESOURCES = [
  {
    uri: "mcp://perf/hosts",
    name: "Managed Host Environments",
    description: "按环境分组的受管主机连接列表",
    mimeType: "application/json",
  },
  {
    uri: "mcp://perf/health",
    name: "eBPF Health Guard Status",
    description: "当前 eBPF Agent 资源看护策略与健康快照",
    mimeType: "application/json",
  },
  {
    uri: "mcp://perf/spikes",
    name: "Captured Anomaly Spike Windows",
    description: "长周期任务中自动捕获的资源飙升窗口索引",
    mimeType: "application/json",
  },
] as const;

export function readPerfResource(ctx: PerfInjectContext, uri: string) {
  if (uri === "mcp://perf/hosts") {
    return {
      contents: [{ uri, mimeType: "application/json", text: JSON.stringify(ctx.injector.listHosts(), null, 2) }],
    };
  }
  if (uri === "mcp://perf/health") {
    return {
      contents: [{
        uri,
        mimeType: "application/json",
        text: JSON.stringify({ policy: ctx.healthGuard.getPolicy(), snapshots: ctx.healthGuard.getLatest() }, null, 2),
      }],
    };
  }
  if (uri === "mcp://perf/spikes") {
    return {
      contents: [{ uri, mimeType: "application/json", text: JSON.stringify(ctx.targetMonitor.listSpikeWindows(), null, 2) }],
    };
  }
  throw new McpError(ErrorCode.InvalidParams, `Unknown resource URI: ${uri}`);
}

export async function executePerfTool(
  ctx: PerfInjectContext,
  name: string,
  rawArgs: Record<string, unknown>,
  getDashboardUrl: () => string
) {
  const args = rawArgs ?? {};
  try {
    switch (name) {
      case "perf_list_hosts": {
        const env = typeof args.environment === "string" ? (args.environment as any) : undefined;
        return okJson(ctx.injector.listHosts(env));
      }
      case "perf_preflight": {
        const hostId = requireStr(args.hostId, "hostId");
        return okJson(await ctx.injector.runPreflight(hostId));
      }
      case "perf_discover_containers": {
        const hostId = requireStr(args.hostId, "hostId");
        return okJson(await ctx.injector.discoverContainers(hostId));
      }
      case "perf_inject": {
        const hostId = requireStr(args.hostId, "hostId");
        const session = await ctx.injector.startInjection({
          hostId,
          mode: "ai",
          containerId: typeof args.containerId === "string" ? args.containerId : undefined,
          containerName: typeof args.containerName === "string" ? args.containerName : undefined,
          pids: Array.isArray(args.pids) ? args.pids.map(Number) : undefined,
          tids: Array.isArray(args.tids) ? args.tids.map(Number) : undefined,
          sampleRateHz: typeof args.sampleRateHz === "number" ? args.sampleRateHz : 19,
          reportIntervalSec: typeof args.reportIntervalSec === "number" ? args.reportIntervalSec : 5,
          sliceDurationSec: typeof args.sliceDurationSec === "number" ? args.sliceDurationSec : 300,
          useSshTunnel: typeof args.useSshTunnel === "boolean" ? args.useSshTunnel : true,
          triggeredBy: "AI-MCP",
        });
        ctx.targetMonitor.configureSessionSlice(session.id, session.sliceDurationSec);
        ctx.bridge.emit("ingested", { session });
        return okJson(session);
      }
      case "perf_stop_inject": {
        const sessionId = requireStr(args.sessionId, "sessionId");
        const cleanup = typeof args.cleanup === "boolean" ? args.cleanup : true;
        const stopped = await ctx.injector.stopInjection(sessionId, cleanup);
        ctx.bridge.emit("ingested", { stopped });
        return okJson(stopped);
      }
      case "perf_agent_health": {
        const sessionId = typeof args.sessionId === "string" ? args.sessionId : undefined;
        return okJson({
          policy: ctx.healthGuard.getPolicy(),
          snapshots: ctx.healthGuard.getLatest(sessionId),
        });
      }
      case "perf_update_health_policy": {
        const policy = ctx.healthGuard.updatePolicy(args);
        ctx.bridge.emit("ingested", { policy });
        return okJson(policy);
      }
      case "perf_list_anomaly_windows": {
        const hostId = typeof args.hostId === "string" ? args.hostId : undefined;
        return okJson(ctx.targetMonitor.listSpikeWindows(hostId));
      }
      case "perf_analyze_spike": {
        const spikeWindowId = requireStr(args.spikeWindowId, "spikeWindowId");
        return okJson(ctx.targetMonitor.analyzeSpikeWindow(spikeWindowId));
      }
      case "perf_get_consolidated_analysis": {
        const hostId = requireStr(args.hostId, "hostId");
        const sessionId = typeof args.sessionId === "string" ? args.sessionId : undefined;
        const sliceIds = Array.isArray(args.sliceIds) ? args.sliceIds.map(String) : undefined;
        const startTime = parseOptionalTimestamp(args.startTime);
        const endTime = parseOptionalTimestamp(args.endTime);
        return okJson(ctx.targetMonitor.getConsolidatedAnalysis({ hostId, sessionId, sliceIds, startTime, endTime }));
      }
      case "perf_submit_ai_conclusion": {
        const verdict = requireStr(args.verdict, "verdict") as AttributionVerdict;
        if (!["code_anomaly", "business_scaling", "mixed"].includes(verdict)) {
          throw new McpError(ErrorCode.InvalidParams, "verdict 必须为 code_anomaly | business_scaling | mixed");
        }
        const summary = requireStr(args.summary, "summary");
        const result = ctx.targetMonitor.submitAiConclusion({
          spikeWindowId: typeof args.spikeWindowId === "string" ? args.spikeWindowId : undefined,
          hostId: typeof args.hostId === "string" ? args.hostId : undefined,
          sessionId: typeof args.sessionId === "string" ? args.sessionId : undefined,
          sliceIds: Array.isArray(args.sliceIds) ? args.sliceIds.map(String) : undefined,
          startTime: parseOptionalTimestamp(args.startTime),
          endTime: parseOptionalTimestamp(args.endTime),
          verdict,
          confidence: typeof args.confidence === "number" ? args.confidence : undefined,
          summary,
          diagnosis: Array.isArray(args.diagnosis) ? args.diagnosis.map(String) : undefined,
          recommendations: Array.isArray(args.recommendations) ? args.recommendations.map(String) : undefined,
          author: typeof args.author === "string" ? args.author : undefined,
        });
        ctx.bridge.emit("ingested", { aiConclusion: result });
        return okJson(result);
      }
      case "perf_list_time_slices": {
        const hostId = typeof args.hostId === "string" ? args.hostId : undefined;
        const sessionId = typeof args.sessionId === "string" ? args.sessionId : undefined;
        const startTime = parseOptionalTimestamp(args.startTime);
        const endTime = parseOptionalTimestamp(args.endTime);
        const page = typeof args.page === "number" ? args.page : 1;
        const pageSize = typeof args.pageSize === "number" ? args.pageSize : 12;
        return okJson(ctx.targetMonitor.listTimeSlices({ hostId, sessionId, startTime, endTime, page, pageSize }));
      }
      case "perf_get_flamegraph_summary": {
        const hostId = typeof args.hostId === "string" ? args.hostId : undefined;
        const sessionId = typeof args.sessionId === "string" ? args.sessionId : undefined;
        const sliceId = typeof args.sliceId === "string" ? args.sliceId : undefined;
        const sliceIds = Array.isArray(args.sliceIds) ? args.sliceIds.map(String) : undefined;
        const startTime = parseOptionalTimestamp(args.startTime);
        const endTime = parseOptionalTimestamp(args.endTime);
        const pid = typeof args.pid === "number" ? args.pid : undefined;
        const spikeWindowId = typeof args.spikeWindowId === "string" ? args.spikeWindowId : undefined;
        const mode = args.mode === "diff" ? "diff" : "normal";
        const res = ctx.targetMonitor.getFlameGraph({
          hostId,
          sessionId,
          sliceId,
          sliceIds,
          startTime,
          endTime,
          pid,
          spikeWindowId,
          mode,
        });
        return okJson({
          activeSliceId: res.activeSliceId,
          sampleCount: res.sampleCount,
          topFunctions: res.topFunctions,
        });
      }
      case "perf_clear_demo": {
        const hostId = typeof args.hostId === "string" ? args.hostId : undefined;
        ctx.targetMonitor.resetHost(hostId);
        if (!hostId) {
          ctx.healthGuard.clearAll();
          ctx.injector.clearSessions(false);
          ctx.injector.clearSimulatedHosts();
        } else {
          ctx.injector.clearSessions(true);
        }
        ctx.bridge.emit("cleared", { hostId: hostId ?? null, timestamp: Date.now() });
        return okJson({ ok: true, clearedHostId: hostId ?? "all" });
      }
      case "perf_get_operation_logs": {
        const hostId = typeof args.hostId === "string" ? args.hostId : undefined;
        const limit = typeof args.limit === "number" ? args.limit : 50;
        return okJson({ logs: ctx.injector.listOpLogs(hostId, limit) });
      }
      case "perf_get_session_logs": {
        const sessionId = requireStr(args.sessionId, "sessionId");
        const tailLines = typeof args.tailLines === "number" ? args.tailLines : 80;
        return okJson(await ctx.injector.getRemoteAgentLog(sessionId, tailLines));
      }
      case "perf_open_dashboard": {
        const base = getDashboardUrl();
        const spike = typeof args.spikeWindowId === "string" ? `?spike=${encodeURIComponent(args.spikeWindowId)}` : "";
        const targetUrl = `${base}${spike}`;
        if (process.env.PERF_INJECT_DESKTOP_MANAGED !== "1") {
          const cmd = process.platform === "win32" ? `start "" "${targetUrl}"` : `xdg-open "${targetUrl}"`;
          exec(cmd, () => {});
        }
        return okJson({ url: targetUrl });
      }
      default:
        throw new McpError(ErrorCode.MethodNotFound, `Unknown tool: ${name}`);
    }
  } catch (error) {
    if (error instanceof McpError) throw error;
    const message = error instanceof Error ? error.message : String(error);
    return { content: [{ type: "text", text: `Error: ${message}` }], isError: true };
  }
}

export function createPerfMcpServer(ctx: PerfInjectContext, getDashboardUrl: () => string): Server {
  const server = new Server(
    { name: "perf-inject", version: "1.0.13" },
    { capabilities: { tools: {}, resources: {} } }
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: [...PERF_TOOL_DEFINITIONS],
  }));

  server.setRequestHandler(ListResourcesRequestSchema, async () => ({
    resources: [...PERF_RESOURCES],
  }));

  server.setRequestHandler(ReadResourceRequestSchema, async (request) => {
    return readPerfResource(ctx, request.params.uri);
  });

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const { name, arguments: rawArgs } = request.params;
    return await executePerfTool(ctx, name, (rawArgs ?? {}) as Record<string, unknown>, getDashboardUrl);
  });

  return server;
}

function parseOptionalTimestamp(val: unknown): number | undefined {
  if (typeof val === "number" && Number.isFinite(val)) return val;
  if (typeof val === "string" && val.trim()) {
    const trimmed = val.trim();
    if (/^\d{10,15}$/.test(trimmed)) {
      const n = Number(trimmed);
      return Number.isFinite(n) ? n : undefined;
    }
    const parsed = Date.parse(trimmed);
    return Number.isFinite(parsed) ? parsed : undefined;
  }
  return undefined;
}

function requireStr(val: unknown, name: string): string {
  if (typeof val !== "string" || !val.trim()) {
    throw new McpError(ErrorCode.InvalidParams, `${name} is required`);
  }
  return val.trim();
}

function okJson(data: unknown) {
  return {
    content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
  };
}

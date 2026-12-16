import http from "node:http";
import path from "node:path";
import { timingSafeEqual } from "node:crypto";
import { fileURLToPath } from "node:url";
import sirv from "sirv";
import { WebSocket, WebSocketServer } from "ws";
import type { PerfInjectContext } from "./runtime.js";
import { executePerfTool, PERF_RESOURCES, PERF_TOOL_DEFINITIONS, readPerfResource } from "./mcp.js";
import { PRESET_AGENT_SOURCES } from "./bundles/bundleManager.js";
import { loadAppSettings, saveAppSettings, type ProxySettings, type UiPreferences } from "./settingsStore.js";
import type {
  AttributionVerdict,
  AutoScriptRule,
  BridgeIngestPayload,
  EnvironmentTier,
  HostProfile,
  InjectionRequest,
} from "./types.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const uiDistPath = path.resolve(__dirname, "..", "ui", "dist");

const serveStatic = sirv(uiDistPath, {
  dev: true,
  single: true,
  setHeaders: (res, pathname) => {
    if (pathname === "/" || pathname.endsWith(".html")) {
      res.setHeader("Cache-Control", "no-cache, no-store, must-revalidate");
    }
  },
});

function isAuthorized(req: http.IncomingMessage, token: string): boolean {
  if (!token) return true;
  const expected = Buffer.from(`Bearer ${token}`, "utf-8");
  const actual = Buffer.from(req.headers.authorization || "", "utf-8");
  if (expected.length !== actual.length) return false;
  return timingSafeEqual(expected, actual);
}

function readJsonBody<T = Record<string, unknown>>(req: http.IncomingMessage, maxBytes = 4 * 1024 * 1024): Promise<T> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (chunk: Buffer | string) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.length;
      if (total > maxBytes) {
        reject(new Error(`Request body exceeds ${maxBytes} bytes`));
        req.destroy();
        return;
      }
      chunks.push(buf);
    });
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf-8").trim();
      if (!raw) {
        resolve({} as T);
        return;
      }
      try {
        resolve(JSON.parse(raw) as T);
      } catch (e) {
        reject(e);
      }
    });
    req.on("error", reject);
  });
}

function parseTimestampParam(raw: string | null | undefined): number | undefined {
  if (!raw || !raw.trim()) return undefined;
  const trimmed = raw.trim();
  if (/^\d{10,15}$/.test(trimmed)) {
    const n = Number(trimmed);
    return Number.isFinite(n) ? n : undefined;
  }
  const ms = Date.parse(trimmed);
  return Number.isFinite(ms) ? ms : undefined;
}

function sendJson(res: http.ServerResponse, status: number, data: unknown) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.end(JSON.stringify(data));
}

export interface StartedHttpServer {
  port: number;
  server: http.Server;
  close: () => Promise<void>;
}

export async function startPerfHttpServer(
  ctx: PerfInjectContext,
  options?: { port?: number; authToken?: string }
): Promise<StartedHttpServer> {
  const targetPort = options?.port ?? Number(process.env.PERF_INJECT_PORT || 14580);
  const authToken = options?.authToken ?? process.env.PERF_INJECT_AUTH_TOKEN?.trim() ?? "";

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || "/", "http://127.0.0.1");
    const pathname = url.pathname;

    if (pathname.startsWith("/api/")) {
      if (!isAuthorized(req, authToken)) {
        sendJson(res, 401, { error: "Unauthorized" });
        return;
      }
      try {
        await handleApiRequest(ctx, req, res, pathname, url);
      } catch (err) {
        const message = err instanceof Error ? err.message : "Internal Server Error";
        sendJson(res, 400, { error: message });
      }
      return;
    }

    serveStatic(req, res, () => {
      res.statusCode = 404;
      res.end("Not Found (Run npm run build:ui first)");
    });
  });

  const port = await listenWithFallback(server, targetPort, 20);
  const wss = new WebSocketServer({ server, path: "/ws" });
  wss.on("error", () => {
    // 防止 WebSocket 异常导致进程崩溃
  });

  const broadcast = (event: string, data: unknown) => {
    const msg = JSON.stringify({ event, data, timestamp: Date.now() });
    for (const client of wss.clients) {
      if (client.readyState === WebSocket.OPEN) {
        client.send(msg);
      }
    }
  };

  const onIngested = (payload: unknown) => {
    broadcast("bridge:ingested", payload);
  };
  const onCleared = (payload: unknown) => {
    broadcast("bridge:cleared", payload);
  };
  const onOpLog = (entry: unknown) => {
    broadcast("bridge:op_log", entry);
  };
  ctx.bridge.on("ingested", onIngested);
  ctx.bridge.on("cleared", onCleared);
  ctx.bridge.on("opLog", onOpLog);

  wss.on("connection", (ws, req) => {
    const reqUrl = new URL(req.url || "/ws", "http://127.0.0.1");
    const wsToken = reqUrl.searchParams.get("token") || "";
    const headerOk = Boolean(req.headers.authorization && isAuthorized(req, authToken));
    const queryOk = (() => {
      if (!authToken) return true;
      const a = Buffer.from(wsToken, "utf-8");
      const b = Buffer.from(authToken, "utf-8");
      return a.length === b.length && timingSafeEqual(a, b);
    })();
    if (authToken && !headerOk && !queryOk) {
      ws.close(4401, "Unauthorized");
      return;
    }
    ws.send(
      JSON.stringify({
        event: "bridge:hello",
        data: {
          hosts: ctx.injector.listHosts(),
          sessions: ctx.injector.listSessions(),
          health: ctx.healthGuard.getLatest(),
          spikes: ctx.targetMonitor.listSpikeWindows(),
        },
      })
    );
  });

  return {
    port,
    server,
    close: () =>
      new Promise((resolve) => {
        ctx.bridge.off("ingested", onIngested);
        ctx.bridge.off("cleared", onCleared);
        ctx.bridge.off("opLog", onOpLog);
        wss.close();
        server.close(() => resolve());
      }),
  };
}

function listenWithFallback(server: http.Server, startPort: number, attempts: number): Promise<number> {
  return new Promise((resolve, reject) => {
    let current = startPort;
    const tryListen = () => {
      const onError = (err: NodeJS.ErrnoException) => {
        server.off("listening", onListening);
        if (err.code === "EADDRINUSE" && current < startPort + attempts) {
          current += 1;
          tryListen();
        } else {
          reject(err);
        }
      };
      const onListening = () => {
        server.off("error", onError);
        const addr = server.address();
        resolve(typeof addr === "object" && addr ? addr.port : current);
      };
      server.once("error", onError);
      server.once("listening", onListening);
      server.listen(current, "127.0.0.1");
    };
    tryListen();
  });
}

async function handleApiRequest(
  ctx: PerfInjectContext,
  req: http.IncomingMessage,
  res: http.ServerResponse,
  pathname: string,
  url: URL
) {
  const method = req.method || "GET";

  if (method === "GET" && pathname === "/api/health") {
    sendJson(res, 200, { ok: true, service: "perf-inject", time: Date.now() });
    return;
  }

  if (method === "GET" && pathname === "/api/system/info") {
    const addr = req.socket.localPort || Number(process.env.PERF_INJECT_PORT || 14580);
    sendJson(res, 200, {
      port: addr,
      bridgeIngestUrl: `http://127.0.0.1:${addr}/api/bridge/ingest`,
      wsUrl: `ws://127.0.0.1:${addr}/ws`,
      bundlesDir: ctx.injector.getBundlesDir(),
      userBundlesDir: ctx.injector.bundleManager.userBundlesDir,
      slicesDir: ctx.targetMonitor.getSlicesRootDir(),
      bundles: ctx.injector.bundleManager.listBundles(),
      mcpEntry: path.resolve(__dirname, "index.js"),
    });
    return;
  }

  // 应用设置与代理管理
  if (method === "GET" && pathname === "/api/settings") {
    sendJson(res, 200, loadAppSettings());
    return;
  }

  if (method === "POST" && pathname === "/api/settings/proxy") {
    const proxy = await readJsonBody<ProxySettings>(req);
    const current = loadAppSettings();
    const saved = saveAppSettings({ ...current, proxy });
    sendJson(res, 200, { settings: saved });
    return;
  }

  if (method === "POST" && pathname === "/api/settings/ui") {
    const ui = await readJsonBody<Partial<UiPreferences>>(req);
    const current = loadAppSettings();
    const saved = saveAppSettings({ ...current, ui: { ...(current.ui ?? {}), ...ui } });
    sendJson(res, 200, { settings: saved });
    return;
  }

  if (method === "POST" && pathname === "/api/settings/proxy/test") {
    const body = await readJsonBody<{ proxy?: ProxySettings; targetUrl?: string }>(req);
    const proxy = body.proxy ?? loadAppSettings().proxy;
    const result = await ctx.injector.bundleManager.testProxy(proxy, body.targetUrl || "https://api.github.com");
    sendJson(res, 200, result);
    return;
  }

  // eBPF Agent 离线包管理
  if (method === "GET" && pathname === "/api/bundles") {
    sendJson(res, 200, {
      bundles: ctx.injector.bundleManager.listBundles(),
      presets: PRESET_AGENT_SOURCES,
      builtinDir: ctx.injector.getBundlesDir(),
      userDir: ctx.injector.bundleManager.userBundlesDir,
    });
    return;
  }

  if (method === "POST" && pathname === "/api/bundles/download") {
    const body = await readJsonBody<{ url: string; filename?: string; proxy?: ProxySettings }>(req);
    const proxy = body.proxy ?? loadAppSettings().proxy;
    const bundle = await ctx.injector.bundleManager.downloadBundle(body.url, body.filename || "", proxy);
    sendJson(res, 200, { bundle });
    return;
  }

  if (method === "POST" && pathname === "/api/bundles/import") {
    const body = await readJsonBody<{ filePath: string }>(req);
    const bundle = ctx.injector.bundleManager.importLocalBundle(body.filePath);
    sendJson(res, 200, { bundle });
    return;
  }

  const bundleDeleteMatch = pathname.match(/^\/api\/bundles\/([^/]+)$/);
  if (method === "DELETE" && bundleDeleteMatch) {
    const name = decodeURIComponent(bundleDeleteMatch[1]);
    const ok = ctx.injector.bundleManager.deleteUserBundle(name);
    sendJson(res, 200, { ok });
    return;
  }

  if (method === "GET" && pathname === "/api/hosts") {
    const env = url.searchParams.get("env") as EnvironmentTier | null;
    sendJson(res, 200, { hosts: ctx.injector.listHosts(env ?? undefined) });
    return;
  }

  if (method === "POST" && pathname === "/api/hosts") {
    const body = await readJsonBody<Omit<HostProfile, "connected">>(req);
    const saved = ctx.injector.upsertHost(body);
    ctx.bridge.emit("ingested", { host: saved });
    sendJson(res, 200, { host: saved });
    return;
  }

  const hostDeleteMatch = pathname.match(/^\/api\/hosts\/([^/]+)$/);
  if (method === "DELETE" && hostDeleteMatch) {
    const hostId = decodeURIComponent(hostDeleteMatch[1]);
    const deleted = ctx.injector.deleteHost(hostId);
    ctx.targetMonitor.resetHost(hostId);
    ctx.healthGuard.clearByHost(hostId);
    ctx.bridge.emit("cleared", { hostId, timestamp: Date.now() });
    sendJson(res, 200, { ok: deleted, hostId });
    return;
  }

  if (method === "POST" && pathname === "/api/preflight") {
    const body = await readJsonBody<{ hostId: string }>(req);
    const report = await ctx.injector.runPreflight(body.hostId);
    sendJson(res, 200, { report });
    return;
  }

  if (method === "GET" && pathname === "/api/containers") {
    const hostId = url.searchParams.get("hostId") || "";
    if (!hostId || !ctx.injector.getHost(hostId)) {
      sendJson(res, 200, { hostId, containers: [] });
      return;
    }
    const containers = await ctx.injector.discoverContainers(hostId);
    sendJson(res, 200, { hostId, containers });
    return;
  }

  if (method === "GET" && pathname === "/api/sessions") {
    sendJson(res, 200, { sessions: ctx.injector.listSessions() });
    return;
  }

  const sessionDeleteMatch = pathname.match(/^\/api\/sessions\/([^/]+)$/);
  if (method === "DELETE" && sessionDeleteMatch) {
    const sessionId = decodeURIComponent(sessionDeleteMatch[1]);
    const hostId = url.searchParams.get("hostId") ?? undefined;
    const ok = ctx.injector.deleteSession(sessionId);
    const deletedSlices = ctx.targetMonitor.deleteSessionData(sessionId, hostId);
    ctx.bridge.emit("ingested", { deletedSessionId: sessionId });
    sendJson(res, 200, { ok: ok || deletedSlices > 0, sessionId, deletedSlices });
    return;
  }

  if (method === "POST" && pathname === "/api/sessions/cleanup-stopped") {
    const body = await readJsonBody<{ hostId?: string }>(req);
    const activeIds = new Set(
      ctx.injector
        .listSessions()
        .filter((s) => (s.status === "running" || s.status === "throttled") && (!body.hostId || s.hostId === body.hostId))
        .map((s) => s.id)
    );
    const stoppedFromInjector = ctx.injector.deleteStoppedSessions(body.hostId);
    const sliceMeta = ctx.targetMonitor.listTimeSlices({ hostId: body.hostId, page: 1, pageSize: 1 });
    const toDelete = new Set<string>(stoppedFromInjector);
    for (const slSess of sliceMeta.sessions) {
      if (!activeIds.has(slSess.sessionId)) {
        toDelete.add(slSess.sessionId);
      }
    }
    let deletedSlices = 0;
    for (const sid of toDelete) {
      deletedSlices += ctx.targetMonitor.deleteSessionData(sid, body.hostId);
    }
    const cleanedSessionIds = Array.from(toDelete);
    ctx.bridge.emit("ingested", { cleanedSessionIds });
    sendJson(res, 200, { ok: true, cleanedSessionIds, deletedSlices });
    return;
  }

  const sessionLogMatch = pathname.match(/^\/api\/sessions\/([^/]+)\/logs$/);
  if (method === "GET" && sessionLogMatch) {
    const sessionId = decodeURIComponent(sessionLogMatch[1]);
    const tail = Number(url.searchParams.get("tail") || "80");
    sendJson(res, 200, await ctx.injector.getRemoteAgentLog(sessionId, tail));
    return;
  }

  if (method === "GET" && pathname === "/api/oplogs") {
    const hostId = url.searchParams.get("hostId") ?? undefined;
    const limit = Number(url.searchParams.get("limit") || "120");
    sendJson(res, 200, { logs: ctx.injector.listOpLogs(hostId, limit) });
    return;
  }

  if (method === "POST" && pathname === "/api/oplogs/clear") {
    const body = await readJsonBody<{ hostId?: string }>(req);
    ctx.injector.clearOpLogs(body.hostId);
    sendJson(res, 200, { ok: true });
    return;
  }

  if (method === "POST" && pathname === "/api/inject") {
    const body = await readJsonBody<InjectionRequest>(req);
    if (body.policyOverride) {
      ctx.healthGuard.updatePolicy(body.policyOverride);
    }
    const session = await ctx.injector.startInjection(body);
    ctx.targetMonitor.configureSessionSlice(session.id, session.sliceDurationSec);
    ctx.bridge.emit("ingested", { session });
    sendJson(res, 200, { session });
    return;
  }

  if (method === "POST" && pathname === "/api/inject/stop") {
    const body = await readJsonBody<{ sessionId: string; cleanup?: boolean }>(req);
    const session = await ctx.injector.stopInjection(body.sessionId, body.cleanup ?? true);
    ctx.bridge.emit("ingested", { stopped: session });
    sendJson(res, 200, { session });
    return;
  }

  if (method === "POST" && pathname === "/api/inject/restart") {
    const body = await readJsonBody<{
      sessionId: string;
      reportIntervalSec?: number;
      sliceDurationSec?: number;
    }>(req);
    const session = await ctx.injector.restartInjection(body.sessionId, {
      reportIntervalSec: body.reportIntervalSec,
      sliceDurationSec: body.sliceDurationSec,
    });
    ctx.targetMonitor.configureSessionSlice(session.id, session.sliceDurationSec);
    ctx.bridge.emit("ingested", { session });
    sendJson(res, 200, { session });
    return;
  }

  if (method === "GET" && pathname === "/api/auto-rules") {
    sendJson(res, 200, { rules: ctx.injector.listAutoRules() });
    return;
  }

  if (method === "POST" && pathname === "/api/auto-rules") {
    const body = await readJsonBody<AutoScriptRule>(req);
    const rule = ctx.injector.upsertAutoRule(body);
    ctx.bridge.emit("ingested", { rule });
    sendJson(res, 200, { rule });
    return;
  }

  // eBPFMessageBridge 数据接收端点（供远端 Agent 或采集器推送）
  if (method === "POST" && pathname === "/api/bridge/ingest") {
    const body = await readJsonBody<BridgeIngestPayload>(req);
    const result = ctx.bridge.ingest(body);
    sendJson(res, 200, result);
    return;
  }

  if (method === "GET" && pathname === "/api/health-guard") {
    const sessionId = url.searchParams.get("sessionId") ?? undefined;
    sendJson(res, 200, {
      policy: ctx.healthGuard.getPolicy(),
      snapshots: ctx.healthGuard.getLatest(sessionId),
    });
    return;
  }

  if (method === "POST" && pathname === "/api/health-guard/policy") {
    const patch = await readJsonBody<Record<string, unknown>>(req);
    const policy = ctx.healthGuard.updatePolicy(patch);
    const current = loadAppSettings();
    saveAppSettings({ ...current, healthPolicy: policy });
    ctx.bridge.emit("ingested", { policy });
    sendJson(res, 200, { policy });
    return;
  }

  if (method === "GET" && pathname === "/api/slices") {
    const hostId = url.searchParams.get("hostId") ?? undefined;
    const sessionId = url.searchParams.get("sessionId") ?? undefined;
    const startTime = parseTimestampParam(url.searchParams.get("startTime"));
    const endTime = parseTimestampParam(url.searchParams.get("endTime"));
    const page = Number(url.searchParams.get("page") || "1");
    const pageSize = Number(url.searchParams.get("pageSize") || "12");
    sendJson(res, 200, ctx.targetMonitor.listTimeSlices({ hostId, sessionId, startTime, endTime, page, pageSize }));
    return;
  }

  if (method === "GET" && pathname === "/api/metrics") {
    const hostId = url.searchParams.get("hostId") ?? undefined;
    const sessionId = url.searchParams.get("sessionId") ?? undefined;
    const sliceId = url.searchParams.get("sliceId") ?? undefined;
    const sliceIdsRaw = url.searchParams.get("sliceIds");
    const sliceIds = sliceIdsRaw ? sliceIdsRaw.split(",").map((s) => s.trim()).filter(Boolean) : undefined;
    const startTime = parseTimestampParam(url.searchParams.get("startTime"));
    const endTime = parseTimestampParam(url.searchParams.get("endTime"));
    const pidRaw = url.searchParams.get("pid");
    const pid = pidRaw ? Number(pidRaw) : undefined;
    const limit = Number(url.searchParams.get("limit") || "180");
    sendJson(res, 200, {
      metrics: ctx.targetMonitor.getMetrics({ hostId, sessionId, sliceId, sliceIds, startTime, endTime, pid, limit }),
    });
    return;
  }

  if (method === "GET" && pathname === "/api/spikes") {
    const hostId = url.searchParams.get("hostId") ?? undefined;
    sendJson(res, 200, { spikes: ctx.targetMonitor.listSpikeWindows(hostId) });
    return;
  }

  const analyzeMatch = pathname.match(/^\/api\/spikes\/([^/]+)\/analyze$/);
  if (method === "GET" && analyzeMatch) {
    const spikeId = decodeURIComponent(analyzeMatch[1]);
    const report = ctx.targetMonitor.analyzeSpikeWindow(spikeId);
    sendJson(res, 200, { report });
    return;
  }

  if (method === "GET" && pathname === "/api/analysis/consolidated") {
    const hostId = url.searchParams.get("hostId") || "";
    const sessionId = url.searchParams.get("sessionId") ?? undefined;
    const sliceIdsRaw = url.searchParams.get("sliceIds");
    const sliceIds = sliceIdsRaw ? sliceIdsRaw.split(",").map((s) => s.trim()).filter(Boolean) : undefined;
    const startTime = parseTimestampParam(url.searchParams.get("startTime"));
    const endTime = parseTimestampParam(url.searchParams.get("endTime"));
    sendJson(res, 200, {
      report: ctx.targetMonitor.getConsolidatedAnalysis({ hostId, sessionId, sliceIds, startTime, endTime }),
    });
    return;
  }

  if (method === "POST" && pathname === "/api/analysis/ai-conclusion") {
    const body = await readJsonBody<{
      spikeWindowId?: string;
      hostId?: string;
      sessionId?: string;
      sliceIds?: string[];
      startTime?: number | string;
      endTime?: number | string;
      verdict: AttributionVerdict;
      confidence?: number;
      summary: string;
      diagnosis?: string[];
      recommendations?: string[];
      author?: string;
    }>(req);
    const result = ctx.targetMonitor.submitAiConclusion({
      ...body,
      startTime: parseTimestampParam(body.startTime !== undefined ? String(body.startTime) : undefined),
      endTime: parseTimestampParam(body.endTime !== undefined ? String(body.endTime) : undefined),
    });
    ctx.bridge.emit("ingested", { aiConclusion: result });
    sendJson(res, 200, result);
    return;
  }

  if (method === "GET" && pathname === "/api/flamegraph") {
    const hostId = url.searchParams.get("hostId") ?? undefined;
    const sessionId = url.searchParams.get("sessionId") ?? undefined;
    const sliceId = url.searchParams.get("sliceId") ?? undefined;
    const sliceIdsRaw = url.searchParams.get("sliceIds");
    const sliceIds = sliceIdsRaw ? sliceIdsRaw.split(",").map((s) => s.trim()).filter(Boolean) : undefined;
    const startTime = parseTimestampParam(url.searchParams.get("startTime"));
    const endTime = parseTimestampParam(url.searchParams.get("endTime"));
    const pidRaw = url.searchParams.get("pid");
    const pid = pidRaw ? Number(pidRaw) : undefined;
    const spikeWindowId = url.searchParams.get("spikeWindowId") ?? undefined;
    const mode = (url.searchParams.get("mode") as "normal" | "diff" | null) ?? "normal";
    const flame = ctx.targetMonitor.getFlameGraph({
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
    sendJson(res, 200, flame);
    return;
  }

  if (method === "POST" && pathname === "/api/demo/simulate-10h") {
    const body = await readJsonBody<{ hostId?: string; scenario?: "code_anomaly" | "business_scaling" }>(req);
    const sim = await ctx.bridge.simulateTenHourScenario(body);
    sendJson(res, 200, sim);
    return;
  }

  if (method === "POST" && pathname === "/api/demo/clear") {
    const body = await readJsonBody<{ hostId?: string; keepHosts?: boolean }>(req);
    ctx.targetMonitor.resetHost(body.hostId);
    if (!body.hostId) {
      ctx.healthGuard.clearAll();
      ctx.injector.clearSessions(false);
      if (!body.keepHosts) {
        ctx.injector.clearSimulatedHosts();
      }
    } else {
      ctx.injector.clearSessions(true);
    }
    ctx.bridge.emit("cleared", { hostId: body.hostId ?? null, timestamp: Date.now() });
    sendJson(res, 200, { ok: true, clearedHostId: body.hostId ?? "all" });
    return;
  }

  // MCP HTTP 代理端点：供外部 perf-inject-bridge 在桌面端运行时共享同一套实时状态
  if (method === "GET" && pathname === "/api/mcp/tools") {
    sendJson(res, 200, { tools: PERF_TOOL_DEFINITIONS });
    return;
  }

  if (method === "GET" && pathname === "/api/mcp/resources") {
    sendJson(res, 200, { resources: PERF_RESOURCES });
    return;
  }

  if (method === "GET" && pathname === "/api/mcp/resource") {
    const uri = url.searchParams.get("uri") || "";
    sendJson(res, 200, readPerfResource(ctx, uri));
    return;
  }

  if (method === "POST" && pathname === "/api/mcp/call") {
    const body = await readJsonBody<{ name: string; arguments?: Record<string, unknown> }>(req);
    const port = req.socket.localPort || Number(process.env.PERF_INJECT_PORT || 14580);
    const result = await executePerfTool(
      ctx,
      body.name,
      body.arguments ?? {},
      () => `http://127.0.0.1:${port}`
    );
    sendJson(res, 200, result);
    return;
  }

  sendJson(res, 404, { error: `Unknown API route: ${method} ${pathname}` });
}

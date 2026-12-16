#!/usr/bin/env node
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ErrorCode,
  ListResourcesRequestSchema,
  ListToolsRequestSchema,
  McpError,
  ReadResourceRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { createPerfInjectContext } from "./runtime.js";
import { startPerfHttpServer } from "./server.js";
import { createPerfMcpServer, PERF_RESOURCES, PERF_TOOL_DEFINITIONS } from "./mcp.js";
import { readActiveDesktopRuntime, type DesktopRuntimeState } from "./desktopRuntime.js";

async function probeDesktopRuntime(rt: DesktopRuntimeState): Promise<boolean> {
  try {
    const res = await fetch(`http://127.0.0.1:${rt.port}/api/health`, {
      headers: { Authorization: `Bearer ${rt.token}` },
      signal: AbortSignal.timeout(1500),
    });
    return res.ok;
  } catch {
    return false;
  }
}

function createDesktopProxyMcpServer(rt: DesktopRuntimeState): Server {
  const server = new Server(
    { name: "perf-inject", version: "1.0.11" },
    { capabilities: { tools: {}, resources: {} } }
  );

  const callDesktop = async <T = unknown>(pathname: string, init?: RequestInit): Promise<T> => {
    const res = await fetch(`http://127.0.0.1:${rt.port}${pathname}`, {
      ...init,
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${rt.token}`,
        ...(init?.headers || {}),
      },
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error((data as { error?: string }).error || `Desktop API error (${res.status})`);
    }
    return data as T;
  };

  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: [...PERF_TOOL_DEFINITIONS],
  }));

  server.setRequestHandler(ListResourcesRequestSchema, async () => ({
    resources: [...PERF_RESOURCES],
  }));

  server.setRequestHandler(ReadResourceRequestSchema, async (request) => {
    const uri = request.params.uri;
    try {
      return await callDesktop(`/api/mcp/resource?uri=${encodeURIComponent(uri)}`);
    } catch (err) {
      throw new McpError(ErrorCode.InvalidParams, err instanceof Error ? err.message : String(err));
    }
  });

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const { name, arguments: rawArgs } = request.params;
    return await callDesktop("/api/mcp/call", {
      method: "POST",
      body: JSON.stringify({ name, arguments: rawArgs ?? {} }),
    });
  });

  return server;
}

async function main() {
  const desktopRt = readActiveDesktopRuntime();
  if (desktopRt && (await probeDesktopRuntime(desktopRt))) {
    // 桌面端正在运行：通过 HTTP+Bearer 桥接到桌面端后台，不占用端口且与 UI 实时联动
    const proxyServer = createDesktopProxyMcpServer(desktopRt);
    const transport = new StdioServerTransport();
    await proxyServer.connect(transport);
    return;
  }

  // 桌面端未运行：独立启动本地上下文 + 容错回退端口 HTTP 服务（不自动塞入假数据）
  const ctx = createPerfInjectContext();

  const httpStarted = await startPerfHttpServer(ctx, {
    port: Number(process.env.PERF_INJECT_PORT || 14580),
  });
  ctx.injector.setLocalBridgeInfo(httpStarted.port, "");

  const mcpServer = createPerfMcpServer(ctx, () => `http://127.0.0.1:${httpStarted.port}`);
  const transport = new StdioServerTransport();
  await mcpServer.connect(transport);
}

main().catch((err) => {
  console.error("[perf-inject-mcp] fatal:", err);
  process.exit(1);
});

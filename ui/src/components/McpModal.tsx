import { useMemo, useState } from "react";
import { Check, Copy, Terminal, X } from "lucide-react";
import type { DesktopBridgeState, SystemInfo } from "../api";

interface McpModalProps {
  open: boolean;
  onClose: () => void;
  desktopState: DesktopBridgeState | null;
  systemInfo: SystemInfo | null;
}

export function McpModal({ open, onClose, desktopState, systemInfo }: McpModalProps) {
  const [copied, setCopied] = useState(false);

  const mcpConfigJson = useMemo(() => {
    const command = desktopState?.mcpCommand ?? "node";
    const args = desktopState
      ? desktopState.mcpArgs
      : [systemInfo?.mcpEntry?.replace(/\\/g, "/") ?? "d:/project/perf-inject/build/index.js"];
    return JSON.stringify(
      {
        mcpServers: {
          "perf-inject": {
            command,
            ...(args.length > 0 ? { args } : {}),
          },
        },
      },
      null,
      2
    );
  }, [desktopState, systemInfo]);

  if (!open) return null;

  const handleCopy = async () => {
    await navigator.clipboard.writeText(mcpConfigJson);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div
      className="modal-backdrop"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <section className="modal-dialog" role="dialog" aria-modal="true">
        <header className="modal-header">
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <Terminal size={18} color="var(--primary)" />
            <div>
              <strong style={{ fontSize: 15 }}>AI MCP 接入配置</strong>
              <div style={{ fontSize: 11.5, color: "var(--muted)" }}>
                桌面端运行时自动桥接共享实时状态（无端口冲突）
              </div>
            </div>
          </div>
          <button className="btn" onClick={onClose} style={{ padding: 6 }}>
            <X size={16} />
          </button>
        </header>

        <div className="modal-body">
          <div className="card">
            <div className="card-title">
              <span>stdio 客户端配置 JSON（Antigravity / Claude / Cursor）</span>
              <button className="btn btn-primary" onClick={() => void handleCopy()}>
                {copied ? <Check size={13.5} /> : <Copy size={13.5} />}
                {copied ? "已复制" : "一键复制"}
              </button>
            </div>
            <pre
              className="mono"
              style={{
                background: "var(--bg)",
                border: "1px solid var(--border)",
                padding: 12,
                borderRadius: 8,
                margin: 0,
                overflowX: "auto",
              }}
            >
              {mcpConfigJson}
            </pre>
          </div>

          <div className="card">
            <div className="card-title">
              <span>可用 MCP 工具与本地 Bridge 端口</span>
              <span className="pill green mono">{systemInfo?.bridgeIngestUrl ?? "http://127.0.0.1:14580/api/bridge/ingest"}</span>
            </div>
            <table className="data-table">
              <thead>
                <tr>
                  <th>MCP Tool</th>
                  <th>能力说明</th>
                </tr>
              </thead>
              <tbody>
                <tr><td className="mono">perf_list_hosts / perf_preflight</td><td>按环境查看主机、执行内核/BTF/权限预检</td></tr>
                <tr><td className="mono">perf_discover_containers</td><td>两级探测容器、内部线程(TID)与语言符号就绪度</td></tr>
                <tr><td className="mono">perf_inject / perf_stop_inject</td><td>AI 模式上传离线包并建立 SSH 反向隧道回传采样</td></tr>
                <tr><td className="mono">perf_agent_health / perf_update_health_policy</td><td>查看与调整防抢占降频/熔断策略</td></tr>
                <tr><td className="mono">perf_list_anomaly_windows / perf_analyze_spike</td><td>检索 10 小时飙升窗口并判定代码异常或业务等比放大</td></tr>
                <tr><td className="mono">perf_get_flamegraph_summary</td><td>获取剪枝后的 Top-N 热点函数调用链</td></tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </div>
  );
}

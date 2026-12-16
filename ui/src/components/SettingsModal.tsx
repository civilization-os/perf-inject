import { useEffect, useState } from "react";
import { Download, FolderOpen, Globe2, Info, ShieldCheck, Trash2, Upload, X } from "lucide-react";
import {
  api,
  type BundleInfo,
  type HealthGuardPolicy,
  type PresetBundleSource,
  type ProxyMode,
  type ProxySettings,
} from "../api";

interface SettingsModalProps {
  open: boolean;
  onClose: () => void;
  appVersion?: string;
  policy: HealthGuardPolicy | null;
  onPolicySaved: (p: HealthGuardPolicy) => void;
  onCleared: () => Promise<void>;
  onBundlesChanged: () => void;
}

type SettingsTab = "proxy" | "bundles" | "guard" | "about";

const SUPPORTED_LANGUAGE_MATRIX = [
  {
    language: "Go",
    level: "原生级 (Full)",
    badge: "green",
    mechanism: ".gopclntab + Frame Pointer",
    tips: "stripped 二进制通常也可直接还原 Go 函数调用链",
  },
  {
    language: "C / C++ / Rust",
    level: "原生级 (Full)",
    badge: "green",
    mechanism: "DWARF (.eh_frame) / Frame Pointer",
    tips: "建议保留调试符号（或开启 -fno-omit-frame-pointer）",
  },
  {
    language: "Python (CPython)",
    level: "解释器级 (Full)",
    badge: "green",
    mechanism: "CPython 3.8–3.12+ 解释器与 C 扩展混合栈",
    tips: "无需修改业务代码即可还原 Python 函数与底层 C 扩展栈",
  },
  {
    language: "Java / Kotlin / Scala",
    level: "参数配合 (Partial)",
    badge: "amber",
    mechanism: "JVM Frame Pointer + JIT perf-map",
    tips: "强烈建议启动加 -XX:+PreserveFramePointer，否则 JIT 栈可能截断",
  },
  {
    language: "Node.js (V8)",
    level: "参数配合 (Partial)",
    badge: "amber",
    mechanism: "V8 perf-<pid>.map + libuv C++ 栈",
    tips: "启动加 --perf-basic-prof 才可完整显示 JS 函数名",
  },
  {
    language: "Ruby / PHP",
    level: "解释器级 (Partial)",
    badge: "amber",
    mechanism: "MRI / Zend 解释器 Unwinder",
    tips: "主流版本可见脚本函数；冷门版本仅见解释器底层 C 栈",
  },
  {
    language: ".NET (CoreCLR)",
    level: "受限支持 (Limited)",
    badge: "red",
    mechanism: "CoreCLR PerfMap + 原生运行时栈",
    tips: "需配 COMPlus_PerfMapEnabled=1 且禁用 W^X 才可见托管方法",
  },
] as const;

function formatBytes(bytes: number): string {
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function SettingsModal({
  open,
  onClose,
  appVersion,
  policy,
  onPolicySaved,
  onCleared,
  onBundlesChanged,
}: SettingsModalProps) {
  const [tab, setTab] = useState<SettingsTab>("proxy");
  const [proxy, setProxy] = useState<ProxySettings>({
    mode: "system",
    url: "",
    bypassRules: "localhost,127.0.0.1",
    username: "",
    password: "",
  });
  const [proxyMsg, setProxyMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [testingProxy, setTestingProxy] = useState(false);

  const [bundles, setBundles] = useState<BundleInfo[]>([]);
  const [presets, setPresets] = useState<PresetBundleSource[]>([]);
  const [userDir, setUserDir] = useState("");
  const [customUrl, setCustomUrl] = useState("");
  const [archFilter, setArchFilter] = useState<"all" | "amd64" | "arm64">("all");
  const [bundleBusy, setBundleBusy] = useState("");

  const [policyDraft, setPolicyDraft] = useState<HealthGuardPolicy | null>(policy);

  useEffect(() => {
    setPolicyDraft(policy);
  }, [policy]);

  const loadData = async () => {
    const [sRes, bRes] = await Promise.all([api.getSettings(), api.getBundles()]);
    setProxy(sRes.proxy);
    setBundles(bRes.bundles);
    setPresets(bRes.presets);
    setUserDir(bRes.userDir);
  };

  useEffect(() => {
    if (open) {
      void loadData();
      setProxyMsg(null);
    }
  }, [open]);

  if (!open) return null;

  const handleSaveProxy = async () => {
    await api.saveProxy(proxy);
    await window.perfInjectDesktop?.applyProxy(proxy);
    setProxyMsg({ ok: true, text: "代理设置已保存并生效" });
  };

  const handleTestProxy = async () => {
    setTestingProxy(true);
    setProxyMsg(null);
    try {
      const res = await api.testProxy(proxy);
      if (res.ok) {
        setProxyMsg({ ok: true, text: `代理连通正常 (${res.latencyMs ?? 0}ms, HTTP ${res.statusCode ?? 200})` });
      } else {
        setProxyMsg({ ok: false, text: res.error || "连接失败" });
      }
    } finally {
      setTestingProxy(false);
    }
  };

  const handleDownloadPreset = async (url: string, name: string) => {
    setBundleBusy(`正在下载 ${name}...`);
    try {
      await api.downloadBundle(url, name, proxy);
      await loadData();
      onBundlesChanged();
    } catch (e) {
      setBundleBusy(`下载失败: ${e instanceof Error ? e.message : String(e)}`);
      return;
    }
    setBundleBusy("");
  };

  const handleImportFile = async () => {
    const filePath = await window.perfInjectDesktop?.pickBundleFile();
    if (!filePath) return;
    setBundleBusy("正在导入本地包...");
    try {
      await api.importBundle(filePath);
      await loadData();
      onBundlesChanged();
    } finally {
      setBundleBusy("");
    }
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
          <div>
            <strong style={{ fontSize: 15 }}>应用设置与 Agent 离线包</strong>
            <div style={{ fontSize: 11.5, color: "var(--muted)" }}>
              管理网络代理、Linux 采集包及 eBPF 健康度防抢占策略
            </div>
          </div>
          <button className="btn" onClick={onClose} style={{ padding: 6 }}>
            <X size={16} />
          </button>
        </header>

        <div style={{ padding: "10px 18px 0", borderBottom: "1px solid var(--border)" }}>
          <div className="segmented">
            <button className={`seg-btn ${tab === "proxy" ? "active" : ""}`} onClick={() => setTab("proxy")}>
              <Globe2 size={13.5} /> 网络代理
            </button>
            <button className={`seg-btn ${tab === "bundles" ? "active" : ""}`} onClick={() => setTab("bundles")}>
              <Download size={13.5} /> Agent 离线包 ({bundles.length})
            </button>
            <button className={`seg-btn ${tab === "guard" ? "active" : ""}`} onClick={() => setTab("guard")}>
              <ShieldCheck size={13.5} /> 看护策略与数据管理
            </button>
            <button className={`seg-btn ${tab === "about" ? "active" : ""}`} onClick={() => setTab("about")}>
              <Info size={13.5} /> 关于与支持语言
            </button>
          </div>
        </div>

        <div className="modal-body">
          {tab === "proxy" && (
            <div className="card">
              <div className="card-title">
                <span>标准网络代理配置</span>
                <span style={{ fontSize: 11, color: "var(--muted)" }}>作用于桌面网络及 Agent 包下载</span>
              </div>

              <div className="segmented" style={{ marginBottom: 12 }}>
                {([
                  ["system", "跟随系统"],
                  ["direct", "直连"],
                  ["fixed", "手动代理"],
                ] as Array<[ProxyMode, string]>).map(([mode, label]) => (
                  <button
                    key={mode}
                    className={`seg-btn ${proxy.mode === mode ? "active" : ""}`}
                    onClick={() => setProxy({ ...proxy, mode })}
                  >
                    {label}
                  </button>
                ))}
              </div>

              {proxy.mode === "fixed" && (
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
                  <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                    <span style={{ fontSize: 11.5, color: "var(--muted)" }}>代理地址 (HTTP / HTTPS / SOCKS5)</span>
                    <input
                      className="input mono"
                      placeholder="http://127.0.0.1:7890"
                      value={proxy.url}
                      onChange={(e) => setProxy({ ...proxy, url: e.target.value })}
                    />
                  </label>
                  <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                    <span style={{ fontSize: 11.5, color: "var(--muted)" }}>绕过规则 (Bypass)</span>
                    <input
                      className="input mono"
                      placeholder="localhost,127.0.0.1,10.*"
                      value={proxy.bypassRules}
                      onChange={(e) => setProxy({ ...proxy, bypassRules: e.target.value })}
                    />
                  </label>
                  <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                    <span style={{ fontSize: 11.5, color: "var(--muted)" }}>用户名（可选）</span>
                    <input
                      className="input"
                      value={proxy.username}
                      onChange={(e) => setProxy({ ...proxy, username: e.target.value })}
                    />
                  </label>
                  <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                    <span style={{ fontSize: 11.5, color: "var(--muted)" }}>密码（可选）</span>
                    <input
                      className="input"
                      type="password"
                      value={proxy.password}
                      onChange={(e) => setProxy({ ...proxy, password: e.target.value })}
                    />
                  </label>
                </div>
              )}

              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginTop: 14, gap: 10, flexWrap: "wrap" }}>
                <div style={{ display: "flex", gap: 8 }}>
                  <button className="btn" onClick={() => void handleTestProxy()} disabled={testingProxy}>
                    {testingProxy ? "测试中..." : "测试代理连通性"}
                  </button>
                  <button className="btn btn-primary" onClick={() => void handleSaveProxy()}>
                    保存并应用代理
                  </button>
                </div>
                {proxyMsg && (
                  <span className={`pill ${proxyMsg.ok ? "green" : "red"}`}>{proxyMsg.text}</span>
                )}
              </div>
            </div>
          )}

          {tab === "bundles" && (
            <>
              <div className="card">
                <div className="card-title">
                  <span>已就绪的 Linux Agent 压缩包</span>
                  {window.perfInjectDesktop?.pickBundleFile && (
                    <button className="btn" onClick={() => void handleImportFile()}>
                      <FolderOpen size={13} /> 从本地导入 (.tar.gz / .zip)
                    </button>
                  )}
                </div>

                {bundleBusy && <div className="pill blue" style={{ marginBottom: 10 }}>{bundleBusy}</div>}

                <table className="data-table">
                  <thead>
                    <tr>
                      <th>压缩包文件名</th>
                      <th>架构</th>
                      <th>大小</th>
                      <th>来源</th>
                      <th>操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {bundles.map((b) => (
                      <tr key={b.name}>
                        <td className="mono">{b.name}</td>
                        <td><span className="pill blue mono">{b.arch}</span></td>
                        <td className="mono">{formatBytes(b.sizeBytes)}</td>
                        <td>
                          <span className={`pill ${b.source === "builtin" ? "green" : "amber"}`}>
                            {b.source === "builtin" ? "内置即用" : "用户导入/下载"}
                          </span>
                        </td>
                        <td>
                          {b.source === "user" && (
                            <button
                              className="btn btn-danger"
                              style={{ padding: "2px 7px" }}
                              onClick={() => void api.deleteBundle(b.name).then(() => { void loadData(); onBundlesChanged(); })}
                            >
                              <Trash2 size={12} /> 删除
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                <div className="mono" style={{ fontSize: 11, color: "var(--muted)", marginTop: 8 }}>
                  用户离线包目录：{userDir}
                </div>
              </div>

              <div className="card">
                <div className="card-title" style={{ flexWrap: "wrap", gap: 8 }}>
                  <span>通过代理下载官方 eBPF 组件（支持 x86_64 与 ARM64）</span>
                  <div className="segmented">
                    <button className={`seg-btn ${archFilter === "all" ? "active" : ""}`} onClick={() => setArchFilter("all")}>
                      全部 ({presets.length})
                    </button>
                    <button className={`seg-btn ${archFilter === "amd64" ? "active" : ""}`} onClick={() => setArchFilter("amd64")}>
                      x86_64 / amd64
                    </button>
                    <button className={`seg-btn ${archFilter === "arm64" ? "active" : ""}`} onClick={() => setArchFilter("arm64")}>
                      ARM64 / aarch64
                    </button>
                  </div>
                </div>
                {presets
                  .filter((p) => archFilter === "all" || p.arch === archFilter)
                  .map((p) => {
                    const installed = bundles.some((b) => b.name === p.name);
                    return (
                      <div
                        key={p.id}
                        style={{
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          gap: 10,
                          padding: "8px 0",
                          borderBottom: "1px solid var(--border)",
                        }}
                      >
                        <div>
                          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                            <span className="mono" style={{ fontWeight: 600 }}>{p.name}</span>
                            <span className={`pill ${p.arch === "arm64" ? "amber" : "blue"} mono`}>{p.arch}</span>
                            {installed && <span className="pill green">已下载</span>}
                          </div>
                          <div style={{ fontSize: 11.5, color: "var(--muted)", marginTop: 2 }}>{p.description}</div>
                        </div>
                        <button className="btn" style={{ whiteSpace: "nowrap" }} onClick={() => void handleDownloadPreset(p.url, p.name)}>
                          <Download size={13} /> {installed ? "重新下载" : "下载"}
                        </button>
                      </div>
                    );
                  })}

                <div style={{ display: "flex", gap: 8, marginTop: 12 }}>
                  <input
                    className="input mono"
                    style={{ flex: 1 }}
                    placeholder="或粘贴自定义 .tar.gz / .zip 下载地址..."
                    value={customUrl}
                    onChange={(e) => setCustomUrl(e.target.value)}
                  />
                  <button
                    className="btn btn-primary"
                    disabled={!customUrl.trim()}
                    onClick={() => void handleDownloadPreset(customUrl.trim(), "")}
                  >
                    <Upload size={13} /> 拉取入库
                  </button>
                </div>
              </div>
            </>
          )}

          {tab === "guard" && (
            <>
              <div className="card">
                <div className="card-title">
                  <span>eBPF 健康度防抢占看护阈值</span>
                  <button
                    className="btn btn-primary"
                    onClick={async () => {
                      if (!policyDraft) return;
                      const res = await api.updateHealthPolicy(policyDraft);
                      onPolicySaved(res.policy);
                    }}
                  >
                    保存策略
                  </button>
                </div>
                {policyDraft && (
                  <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
                    <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                      <span style={{ fontSize: 11.5, color: "var(--muted)" }}>软降频 Agent CPU (%)</span>
                      <input
                        className="input"
                        type="number"
                        step="0.5"
                        value={policyDraft.softAgentCpuPercent}
                        onChange={(e) => setPolicyDraft({ ...policyDraft, softAgentCpuPercent: Number(e.target.value) })}
                      />
                    </label>
                    <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                      <span style={{ fontSize: 11.5, color: "var(--muted)" }}>硬熔断 Agent CPU (%)</span>
                      <input
                        className="input"
                        type="number"
                        step="0.5"
                        value={policyDraft.hardAgentCpuPercent}
                        onChange={(e) => setPolicyDraft({ ...policyDraft, hardAgentCpuPercent: Number(e.target.value) })}
                      />
                    </label>
                    <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                      <span style={{ fontSize: 11.5, color: "var(--muted)" }}>Agent 内存上限 (MB)</span>
                      <input
                        className="input"
                        type="number"
                        value={policyDraft.maxAgentMemMb}
                        onChange={(e) => setPolicyDraft({ ...policyDraft, maxAgentMemMb: Number(e.target.value) })}
                      />
                    </label>
                    <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                      <span style={{ fontSize: 11.5, color: "var(--muted)" }}>宿主机最低保留空闲 (%)</span>
                      <input
                        className="input"
                        type="number"
                        value={policyDraft.minHostIdlePercent}
                        onChange={(e) => setPolicyDraft({ ...policyDraft, minHostIdlePercent: Number(e.target.value) })}
                      />
                    </label>
                  </div>
                )}
              </div>

              <div className="card">
                <div className="card-title">
                  <span>本机采集数据清理</span>
                </div>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <button className="btn btn-danger" onClick={() => void onCleared()}>
                    <Trash2 size={13} /> 清空本机采集切片与缓存
                  </button>
                </div>
              </div>
            </>
          )}

          {tab === "about" && (
            <>
              <div className="card">
                <div className="card-title">
                  <span>关于 PerfInject Desktop</span>
                  <span className="pill green mono">v{appVersion || "1.0.11"}</span>
                </div>
                <p style={{ color: "var(--text-2)", margin: "0 0 10px" }}>
                  面向长周期性能剖析（如 10 小时任务局部飙升归因）的轻量级 eBPF 热注入、健康度防抢占看护、火焰图看板与 AI MCP 桌面工具。
                </p>
                <div className="mono" style={{ fontSize: 11.5, color: "var(--muted)", display: "flex", flexDirection: "column", gap: 4 }}>
                  <span>开源协议：MIT License</span>
                  <span>代码仓库：https://github.com/civilization-os/perf-inject</span>
                </div>
              </div>

              <div className="card">
                <div className="card-title">
                  <span>支持的运行语言与 eBPF 符号还原矩阵</span>
                  <span className="pill blue">共 {SUPPORTED_LANGUAGE_MATRIX.length} 类运行时</span>
                </div>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>语言 / 运行时</th>
                      <th>支持程度</th>
                      <th>栈展开机制</th>
                      <th>生产启动建议</th>
                    </tr>
                  </thead>
                  <tbody>
                    {SUPPORTED_LANGUAGE_MATRIX.map((row) => (
                      <tr key={row.language}>
                        <td><strong>{row.language}</strong></td>
                        <td><span className={`pill ${row.badge}`}>{row.level}</span></td>
                        <td className="mono" style={{ fontSize: 11 }}>{row.mechanism}</td>
                        <td style={{ fontSize: 11.5, color: "var(--muted)" }}>{row.tips}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      </section>
    </div>
  );
}

import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import path from "node:path";
import { getDataDir, type ProxySettings } from "../settingsStore.js";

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

export const PRESET_AGENT_SOURCES: PresetBundleSource[] = [
  {
    id: "parca-agent-amd64",
    name: "parca-agent-static_0.52.1_Linux_x86_64",
    arch: "amd64",
    description: "Parca Agent v0.52.1 官方静态单二进制（eBPF 连续 CPU/GPU 剖析，Linux x86_64）",
    url: "https://github.com/parca-dev/parca-agent/releases/download/v0.52.1/parca-agent-static_0.52.1_Linux_x86_64",
  },
  {
    id: "parca-agent-arm64",
    name: "parca-agent-static_0.52.1_Linux_aarch64",
    arch: "arm64",
    description: "Parca Agent v0.52.1 官方静态单二进制（eBPF 连续 CPU/GPU 剖析，Linux ARM64）",
    url: "https://github.com/parca-dev/parca-agent/releases/download/v0.52.1/parca-agent-static_0.52.1_Linux_aarch64",
  },
  {
    id: "alloy-amd64",
    name: "alloy-linux-amd64.zip",
    arch: "amd64",
    description: "Grafana Alloy v1.23.0 官方包（内置 pyroscope.ebpf 性能剖析器，Linux x86_64）",
    url: "https://github.com/grafana/alloy/releases/download/v1.23.0/alloy-linux-amd64.zip",
  },
  {
    id: "alloy-arm64",
    name: "alloy-linux-arm64.zip",
    arch: "arm64",
    description: "Grafana Alloy v1.23.0 官方包（内置 pyroscope.ebpf 性能剖析器，Linux ARM64）",
    url: "https://github.com/grafana/alloy/releases/download/v1.23.0/alloy-linux-arm64.zip",
  },
  {
    id: "beyla-amd64",
    name: "beyla-linux-amd64-v3.46.0.tar.gz",
    arch: "amd64",
    description: "Grafana Beyla v3.46.0（零侵入 eBPF HTTP/gRPC/SQL 自动追踪与剖析，Linux x86_64）",
    url: "https://github.com/grafana/beyla/releases/download/v3.46.0/beyla-linux-amd64-v3.46.0.tar.gz",
  },
  {
    id: "beyla-arm64",
    name: "beyla-linux-arm64-v3.46.0.tar.gz",
    arch: "arm64",
    description: "Grafana Beyla v3.46.0（零侵入 eBPF HTTP/gRPC/SQL 自动追踪与剖析，Linux ARM64）",
    url: "https://github.com/grafana/beyla/releases/download/v3.46.0/beyla-linux-arm64-v3.46.0.tar.gz",
  },
  {
    id: "pyroscope-amd64",
    name: "pyroscope_2.5.1_linux_amd64.tar.gz",
    arch: "amd64",
    description: "Grafana Pyroscope v2.5.1（持续剖析服务端 / profilecli，Linux x86_64）",
    url: "https://github.com/grafana/pyroscope/releases/download/v2.5.1/pyroscope_2.5.1_linux_amd64.tar.gz",
  },
  {
    id: "pyroscope-arm64",
    name: "pyroscope_2.5.1_linux_arm64.tar.gz",
    arch: "arm64",
    description: "Grafana Pyroscope v2.5.1（持续剖析服务端 / profilecli，Linux ARM64）",
    url: "https://github.com/grafana/pyroscope/releases/download/v2.5.1/pyroscope_2.5.1_linux_arm64.tar.gz",
  },
];

function inferArch(name: string): BundleInfo["arch"] {
  const low = name.toLowerCase();
  if (low.includes("arm64") || low.includes("aarch64")) return "arm64";
  if (low.includes("amd64") || low.includes("x86_64") || low.includes("x64")) return "amd64";
  return "unknown";
}

function sha256File(filePath: string): string {
  const hash = crypto.createHash("sha256");
  hash.update(fs.readFileSync(filePath));
  return hash.digest("hex").slice(0, 16);
}

export class BundleManager {
  public readonly userBundlesDir: string;

  constructor(public readonly builtinBundlesDir: string) {
    this.userBundlesDir = path.join(getDataDir(), "bundles");
  }

  public listBundles(): BundleInfo[] {
    const result: BundleInfo[] = [];
    const seen = new Set<string>();

    const scanDir = (dir: string, source: "builtin" | "user") => {
      if (!fs.existsSync(dir)) return;
      for (const file of fs.readdirSync(dir)) {
        const isArchive = /\.(tar\.gz|tgz|zip)$/i.test(file);
        const isStandaloneBin = /^(parca-agent|alloy|beyla|pyroscope|perf-inject-agent)/i.test(file) && !file.endsWith(".downloading");
        if (!isArchive && !isStandaloneBin) continue;
        if (seen.has(file)) continue;
        const full = path.join(dir, file);
        const stat = fs.statSync(full);
        if (!stat.isFile()) continue;
        seen.add(file);
        result.push({
          name: file,
          arch: inferArch(file),
          sizeBytes: stat.size,
          sha256: sha256File(full),
          source,
          path: full,
        });
      }
    };

    scanDir(this.userBundlesDir, "user");
    scanDir(this.builtinBundlesDir, "builtin");
    return result;
  }

  public resolveBundlePath(preferredName?: string, targetArch?: string): string | null {
    const bundles = this.listBundles();
    if (preferredName) {
      const exact = bundles.find((b) => b.name === preferredName);
      if (exact) return exact.path;
    }
    const normArch = targetArch === "aarch64" || targetArch === "arm64" ? "arm64" : "amd64";
    const archMatch = bundles.find((b) => b.arch === normArch);
    return archMatch?.path ?? bundles[0]?.path ?? null;
  }

  public importLocalBundle(sourceFilePath: string): BundleInfo {
    if (!fs.existsSync(sourceFilePath)) {
      throw new Error(`文件不存在: ${sourceFilePath}`);
    }
    const name = path.basename(sourceFilePath);
    const isArchive = /\.(tar\.gz|tgz|zip)$/i.test(name);
    const isBinary = !path.extname(name) || /^(parca-agent|alloy|beyla|pyroscope|perf-inject-agent)/i.test(name);
    if (!isArchive && !isBinary) {
      throw new Error("仅支持导入 .tar.gz / .tgz / .zip 压缩包或官方静态二进制文件");
    }
    fs.mkdirSync(this.userBundlesDir, { recursive: true });
    const dest = path.join(this.userBundlesDir, name);
    fs.copyFileSync(sourceFilePath, dest);
    const stat = fs.statSync(dest);
    return {
      name,
      arch: inferArch(name),
      sizeBytes: stat.size,
      sha256: sha256File(dest),
      source: "user",
      path: dest,
    };
  }

  public deleteUserBundle(name: string): boolean {
    const target = path.join(this.userBundlesDir, path.basename(name));
    if (!fs.existsSync(target)) return false;
    fs.rmSync(target, { force: true });
    return true;
  }

  public async testProxy(proxy: ProxySettings, targetUrl = "https://api.github.com"): Promise<{
    ok: boolean;
    latencyMs?: number;
    statusCode?: number;
    error?: string;
  }> {
    const started = Date.now();
    try {
      const res = await this.fetchWithProxy(targetUrl, proxy, "HEAD", 8000);
      return {
        ok: res.statusCode < 500,
        statusCode: res.statusCode,
        latencyMs: Date.now() - started,
      };
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  public async downloadBundle(
    urlStr: string,
    filename: string,
    proxy: ProxySettings
  ): Promise<BundleInfo> {
    const safeName = path.basename(filename || new URL(urlStr).pathname.split("/").pop() || "agent.tar.gz");
    fs.mkdirSync(this.userBundlesDir, { recursive: true });
    const dest = path.join(this.userBundlesDir, safeName);
    const tmpDest = `${dest}.downloading`;

    await this.downloadStreamWithRedirects(urlStr, tmpDest, proxy, 5);
    fs.renameSync(tmpDest, dest);

    const stat = fs.statSync(dest);
    return {
      name: safeName,
      arch: inferArch(safeName),
      sizeBytes: stat.size,
      sha256: sha256File(dest),
      source: "user",
      path: dest,
    };
  }

  private resolveEffectiveProxyUrl(proxy: ProxySettings): string | null {
    if (proxy.mode === "direct") return null;
    if (proxy.mode === "fixed") return proxy.url.trim() || null;
    return process.env.HTTPS_PROXY || process.env.https_proxy || process.env.HTTP_PROXY || process.env.http_proxy || null;
  }

  private async openTunnelSocket(targetHost: string, targetPort: number, proxy: ProxySettings, timeoutMs: number): Promise<net.Socket | null> {
    const proxyUrlStr = this.resolveEffectiveProxyUrl(proxy);
    if (!proxyUrlStr) return null;

    const parsed = new URL(proxyUrlStr.includes("://") ? proxyUrlStr : `http://${proxyUrlStr}`);
    const pHost = parsed.hostname;
    const pPort = Number(parsed.port || (parsed.protocol === "https:" ? 443 : 80));

    if (parsed.protocol.startsWith("socks")) {
      throw new Error("Node 后台直连下载暂请填写 HTTP/HTTPS 代理端口（例如 Clash/v2rayN 的 http://127.0.0.1:7890）");
    }

    const authUser = proxy.username || decodeURIComponent(parsed.username || "");
    const authPass = proxy.password || decodeURIComponent(parsed.password || "");

    return await new Promise<net.Socket>((resolve, reject) => {
      const sock = net.connect(pPort, pHost);
      const timer = setTimeout(() => {
        sock.destroy();
        reject(new Error(`连接代理超时 (${pHost}:${pPort})`));
      }, timeoutMs);

      sock.once("error", (e) => {
        clearTimeout(timer);
        reject(e);
      });

      sock.once("connect", () => {
        const lines = [
          `CONNECT ${targetHost}:${targetPort} HTTP/1.1`,
          `Host: ${targetHost}:${targetPort}`,
        ];
        if (authUser) {
          const token = Buffer.from(`${authUser}:${authPass}`).toString("base64");
          lines.push(`Proxy-Authorization: Basic ${token}`);
        }
        lines.push("", "");
        sock.write(lines.join("\r\n"));
      });

      let buf = "";
      const onData = (chunk: Buffer) => {
        buf += chunk.toString("utf-8");
        if (buf.includes("\r\n\r\n")) {
          sock.off("data", onData);
          clearTimeout(timer);
          const statusLine = buf.split("\r\n")[0] || "";
          if (/^HTTP\/1\.[01]\s+200/.test(statusLine)) {
            resolve(sock);
          } else {
            sock.destroy();
            reject(new Error(`代理 CONNECT 拒绝: ${statusLine}`));
          }
        }
      };
      sock.on("data", onData);
    });
  }

  private async fetchWithProxy(
    urlStr: string,
    proxy: ProxySettings,
    method: string,
    timeoutMs: number
  ): Promise<{ statusCode: number; headers: http.IncomingHttpHeaders }> {
    const parsed = new URL(urlStr);
    const isHttps = parsed.protocol === "https:";
    const targetPort = Number(parsed.port || (isHttps ? 443 : 80));
    const tunnel = await this.openTunnelSocket(parsed.hostname, targetPort, proxy, timeoutMs);

    return await new Promise((resolve, reject) => {
      const mod = isHttps ? https : http;
      const req = mod.request(
        {
          hostname: parsed.hostname,
          port: targetPort,
          path: parsed.pathname + parsed.search,
          method,
          headers: { "User-Agent": "PerfInject/0.1.0" },
          ...(tunnel ? { socket: tunnel, createConnection: () => tunnel } : {}),
        },
        (res) => {
          res.resume();
          resolve({ statusCode: res.statusCode ?? 0, headers: res.headers });
        }
      );
      req.setTimeout(timeoutMs, () => {
        req.destroy(new Error("请求超时"));
      });
      req.on("error", reject);
      req.end();
    });
  }

  private async downloadStreamWithRedirects(
    urlStr: string,
    destPath: string,
    proxy: ProxySettings,
    redirectsLeft: number
  ): Promise<void> {
    const parsed = new URL(urlStr);
    const isHttps = parsed.protocol === "https:";
    const targetPort = Number(parsed.port || (isHttps ? 443 : 80));
    const tunnel = await this.openTunnelSocket(parsed.hostname, targetPort, proxy, 15_000);

    await new Promise<void>((resolve, reject) => {
      const mod = isHttps ? https : http;
      const req = mod.request(
        {
          hostname: parsed.hostname,
          port: targetPort,
          path: parsed.pathname + parsed.search,
          method: "GET",
          headers: { "User-Agent": "PerfInject/0.1.0" },
          ...(tunnel ? { socket: tunnel, createConnection: () => tunnel } : {}),
        },
        (res) => {
          const code = res.statusCode ?? 0;
          if (code >= 300 && code < 400 && res.headers.location && redirectsLeft > 0) {
            const nextUrl = new URL(res.headers.location, urlStr).toString();
            res.resume();
            this.downloadStreamWithRedirects(nextUrl, destPath, proxy, redirectsLeft - 1)
              .then(resolve)
              .catch(reject);
            return;
          }
          if (code < 200 || code >= 300) {
            res.resume();
            reject(new Error(`下载失败: HTTP ${code}`));
            return;
          }
          const out = fs.createWriteStream(destPath);
          res.pipe(out);
          out.on("finish", () => out.close(() => resolve()));
          out.on("error", reject);
          res.on("error", reject);
        }
      );
      req.on("error", reject);
      req.end();
    });
  }
}

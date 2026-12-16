import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { AutoScriptRule, HealthGuardPolicy, HostProfile, InjectionSession } from "./types.js";

export type ProxyMode = "system" | "direct" | "fixed";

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

const DEFAULT_PROXY: ProxySettings = {
  mode: "system",
  url: "",
  bypassRules: "localhost,127.0.0.1",
  username: "",
  password: "",
};

const DEFAULT_UI: UiPreferences = {
  theme: "ocean",
  reportIntervalSec: 5,
  sliceDurationSec: 300,
  flameMode: "diff",
};

export function getDataDir(): string {
  const override = process.env.PERF_INJECT_DATA_DIR?.trim();
  return override || path.join(os.homedir(), ".perf-inject");
}

function getSettingsPath(): string {
  return path.join(getDataDir(), "settings.json");
}

function getHostsPath(): string {
  return path.join(getDataDir(), "hosts.json");
}

function getAutoRulesPath(): string {
  return path.join(getDataDir(), "auto-rules.json");
}

function getSessionsPath(): string {
  return path.join(getDataDir(), "sessions.json");
}

/**
 * 原子写入 JSON 配置文件并保留 .bak 备份，防止软件更新/强杀进程时截断损坏用户配置。
 */
export function atomicWriteJson(filePath: string, data: unknown): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const json = JSON.stringify(data, null, 2);
  const tmpPath = `${filePath}.tmp`;
  const bakPath = `${filePath}.bak`;

  fs.writeFileSync(tmpPath, json, "utf-8");
  if (fs.existsSync(filePath)) {
    try {
      const existing = fs.readFileSync(filePath, "utf-8");
      if (existing.trim().length > 0) {
        fs.writeFileSync(bakPath, existing, "utf-8");
      }
    } catch {
      // ignore backup copy error
    }
  }
  fs.renameSync(tmpPath, filePath);
}

export function readJsonWithBackup<T>(filePath: string, fallback: T): T {
  for (const candidate of [filePath, `${filePath}.bak`]) {
    if (!fs.existsSync(candidate)) continue;
    try {
      const raw = fs.readFileSync(candidate, "utf-8");
      if (!raw.trim()) continue;
      return JSON.parse(raw) as T;
    } catch {
      // try backup
    }
  }
  return fallback;
}

export function loadAppSettings(): PersistedAppSettings {
  const raw = readJsonWithBackup<Partial<PersistedAppSettings>>(getSettingsPath(), {});
  return {
    proxy: {
      mode: raw.proxy?.mode === "direct" || raw.proxy?.mode === "fixed" ? raw.proxy.mode : "system",
      url: typeof raw.proxy?.url === "string" ? raw.proxy.url : "",
      bypassRules: typeof raw.proxy?.bypassRules === "string" ? raw.proxy.bypassRules : "localhost,127.0.0.1",
      username: typeof raw.proxy?.username === "string" ? raw.proxy.username : "",
      password: typeof raw.proxy?.password === "string" ? raw.proxy.password : "",
    },
    healthPolicy: raw.healthPolicy,
    ui: {
      theme:
        raw.ui?.theme === "midnight" || raw.ui?.theme === "daylight" || raw.ui?.theme === "ocean"
          ? raw.ui.theme
          : DEFAULT_UI.theme,
      reportIntervalSec:
        typeof raw.ui?.reportIntervalSec === "number" && raw.ui.reportIntervalSec >= 1
          ? raw.ui.reportIntervalSec
          : DEFAULT_UI.reportIntervalSec,
      sliceDurationSec:
        typeof raw.ui?.sliceDurationSec === "number" && raw.ui.sliceDurationSec >= 10
          ? raw.ui.sliceDurationSec
          : DEFAULT_UI.sliceDurationSec,
      flameMode: raw.ui?.flameMode === "normal" ? "normal" : DEFAULT_UI.flameMode,
      selectedHostId: typeof raw.ui?.selectedHostId === "string" ? raw.ui.selectedHostId : undefined,
    },
  };
}

export function saveAppSettings(next: PersistedAppSettings): PersistedAppSettings {
  const current = loadAppSettings();
  const merged: PersistedAppSettings = {
    proxy: next.proxy ?? current.proxy ?? { ...DEFAULT_PROXY },
    healthPolicy: next.healthPolicy ?? current.healthPolicy,
    ui: {
      ...DEFAULT_UI,
      ...(current.ui ?? {}),
      ...(next.ui ?? {}),
    },
  };
  atomicWriteJson(getSettingsPath(), merged);
  return merged;
}

export function loadPersistedHosts(): HostProfile[] {
  const list = readJsonWithBackup<unknown>(getHostsPath(), []);
  if (!Array.isArray(list)) return [];
  return list.map((h) => ({
    ...h,
    connected: h.authType === "simulated" || h.authType === "local",
  })) as HostProfile[];
}

export function savePersistedHosts(hosts: HostProfile[]): void {
  // 不把 simulated 演练主机持久化到磁盘，保持干净
  const realHosts = hosts.filter((h) => h.authType !== "simulated");
  atomicWriteJson(getHostsPath(), realHosts);
}

export function loadPersistedAutoRules(): AutoScriptRule[] {
  const list = readJsonWithBackup<unknown>(getAutoRulesPath(), []);
  return Array.isArray(list) ? (list as AutoScriptRule[]) : [];
}

export function savePersistedAutoRules(rules: AutoScriptRule[]): void {
  atomicWriteJson(getAutoRulesPath(), rules);
}

export function loadPersistedSessions(): InjectionSession[] {
  const list = readJsonWithBackup<unknown>(getSessionsPath(), []);
  if (!Array.isArray(list)) return [];
  // 冷启动/更新重启后，旧进程未重新挂载前标为 stopped，保留历史会话供回溯分片与火焰图
  return (list as InjectionSession[]).map((s) => ({
    ...s,
    status: s.status === "stopped" ? "stopped" : "stopped",
  }));
}

export function savePersistedSessions(sessions: InjectionSession[]): void {
  // 最多保留最近 100 条真实会话（排除 simulated）
  const real = sessions.filter((s) => !s.triggeredBy?.includes("10h-演练")).slice(0, 100);
  atomicWriteJson(getSessionsPath(), real);
}

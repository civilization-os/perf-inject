import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { HealthGuardPolicy, HostProfile } from "./types.js";

export type ProxyMode = "system" | "direct" | "fixed";

export interface ProxySettings {
  mode: ProxyMode;
  url: string;
  bypassRules: string;
  username: string;
  password: string;
}

export interface PersistedAppSettings {
  proxy: ProxySettings;
  healthPolicy?: Partial<HealthGuardPolicy>;
}

const DEFAULT_PROXY: ProxySettings = {
  mode: "system",
  url: "",
  bypassRules: "localhost,127.0.0.1",
  username: "",
  password: "",
};

export function getDataDir(): string {
  return path.join(os.homedir(), ".perf-inject");
}

function getSettingsPath(): string {
  return path.join(getDataDir(), "settings.json");
}

function getHostsPath(): string {
  return path.join(getDataDir(), "hosts.json");
}

export function loadAppSettings(): PersistedAppSettings {
  const filePath = getSettingsPath();
  if (!fs.existsSync(filePath)) {
    return { proxy: { ...DEFAULT_PROXY } };
  }
  try {
    const raw = JSON.parse(fs.readFileSync(filePath, "utf-8")) as Partial<PersistedAppSettings>;
    return {
      proxy: {
        mode: raw.proxy?.mode === "direct" || raw.proxy?.mode === "fixed" ? raw.proxy.mode : "system",
        url: typeof raw.proxy?.url === "string" ? raw.proxy.url : "",
        bypassRules: typeof raw.proxy?.bypassRules === "string" ? raw.proxy.bypassRules : "localhost,127.0.0.1",
        username: typeof raw.proxy?.username === "string" ? raw.proxy.username : "",
        password: typeof raw.proxy?.password === "string" ? raw.proxy.password : "",
      },
      healthPolicy: raw.healthPolicy,
    };
  } catch {
    return { proxy: { ...DEFAULT_PROXY } };
  }
}

export function saveAppSettings(next: PersistedAppSettings): PersistedAppSettings {
  fs.mkdirSync(getDataDir(), { recursive: true });
  fs.writeFileSync(getSettingsPath(), JSON.stringify(next, null, 2), "utf-8");
  return next;
}

export function loadPersistedHosts(): HostProfile[] {
  const filePath = getHostsPath();
  if (!fs.existsSync(filePath)) return [];
  try {
    const list = JSON.parse(fs.readFileSync(filePath, "utf-8"));
    if (!Array.isArray(list)) return [];
    return list.map((h) => ({
      ...h,
      connected: h.authType === "simulated" || h.authType === "local",
    })) as HostProfile[];
  } catch {
    return [];
  }
}

export function savePersistedHosts(hosts: HostProfile[]): void {
  fs.mkdirSync(getDataDir(), { recursive: true });
  // 不把 simulated 演练主机持久化到磁盘，保持干净
  const realHosts = hosts.filter((h) => h.authType !== "simulated");
  fs.writeFileSync(getHostsPath(), JSON.stringify(realHosts, null, 2), "utf-8");
}

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export interface DesktopRuntimeState {
  pid: number;
  port: number;
  token: string;
  startedAt: number;
}

export function getRuntimeDir(): string {
  const override = process.env.PERF_INJECT_DATA_DIR?.trim();
  return override || path.join(os.homedir(), ".perf-inject");
}

export function getRuntimeFilePath(): string {
  return path.join(getRuntimeDir(), "desktop-runtime.json");
}

export function writeDesktopRuntimeState(state: DesktopRuntimeState): void {
  fs.mkdirSync(getRuntimeDir(), { recursive: true });
  fs.writeFileSync(getRuntimeFilePath(), JSON.stringify(state, null, 2), "utf-8");
}

export function clearDesktopRuntimeState(expectedPid?: number): void {
  const filePath = getRuntimeFilePath();
  if (!fs.existsSync(filePath)) return;
  try {
    if (expectedPid !== undefined) {
      const current = JSON.parse(fs.readFileSync(filePath, "utf-8")) as Partial<DesktopRuntimeState>;
      if (current.pid !== expectedPid) return;
    }
    fs.rmSync(filePath, { force: true });
  } catch {
    // ignore
  }
}

export function isProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

export function readActiveDesktopRuntime(): DesktopRuntimeState | null {
  const filePath = getRuntimeFilePath();
  if (!fs.existsSync(filePath)) return null;
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf-8")) as Partial<DesktopRuntimeState>;
    if (
      typeof parsed.pid !== "number" ||
      typeof parsed.port !== "number" ||
      typeof parsed.token !== "string" ||
      !parsed.token
    ) {
      return null;
    }
    if (!isProcessAlive(parsed.pid)) {
      return null;
    }
    return {
      pid: parsed.pid,
      port: parsed.port,
      token: parsed.token,
      startedAt: typeof parsed.startedAt === "number" ? parsed.startedAt : Date.now(),
    };
  } catch {
    return null;
  }
}

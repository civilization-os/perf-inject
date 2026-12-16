import { app, BrowserWindow, dialog, ipcMain, Menu, nativeImage, session, shell, Tray, utilityProcess } from "electron";
import type { ProxyConfig, UtilityProcess } from "electron";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_NAME = "PerfInject Desktop";
const DEFAULT_PORT = 14580;

const DATA_DIR = path.join(os.homedir(), ".perf-inject");
const RUNTIME_FILE = path.join(DATA_DIR, "desktop-runtime.json");
const SETTINGS_FILE = path.join(DATA_DIR, "settings.json");

function writeRuntimeState(port: number, token: string) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(
    RUNTIME_FILE,
    JSON.stringify({ pid: process.pid, port, token, startedAt: Date.now() }, null, 2),
    "utf-8"
  );
}

function clearRuntimeState() {
  try {
    if (!fs.existsSync(RUNTIME_FILE)) return;
    const raw = JSON.parse(fs.readFileSync(RUNTIME_FILE, "utf-8")) as { pid?: number };
    if (raw.pid === process.pid) {
      fs.rmSync(RUNTIME_FILE, { force: true });
    }
  } catch {
    // ignore
  }
}

async function applyElectronProxy(proxy?: { mode?: string; url?: string; bypassRules?: string }) {
  try {
    const mode = proxy?.mode || "system";
    let config: ProxyConfig = { mode: "system" };
    if (mode === "direct") {
      config = { mode: "direct" };
    } else if (mode === "fixed" && proxy?.url?.trim()) {
      config = {
        mode: "fixed_servers",
        proxyRules: proxy.url.trim(),
        proxyBypassRules: proxy.bypassRules?.trim() || "localhost,127.0.0.1",
      };
    }
    await session.defaultSession.setProxy(config);
  } catch {
    // ignore invalid proxy rules during live typing
  }
}

function readInitialProxy() {
  try {
    if (!fs.existsSync(SETTINGS_FILE)) return undefined;
    const raw = JSON.parse(fs.readFileSync(SETTINGS_FILE, "utf-8")) as { proxy?: { mode?: string; url?: string; bypassRules?: string } };
    return raw.proxy;
  } catch {
    return undefined;
  }
}

app.setName(APP_NAME);

let mainWindow: BrowserWindow | null = null;
let tray: Tray | null = null;
let coreProcess: UtilityProcess | null = null;
let corePort = DEFAULT_PORT;
let isShuttingDown = false;
let forceQuit = false;
let shownTrayHint = false;
const authToken = crypto.randomBytes(24).toString("hex");

const hasLock = app.requestSingleInstanceLock();
if (!hasLock) {
  app.quit();
  process.exit(0);
}

app.on("second-instance", () => {
  if (mainWindow) {
    if (mainWindow.isMinimized()) mainWindow.restore();
    mainWindow.show();
    mainWindow.focus();
  }
});

function startCoreDaemon(): Promise<number> {
  return new Promise((resolve, reject) => {
    const daemonScript = path.join(app.getAppPath(), "build", "daemon.js");
    const bundlesDir = app.isPackaged
      ? path.join(process.resourcesPath, "bundles")
      : path.resolve(app.getAppPath(), "bundles");

    const child = utilityProcess.fork(daemonScript, [], {
      env: {
        ...process.env,
        PERF_INJECT_PORT: String(DEFAULT_PORT),
        PERF_INJECT_AUTH_TOKEN: authToken,
        PERF_INJECT_DESKTOP_MANAGED: "1",
        PERF_INJECT_BUNDLES_DIR: bundlesDir,
      },
      serviceName: "PerfInject Core Daemon",
      stdio: "pipe",
    });

    coreProcess = child;
    let settled = false;
    let stderrLog = "";

    const finishReady = (port: number) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      corePort = port;
      resolve(port);
    };

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        reject(new Error(`Core daemon startup timeout.\n${stderrLog}`));
      }
    }, 15_000);

    child.stdout?.on("data", (chunk: Buffer) => {
      const text = chunk.toString("utf-8");
      const match = text.match(/READY port=(\d+)/);
      if (match) {
        finishReady(Number(match[1]));
      }
    });

    child.stderr?.on("data", (chunk: Buffer) => {
      stderrLog += chunk.toString("utf-8");
    });

    child.on("message", (msg: unknown) => {
      if (
        typeof msg === "object" &&
        msg !== null &&
        (msg as { type?: string }).type === "ready"
      ) {
        const port = Number((msg as { port?: number }).port || DEFAULT_PORT);
        finishReady(port);
      }
    });

    child.on("exit", (code) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error(`Core daemon exited prematurely (code=${code}).\n${stderrLog}`));
      }
      coreProcess = null;
    });
  });
}

function attachTokenInjector(port: number) {
  session.defaultSession.webRequest.onBeforeSendHeaders(
    { urls: [`http://127.0.0.1:${port}/api/*`, `ws://127.0.0.1:${port}/*`] },
    (details, callback) => {
      details.requestHeaders["Authorization"] = `Bearer ${authToken}`;
      callback({ requestHeaders: details.requestHeaders });
    }
  );
}

function showMainWindow() {
  if (!mainWindow) {
    createMainWindow(corePort);
    return;
  }
  if (mainWindow.isMinimized()) mainWindow.restore();
  mainWindow.show();
  mainWindow.focus();
}

function createSystemTray(port: number) {
  if (tray) return;
  const icoPath = app.isPackaged
    ? path.join(process.resourcesPath, "icon.ico")
    : path.resolve(__dirname, "..", "desktop", "resources", "icon.ico");
  const pngPath = app.isPackaged
    ? path.join(process.resourcesPath, "icon.png")
    : path.resolve(__dirname, "..", "desktop", "resources", "icon.png");

  const chosen = fs.existsSync(icoPath) ? icoPath : pngPath;
  let trayImage = nativeImage.createFromPath(chosen);
  if (process.platform === "win32" && !chosen.endsWith(".ico")) {
    trayImage = trayImage.resize({ width: 16, height: 16 });
  }

  tray = new Tray(trayImage);
  tray.setToolTip(`PerfInject Desktop v${app.getVersion()} · eBPF 采集与 MCP 运行中 (:${port})`);

  const contextMenu = Menu.buildFromTemplate([
    {
      label: `PerfInject Desktop v${app.getVersion()} (:${port})`,
      enabled: false,
    },
    { type: "separator" },
    {
      label: "打开主工作台",
      click: () => showMainWindow(),
    },
    {
      label: "隐藏到后台持续采集",
      click: () => mainWindow?.hide(),
    },
    {
      label: "打开本地数据与分片目录",
      click: () => {
        fs.mkdirSync(DATA_DIR, { recursive: true });
        void shell.openPath(DATA_DIR);
      },
    },
    { type: "separator" },
    {
      label: "退出 PerfInject Desktop",
      click: () => {
        forceQuit = true;
        app.quit();
      },
    },
  ]);

  tray.setContextMenu(contextMenu);
  tray.on("click", () => showMainWindow());
  tray.on("double-click", () => showMainWindow());
}

function createMainWindow(port: number) {
  const preloadPath = path.join(__dirname, "preload.cjs");
  const iconPath = app.isPackaged
    ? path.join(process.resourcesPath, "icon.png")
    : path.resolve(__dirname, "..", "desktop", "resources", "icon.png");

  mainWindow = new BrowserWindow({
    width: 1440,
    height: 920,
    minWidth: 1120,
    minHeight: 720,
    title: APP_NAME,
    icon: iconPath,
    backgroundColor: "#080e18",
    autoHideMenuBar: true,
    titleBarStyle: "hidden",
    titleBarOverlay: {
      color: "#0b131c",
      symbolColor: "#dce6ee",
      height: 42,
    },
    show: true,
    webPreferences: {
      preload: preloadPath,
      contextIsolation: true,
      nodeIntegration: false,
    },
  });

  mainWindow.loadURL(`http://127.0.0.1:${port}/`);
  mainWindow.on("close", (ev) => {
    if (!forceQuit && tray) {
      ev.preventDefault();
      mainWindow?.hide();
      if (!shownTrayHint && process.platform === "win32") {
        shownTrayHint = true;
        try {
          tray.displayBalloon({
            title: "PerfInject 已最小化到托盘",
            content: "eBPF 持续采集与 MCP 服务仍在后台运行，点击右下角图标可随时恢复窗口。",
          });
        } catch {
          // ignore
        }
      }
    }
  });
  mainWindow.on("closed", () => {
    mainWindow = null;
  });
}

ipcMain.handle("desktop:get-state", () => {
  const bridgeCmdPath = path.join(path.dirname(process.execPath), "perf-inject-bridge.cmd");
  const devIndexPath = path.join(app.getAppPath(), "build", "index.js");
  return {
    desktop: true,
    packaged: app.isPackaged,
    port: corePort,
    version: app.getVersion(),
    bridgePath: app.isPackaged ? bridgeCmdPath : devIndexPath,
    mcpCommand: app.isPackaged ? bridgeCmdPath : "node",
    mcpArgs: app.isPackaged ? [] : [devIndexPath],
    wsToken: authToken,
  };
});

ipcMain.handle("desktop:apply-proxy", async (_ev, proxy) => {
  await applyElectronProxy(proxy);
  return { ok: true };
});

ipcMain.handle("desktop:pick-bundle-file", async () => {
  if (!mainWindow) return null;
  const res = await dialog.showOpenDialog(mainWindow, {
    title: "选择 eBPF Agent 压缩包 (.tar.gz / .zip)",
    filters: [{ name: "Agent 压缩包", extensions: ["gz", "tgz", "zip"] }],
    properties: ["openFile"],
  });
  return res.canceled ? null : res.filePaths[0] ?? null;
});

ipcMain.handle("desktop:set-titlebar-theme", (_ev, overlay: { color?: string; symbolColor?: string }) => {
  if (!mainWindow || mainWindow.isDestroyed()) return;
  if (typeof overlay?.color === "string" && typeof overlay?.symbolColor === "string") {
    try {
      mainWindow.setTitleBarOverlay({ color: overlay.color, symbolColor: overlay.symbolColor, height: 42 });
    } catch {
      // ignore
    }
  }
});

app.whenReady().then(async () => {
  Menu.setApplicationMenu(null);
  await applyElectronProxy(readInitialProxy());
  try {
    const port = await startCoreDaemon();
    writeRuntimeState(port, authToken);
    attachTokenInjector(port);
    createSystemTray(port);
    createMainWindow(port);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.error("[desktop] failed to boot:", msg);
    dialog.showErrorBox("PerfInject Desktop 启动失败", msg);
    app.quit();
  }
});

app.on("before-quit", () => {
  forceQuit = true;
  if (isShuttingDown) return;
  isShuttingDown = true;
  try {
    tray?.destroy();
    tray = null;
  } catch {
    // ignore
  }
  clearRuntimeState();
  try {
    coreProcess?.postMessage({ type: "shutdown" });
    setTimeout(() => {
      try {
        coreProcess?.kill();
      } catch {
        // ignore
      }
    }, 300);
  } catch {
    // ignore
  }
});

app.on("window-all-closed", () => {
  if (forceQuit && process.platform !== "darwin") {
    app.quit();
  }
});

import { contextBridge, ipcRenderer } from "electron";

contextBridge.exposeInMainWorld("perfInjectDesktop", {
  getState: () => ipcRenderer.invoke("desktop:get-state"),
  applyProxy: (proxy: {
    mode: "system" | "direct" | "fixed";
    url: string;
    bypassRules: string;
  }) => ipcRenderer.invoke("desktop:apply-proxy", proxy),
  pickBundleFile: () => ipcRenderer.invoke("desktop:pick-bundle-file"),
  setTitleBarTheme: (overlay: { color: string; symbolColor: string }) =>
    ipcRenderer.invoke("desktop:set-titlebar-theme", overlay),
});

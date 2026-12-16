import { createPerfInjectContext } from "./runtime.js";
import { startPerfHttpServer } from "./server.js";

interface ElectronParentPort {
  postMessage(message: unknown): void;
  on(event: "message", listener: (event: { data?: unknown }) => void): void;
}

type UtilityProcessWithParentPort = NodeJS.Process & {
  parentPort?: ElectronParentPort | null;
};

async function main() {
  const ctx = createPerfInjectContext();
  const authToken = process.env.PERF_INJECT_AUTH_TOKEN || "";

  const started = await startPerfHttpServer(ctx, {
    port: Number(process.env.PERF_INJECT_PORT || 14580),
    authToken,
  });

  ctx.injector.setLocalBridgeInfo(started.port, authToken);

  const parentPort = (process as UtilityProcessWithParentPort).parentPort;
  if (parentPort) {
    parentPort.postMessage({ type: "ready", port: started.port });
  } else if (typeof process.send === "function") {
    process.send({ type: "ready", port: started.port });
  }

  console.log(`[perf-inject-daemon] READY port=${started.port}`);

  let shuttingDown = false;
  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    await started.close();
    process.exit(0);
  };

  parentPort?.on("message", (event) => {
    const data = event.data as { type?: string } | undefined;
    if (data?.type === "shutdown") {
      void shutdown();
    }
  });
  process.on("SIGTERM", () => void shutdown());
  process.on("SIGINT", () => void shutdown());
}

main().catch((err) => {
  console.error("[perf-inject-daemon] fatal:", err);
  process.exit(1);
});

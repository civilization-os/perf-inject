import { EbpfInjector } from "./injector/ebpfInjector.js";
import { HealthGuard } from "./guardrail/healthGuard.js";
import { TargetMonitor } from "./monitor/targetMonitor.js";
import { EbpfMessageBridge } from "./bridge/ebpfMessageBridge.js";
import { loadAppSettings } from "./settingsStore.js";

export interface PerfInjectContext {
  injector: EbpfInjector;
  healthGuard: HealthGuard;
  targetMonitor: TargetMonitor;
  bridge: EbpfMessageBridge;
}

export function createPerfInjectContext(bundlesDir?: string, slicesRootDir?: string): PerfInjectContext {
  const injector = new EbpfInjector(bundlesDir);
  const healthGuard = new HealthGuard();
  const saved = loadAppSettings();
  if (saved.healthPolicy) {
    healthGuard.updatePolicy(saved.healthPolicy);
  }
  const targetMonitor = new TargetMonitor(slicesRootDir);
  const bridge = new EbpfMessageBridge(injector, healthGuard, targetMonitor);
  return { injector, healthGuard, targetMonitor, bridge };
}

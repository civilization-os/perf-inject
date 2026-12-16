import type { LanguageProbeResult, SupportedLanguage } from "../types.js";

export interface RawProcessFingerprint {
  comm: string;
  cmdline: string;
  mapsSnippet?: string;
  hasGopclntab?: boolean;
  hasEhFrame?: boolean;
  hasPerfMap?: boolean;
}

/**
 * 基于命令行、进程名、内存映射和 ELF 节区信息识别目标进程运行语言及 eBPF 符号化就绪度。
 */
export function detectProcessLanguage(input: RawProcessFingerprint): LanguageProbeResult {
  const cmd = `${input.comm} ${input.cmdline}`.toLowerCase();
  const maps = (input.mapsSnippet ?? "").toLowerCase();

  let language: SupportedLanguage = "unknown";

  if (input.hasGopclntab || /\bgo\b/.test(cmd) || maps.includes("go.buildinfo")) {
    language = "go";
  } else if (cmd.includes("java") || maps.includes("libjvm.so")) {
    language = "java";
  } else if (cmd.includes("python") || cmd.includes("uvicorn") || cmd.includes("gunicorn") || maps.includes("libpython")) {
    language = "python";
  } else if (cmd.includes("node") || cmd.includes("next-server") || maps.includes("libnode")) {
    language = "nodejs";
  } else if (cmd.includes("dotnet") || maps.includes("libcoreclr.so")) {
    language = "dotnet";
  } else if (cmd.includes("ruby") || maps.includes("libruby")) {
    language = "ruby";
  } else if (cmd.includes("php") || cmd.includes("php-fpm")) {
    language = "php";
  } else if (cmd.includes("rust") || cmd.includes("cargo") || maps.includes("libstd-")) {
    language = "rust";
  } else if (input.hasEhFrame || maps.includes("libstdc++.so") || maps.includes("libc.so")) {
    language = "cpp";
  }

  switch (language) {
    case "go":
      return {
        language: "go",
        readiness: "full",
        mechanism: ".gopclntab + Frame Pointer 原生展开",
        warnings: [],
        recommendedFlags: [],
      };

    case "python":
      return {
        language: "python",
        readiness: "full",
        mechanism: "CPython 解释器栈 + 原生 C 扩展混合展开",
        warnings: [],
        recommendedFlags: [],
      };

    case "java": {
      const hasPreserveFp = input.cmdline.includes("PreserveFramePointer");
      const hasPerfMap = Boolean(input.hasPerfMap);
      const warnings: string[] = [];
      const recommendedFlags: string[] = [];
      if (!hasPreserveFp) {
        warnings.push("未检测到 -XX:+PreserveFramePointer，JIT 内联调用栈可能截断");
        recommendedFlags.push("-XX:+PreserveFramePointer");
      }
      if (!hasPerfMap && !hasPreserveFp) {
        warnings.push("缺少 perf-map 符号映射时部分 JIT 方法仅显示地址偏移");
      }
      return {
        language: "java",
        readiness: hasPreserveFp ? "full" : "partial",
        mechanism: hasPreserveFp ? "JVM Frame Pointer + JIT 符号映射" : "JVM 栈展开（受限于未保留帧指针）",
        warnings,
        recommendedFlags,
      };
    }

    case "nodejs": {
      const hasPerfBasicProf = input.cmdline.includes("--perf-basic-prof");
      const warnings: string[] = [];
      const recommendedFlags: string[] = [];
      if (!hasPerfBasicProf && !input.hasPerfMap) {
        warnings.push("未开启 --perf-basic-prof，仅能看到 V8/libuv C++ 栈，JS 函数名将缺失");
        recommendedFlags.push("--perf-basic-prof");
      }
      return {
        language: "nodejs",
        readiness: hasPerfBasicProf || input.hasPerfMap ? "full" : "partial",
        mechanism: hasPerfBasicProf || input.hasPerfMap ? "V8 perf-<pid>.map + 原生栈" : "仅 V8 原生 C++ 栈",
        warnings,
        recommendedFlags,
      };
    }

    case "cpp":
    case "rust": {
      const hasDwarf = input.hasEhFrame !== false;
      return {
        language,
        readiness: hasDwarf ? "full" : "partial",
        mechanism: hasDwarf ? "DWARF (.eh_frame) / Frame Pointer 展开" : "无调试符号（仅可见导出符号与偏移）",
        warnings: hasDwarf ? [] : ["二进制可能已被完全 strip，建议保留 .debug 或开启 -fno-omit-frame-pointer"],
        recommendedFlags: hasDwarf ? [] : ["-fno-omit-frame-pointer", "-g"],
      };
    }

    case "ruby":
    case "php":
      return {
        language,
        readiness: "partial",
        mechanism: `${language.toUpperCase()} 解释器 Unwinder（依赖主流运行时版本）`,
        warnings: ["若解释器版本较冷门，可能仅可见解释器底层 C 调用栈"],
        recommendedFlags: [],
      };

    case "dotnet": {
      const hasPerfMap = Boolean(input.hasPerfMap);
      return {
        language: "dotnet",
        readiness: hasPerfMap ? "partial" : "limited",
        mechanism: hasPerfMap ? "CoreCLR PerfMap + 原生栈" : "CoreCLR 运行时 C++ 栈",
        warnings: hasPerfMap ? [] : ["需配置 COMPlus_PerfMapEnabled=1 与 DOTNET_EnableWriteXorExecute=0 才可映射托管方法"],
        recommendedFlags: hasPerfMap ? [] : ["COMPlus_PerfMapEnabled=1", "DOTNET_EnableWriteXorExecute=0"],
      };
    }

    default:
      return {
        language: "unknown",
        readiness: "limited",
        mechanism: "通用内核/原生栈采样",
        warnings: ["未识别具体运行时，按通用原生二进制采样"],
        recommendedFlags: [],
      };
  }
}

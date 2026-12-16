import zlib from "node:zlib";
import type {
  AttributionVerdict,
  FlameNode,
  FoldedStackEntry,
  ProfileDiffEntry,
  TopFunctionStat,
} from "../types.js";

/**
 * 轻量级 pprof (perftools.profiles.Profile) Wire Decoder。
 * 支持直接解码标准 gzip 压缩的 .pprof.pb.gz，也支持解析折叠栈文本。
 */
interface RawSample {
  locationIds: bigint[];
  values: bigint[];
}

interface RawLocation {
  id: bigint;
  mappingId: bigint;
  lineFunctionIds: bigint[];
}

interface RawFunction {
  id: bigint;
  nameIdx: bigint;
  filenameIdx: bigint;
}

interface RawMapping {
  id: bigint;
  filenameIdx: bigint;
}

function readVarint(buf: Buffer, offset: number): { value: bigint; next: number } {
  let result = 0n;
  let shift = 0n;
  let pos = offset;
  while (pos < buf.length) {
    const byte = BigInt(buf[pos++]);
    result |= (byte & 0x7fn) << shift;
    if ((byte & 0x80n) === 0n) {
      return { value: result, next: pos };
    }
    shift += 7n;
  }
  throw new Error("Unexpected EOF while reading protobuf varint");
}

function skipField(buf: Buffer, offset: number, wireType: number): number {
  switch (wireType) {
    case 0:
      return readVarint(buf, offset).next;
    case 1:
      return offset + 8;
    case 2: {
      const len = Number(readVarint(buf, offset).value);
      const lenEnd = readVarint(buf, offset).next;
      return lenEnd + len;
    }
    case 5:
      return offset + 4;
    default:
      throw new Error(`Unsupported protobuf wireType: ${wireType}`);
  }
}

function parsePackedVarints(buf: Buffer): bigint[] {
  const values: bigint[] = [];
  let pos = 0;
  while (pos < buf.length) {
    const { value, next } = readVarint(buf, pos);
    values.push(value);
    pos = next;
  }
  return values;
}

function decodeLine(buf: Buffer): bigint {
  let pos = 0;
  let functionId = 0n;
  while (pos < buf.length) {
    const tag = readVarint(buf, pos);
    pos = tag.next;
    const field = Number(tag.value >> 3n);
    const wire = Number(tag.value & 7n);
    if (field === 1 && wire === 0) {
      const val = readVarint(buf, pos);
      functionId = val.value;
      pos = val.next;
    } else {
      pos = skipField(buf, pos, wire);
    }
  }
  return functionId;
}

function decodeSample(buf: Buffer): RawSample {
  const sample: RawSample = { locationIds: [], values: [] };
  let pos = 0;
  while (pos < buf.length) {
    const tag = readVarint(buf, pos);
    pos = tag.next;
    const field = Number(tag.value >> 3n);
    const wire = Number(tag.value & 7n);
    if (field === 1) {
      if (wire === 2) {
        const len = readVarint(buf, pos);
        pos = len.next;
        sample.locationIds.push(...parsePackedVarints(buf.subarray(pos, pos + Number(len.value))));
        pos += Number(len.value);
      } else if (wire === 0) {
        const val = readVarint(buf, pos);
        sample.locationIds.push(val.value);
        pos = val.next;
      } else {
        pos = skipField(buf, pos, wire);
      }
    } else if (field === 2) {
      if (wire === 2) {
        const len = readVarint(buf, pos);
        pos = len.next;
        sample.values.push(...parsePackedVarints(buf.subarray(pos, pos + Number(len.value))));
        pos += Number(len.value);
      } else if (wire === 0) {
        const val = readVarint(buf, pos);
        sample.values.push(val.value);
        pos = val.next;
      } else {
        pos = skipField(buf, pos, wire);
      }
    } else {
      pos = skipField(buf, pos, wire);
    }
  }
  return sample;
}

function decodeLocation(buf: Buffer): RawLocation {
  const loc: RawLocation = { id: 0n, mappingId: 0n, lineFunctionIds: [] };
  let pos = 0;
  while (pos < buf.length) {
    const tag = readVarint(buf, pos);
    pos = tag.next;
    const field = Number(tag.value >> 3n);
    const wire = Number(tag.value & 7n);
    if (field === 1 && wire === 0) {
      const val = readVarint(buf, pos);
      loc.id = val.value;
      pos = val.next;
    } else if (field === 2 && wire === 0) {
      const val = readVarint(buf, pos);
      loc.mappingId = val.value;
      pos = val.next;
    } else if (field === 4 && wire === 2) {
      const len = readVarint(buf, pos);
      pos = len.next;
      const fnId = decodeLine(buf.subarray(pos, pos + Number(len.value)));
      if (fnId > 0n) loc.lineFunctionIds.push(fnId);
      pos += Number(len.value);
    } else {
      pos = skipField(buf, pos, wire);
    }
  }
  return loc;
}

function decodeFunction(buf: Buffer): RawFunction {
  const fn: RawFunction = { id: 0n, nameIdx: 0n, filenameIdx: 0n };
  let pos = 0;
  while (pos < buf.length) {
    const tag = readVarint(buf, pos);
    pos = tag.next;
    const field = Number(tag.value >> 3n);
    const wire = Number(tag.value & 7n);
    if (field === 1 && wire === 0) {
      const val = readVarint(buf, pos);
      fn.id = val.value;
      pos = val.next;
    } else if (field === 2 && wire === 0) {
      const val = readVarint(buf, pos);
      fn.nameIdx = val.value;
      pos = val.next;
    } else if (field === 4 && wire === 0) {
      const val = readVarint(buf, pos);
      fn.filenameIdx = val.value;
      pos = val.next;
    } else {
      pos = skipField(buf, pos, wire);
    }
  }
  return fn;
}

function decodeMapping(buf: Buffer): RawMapping {
  const mp: RawMapping = { id: 0n, filenameIdx: 0n };
  let pos = 0;
  while (pos < buf.length) {
    const tag = readVarint(buf, pos);
    pos = tag.next;
    const field = Number(tag.value >> 3n);
    const wire = Number(tag.value & 7n);
    if (field === 1 && wire === 0) {
      const val = readVarint(buf, pos);
      mp.id = val.value;
      pos = val.next;
    } else if (field === 5 && wire === 0) {
      const val = readVarint(buf, pos);
      mp.filenameIdx = val.value;
      pos = val.next;
    } else {
      pos = skipField(buf, pos, wire);
    }
  }
  return mp;
}

/**
 * 解析二进制 .pprof (支持 gzip 与非压缩 protobuf) 为折叠栈数组。
 */
export function parsePprofBuffer(input: Buffer): FoldedStackEntry[] {
  const raw =
    input.length >= 2 && input[0] === 0x1f && input[1] === 0x8b
      ? zlib.gunzipSync(input)
      : input;

  const samples: RawSample[] = [];
  const locations = new Map<bigint, RawLocation>();
  const functions = new Map<bigint, RawFunction>();
  const mappings = new Map<bigint, RawMapping>();
  const stringTable: string[] = [];

  let pos = 0;
  while (pos < raw.length) {
    const tag = readVarint(raw, pos);
    pos = tag.next;
    const field = Number(tag.value >> 3n);
    const wire = Number(tag.value & 7n);

    if (wire !== 2) {
      pos = skipField(raw, pos, wire);
      continue;
    }
    const len = readVarint(raw, pos);
    pos = len.next;
    const end = pos + Number(len.value);
    const sub = raw.subarray(pos, end);
    pos = end;

    switch (field) {
      case 2:
        samples.push(decodeSample(sub));
        break;
      case 3: {
        const mp = decodeMapping(sub);
        mappings.set(mp.id, mp);
        break;
      }
      case 4: {
        const loc = decodeLocation(sub);
        locations.set(loc.id, loc);
        break;
      }
      case 5: {
        const fn = decodeFunction(sub);
        functions.set(fn.id, fn);
        break;
      }
      case 6:
        stringTable.push(sub.toString("utf-8"));
        break;
      default:
        break;
    }
  }

  const stackCounts = new Map<string, number>();
  for (const sample of samples) {
    const weight = sample.values.length > 0 ? Number(sample.values[sample.values.length - 1]) : 1;
    if (weight <= 0) continue;

    // pprof locationIds 顺序为叶节点到根节点，折叠栈需反转为 root;...;leaf
    const frames: string[] = [];
    for (let i = sample.locationIds.length - 1; i >= 0; i--) {
      const loc = locations.get(sample.locationIds[i]);
      if (!loc) continue;
      if (loc.lineFunctionIds.length > 0) {
        for (let j = loc.lineFunctionIds.length - 1; j >= 0; j--) {
          const fn = functions.get(loc.lineFunctionIds[j]);
          const fnName = fn ? stringTable[Number(fn.nameIdx)] : "";
          if (fnName) frames.push(fnName);
        }
      } else if (loc.mappingId > 0n) {
        const mp = mappings.get(loc.mappingId);
        const mod = mp ? stringTable[Number(mp.filenameIdx)] : "";
        frames.push(mod ? `[${mod}]` : `[loc:${loc.id}]`);
      }
    }
    if (frames.length === 0) continue;
    const key = frames.join(";");
    stackCounts.set(key, (stackCounts.get(key) ?? 0) + weight);
  }

  return Array.from(stackCounts.entries()).map(([stack, value]) => ({ stack, value }));
}

export function parseFoldedText(text: string): FoldedStackEntry[] {
  const result: FoldedStackEntry[] = [];
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const lastSpace = trimmed.lastIndexOf(" ");
    if (lastSpace <= 0) continue;
    const stack = trimmed.slice(0, lastSpace).trim();
    const val = Number(trimmed.slice(lastSpace + 1).trim());
    if (stack && Number.isFinite(val) && val > 0) {
      result.push({ stack, value: val });
    }
  }
  return result;
}

export function mergeFoldedStacks(batches: FoldedStackEntry[][]): FoldedStackEntry[] {
  const merged = new Map<string, number>();
  for (const batch of batches) {
    for (const item of batch) {
      merged.set(item.stack, (merged.get(item.stack) ?? 0) + item.value);
    }
  }
  return Array.from(merged.entries())
    .map(([stack, value]) => ({ stack, value }))
    .sort((a, b) => b.value - a.value);
}

export function buildFlameGraphTree(
  stacks: FoldedStackEntry[],
  rootName = "all",
  diffMap?: Map<string, number>
): FlameNode {
  const root: FlameNode = { name: rootName, value: 0, selfValue: 0, children: [] };
  const childIndex = new WeakMap<FlameNode, Map<string, FlameNode>>();

  for (const entry of stacks) {
    if (entry.value <= 0) continue;
    const parts = entry.stack.split(";").filter(Boolean);
    if (parts.length === 0) continue;

    root.value += entry.value;
    let current = root;
    for (let i = 0; i < parts.length; i++) {
      const frame = parts[i];
      let map = childIndex.get(current);
      if (!map) {
        map = new Map<string, FlameNode>();
        childIndex.set(current, map);
      }
      let child = map.get(frame);
      if (!child) {
        child = {
          name: frame,
          value: 0,
          selfValue: 0,
          diffPercent: diffMap?.get(frame),
          children: [],
        };
        map.set(frame, child);
        current.children.push(child);
      }
      child.value += entry.value;
      if (i === parts.length - 1) {
        child.selfValue += entry.value;
      }
      current = child;
    }
  }

  const sortTree = (node: FlameNode) => {
    node.children.sort((a, b) => b.value - a.value);
    for (const child of node.children) {
      sortTree(child);
    }
  };
  sortTree(root);
  return root;
}

function inferModuleName(frame: string): string {
  const slashIdx = frame.lastIndexOf("/");
  if (slashIdx > 0) return frame.slice(0, slashIdx);
  const dotIdx = frame.indexOf(".");
  if (dotIdx > 0) return frame.slice(0, dotIdx);
  if (frame.includes("::")) return frame.split("::")[0];
  return "app";
}

export function computeTopFunctions(stacks: FoldedStackEntry[], limit = 15): TopFunctionStat[] {
  const totalSamples = stacks.reduce((sum, s) => sum + s.value, 0);
  if (totalSamples <= 0) return [];

  const selfMap = new Map<string, number>();
  const totalMap = new Map<string, number>();

  for (const entry of stacks) {
    const frames = entry.stack.split(";").filter(Boolean);
    if (frames.length === 0) continue;
    const seenInStack = new Set<string>();
    for (let i = 0; i < frames.length; i++) {
      const fn = frames[i];
      if (!seenInStack.has(fn)) {
        seenInStack.add(fn);
        totalMap.set(fn, (totalMap.get(fn) ?? 0) + entry.value);
      }
      if (i === frames.length - 1) {
        selfMap.set(fn, (selfMap.get(fn) ?? 0) + entry.value);
      }
    }
  }

  const stats: TopFunctionStat[] = [];
  for (const [functionName, totalValue] of totalMap.entries()) {
    const selfValue = selfMap.get(functionName) ?? 0;
    stats.push({
      functionName,
      moduleName: inferModuleName(functionName),
      selfValue,
      totalValue,
      selfPercent: Number(((selfValue / totalSamples) * 100).toFixed(2)),
      totalPercent: Number(((totalValue / totalSamples) * 100).toFixed(2)),
    });
  }

  stats.sort((a, b) => b.selfPercent - a.selfPercent || b.totalPercent - a.totalPercent);
  return stats.slice(0, limit);
}

/**
 * 对比基线与飙升期调用栈，计算结构畸变度 (Skew Score) 并辅助判断代码缺陷 vs 业务放大。
 */
export function compareProfiles(
  baselineStacks: FoldedStackEntry[],
  spikeStacks: FoldedStackEntry[],
  limit = 12
): {
  diffs: ProfileDiffEntry[];
  skewScore: number;
  verdict: AttributionVerdict;
  confidence: number;
} {
  const baseTop = computeTopFunctions(baselineStacks, 200);
  const spikeTop = computeTopFunctions(spikeStacks, 200);

  const baseMap = new Map(baseTop.map((f) => [f.functionName, f.selfPercent]));
  const spikeMap = new Map(spikeTop.map((f) => [f.functionName, f.selfPercent]));
  const allFns = new Set([...baseMap.keys(), ...spikeMap.keys()]);

  const diffs: ProfileDiffEntry[] = [];
  let l1Distance = 0;
  let maxPositiveJump = 0;

  for (const fn of allFns) {
    const b = baseMap.get(fn) ?? 0;
    const s = spikeMap.get(fn) ?? 0;
    const delta = Number((s - b).toFixed(2));
    const ratio = b > 0.05 ? Number((s / b).toFixed(2)) : s > 0.5 ? 99 : 1;
    l1Distance += Math.abs(delta);
    if (delta > maxPositiveJump) maxPositiveJump = delta;
    diffs.push({
      functionName: fn,
      baselinePercent: b,
      spikePercent: s,
      deltaPercent: delta,
      ratio,
    });
  }

  diffs.sort((a, b) => Math.abs(b.deltaPercent) - Math.abs(a.deltaPercent));

  // L1 距离范围为 [0, 200]，归一化到 [0, 1] 作为结构畸变度
  const skewScore = Number(Math.min(1, l1Distance / 120).toFixed(3));
  let verdict: AttributionVerdict = "mixed";
  let confidence = 0.72;

  if (skewScore >= 0.42 || maxPositiveJump >= 22) {
    verdict = "code_anomaly";
    confidence = Number(Math.min(0.97, 0.65 + skewScore * 0.35).toFixed(2));
  } else if (skewScore <= 0.22 && maxPositiveJump < 10) {
    verdict = "business_scaling";
    confidence = Number(Math.min(0.95, 0.7 + (0.25 - skewScore)).toFixed(2));
  }

  return {
    diffs: diffs.slice(0, limit),
    skewScore,
    verdict,
    confidence,
  };
}

import { useMemo, useState } from "react";
import { RotateCcw, Search } from "lucide-react";
import type { FlameNode } from "../api";

interface FlameGraphProps {
  tree: FlameNode | null;
  mode: "normal" | "diff";
}

interface PositionedRect {
  key: string;
  node: FlameNode;
  xPct: number;
  wPct: number;
  depth: number;
}

const ROW_HEIGHT = 24;

function hashWarmColor(name: string): string {
  let h = 0;
  for (let i = 0; i < name.length; i++) {
    h = (h * 31 + name.charCodeAt(i)) % 360;
  }
  const hue = 16 + (h % 28);
  const sat = 76 + (h % 16);
  const light = 44 + (h % 12);
  return `hsl(${hue}, ${sat}%, ${light}%)`;
}

function diffColor(diffPercent?: number): string {
  if (diffPercent === undefined) return "#334155";
  if (diffPercent > 15) return "#e11d48";
  if (diffPercent > 4) return "#ea580c";
  if (diffPercent > 0.5) return "#d97706";
  if (diffPercent < -5) return "#10b981";
  return "#3b4c66";
}

export function FlameGraph({ tree, mode }: FlameGraphProps) {
  const [zoomNode, setZoomNode] = useState<FlameNode | null>(null);
  const [search, setSearch] = useState("");
  const [hovered, setHovered] = useState<FlameNode | null>(null);

  const activeRoot = zoomNode ?? tree;

  const { rects, maxDepth } = useMemo(() => {
    if (!activeRoot || activeRoot.value <= 0) {
      return { rects: [] as PositionedRect[], maxDepth: 1 };
    }
    const items: PositionedRect[] = [];
    let deepest = 0;

    const walk = (node: FlameNode, xPct: number, wPct: number, depth: number, path: string) => {
      if (wPct < 0.35) return;
      deepest = Math.max(deepest, depth);
      items.push({ key: `${path}/${node.name}@${depth}`, node, xPct, wPct, depth });
      let cursor = xPct;
      for (let i = 0; i < node.children.length; i++) {
        const child = node.children[i];
        const childPct = (child.value / activeRoot.value) * 100;
        walk(child, cursor, childPct, depth + 1, `${path}/${i}`);
        cursor += childPct;
      }
    };

    walk(activeRoot, 0, 100, 0, "0");
    return { rects: items, maxDepth: deepest + 1 };
  }, [activeRoot]);

  if (!tree || tree.value <= 0) {
    return (
      <div
        style={{
          color: "var(--muted)",
          padding: 36,
          textAlign: "center",
          border: "1px dashed var(--border)",
          borderRadius: 10,
          background: "rgba(8, 13, 24, 0.5)",
        }}
      >
        暂无调用栈样本，请先在「容器两级探测与注入」对目标容器或进程启动 eBPF Agent
      </div>
    );
  }

  const totalRootVal = activeRoot?.value || tree.value;
  const height = Math.max(190, maxDepth * ROW_HEIGHT + 12);
  const keyword = search.trim().toLowerCase();

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
        <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
          <div style={{ position: "relative", display: "flex", alignItems: "center" }}>
            <Search size={13} color="#7c8ea6" style={{ position: "absolute", left: 10, pointerEvents: "none" }} />
            <input
              className="input"
              placeholder="高亮检索函数（如 backtrack / Mutex / gc）"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              style={{ width: 290, paddingLeft: 30 }}
            />
          </div>
          {zoomNode && (
            <button className="btn" onClick={() => setZoomNode(null)}>
              <RotateCcw size={12} /> 重置缩放 ({zoomNode.name})
            </button>
          )}
        </div>

        {mode === "diff" && (
          <div style={{ display: "flex", alignItems: "center", gap: 10, fontSize: 11, color: "var(--muted)" }}>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
              <span className="dot" style={{ background: "#e11d48" }} /> 耗时激增 (&gt;+15%)
            </span>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
              <span className="dot" style={{ background: "#ea580c" }} /> 增幅明显
            </span>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
              <span className="dot" style={{ background: "#10b981" }} /> 占比下降
            </span>
          </div>
        )}
      </div>

      {/* 悬浮详情栏 */}
      <div
        className="mono"
        style={{
          fontSize: 11.5,
          color: "var(--muted)",
          background: "rgba(8, 13, 24, 0.8)",
          border: "1px solid var(--border)",
          borderRadius: 8,
          padding: "6px 10px",
          minHeight: 31,
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 10,
        }}
      >
        {hovered ? (
          <>
            <span style={{ color: "#f8fafc", fontWeight: 600, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
              {hovered.name}
            </span>
            <span style={{ flexShrink: 0 }}>
              Total <strong style={{ color: "#7dd3fc" }}>{((hovered.value / totalRootVal) * 100).toFixed(1)}%</strong> · Self{" "}
              <strong style={{ color: "#fcd34d" }}>{((hovered.selfValue / totalRootVal) * 100).toFixed(1)}%</strong>
              {hovered.diffPercent !== undefined && (
                <span style={{ color: hovered.diffPercent > 0 ? "#fda4af" : "#6ee7b7", marginLeft: 8 }}>
                  Diff {hovered.diffPercent >= 0 ? "+" : ""}
                  {hovered.diffPercent}%
                </span>
              )}
            </span>
          </>
        ) : (
          <span>悬停查看调用栈精确占比，点击任意栈帧放大下钻分析</span>
        )}
      </div>

      <div
        style={{
          border: "1px solid var(--border)",
          borderRadius: 10,
          background: "#070b14",
          padding: 8,
          overflowX: "hidden",
        }}
      >
        <svg width="100%" height={height} style={{ display: "block" }}>
          {rects.map((item) => {
            const matched = keyword && item.node.name.toLowerCase().includes(keyword);
            const fill = matched
              ? "#a855f7"
              : mode === "diff"
                ? diffColor(item.node.diffPercent)
                : hashWarmColor(item.node.name);
            const y = height - (item.depth + 1) * ROW_HEIGHT - 2;
            const pct = ((item.node.value / totalRootVal) * 100).toFixed(1);
            const isHovered = hovered === item.node;

            return (
              <g
                key={item.key}
                style={{ cursor: "pointer" }}
                onMouseEnter={() => setHovered(item.node)}
                onMouseLeave={() => setHovered((cur) => (cur === item.node ? null : cur))}
                onClick={() => setZoomNode(item.node)}
              >
                <rect
                  x={`${item.xPct}%`}
                  y={y}
                  width={`calc(${item.wPct}% - 1.5px)`}
                  height={ROW_HEIGHT - 2.5}
                  rx={4}
                  fill={fill}
                  stroke={isHovered ? "#ffffff" : "rgba(255,255,255,0.08)"}
                  strokeWidth={isHovered ? 1.2 : 0.6}
                  opacity={keyword && !matched ? 0.3 : 0.94}
                />
                {item.wPct > 4.8 && (
                  <text
                    x={`${item.xPct + 0.45}%`}
                    y={y + 14.5}
                    fill="#ffffff"
                    fontSize={11}
                    fontWeight={500}
                    fontFamily="JetBrains Mono, Consolas, monospace"
                    style={{ pointerEvents: "none" }}
                  >
                    {item.node.name.slice(0, Math.max(6, Math.floor(item.wPct * 1.35)))} ({pct}%)
                  </text>
                )}
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
}

import type { AttackChain, ChainNode } from "../types";

interface PositionedNode {
  node: ChainNode;
  x: number;
  y: number;
  layer: number;
}

const NODE_W = 212;
const NODE_H = 66;
const COL_GAP = 104;
const ROW_GAP = 28;
const PAD_X = 24;
const PAD_Y = 24;

function kindTheme(kind?: string): { accent: string; tag: string; fill: string } {
  switch (kind) {
    case "process":
      return { accent: "#e9a85a", tag: "PROCESS", fill: "#28201b" };
    case "socket":
      return { accent: "#78b6d9", tag: "NETWORK", fill: "#1e2328" };
    case "listen":
      return { accent: "#f09c5a", tag: "LISTENER", fill: "#2a2019" };
    case "persistence":
      return { accent: "#e4746a", tag: "PERSISTENCE", fill: "#2c1d1c" };
    case "file":
      return { accent: "#c89b6e", tag: "FILE", fill: "#261f1a" };
    default:
      return { accent: "#b8a99a", tag: "NODE", fill: "#241e1a" };
  }
}

function truncate(text: string, max: number): string {
  if (text.length <= max) return text;
  return text.slice(0, max - 1) + "…";
}

function computeLayout(chain: AttackChain): {
  nodes: PositionedNode[];
  byId: Map<string, PositionedNode>;
  width: number;
  height: number;
} {
  const inDeg = new Map<string, number>();
  const adj = new Map<string, string[]>();
  for (const n of chain.nodes) {
    inDeg.set(n.id, 0);
    adj.set(n.id, []);
  }
  for (const e of chain.edges) {
    if (inDeg.has(e.target)) {
      inDeg.set(e.target, (inDeg.get(e.target) || 0) + 1);
    }
    if (adj.has(e.source)) {
      adj.get(e.source)!.push(e.target);
    }
  }

  // BFS topological layering from roots
  const layerMap = new Map<string, number>();
  const queue: string[] = [];
  for (const n of chain.nodes) {
    if ((inDeg.get(n.id) || 0) === 0) {
      layerMap.set(n.id, 0);
      queue.push(n.id);
    }
  }
  if (queue.length === 0 && chain.nodes.length > 0) {
    layerMap.set(chain.nodes[0].id, 0);
    queue.push(chain.nodes[0].id);
  }

  let safety = 0;
  while (queue.length > 0 && safety < 500) {
    safety += 1;
    const cur = queue.shift()!;
    const curLayer = layerMap.get(cur) || 0;
    for (const nxt of adj.get(cur) || []) {
      const prev = layerMap.get(nxt);
      if (prev === undefined || curLayer + 1 > prev) {
        layerMap.set(nxt, Math.min(curLayer + 1, 5));
        queue.push(nxt);
      }
    }
  }
  for (const n of chain.nodes) {
    if (!layerMap.has(n.id)) layerMap.set(n.id, 0);
  }

  const columns = new Map<number, ChainNode[]>();
  for (const n of chain.nodes) {
    const l = layerMap.get(n.id) || 0;
    const arr = columns.get(l) || [];
    arr.push(n);
    columns.set(l, arr);
  }

  const maxLayer = Math.max(0, ...columns.keys());
  const maxRows = Math.max(1, ...Array.from(columns.values()).map((c) => c.length));
  const totalHeight = PAD_Y * 2 + maxRows * NODE_H + Math.max(0, maxRows - 1) * ROW_GAP;
  const totalWidth = PAD_X * 2 + (maxLayer + 1) * NODE_W + maxLayer * COL_GAP;

  const positioned: PositionedNode[] = [];
  const byId = new Map<string, PositionedNode>();

  for (let col = 0; col <= maxLayer; col += 1) {
    const colNodes = columns.get(col) || [];
    const colHeight = colNodes.length * NODE_H + Math.max(0, colNodes.length - 1) * ROW_GAP;
    const startY = (totalHeight - colHeight) / 2;
    colNodes.forEach((node, idx) => {
      const item: PositionedNode = {
        node,
        layer: col,
        x: PAD_X + col * (NODE_W + COL_GAP),
        y: startY + idx * (NODE_H + ROW_GAP),
      };
      positioned.push(item);
      byId.set(node.id, item);
    });
  }

  return {
    nodes: positioned,
    byId,
    width: Math.max(540, totalWidth),
    height: Math.max(150, totalHeight),
  };
}

export function AttackChainSvg({ chain }: { chain: AttackChain }) {
  const layout = computeLayout(chain);

  return (
    <div>
      <div className="svg-stage" role="region" aria-label={`Attack chain graph for ${chain.id}`}>
        <svg
          width={layout.width}
          height={layout.height}
          viewBox={`0 0 ${layout.width} ${layout.height}`}
          style={{ display: "block", maxWidth: "100%", height: "auto" }}
        >
          <defs>
            <marker
              id={`hearth-arrow-${chain.id}`}
              viewBox="0 0 10 10"
              refX="8"
              refY="5"
              markerWidth="7"
              markerHeight="7"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#e9a85a" />
            </marker>
          </defs>

          {/* Edges */}
          {chain.edges.map((edge, idx) => {
            const src = layout.byId.get(edge.source);
            const dst = layout.byId.get(edge.target);
            if (!src || !dst) return null;

            const x1 = src.x + NODE_W;
            const y1 = src.y + NODE_H / 2;
            const x2 = dst.x;
            const y2 = dst.y + NODE_H / 2;
            const dx = Math.max(36, (x2 - x1) * 0.5);
            const pathD = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2 - 4} ${y2}`;
            const midX = (x1 + x2) / 2;
            const midY = (y1 + y2) / 2 - 6;
            const relLabel = edge.relation || "RELATED";

            return (
              <g key={`${edge.source}-${edge.target}-${idx}`}>
                <path
                  d={pathD}
                  fill="none"
                  stroke="rgba(233, 168, 90, 0.62)"
                  strokeWidth={2}
                  markerEnd={`url(#hearth-arrow-${chain.id})`}
                />
                <rect
                  x={midX - Math.max(34, relLabel.length * 3.5)}
                  y={midY - 10}
                  width={Math.max(68, relLabel.length * 7)}
                  height={17}
                  rx={8}
                  fill="#1a1512"
                  stroke="rgba(233, 168, 90, 0.32)"
                  strokeWidth={1}
                />
                <text
                  x={midX}
                  y={midY + 2}
                  textAnchor="middle"
                  fill="#f3cba0"
                  fontSize="9.5"
                  fontFamily="JetBrains Mono, monospace"
                  fontWeight="600"
                >
                  {relLabel}
                </text>
              </g>
            );
          })}

          {/* Nodes */}
          {layout.nodes.map(({ node, x, y }) => {
            const theme = kindTheme(node.kind);
            const title = truncate(String(node.label || node.process_name || node.id), 27);
            const sub = node.cmdline
              ? truncate(node.cmdline, 31)
              : node.pid
              ? `pid ${node.pid}`
              : node.kind || "artifact";

            return (
              <g key={node.id} transform={`translate(${x}, ${y})`}>
                <rect
                  width={NODE_W}
                  height={NODE_H}
                  rx={12}
                  fill={theme.fill}
                  stroke="rgba(245, 224, 198, 0.16)"
                  strokeWidth={1.2}
                />
                <rect width={5} height={NODE_H} rx={2.5} fill={theme.accent} />
                <text
                  x={15}
                  y={19}
                  fill={theme.accent}
                  fontSize="9.5"
                  fontFamily="JetBrains Mono, monospace"
                  fontWeight="700"
                  letterSpacing="0.06em"
                >
                  {theme.tag}
                </text>
                <text
                  x={15}
                  y={37}
                  fill="#f5ede3"
                  fontSize="12.5"
                  fontFamily="Plus Jakarta Sans, sans-serif"
                  fontWeight="700"
                >
                  {title}
                </text>
                <text
                  x={15}
                  y={54}
                  fill="#b8a99a"
                  fontSize="10"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {sub}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {chain.mermaid && (
        <details className="mermaid-disclosure">
          <summary>View Mermaid graph source (for reports &amp; Threat Models)</summary>
          <pre className="mermaid-pre">{chain.mermaid}</pre>
        </details>
      )}
    </div>
  );
}

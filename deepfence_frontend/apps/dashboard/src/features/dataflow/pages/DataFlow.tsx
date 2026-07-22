import G6 from '@antv/g6';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useMemo, useRef, useState } from 'react';

import { authedJSONPost } from '@/utils/feedFetch';

// Cloud Data-Flow Visualizer — a Wiz.io-style auto-generated topology map of the
// connected cloud environment. The backend synthesizes VPC→Subnet→resource
// containment, security-group membership, and internet exposure from CloudResource
// properties (no drag-and-drop — it is discovered, not drawn).
// Data: POST /deepfence/lookup/cloud-topology.

type NodeData = {
  id: string;
  label: string;
  type: string;
  parent?: string;
  status: string;
  account: string;
  region: string;
  risk: string[];
  details: Record<string, string>;
};
type EdgeData = {
  id: string;
  source: string;
  target: string;
  label?: string;
  type: string;
};
type AttackPath = {
  id: string;
  severity: string;
  reason: string;
  nodes: string[];
  edges: string[];
};
type Resp = {
  elements: { nodes: { data: NodeData }[]; edges: { data: EdgeData }[] };
  stats: Record<string, number>;
  accounts: string[];
  paths: AttackPath[];
  truncated: boolean;
};

function fetchTopology(account?: string): Promise<Resp> {
  return authedJSONPost<Resp>(
    '/deepfence/lookup/cloud-topology',
    JSON.stringify(account ? { account_id: account } : {}),
  );
}

// Wiz-style palette per canonical type: [fill, stroke].
const TYPE_COLORS: Record<string, [string, string]> = {
  internet: ['#0b3d2e', '#22c55e'],
  vpc: ['#1a1030', '#c084fc'],
  subnet: ['#0f1b2d', '#38bdf8'],
  ec2: ['#0e2038', '#4b88ff'],
  rds: ['#2a1a06', '#f59e0b'],
  elb: ['#06282a', '#2dd4bf'],
  igw: ['#0b3d2e', '#22c55e'],
  sg: ['#2a0d0d', '#ef4444'],
  storage: ['#181a1f', '#94a3b8'],
  lambda: ['#241a05', '#eab308'],
  other: ['#181a1f', '#64748b'],
};
const TYPE_SHAPE: Record<string, string> = {
  internet: 'circle',
  vpc: 'rect',
  subnet: 'rect',
  ec2: 'rect',
  rds: 'diamond',
  elb: 'rect',
  igw: 'triangle',
  sg: 'rect',
  storage: 'ellipse',
  lambda: 'rect',
  other: 'rect',
};
const TYPE_LABEL: Record<string, string> = {
  internet: 'Internet',
  vpc: 'VPC',
  subnet: 'Subnet',
  ec2: 'Compute',
  rds: 'Database',
  elb: 'Load Balancer',
  igw: 'Gateway',
  sg: 'Security Group',
  storage: 'Storage',
  lambda: 'Serverless',
  other: 'Other',
};

function toG6(resp: Resp, showAttack: boolean) {
  const nodes = resp.elements.nodes.map(({ data }) => {
    const [fill, stroke] = TYPE_COLORS[data.type] ?? TYPE_COLORS.other;
    const shape = TYPE_SHAPE[data.type] ?? 'rect';
    const isContainer = data.type === 'vpc' || data.type === 'subnet';
    const hasRisk = (data.risk?.length ?? 0) > 0;
    const size =
      data.type === 'vpc' ? [200, 46] : data.type === 'subnet' ? [150, 38] : shape === 'rect' ? [116, 40] : 40;
    return {
      id: data.id,
      label:
        data.label.length > 22 ? data.label.slice(0, 20) + '…' : data.label,
      type: shape,
      size,
      _raw: data,
      style: {
        fill,
        stroke: hasRisk ? '#ef4444' : stroke,
        lineWidth: hasRisk ? 2.5 : 1.4,
        lineDash: data.type === 'sg' ? [4, 3] : undefined,
        radius: shape === 'rect' ? 6 : undefined,
        fillOpacity: isContainer ? 0.5 : 1,
        shadowColor: hasRisk ? '#ef4444' : undefined,
        shadowBlur: hasRisk ? 12 : 0,
        cursor: 'pointer',
      },
      labelCfg: {
        position: shape === 'circle' || shape === 'diamond' || shape === 'ellipse' ? 'bottom' : 'center',
        offset: 8,
        style: {
          fill: isContainer ? '#e2e8f0' : '#cbd5e1',
          fontSize: isContainer ? 13 : 11,
          fontWeight: isContainer ? 600 : 400,
        },
      },
    };
  });

  const edges = resp.elements.edges
    .filter(({ data }) => showAttack || data.type !== 'attack')
    .map(({ data }) => {
      const exposure = data.type === 'exposure';
      const secured = data.type === 'secured_by';
      const attack = data.type === 'attack';
      const color = attack ? '#f43f5e' : exposure ? '#ef4444' : secured ? '#f59e0b' : '#3a4250';
      return {
        id: data.id,
        source: data.source,
        target: data.target,
        label: attack ? '⚠ reachable' : data.label,
        type: 'cubic-vertical',
        style: {
          stroke: color,
          lineWidth: attack ? 2.6 : exposure ? 2 : 1.2,
          lineDash: attack ? [7, 4] : secured ? [4, 3] : undefined,
          shadowColor: attack ? '#f43f5e' : undefined,
          shadowBlur: attack ? 8 : 0,
          endArrow: { path: G6.Arrow.triangle(4, 5, 6), fill: color },
          opacity: attack ? 0.95 : 0.75,
        },
        labelCfg: {
          autoRotate: true,
          style: {
            fill: attack ? '#fda4af' : '#94a3b8',
            fontSize: 9,
            background: { fill: '#0b0c0e', padding: [2, 3, 2, 3] },
          },
        },
      };
    });

  return { nodes, edges };
}

const DataFlow = () => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const graphRef = useRef<any>(null);
  const [account, setAccount] = useState<string | undefined>(undefined);
  const [showAttack, setShowAttack] = useState(true);
  const [selectedPath, setSelectedPath] = useState<string | null>(null);
  const { data, isLoading, error } = useQuery({
    queryKey: ['cloud-topology', account],
    queryFn: () => fetchTopology(account),
  });

  const g6data = useMemo(
    () => (data ? toG6(data, showAttack) : { nodes: [], edges: [] }),
    [data, showAttack],
  );

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;
    if (graphRef.current) {
      graphRef.current.destroy();
      graphRef.current = null;
    }
    const width = container.clientWidth || 800;
    const height = container.clientHeight || 600;

    const tooltip = new G6.Tooltip({
      offsetX: 12,
      offsetY: 12,
      itemTypes: ['node'],
      getContent: (e: any) => {
        const model = e.item.getModel();
        const raw: NodeData = model._raw;
        const div = document.createElement('div');
        if (!raw) {
          div.innerHTML = `<div style="padding:6px 8px">${model.label ?? ''}</div>`;
          return div;
        }
        const rows = Object.entries(raw.details || {})
          .map(([k, v]) => `<div><span style="color:#64748b">${k}</span>: ${v}</div>`)
          .join('');
        const risk = (raw.risk || [])
          .map(
            (r) =>
              `<span style="background:#7f1d1d;color:#fecaca;border-radius:3px;padding:1px 5px;margin-right:4px;font-size:10px">${r}</span>`,
          )
          .join('');
        div.innerHTML = `
          <div style="background:#15171c;border:1px solid #2a2f3a;border-radius:8px;padding:8px 10px;color:#e2e8f0;font-size:12px;max-width:280px">
            <div style="font-weight:600;margin-bottom:2px">${raw.label}</div>
            <div style="color:#64748b;font-size:10px;margin-bottom:4px">${TYPE_LABEL[raw.type] ?? raw.type} · ${raw.region || 'global'}</div>
            ${rows}
            ${risk ? `<div style="margin-top:6px">${risk}</div>` : ''}
          </div>`;
        return div;
      },
    });

    const graph = new G6.Graph({
      container,
      width,
      height,
      fitView: true,
      fitViewPadding: 30,
      plugins: [tooltip],
      layout: {
        type: 'dagre',
        rankdir: 'TB',
        nodesep: 18,
        ranksep: 55,
        preventOverlap: true,
      },
      defaultNode: { type: 'rect', size: [110, 40] },
      defaultEdge: { type: 'cubic-vertical' },
      nodeStateStyles: { inactive: { opacity: 0.12 } },
      edgeStateStyles: { inactive: { opacity: 0.06 } },
      modes: {
        default: [
          { type: 'drag-canvas', enableOptimize: true },
          { type: 'zoom-canvas', enableOptimize: true, sensitivity: 0.7 },
          'drag-node',
        ],
      },
    });

    graph.data(g6data as any);
    graph.render();

    // click-to-highlight: focus a node + its neighbors, dim the rest
    const clearFocus = () => {
      graph.getNodes().forEach((n: any) => graph.setItemState(n, 'inactive', false));
      graph.getEdges().forEach((ed: any) => graph.setItemState(ed, 'inactive', false));
    };
    graph.on('node:click', (e: any) => {
      const node = e.item;
      const keep = new Set<string>([node.getModel().id]);
      graph.getEdges().forEach((ed: any) => {
        const m = ed.getModel();
        if (m.source === node.getModel().id || m.target === node.getModel().id) {
          keep.add(m.source);
          keep.add(m.target);
        }
      });
      graph.getNodes().forEach((n: any) =>
        graph.setItemState(n, 'inactive', !keep.has(n.getModel().id)),
      );
      graph.getEdges().forEach((ed: any) => {
        const m = ed.getModel();
        const on = m.source === node.getModel().id || m.target === node.getModel().id;
        graph.setItemState(ed, 'inactive', !on);
      });
    });
    graph.on('canvas:click', () => {
      clearFocus();
      setSelectedPath(null);
    });

    const onResize = () => {
      if (!container) return;
      graph.changeSize(container.clientWidth, container.clientHeight);
      graph.fitView(30);
    };
    window.addEventListener('resize', onResize);
    graphRef.current = graph;

    return () => {
      window.removeEventListener('resize', onResize);
      graph.destroy();
      graphRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [g6data]);

  // highlight the selected attack path (dim everything else)
  useEffect(() => {
    const g = graphRef.current;
    if (!g || !data) return;
    if (!selectedPath) {
      g.getNodes().forEach((n: any) => g.setItemState(n, 'inactive', false));
      g.getEdges().forEach((ed: any) => g.setItemState(ed, 'inactive', false));
      return;
    }
    const path = data.paths.find((p) => p.id === selectedPath);
    if (!path) return;
    const nset = new Set(path.nodes);
    const eset = new Set(path.edges);
    g.getNodes().forEach((n: any) => g.setItemState(n, 'inactive', !nset.has(n.getModel().id)));
    g.getEdges().forEach((ed: any) => {
      const m = ed.getModel();
      const on = eset.has(m.id) || (nset.has(m.source) && nset.has(m.target));
      g.setItemState(ed, 'inactive', !on);
    });
    g.focusItem(path.nodes[path.nodes.length - 1], true);
  }, [selectedPath, data]);

  const stats = data?.stats ?? {};
  const paths = data?.paths ?? [];
  const sevColor: Record<string, string> = { critical: '#ef4444', high: '#f59e0b' };
  const legend: { type: string; label: string }[] = [
    { type: 'internet', label: 'Internet' },
    { type: 'vpc', label: 'VPC' },
    { type: 'subnet', label: 'Subnet' },
    { type: 'ec2', label: 'Compute' },
    { type: 'rds', label: 'Database' },
    { type: 'elb', label: 'Load Balancer' },
    { type: 'sg', label: 'Security Group' },
    { type: 'storage', label: 'Storage' },
    { type: 'lambda', label: 'Serverless' },
  ];

  return (
    <div className="p-5 text-text-text-and-icon">
      <div className="flex items-end justify-between mb-1 flex-wrap gap-2">
        <div>
          <h1 className="text-h3 mb-1">Data Flow · Cloud Topology</h1>
          <p className="text-p5 text-gray-500 dark:text-gray-400 max-w-[760px]">
            Auto-generated map of your connected cloud — VPC → subnet → resource containment,
            security-group membership, and internet exposure, discovered from your inventory.{' '}
            <span className="text-gray-400">Derived topology; port-level reachability is a future phase.</span>
          </p>
        </div>
        {data?.accounts && data.accounts.length > 1 ? (
          <select
            className="bg-bg-card text-p5 rounded px-2 py-1 border border-bg-grid-border"
            value={account ?? ''}
            onChange={(e) => setAccount(e.target.value || undefined)}
          >
            <option value="">All accounts</option>
            {data.accounts.map((a) => (
              <option key={a} value={a}>
                {a}
              </option>
            ))}
          </select>
        ) : null}
      </div>

      {/* stat chips */}
      <div className="flex gap-3 flex-wrap my-4 items-center">
        {[
          ['Resources', stats.resources, false],
          ['Nodes', stats.nodes, false],
          ['Connections', stats.edges, false],
          ['Internet-exposed', stats.internet_exposed, false],
          ['Attack paths', stats.attack_paths, true],
        ].map(([label, val, danger]) => (
          <div
            key={label as string}
            className="rounded-lg px-4 py-2"
            style={{ background: danger && (val as number) > 0 ? '#2a0d0d' : undefined }}
          >
            <div
              className="text-h4"
              style={{ color: danger && (val as number) > 0 ? '#f87171' : undefined }}
            >
              {(val as number) ?? 0}
            </div>
            <div className="text-p6 text-gray-500 dark:text-gray-400">{label as string}</div>
          </div>
        ))}
        <label className="ml-auto inline-flex items-center gap-2 text-p5 cursor-pointer select-none">
          <input
            type="checkbox"
            checked={showAttack}
            onChange={(e) => setShowAttack(e.target.checked)}
          />
          Show attack paths
        </label>
      </div>

      {isLoading ? <div className="text-p3">Loading topology…</div> : null}
      {error ? <div className="text-status-error text-p3">Failed to load topology.</div> : null}

      {data ? (
        <>
          {/* legend */}
          <div className="flex gap-3 flex-wrap mb-2 text-p6">
            {legend.map((l) => (
              <span key={l.type} className="inline-flex items-center gap-1">
                <span
                  className="inline-block w-3 h-3 rounded-sm"
                  style={{
                    background: (TYPE_COLORS[l.type] ?? TYPE_COLORS.other)[0],
                    border: `1.5px solid ${(TYPE_COLORS[l.type] ?? TYPE_COLORS.other)[1]}`,
                  }}
                />
                {l.label}
              </span>
            ))}
            <span className="inline-flex items-center gap-1 text-gray-400">
              <span className="inline-block w-3 h-3 rounded-sm border-2 border-red-500" /> at-risk (red outline)
            </span>
          </div>

          <div className="flex gap-3" style={{ height: 'calc(100vh - 340px)', minHeight: 460 }}>
            <div
              ref={containerRef}
              style={{ background: '#0b0c0e', height: '100%' }}
              className="flex-1 rounded-lg border border-bg-grid-border overflow-hidden"
            />
            {showAttack && paths.length > 0 ? (
              <div className="w-[330px] shrink-0 rounded-lg bg-bg-card border border-bg-grid-border overflow-y-auto p-3">
                <div className="text-p3 font-semibold mb-1 flex items-center gap-2">
                  <span style={{ color: '#f43f5e' }}>⚠</span> Attack paths ({paths.length})
                </div>
                <div className="text-p6 text-gray-500 dark:text-gray-400 mb-3">
                  Internet → exposed → sensitive. Click a path to trace it on the map.
                </div>
                {paths.map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => setSelectedPath(selectedPath === p.id ? null : p.id)}
                    className="w-full text-left rounded-md p-2 mb-2 border"
                    style={{
                      borderColor: selectedPath === p.id ? sevColor[p.severity] ?? '#64748b' : '#2a2f3a',
                      background: selectedPath === p.id ? '#1a1012' : 'transparent',
                    }}
                  >
                    <span
                      className="text-p6 px-1.5 py-0.5 rounded inline-block mb-1"
                      style={{
                        background: sevColor[p.severity] ?? '#64748b',
                        color: '#0b0c0e',
                        fontWeight: 600,
                      }}
                    >
                      {p.severity.toUpperCase()}
                    </span>
                    <div className="text-p6 text-text-text-and-icon leading-snug">{p.reason}</div>
                  </button>
                ))}
              </div>
            ) : null}
          </div>
          {data.truncated ? (
            <div className="text-p6 text-status-warning mt-2">
              Graph truncated to {stats.nodes} nodes. Filter by account to see the rest.
            </div>
          ) : null}
          {stats.nodes === 0 ? (
            <div className="text-p4 text-gray-500 mt-3">
              No cloud resources found. Connect an AWS account (or enable demo data) to see the map.
            </div>
          ) : null}
        </>
      ) : null}
    </div>
  );
};

export const module = {
  element: <DataFlow />,
};

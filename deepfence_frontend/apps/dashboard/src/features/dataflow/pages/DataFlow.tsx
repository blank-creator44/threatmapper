import G6 from '@antv/g6';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useMemo, useRef, useState } from 'react';

import { authedJSONPost } from '@/utils/feedFetch';

// Cloud Data-Flow Visualizer — a Wiz.io-style auto-generated topology map of the
// connected cloud. Topology (VPC→subnet→resource, SG membership, internet exposure,
// attack paths) is synthesized server-side; this page renders + explores it:
// filters/layers, a click-through node-detail drawer, and PNG/JSON/branded-PDF export.
// Data: POST /deepfence/lookup/cloud-topology (+ /node for per-resource detail).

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
type EdgeData = { id: string; source: string; target: string; label?: string; type: string };
type AttackPath = {
  id: string;
  severity: string;
  confidence: string; // verified (real open security-group rule) | heuristic (co-location only)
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
type NodeDetail = {
  properties?: Record<string, string>;
  compliance?: { control: string; status: string; service?: string; title?: string }[];
  ioc?: { name: string; severity?: string }[];
  secrets?: { name: string; severity?: string }[];
  vulnerabilities?: { cve: string; severity?: string }[];
  identities?: { name: string; access?: string }[];
};

function fetchTopology(account?: string): Promise<Resp> {
  return authedJSONPost<Resp>(
    '/deepfence/lookup/cloud-topology',
    JSON.stringify(account ? { account_id: account } : {}),
  );
}
function fetchNodeDetail(nodeId: string): Promise<NodeDetail> {
  return authedJSONPost<NodeDetail>(
    '/deepfence/lookup/cloud-topology/node',
    JSON.stringify({ node_id: nodeId }),
  );
}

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
const EDGE_LABEL: Record<string, string> = {
  contains: 'contains',
  hosts: 'hosts',
  secured_by: 'secured by',
  exposure: 'exposed to',
  attack: 'reachable from',
};
const ALL_TYPES = Object.keys(TYPE_LABEL);

type Filters = {
  search: string;
  types: Set<string>;
  riskOnly: boolean;
  exposedOnly: boolean;
  attackOnly: boolean;
};

function esc(s: string) {
  return (s ?? '').replace(/[&<>"]/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c] as string,
  );
}

// applyFilters narrows the graph, then prunes now-empty containers/internet.
function applyFilters(resp: Resp, f: Filters): Resp {
  const q = f.search.trim().toLowerCase();
  const inAttack = new Set(resp.paths.flatMap((p) => p.nodes));
  const keep = (d: NodeData) => {
    if (d.type === 'internet') return f.types.has('internet');
    if (!f.types.has(d.type)) return false;
    if (
      q &&
      !(
        d.label.toLowerCase().includes(q) ||
        d.type.includes(q) ||
        (d.details?.vpc ?? '').toLowerCase().includes(q) ||
        (d.details?.private_ip ?? '').includes(q) ||
        (d.details?.public_ip ?? '').includes(q)
      )
    )
      return false;
    const container = d.type === 'vpc' || d.type === 'subnet';
    if (!container) {
      if (f.riskOnly && (d.risk?.length ?? 0) === 0) return false;
      if (f.exposedOnly && !(d.risk || []).some((r) => r === 'public' || r === 'open_ingress'))
        return false;
      if (f.attackOnly && !inAttack.has(d.id)) return false;
    }
    return true;
  };
  let nodes = resp.elements.nodes.filter((n) => keep(n.data));
  let nid = new Set(nodes.map((n) => n.data.id));
  const edges = resp.elements.edges.filter((e) => nid.has(e.data.source) && nid.has(e.data.target));
  const deg: Record<string, number> = {};
  edges.forEach((e) => {
    deg[e.data.source] = (deg[e.data.source] || 0) + 1;
    deg[e.data.target] = (deg[e.data.target] || 0) + 1;
  });
  nodes = nodes.filter((n) => {
    const t = n.data.type;
    if ((t === 'internet' || t === 'vpc' || t === 'subnet') && !deg[n.data.id]) return false;
    return true;
  });
  return { ...resp, elements: { nodes, edges } };
}

function toG6(resp: Resp, showAttack: boolean) {
  const nodes = resp.elements.nodes.map(({ data }) => {
    const [fill, stroke] = TYPE_COLORS[data.type] ?? TYPE_COLORS.other;
    const shape = TYPE_SHAPE[data.type] ?? 'rect';
    const isContainer = data.type === 'vpc' || data.type === 'subnet';
    const hasRisk = (data.risk?.length ?? 0) > 0;
    const size =
      data.type === 'vpc'
        ? [200, 46]
        : data.type === 'subnet'
          ? [150, 38]
          : shape === 'rect'
            ? [116, 40]
            : 40;
    return {
      id: data.id,
      label: data.label.length > 22 ? data.label.slice(0, 20) + '…' : data.label,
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
        position:
          shape === 'circle' || shape === 'diamond' || shape === 'ellipse' ? 'bottom' : 'center',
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

function brandedReport(img: string, d: Resp): string {
  const s = d.stats || {};
  const paths = d.paths || [];
  const rows =
    paths
      .map(
        (p) =>
          `<tr><td><span class="sev ${esc(p.severity)}">${esc(p.severity.toUpperCase())}</span></td><td>${esc(p.reason)}</td></tr>`,
      )
      .join('') || '<tr><td colspan="2">No attack paths detected.</td></tr>';
  const now = new Date().toLocaleString();
  return `<!doctype html><html><head><meta charset="utf-8"><title>Kyro9 — Cloud Data Flow Report</title>
<style>
  body{font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;color:#0f172a;margin:0;padding:32px}
  .hdr{display:flex;align-items:center;justify-content:space-between;border-bottom:3px solid #6366f1;padding-bottom:12px}
  .brand{font-size:24px;font-weight:800;color:#4338ca;letter-spacing:-.5px}
  .sub{color:#64748b;font-size:12px}
  .kpis{display:flex;gap:14px;margin:22px 0}
  .kpi{border:1px solid #e2e8f0;border-radius:10px;padding:12px 18px;min-width:120px}
  .kpi b{font-size:26px;display:block;line-height:1.1}
  .kpi.warn b{color:#dc2626}
  h2{font-size:15px;margin:22px 0 8px;color:#1e293b}
  img{max-width:100%;border:1px solid #e2e8f0;border-radius:10px}
  table{width:100%;border-collapse:collapse;font-size:12px}
  td,th{border-bottom:1px solid #e2e8f0;padding:7px 8px;text-align:left;vertical-align:top}
  th{color:#64748b;font-weight:600}
  .sev{padding:1px 7px;border-radius:5px;color:#fff;font-size:10px;font-weight:700}
  .sev.critical{background:#dc2626}.sev.high{background:#f59e0b}
  .foot{margin-top:26px;color:#94a3b8;font-size:10px;text-align:center;border-top:1px solid #e2e8f0;padding-top:10px}
  @media print{body{padding:0}}
</style></head><body>
  <div class="hdr"><div><div class="brand">Kyro9</div><div class="sub">Cloud Security · Data Flow &amp; Attack-Path Report</div></div><div class="sub">Generated ${esc(now)}</div></div>
  <div class="kpis">
    <div class="kpi"><b>${s.resources || 0}</b>Resources</div>
    <div class="kpi"><b>${s.internet_exposed || 0}</b>Internet-exposed</div>
    <div class="kpi warn"><b>${s.attack_paths || 0}</b>Attack paths</div>
  </div>
  <h2>Cloud Topology</h2>
  <img src="${img}" alt="topology"/>
  <h2>Attack Paths (${paths.length})</h2>
  <table><thead><tr><th style="width:80px">Severity</th><th>Finding</th></tr></thead><tbody>${rows}</tbody></table>
  <div class="foot">Kyro9 Cloud Security Platform — Confidential</div>
</body></html>`;
}

const DataFlow = () => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const graphRef = useRef<any>(null);
  const [account, setAccount] = useState<string | undefined>(undefined);
  const [showAttack, setShowAttack] = useState(true);
  const [selectedPath, setSelectedPath] = useState<string | null>(null);
  const [selectedNode, setSelectedNode] = useState<NodeData | null>(null);
  const [searchText, setSearchText] = useState('');
  const [filters, setFilters] = useState<Filters>({
    search: '',
    types: new Set(ALL_TYPES),
    riskOnly: false,
    exposedOnly: false,
    attackOnly: false,
  });

  // debounce the search box so typing doesn't tear down + re-layout the graph per keystroke
  useEffect(() => {
    const t = setTimeout(() => setFilters((f) => ({ ...f, search: searchText })), 300);
    return () => clearTimeout(t);
  }, [searchText]);

  const { data, isLoading, error } = useQuery({
    queryKey: ['cloud-topology', account],
    queryFn: () => fetchTopology(account),
  });

  const detailQuery = useQuery({
    queryKey: ['cloud-topology-node', selectedNode?.id],
    queryFn: () => fetchNodeDetail(selectedNode!.id),
    enabled: !!selectedNode && !selectedNode.id.startsWith('vpc::') && !selectedNode.id.startsWith('subnet::') && selectedNode.id !== 'internet',
    retry: false,
  });

  const filtered = useMemo(() => (data ? applyFilters(data, filters) : null), [data, filters]);
  const g6data = useMemo(
    () => (filtered ? toG6(filtered, showAttack) : { nodes: [], edges: [] }),
    [filtered, showAttack],
  );

  // lookups from the FULL (unfiltered) graph so the drawer stays valid under filtering
  const nodeById = useMemo(() => {
    const m = new Map<string, NodeData>();
    (data?.elements.nodes ?? []).forEach((n) => m.set(n.data.id, n.data));
    return m;
  }, [data]);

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
        const raw: NodeData = e.item.getModel()._raw;
        const div = document.createElement('div');
        if (!raw) return div;
        const rows = Object.entries(raw.details || {})
          .map(([k, v]) => `<div><span style="color:#64748b">${esc(k)}</span>: ${esc(String(v))}</div>`)
          .join('');
        const risk = (raw.risk || [])
          .map(
            (r) =>
              `<span style="background:#7f1d1d;color:#fecaca;border-radius:3px;padding:1px 5px;margin-right:4px;font-size:10px">${esc(r)}</span>`,
          )
          .join('');
        div.innerHTML = `<div style="background:#15171c;border:1px solid #2a2f3a;border-radius:8px;padding:8px 10px;color:#e2e8f0;font-size:12px;max-width:280px"><div style="font-weight:600;margin-bottom:2px">${esc(raw.label)}</div><div style="color:#64748b;font-size:10px;margin-bottom:4px">${esc(TYPE_LABEL[raw.type] ?? raw.type)} · ${esc(raw.region || 'global')}</div>${rows}${risk ? `<div style="margin-top:6px">${risk}</div>` : ''}<div style="color:#475569;font-size:9px;margin-top:6px">click for details</div></div>`;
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
      layout: { type: 'dagre', rankdir: 'TB', nodesep: 18, ranksep: 55, preventOverlap: true },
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

    const clearFocus = () => {
      graph.getNodes().forEach((n: any) => graph.setItemState(n, 'inactive', false));
      graph.getEdges().forEach((ed: any) => graph.setItemState(ed, 'inactive', false));
    };
    graph.on('node:click', (e: any) => {
      const node = e.item;
      const id = node.getModel().id;
      setSelectedPath(null);
      setSelectedNode(node.getModel()._raw ?? null);
      graph.getNodes().forEach((n: any) => {
        const keep =
          n.getModel().id === id ||
          graph.getEdges().some((ed: any) => {
            const m = ed.getModel();
            return (
              (m.source === id && m.target === n.getModel().id) ||
              (m.target === id && m.source === n.getModel().id)
            );
          });
        graph.setItemState(n, 'inactive', !keep);
      });
      graph.getEdges().forEach((ed: any) => {
        const m = ed.getModel();
        graph.setItemState(ed, 'inactive', !(m.source === id || m.target === id));
      });
    });
    graph.on('canvas:click', () => {
      clearFocus();
      setSelectedPath(null);
      setSelectedNode(null);
    });

    const onResize = () => {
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

  // trace the selected attack path
  useEffect(() => {
    const g = graphRef.current;
    if (!g || !data) return;
    if (!selectedPath) return;
    const path = data.paths.find((p) => p.id === selectedPath);
    if (!path) return;
    const nset = new Set(path.nodes);
    const eset = new Set(path.edges);
    g.getNodes().forEach((n: any) => g.setItemState(n, 'inactive', !nset.has(n.getModel().id)));
    g.getEdges().forEach((ed: any) => {
      const m = ed.getModel();
      g.setItemState(ed, 'inactive', !(eset.has(m.id) || (nset.has(m.source) && nset.has(m.target))));
    });
    try {
      g.focusItem(path.nodes[path.nodes.length - 1], true);
    } catch {
      /* node may be filtered out */
    }
  }, [selectedPath, data]);

  const stats = data?.stats ?? {};
  const paths = data?.paths ?? [];
  const sevColor: Record<string, string> = { critical: '#ef4444', high: '#f59e0b' };

  const toggleType = (t: string) =>
    setFilters((f) => {
      const types = new Set(f.types);
      types.has(t) ? types.delete(t) : types.add(t);
      return { ...f, types };
    });

  const download = (href: string, name: string) => {
    const a = document.createElement('a');
    a.href = href;
    a.download = name;
    a.click();
  };
  const exportPNG = () => {
    const g = graphRef.current;
    if (!g) return;
    g.toFullDataURL(
      (url: string) => download(url, 'kyro9-topology.png'),
      'image/png',
      { backgroundColor: '#0b0c0e', padding: 20 },
    );
  };
  const exportJSON = () => {
    if (!data) return;
    const blob = new Blob([JSON.stringify({ elements: data.elements, paths: data.paths }, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    download(url, 'kyro9-topology.json');
    setTimeout(() => URL.revokeObjectURL(url), 4000);
  };
  const exportPDF = () => {
    const g = graphRef.current;
    if (!g || !data) return;
    // open the window SYNCHRONOUSLY inside the click gesture (toFullDataURL is async — a
    // window opened from its callback is blocked by pop-up blockers). Write the image in later.
    const w = window.open('', '_blank');
    if (!w) {
      // eslint-disable-next-line no-alert
      alert('Please allow pop-ups for this site to export the PDF report.');
      return;
    }
    w.document.write(
      '<!doctype html><title>Kyro9 report</title><body style="font-family:sans-serif;padding:40px;color:#334155">Generating Kyro9 report…</body>',
    );
    g.toFullDataURL(
      (img: string) => {
        w.document.open();
        w.document.write(brandedReport(img, data));
        w.document.close();
        w.focus();
        setTimeout(() => w.print(), 600);
      },
      'image/png',
      { backgroundColor: '#ffffff', padding: 20 },
    );
  };

  // node-detail drawer content (graph-derived connections + backend findings)
  const connections = useMemo(() => {
    if (!selectedNode || !data) return [] as { label: string; type: string; rel: string; dir: string }[];
    const id = selectedNode.id;
    const out: { label: string; type: string; rel: string; dir: string }[] = [];
    data.elements.edges.forEach((e) => {
      const d = e.data;
      if (d.source === id) {
        const t = nodeById.get(d.target);
        if (t) out.push({ label: t.label, type: t.type, rel: EDGE_LABEL[d.type] ?? d.type, dir: '→' });
      } else if (d.target === id) {
        const s = nodeById.get(d.source);
        if (s) out.push({ label: s.label, type: s.type, rel: EDGE_LABEL[d.type] ?? d.type, dir: '←' });
      }
    });
    return out;
  }, [selectedNode, data, nodeById]);

  const nodePaths = useMemo(
    () => (selectedNode ? paths.filter((p) => p.nodes.includes(selectedNode.id)) : []),
    [selectedNode, paths],
  );

  const detail = detailQuery.data;
  const hasFindings =
    !!detail &&
    ((detail.compliance?.length ?? 0) +
      (detail.ioc?.length ?? 0) +
      (detail.secrets?.length ?? 0) +
      (detail.vulnerabilities?.length ?? 0) +
      (detail.identities?.length ?? 0) >
      0);

  const btn =
    'text-p6 px-3 py-1.5 rounded border border-bg-grid-border bg-bg-card hover:bg-bg-active-selection';

  return (
    <div className="p-5 text-text-text-and-icon">
      <div className="flex items-end justify-between mb-1 flex-wrap gap-2">
        <div>
          <h1 className="text-h3 mb-1">Data Flow · Cloud Topology</h1>
          <p className="text-p5 text-gray-500 dark:text-gray-400 max-w-[760px]">
            Auto-generated map of your connected cloud — containment, security-group membership,
            internet exposure, and attack paths. Click any node for full detail.
          </p>
        </div>
        <div className="flex items-center gap-2">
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
          <button type="button" className={btn} onClick={exportPNG} disabled={!data}>
            ⤓ PNG
          </button>
          <button type="button" className={btn} onClick={exportJSON} disabled={!data}>
            ⤓ JSON
          </button>
          <button
            type="button"
            className="text-p6 px-3 py-1.5 rounded text-white"
            style={{ background: '#4f46e5' }}
            onClick={exportPDF}
            disabled={!data}
          >
            ⤓ PDF report
          </button>
        </div>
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
      </div>

      {/* filter toolbar */}
      <div className="flex gap-2 flex-wrap items-center mb-3">
        <input
          type="text"
          placeholder="Search resources, IPs, VPC…"
          className="bg-bg-card text-p5 rounded px-3 py-1.5 border border-bg-grid-border w-[240px]"
          value={searchText}
          onChange={(e) => setSearchText(e.target.value)}
        />
        {(
          [
            ['riskOnly', 'At-risk only'],
            ['exposedOnly', 'Exposed only'],
            ['attackOnly', 'On attack path'],
          ] as const
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            onClick={() => setFilters((f) => ({ ...f, [key]: !f[key] }))}
            className="text-p6 px-3 py-1.5 rounded border"
            style={{
              borderColor: filters[key] ? '#4f46e5' : 'var(--tw-border, #2a2f3a)',
              background: filters[key] ? '#1e1b4b' : 'transparent',
              color: filters[key] ? '#c7d2fe' : undefined,
            }}
          >
            {label}
          </button>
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
          {/* legend doubles as type filter — click to toggle a layer */}
          <div className="flex gap-2 flex-wrap mb-2 text-p6 items-center">
            <span className="text-gray-500">Layers:</span>
            {ALL_TYPES.map((t) => {
              const on = filters.types.has(t);
              const [fill, stroke] = TYPE_COLORS[t] ?? TYPE_COLORS.other;
              return (
                <button
                  key={t}
                  type="button"
                  onClick={() => toggleType(t)}
                  className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded"
                  style={{ opacity: on ? 1 : 0.35 }}
                  title={on ? 'Click to hide' : 'Click to show'}
                >
                  <span
                    className="inline-block w-3 h-3 rounded-sm"
                    style={{ background: fill, border: `1.5px solid ${stroke}` }}
                  />
                  {TYPE_LABEL[t]}
                </button>
              );
            })}
            <span className="inline-flex items-center gap-1 text-gray-400 ml-2">
              <span className="inline-block w-3 h-3 rounded-sm border-2 border-red-500" /> at-risk
            </span>
          </div>

          <div className="flex gap-3" style={{ height: 'calc(100vh - 380px)', minHeight: 440 }}>
            <div
              ref={containerRef}
              style={{ background: '#0b0c0e', height: '100%' }}
              className="flex-1 rounded-lg border border-bg-grid-border overflow-hidden"
            />

            {/* right column: node detail drawer OR attack-path list */}
            {selectedNode ? (
              <div className="w-[340px] shrink-0 rounded-lg bg-bg-card border border-bg-grid-border overflow-y-auto p-3">
                <div className="flex items-start justify-between mb-2">
                  <div>
                    <div className="text-p3 font-semibold break-all">{selectedNode.label}</div>
                    <div className="text-p6 text-gray-500">
                      {TYPE_LABEL[selectedNode.type] ?? selectedNode.type} · {selectedNode.region || 'global'}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="text-gray-500 hover:text-text-input-value text-p2 leading-none"
                    onClick={() => setSelectedNode(null)}
                  >
                    ×
                  </button>
                </div>

                {selectedNode.risk?.length ? (
                  <div className="flex gap-1 flex-wrap mb-3">
                    {selectedNode.risk.map((r) => (
                      <span
                        key={r}
                        className="text-p6 px-1.5 py-0.5 rounded"
                        style={{ background: '#7f1d1d', color: '#fecaca' }}
                      >
                        {r}
                      </span>
                    ))}
                  </div>
                ) : null}

                {Object.keys(selectedNode.details || {}).length ? (
                  <>
                    <div className="text-p5 font-semibold mb-1">Properties</div>
                    <div className="mb-3">
                      {Object.entries(selectedNode.details).map(([k, v]) => (
                        <div key={k} className="flex justify-between text-p6 py-0.5 border-b border-bg-grid-border">
                          <span className="text-gray-500">{k}</span>
                          <span className="break-all text-right ml-2">{String(v)}</span>
                        </div>
                      ))}
                      <div className="flex justify-between text-p6 py-0.5">
                        <span className="text-gray-500">account</span>
                        <span>{selectedNode.account || '—'}</span>
                      </div>
                    </div>
                  </>
                ) : null}

                <div className="text-p5 font-semibold mb-1">
                  Connections ({connections.length})
                </div>
                <div className="mb-3">
                  {connections.length === 0 ? (
                    <div className="text-p6 text-gray-500">No mapped connections.</div>
                  ) : (
                    connections.map((c, i) => (
                      <div key={i} className="text-p6 py-0.5 flex items-center gap-1.5">
                        <span
                          className="inline-block w-2 h-2 rounded-sm shrink-0"
                          style={{
                            background: (TYPE_COLORS[c.type] ?? TYPE_COLORS.other)[1],
                          }}
                        />
                        <span className="text-gray-500 w-[74px] shrink-0">{c.rel}</span>
                        <span className="text-gray-400">{c.dir}</span>
                        <span className="break-all">{c.label}</span>
                      </div>
                    ))
                  )}
                </div>

                {nodePaths.length ? (
                  <>
                    <div className="text-p5 font-semibold mb-1" style={{ color: '#f87171' }}>
                      On {nodePaths.length} attack path{nodePaths.length > 1 ? 's' : ''}
                    </div>
                    <div className="mb-3">
                      {nodePaths.map((p) => (
                        <button
                          key={p.id}
                          type="button"
                          onClick={() => {
                            setSelectedNode(null);
                            setSelectedPath(p.id);
                          }}
                          className="w-full text-left text-p6 py-1 border-b border-bg-grid-border hover:text-text-input-value"
                        >
                          <span
                            className="px-1 rounded mr-1"
                            style={{ background: sevColor[p.severity], color: '#0b0c0e', fontWeight: 600 }}
                          >
                            {(p.severity || '?')[0].toUpperCase()}
                          </span>
                          {p.confidence === 'verified' ? (
                            <span className="mr-1" style={{ color: '#34d399' }} title="Confirmed by a real security-group rule">
                              ✓ verified
                            </span>
                          ) : null}
                          {p.reason}
                        </button>
                      ))}
                    </div>
                  </>
                ) : null}

                {/* backend-derived security findings */}
                {detailQuery.isLoading ? (
                  <div className="text-p6 text-gray-500">Loading findings…</div>
                ) : hasFindings ? (
                  <>
                    <div className="text-p5 font-semibold mb-1">Security findings</div>
                    {detail?.vulnerabilities?.map((v, i) => (
                      <div key={'v' + i} className="text-p6 py-0.5">
                        🐞 {v.cve} {v.severity ? <span className="text-gray-500">({v.severity})</span> : null}
                      </div>
                    ))}
                    {detail?.secrets?.map((sct, i) => (
                      <div key={'s' + i} className="text-p6 py-0.5">
                        🔑 {sct.name} {sct.severity ? <span className="text-gray-500">({sct.severity})</span> : null}
                      </div>
                    ))}
                    {detail?.ioc?.map((m, i) => (
                      <div key={'i' + i} className="text-p6 py-0.5" style={{ color: '#f87171' }}>
                        ☣ {m.name} {m.severity ? `(${m.severity})` : ''}
                      </div>
                    ))}
                    {detail?.compliance?.map((c, i) => (
                      <div key={'c' + i} className="text-p6 py-0.5">
                        <span style={{ color: c.status === 'alarm' ? '#f87171' : '#94a3b8' }}>
                          {c.status}
                        </span>{' '}
                        {c.control} {c.title ? <span className="text-gray-500">— {c.title}</span> : null}
                      </div>
                    ))}
                    {detail?.identities?.map((idn, i) => (
                      <div key={'id' + i} className="text-p6 py-0.5">
                        👤 {idn.name} {idn.access ? <span className="text-gray-500">({idn.access})</span> : null}
                      </div>
                    ))}
                  </>
                ) : null}
              </div>
            ) : showAttack && paths.length > 0 ? (
              <div className="w-[340px] shrink-0 rounded-lg bg-bg-card border border-bg-grid-border overflow-y-auto p-3">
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
                      style={{ background: sevColor[p.severity] ?? '#64748b', color: '#0b0c0e', fontWeight: 600 }}
                    >
                      {p.severity.toUpperCase()}
                    </span>
                    {p.confidence === 'verified' ? (
                      <span
                        className="text-p6 px-1.5 py-0.5 rounded inline-block mb-1 ml-1"
                        style={{ background: '#065f46', color: '#6ee7b7', fontWeight: 600 }}
                        title="Confirmed by a real, open security-group rule — not inferred"
                      >
                        ✓ VERIFIED
                      </span>
                    ) : (
                      <span
                        className="text-p6 px-1.5 py-0.5 rounded inline-block mb-1 ml-1"
                        style={{ background: '#1e293b', color: '#94a3b8', fontWeight: 600 }}
                        title="Inferred from same-VPC / shared-security-group co-location — not confirmed by an SG rule"
                      >
                        HEURISTIC
                      </span>
                    )}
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

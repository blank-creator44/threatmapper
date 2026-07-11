import { useQuery } from '@tanstack/react-query';

import { authedJSONPost } from '@/utils/feedFetch';

// Supply Chain Security — dependency risk + SBOM export, over the same
// component data as SCA. POST /deepfence/lookup/software-composition.

type Component = {
  package: string;
  version: string;
  vuln_count: number;
  max_severity: string;
  max_risk: number;
  kev: boolean;
};
type Resp = {
  vulnerable_components: number;
  critical_components: number;
  total_cves: number;
  components: Component[];
};

function fetchSCA(): Promise<Resp> {
  return authedJSONPost<Resp>('/deepfence/lookup/software-composition');
}

// build a minimal CycloneDX SBOM from the component list (client-side export).
function exportCycloneDX(components: Component[]) {
  const bom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    metadata: { tools: [{ vendor: 'Kyro9', name: 'Kyro9 Supply Chain' }] },
    components: components.map((c) => ({
      type: 'library',
      name: c.package,
      version: c.version || 'unknown',
      properties: [
        { name: 'kyro9:known_cves', value: String(c.vuln_count) },
        { name: 'kyro9:max_severity', value: c.max_severity || 'none' },
      ],
    })),
  };
  const blob = new Blob([JSON.stringify(bom, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `kyro9-sbom-cyclonedx-${new Date().toISOString().slice(0, 10)}.json`;
  a.click();
  URL.revokeObjectURL(url);
}

function sevColor(s: string): string {
  const v = s.toLowerCase();
  if (v === 'critical') return 'text-red-500';
  if (v === 'high') return 'text-orange-400';
  if (v === 'medium') return 'text-yellow-400';
  return 'text-gray-500 dark:text-gray-400';
}

const SupplyChain = () => {
  const { data, isLoading, error } = useQuery({ queryKey: ['supply-chain'], queryFn: fetchSCA });

  return (
    <div className="p-5 text-text-text-and-icon">
      <div className="flex items-center justify-between mb-1">
        <h1 className="text-h3">Supply Chain Security</h1>
        {data && data.components.length ? (
          <button
            onClick={() => exportCycloneDX(data.components)}
            className="px-3 py-1.5 rounded bg-accent-accent text-white text-p5"
          >
            Export SBOM (CycloneDX)
          </button>
        ) : null}
      </div>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Open-source dependency risk and Software Bill of Materials. Vulnerable components are
        ranked by unified risk; export a CycloneDX SBOM for your records.
      </p>

      {isLoading ? <div className="text-p3">Loading…</div> : null}
      {error ? <div className="text-status-error text-p3">Failed to load supply chain data.</div> : null}

      {data ? (
        <>
          <div className="flex flex-wrap gap-4 mb-7">
            <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[170px]">
              <div className="text-p5 text-text-input-value">Vulnerable components</div>
              <div className="text-h2 my-1 text-red-500">{data.vulnerable_components}</div>
            </div>
            <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[170px]">
              <div className="text-p5 text-text-input-value">Critical components</div>
              <div className="text-h2 my-1 text-red-500">{data.critical_components}</div>
            </div>
            <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[170px]">
              <div className="text-p5 text-text-input-value">Total CVEs</div>
              <div className="text-h2 my-1">{data.total_cves}</div>
            </div>
          </div>

          {data.components.length === 0 ? (
            <div className="rounded-lg bg-bg-card px-5 py-8 text-center text-gray-500 dark:text-gray-400 text-p4">
              No dependencies inventoried yet. Run a vulnerability scan on a host, container
              image or registry — components + their CVEs populate here and become exportable
              as an SBOM.
            </div>
          ) : (
            <table className="w-full text-left text-p4">
              <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                <tr>
                  <th className="py-2 pr-4">Component</th>
                  <th className="py-2 pr-4">Version</th>
                  <th className="py-2 pr-4">Known CVEs</th>
                  <th className="py-2 pr-4">Max severity</th>
                  <th className="py-2 pr-4">Signals</th>
                  <th className="py-2 pr-4">Risk</th>
                </tr>
              </thead>
              <tbody>
                {data.components.map((c, i) => (
                  <tr key={i} className="border-b border-bg-grid-border/40">
                    <td className="py-2 pr-4 font-mono text-p5 text-text-input-value">{c.package}</td>
                    <td className="py-2 pr-4 font-mono text-p5 text-gray-500 dark:text-gray-400">{c.version || '—'}</td>
                    <td className="py-2 pr-4 text-orange-400">{c.vuln_count}</td>
                    <td className={'py-2 pr-4 ' + sevColor(c.max_severity)}>
                      {c.max_severity || '—'}
                    </td>
                    <td className="py-2 pr-4">
                      {c.kev ? (
                        <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-red-500/15 text-red-400">
                          KEV
                        </span>
                      ) : (
                        '—'
                      )}
                    </td>
                    <td className={'py-2 pr-4 font-mono ' + sevColor(c.max_severity)}>{c.max_risk}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      ) : null}
    </div>
  );
};

export const module = {
  element: <SupplyChain />,
};

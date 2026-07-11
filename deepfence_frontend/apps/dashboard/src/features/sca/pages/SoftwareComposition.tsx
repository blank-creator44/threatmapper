import { useQuery } from '@tanstack/react-query';

import { PromoteToRemediationButton } from '@/features/remediation/PromoteToRemediationButton';
import { authedJSONPost } from '@/utils/feedFetch';

// Software Composition Analysis (SCA) — vulnerable open-source dependencies,
// aggregated from vulnerability findings by the package that introduced them.
// POST /deepfence/lookup/software-composition.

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

function sevColor(s: string): string {
  const v = s.toLowerCase();
  if (v === 'critical') return 'text-red-500';
  if (v === 'high') return 'text-orange-400';
  if (v === 'medium') return 'text-yellow-400';
  return 'text-gray-500 dark:text-gray-400';
}
function riskColor(s: number): string {
  if (s >= 80) return 'text-red-500';
  if (s >= 50) return 'text-orange-400';
  if (s >= 1) return 'text-yellow-400';
  return 'text-gray-500';
}

const Stat = ({ label, value, danger }: { label: string; value: number; danger?: boolean }) => (
  <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[180px]">
    <div className="text-p5 text-text-input-value">{label}</div>
    <div className={'text-h2 my-1 ' + (danger ? 'text-red-500' : '')}>{value}</div>
  </div>
);

const SoftwareComposition = () => {
  const { data, isLoading, error } = useQuery({
    queryKey: ['software-composition'],
    queryFn: fetchSCA,
  });

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">Software Composition (SCA)</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Vulnerable open-source dependencies across your scanned workloads and images,
        ranked by unified risk.
      </p>

      {isLoading ? <div className="text-p3">Loading…</div> : null}
      {error ? (
        <div className="text-status-error text-p3">Failed to load SCA data.</div>
      ) : null}

      {data ? (
        <>
          <div className="flex flex-wrap gap-4 mb-7">
            <Stat label="Vulnerable components" value={data.vulnerable_components} danger />
            <Stat label="Critical components (≥80)" value={data.critical_components} danger />
            <Stat label="Total CVEs" value={data.total_cves} />
          </div>

          {data.components.length === 0 ? (
            <div className="rounded-lg bg-bg-card px-5 py-8 text-center text-gray-500 dark:text-gray-400 text-p4">
              No vulnerable components yet. Run a vulnerability scan on a host, container
              image, or registry — vulnerable open-source dependencies are aggregated and
              ranked here automatically.
            </div>
          ) : (
            <table className="w-full text-left text-p4">
              <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                <tr>
                  <th className="py-2 pr-4">Package</th>
                  <th className="py-2 pr-4">Version</th>
                  <th className="py-2 pr-4">CVEs</th>
                  <th className="py-2 pr-4">Max severity</th>
                  <th className="py-2 pr-4">Signals</th>
                  <th className="py-2 pr-4">Risk</th>
                  <th className="py-2 pr-4"></th>
                </tr>
              </thead>
              <tbody>
                {data.components.map((c, i) => (
                  <tr key={i} className="border-b border-bg-grid-border/40">
                    <td className="py-2 pr-4 font-mono text-p5 text-text-input-value">
                      {c.package}
                    </td>
                    <td className="py-2 pr-4 font-mono text-p5 text-gray-500 dark:text-gray-400">
                      {c.version || '—'}
                    </td>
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
                    <td className={'py-2 pr-4 font-mono ' + riskColor(c.max_risk)}>
                      {c.max_risk}
                    </td>
                    <td className="py-2 pr-4">
                      <PromoteToRemediationButton
                        task={{
                          finding_id: `sca:${c.package}:${c.version}`,
                          finding_type: 'dependency',
                          title: `Upgrade ${c.package}${c.version ? ` (${c.version})` : ''} — ${c.vuln_count} CVE(s)`,
                          severity: c.max_severity || 'medium',
                          risk_score: c.max_risk,
                          fix: `Upgrade ${c.package} to a non-vulnerable version.`,
                        }}
                      />
                    </td>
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
  element: <SoftwareComposition />,
};

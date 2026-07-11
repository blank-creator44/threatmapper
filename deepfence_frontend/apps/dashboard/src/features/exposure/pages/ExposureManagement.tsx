import { useQuery } from '@tanstack/react-query';

import { PromoteToRemediationButton } from '@/features/remediation/PromoteToRemediationButton';
import { authedJSONPost } from '@/utils/feedFetch';

// Exposure Management — prioritizes the most critical exposures by fusing
// network exposure (internet-facing assets) with patch prioritization
// (exploitable, reachable vulnerabilities ranked by unified risk score).
// POST /deepfence/lookup/exposure-management.

type ExposedAsset = {
  node_id: string;
  name: string;
  type: string;
  exposure: string;
  public_ip: string;
  account: string;
  region: string;
  ioc_match: boolean;
};
type PrioritizedVuln = {
  cve: string;
  severity: string;
  cvss: number;
  risk_score: number;
  epss: number;
  cisa_kev: boolean;
  vulncheck_kev: boolean;
  known_ransomware: boolean;
  reachable: boolean;
};
type Resp = {
  internet_exposed: number;
  exploitable_kev: number;
  critical_risk: number;
  reachable: number;
  exposed_assets: ExposedAsset[];
  top_vulns: PrioritizedVuln[];
};

function fetchExposure(): Promise<Resp> {
  return authedJSONPost<Resp>('/deepfence/lookup/exposure-management');
}

function riskColor(s: number): string {
  if (s >= 80) return 'text-red-500';
  if (s >= 50) return 'text-orange-400';
  if (s >= 1) return 'text-yellow-400';
  return 'text-gray-500';
}

const Pill = ({ label, tone }: { label: string; tone: 'red' | 'orange' | 'blue' }) => {
  const cls =
    tone === 'red'
      ? 'bg-red-500/15 text-red-400'
      : tone === 'orange'
        ? 'bg-orange-400/15 text-orange-300'
        : 'bg-blue-500/15 text-blue-300';
  return (
    <span className={`font-mono text-[10px] px-1.5 py-0.5 rounded mr-1 ${cls}`}>{label}</span>
  );
};

const Stat = ({ label, value, danger }: { label: string; value: number; danger?: boolean }) => (
  <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[170px]">
    <div className="text-p5 text-text-input-value">{label}</div>
    <div className={'text-h2 my-1 ' + (danger ? 'text-red-500' : '')}>{value}</div>
  </div>
);

const ExposureManagement = () => {
  const { data, isLoading, error } = useQuery({
    queryKey: ['exposure-management'],
    queryFn: fetchExposure,
  });

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">Exposure Management</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Your most critical exposures, ranked — internet-facing assets and exploitable,
        reachable vulnerabilities prioritized by unified risk.
      </p>

      {isLoading ? <div className="text-p3">Loading…</div> : null}
      {error ? (
        <div className="text-status-error text-p3">Failed to load exposure data.</div>
      ) : null}

      {data ? (
        <>
          <div className="flex flex-wrap gap-4 mb-7">
            <Stat label="Internet-exposed assets" value={data.internet_exposed} danger />
            <Stat label="Known-exploited (KEV)" value={data.exploitable_kev} danger />
            <Stat label="Critical risk (≥80)" value={data.critical_risk} danger />
            <Stat label="Reachable vulnerabilities" value={data.reachable} />
          </div>

          <h2 className="text-h5 mb-2">
            Internet-Exposed Assets{' '}
            <span className="text-p6 text-gray-500 dark:text-gray-400">— network exposure</span>
          </h2>
          {data.exposed_assets.length === 0 ? (
            <div className="rounded-lg bg-bg-card px-5 py-6 text-center text-gray-500 dark:text-gray-400 text-p4 mb-8">
              No internet-facing assets found.
            </div>
          ) : (
            <table className="w-full text-left text-p4 mb-8">
              <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                <tr>
                  <th className="py-2 pr-4">Asset</th>
                  <th className="py-2 pr-4">Type</th>
                  <th className="py-2 pr-4">Exposure</th>
                  <th className="py-2 pr-4">Public IP</th>
                  <th className="py-2 pr-4">Account</th>
                  <th className="py-2 pr-4">Region</th>
                  <th className="py-2 pr-4"></th>
                </tr>
              </thead>
              <tbody>
                {data.exposed_assets.map((a, i) => (
                  <tr key={i} className="border-b border-bg-grid-border/40">
                    <td className="py-2 pr-4 text-text-input-value">{a.name}</td>
                    <td className="py-2 pr-4 text-gray-500 dark:text-gray-400">{a.type || '—'}</td>
                    <td className="py-2 pr-4 text-orange-300">{a.exposure || '—'}</td>
                    <td className="py-2 pr-4 font-mono text-p5">{a.public_ip || '—'}</td>
                    <td className="py-2 pr-4 text-gray-500 dark:text-gray-400">{a.account || '—'}</td>
                    <td className="py-2 pr-4 text-gray-500 dark:text-gray-400">{a.region || '—'}</td>
                    <td className="py-2 pr-4">
                      {a.ioc_match ? <Pill label="IOC MATCH" tone="red" /> : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}

          <h2 className="text-h5 mb-2">
            Patch Prioritization{' '}
            <span className="text-p6 text-gray-500 dark:text-gray-400">
              — exploitable & reachable vulnerabilities by unified risk
            </span>
          </h2>
          {data.top_vulns.length === 0 ? (
            <div className="rounded-lg bg-bg-card px-5 py-6 text-center text-gray-500 dark:text-gray-400 text-p4">
              No scored vulnerabilities yet. Run a vulnerability scan — findings are
              auto-enriched with EPSS/KEV/ransomware and ranked here.
            </div>
          ) : (
            <table className="w-full text-left text-p4">
              <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                <tr>
                  <th className="py-2 pr-4">CVE</th>
                  <th className="py-2 pr-4">Severity</th>
                  <th className="py-2 pr-4">CVSS</th>
                  <th className="py-2 pr-4">EPSS</th>
                  <th className="py-2 pr-4">Signals</th>
                  <th className="py-2 pr-4">Risk</th>
                  <th className="py-2 pr-4"></th>
                </tr>
              </thead>
              <tbody>
                {data.top_vulns.map((v, i) => (
                  <tr key={i} className="border-b border-bg-grid-border/40">
                    <td className="py-2 pr-4 font-mono text-p5 text-text-input-value">{v.cve}</td>
                    <td className="py-2 pr-4 text-gray-500 dark:text-gray-400">{v.severity || '—'}</td>
                    <td className="py-2 pr-4 font-mono">{v.cvss || '—'}</td>
                    <td className="py-2 pr-4 font-mono">
                      {v.epss ? `${(v.epss * 100).toFixed(0)}%` : '—'}
                    </td>
                    <td className="py-2 pr-4">
                      {v.cisa_kev || v.vulncheck_kev ? <Pill label="KEV" tone="red" /> : null}
                      {v.known_ransomware ? <Pill label="RANSOMWARE" tone="orange" /> : null}
                      {v.reachable ? <Pill label="REACHABLE" tone="blue" /> : null}
                    </td>
                    <td className={'py-2 pr-4 font-mono ' + riskColor(v.risk_score)}>
                      {v.risk_score}
                    </td>
                    <td className="py-2 pr-4">
                      <PromoteToRemediationButton
                        task={{
                          finding_id: v.cve,
                          finding_type: 'vulnerability',
                          title: v.cve,
                          severity: v.severity || 'medium',
                          risk_score: v.risk_score,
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
  element: <ExposureManagement />,
};

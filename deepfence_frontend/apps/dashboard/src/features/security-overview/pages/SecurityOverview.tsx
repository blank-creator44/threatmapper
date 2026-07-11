import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';

import { authedJSONPost } from '@/utils/feedFetch';

// Capabilities surfaced from the home page so every module is one click away.
const MODULES: { title: string; desc: string; to: string }[] = [
  { title: 'Exposure', desc: 'Internet-facing & exploitable', to: '/exposure' },
  { title: 'Toxic Combinations', desc: 'Stacked-risk attack chains', to: '/toxic-combinations' },
  { title: 'Compliance', desc: 'Frameworks & audit reports', to: '/compliance' },
  { title: 'Identities (CIEM)', desc: 'Privilege & identity risk', to: '/ciem' },
  { title: 'Data (DSPM)', desc: 'Sensitive & exposed data', to: '/dspm' },
  { title: 'AI Posture', desc: 'AI services, AI-BOM, shadow AI', to: '/ai-spm' },
  { title: 'IaC Scanning', desc: 'Terraform / K8s / Dockerfile', to: '/iac' },
  { title: 'Code Security', desc: 'SAST + PR scanning', to: '/code' },
  { title: 'Software Composition', desc: 'Vulnerable dependencies', to: '/sca' },
  { title: 'Threat Hunting', desc: 'Hunt across the estate', to: '/threat-hunt' },
  { title: 'Runtime (CDR)', desc: 'Runtime detection & response', to: '/runtime' },
  { title: 'Reports', desc: 'Executive posture report', to: '/reports' },
];

// Security Overview — a single prioritized risk view fusing posture compliance,
// CIEM identities, and cloud inventory. POST /deepfence/lookup/security-overview.

type Finding = { control: string; service: string; severity: string; count: number };
type Identity = {
  name: string;
  type: string;
  risk_score: number;
  toxic: boolean;
  is_admin: boolean;
};
type Overview = {
  posture_alarm: number;
  posture_ok: number;
  posture_skip: number;
  posture_info: number;
  compliance_percent: number;
  identities_total: number;
  identities_toxic: number;
  identities_admin: number;
  cloud_resources: number;
  cloud_accounts: number;
  exposed_assets: number;
  ioc_matches: number;
  remediation_open: number;
  remediation_resolved: number;
  security_score: number;
  grade: string;
  top_findings: Finding[];
  top_identities: Identity[];
};

function gradeColor(g: string): string {
  if (g === 'A' || g === 'B') return 'text-status-success';
  if (g === 'C') return 'text-yellow-400';
  if (g === 'D') return 'text-orange-400';
  return 'text-red-500';
}

function fetchOverview(): Promise<Overview> {
  return authedJSONPost<Overview>('/deepfence/lookup/security-overview');
}

function Card({
  label,
  value,
  sub,
  tone,
}: {
  label: string;
  value: string | number;
  sub?: string;
  tone?: string;
}) {
  return (
    <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[180px]">
      <div className="text-p7 text-gray-500 dark:text-gray-400">{label}</div>
      <div className={'text-h2 my-1 ' + (tone ?? '')}>{value}</div>
      {sub ? <div className="text-p7 text-gray-500">{sub}</div> : null}
    </div>
  );
}

function riskColor(s: number): string {
  if (s >= 50) return 'text-red-500';
  if (s >= 25) return 'text-orange-400';
  if (s > 0) return 'text-yellow-400';
  return 'text-gray-500 dark:text-gray-400';
}

const SecurityOverview = () => {
  const { data, isLoading, error } = useQuery({
    queryKey: ['security-overview'],
    queryFn: fetchOverview,
  });

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">Security Overview</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Prioritized risk across posture, identities, and cloud inventory.
      </p>

      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3 mb-7">
        {MODULES.map((m) => (
          <Link
            key={m.to}
            to={m.to}
            className="rounded-lg bg-bg-card border border-transparent hover:border-accent-accent px-4 py-3 transition-colors"
          >
            <div className="text-p4 text-text-input-value">{m.title}</div>
            <div className="text-p7 text-gray-500 dark:text-gray-400 mt-0.5">{m.desc}</div>
          </Link>
        ))}
      </div>

      {isLoading ? (
        <div className="flex flex-wrap gap-4 mb-7 animate-pulse">
          {Array.from({ length: 5 }).map((_, i) => (
            <div key={i} className="rounded-lg bg-bg-card h-[86px] min-w-[180px] flex-1" />
          ))}
        </div>
      ) : null}
      {error ? (
        <div className="text-status-error text-p3">Failed to load security overview.</div>
      ) : null}

      {data ? (
        <>
          <div className="flex items-center gap-6 rounded-lg bg-bg-card px-6 py-5 mb-6">
            <div className={'text-[64px] leading-none font-bold ' + gradeColor(data.grade)}>
              {data.grade}
            </div>
            <div className="flex-1">
              <div className="text-p3 text-text-input-value">
                Security posture score: <span className="font-bold">{data.security_score}/100</span>
              </div>
              <div className="text-p5 text-gray-500 dark:text-gray-400 mt-1">
                {data.exposed_assets} exposed · {data.ioc_matches} IOC hits ·{' '}
                {data.identities_toxic} toxic identities · {data.posture_alarm.toLocaleString()}{' '}
                failing controls · {data.remediation_open} open remediations
              </div>
            </div>
          </div>

          <div className="flex flex-wrap gap-4 mb-7">
            <Card
              label="Compliance"
              value={`${data.compliance_percent.toFixed(1)}%`}
              sub={`${data.posture_ok} ok / ${data.posture_alarm} alarms`}
              tone={data.compliance_percent < 50 ? 'text-red-500' : 'text-status-success'}
            />
            <Card
              label="Posture Alarms"
              value={data.posture_alarm.toLocaleString()}
              sub="failing controls"
              tone="text-orange-400"
            />
            <Card
              label="Identities"
              value={data.identities_total}
              sub={`${data.identities_toxic} toxic · ${data.identities_admin} admin`}
              tone={data.identities_toxic > 0 ? 'text-red-500' : ''}
            />
            <Card
              label="Exposed Assets"
              value={data.exposed_assets}
              sub="internet-facing"
              tone={data.exposed_assets > 0 ? 'text-red-500' : ''}
            />
            <Card
              label="IOC Matches"
              value={data.ioc_matches}
              sub="malware indicators"
              tone={data.ioc_matches > 0 ? 'text-red-500' : ''}
            />
            <Card
              label="Remediation"
              value={data.remediation_open}
              sub={`open · ${data.remediation_resolved} resolved`}
              tone={data.remediation_open > 0 ? 'text-orange-400' : ''}
            />
            <Card label="Cloud Resources" value={data.cloud_resources.toLocaleString()} />
            <Card label="Cloud Accounts" value={data.cloud_accounts} />
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-2 gap-8">
            <div>
              <h2 className="text-h5 mb-2">Top Posture Findings</h2>
              {data.top_findings.length ? (
                <table className="w-full text-left text-p4">
                  <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                    <tr>
                      <th className="py-2 pr-4">Finding</th>
                      <th className="py-2 pr-4">Service</th>
                      <th className="py-2 pr-4">Sev</th>
                      <th className="py-2 pr-4"># Resources</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.top_findings.map((f, i) => (
                      <tr key={i} className="border-b border-bg-grid-border/40">
                        <td className="py-2 pr-4">{f.control}</td>
                        <td className="py-2 pr-4 text-gray-500 dark:text-gray-400 uppercase">{f.service || '—'}</td>
                        <td className="py-2 pr-4 text-gray-500 dark:text-gray-400">{f.severity || '—'}</td>
                        <td className="py-2 pr-4 text-orange-400">{f.count}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <div className="text-p4 text-gray-500 dark:text-gray-400">No posture findings.</div>
              )}
            </div>

            <div>
              <h2 className="text-h5 mb-2">Riskiest Identities (CIEM)</h2>
              {data.top_identities.length ? (
                <table className="w-full text-left text-p4">
                  <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                    <tr>
                      <th className="py-2 pr-4">Risk</th>
                      <th className="py-2 pr-4">Name</th>
                      <th className="py-2 pr-4">Type</th>
                      <th className="py-2 pr-4">Flags</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.top_identities.map((i, idx) => (
                      <tr key={idx} className="border-b border-bg-grid-border/40">
                        <td className={'py-2 pr-4 font-bold ' + riskColor(i.risk_score)}>
                          {i.risk_score}
                        </td>
                        <td className="py-2 pr-4">{i.name}</td>
                        <td className="py-2 pr-4 text-gray-500 dark:text-gray-400">{i.type}</td>
                        <td className="py-2 pr-4">
                          {i.is_admin ? (
                            <span className="text-red-500 mr-2">admin</span>
                          ) : null}
                          {i.toxic ? <span className="text-red-500">toxic</span> : null}
                          {!i.is_admin && !i.toxic ? (
                            <span className="text-gray-500">—</span>
                          ) : null}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <div className="text-p4 text-gray-500 dark:text-gray-400">No identities.</div>
              )}
            </div>
          </div>
        </>
      ) : null}
    </div>
  );
};

export const module = {
  element: <SecurityOverview />,
};

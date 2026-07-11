import { useQuery } from '@tanstack/react-query';
import { Fragment, useState } from 'react';

import { PromoteToRemediationButton } from '@/features/remediation/PromoteToRemediationButton';
import { authedJSONPost } from '@/utils/feedFetch';

// Compliance Control Explorer — drill into posture findings by framework →
// control → affected resources. POST /deepfence/lookup/compliance-controls.

type Control = {
  control: string;
  framework: string;
  service: string;
  severity: string;
  alarm: number;
  ok: number;
  resources: string[];
};
type Resp = { frameworks: string[]; controls: Control[] };

const FRAMEWORK_LABEL: Record<string, string> = {
  soc_2: 'SOC 2',
  aws_foundational_security: 'AWS FSBP',
  cis: 'CIS',
  nist: 'NIST',
  pci: 'PCI DSS',
  gdpr: 'GDPR',
  hipaa: 'HIPAA',
};
const fwLabel = (f: string) => FRAMEWORK_LABEL[f] ?? f;

function fetchControls(framework: string, status: string): Promise<Resp> {
  return authedJSONPost<Resp>(
    '/deepfence/lookup/compliance-explorer',
    JSON.stringify({ framework, status }),
  );
}

const ComplianceExplorer = () => {
  const [framework, setFramework] = useState('');
  const [status, setStatus] = useState('alarm');
  const [expanded, setExpanded] = useState<number | null>(null);

  const { data, isLoading, error } = useQuery({
    queryKey: ['compliance-controls', framework, status],
    queryFn: () => fetchControls(framework, status),
  });

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">Compliance Explorer</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Drill into every posture control by framework and status, down to the affected resources.
      </p>

      <div className="flex flex-wrap gap-3 items-end mb-6">
        <div>
          <div className="text-p6 text-gray-500 dark:text-gray-400 mb-1">Framework</div>
          <select
            value={framework}
            onChange={(e) => setFramework(e.target.value)}
            className="bg-bg-card border border-bg-grid-border rounded px-2 py-1.5 text-p5"
          >
            <option value="">All frameworks</option>
            {(data?.frameworks ?? []).map((f) => (
              <option key={f} value={f}>
                {fwLabel(f)}
              </option>
            ))}
          </select>
        </div>
        <div>
          <div className="text-p6 text-gray-500 dark:text-gray-400 mb-1">Status</div>
          <select
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            className="bg-bg-card border border-bg-grid-border rounded px-2 py-1.5 text-p5"
          >
            <option value="alarm">Failing</option>
            <option value="ok">Passing</option>
            <option value="">All</option>
          </select>
        </div>
      </div>

      {isLoading ? <div className="text-p3">Loading…</div> : null}
      {error ? <div className="text-status-error text-p3">Failed to load controls.</div> : null}

      {data ? (
        data.controls.length === 0 ? (
          <div className="rounded-lg bg-bg-card px-5 py-8 text-center text-gray-500 dark:text-gray-400 text-p4">
            No controls match this filter.
          </div>
        ) : (
          <>
            <div className="text-p5 text-gray-500 dark:text-gray-400 mb-3">{data.controls.length} controls</div>
            <table className="w-full text-left text-p4">
              <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                <tr>
                  <th className="py-2 pr-4">Control</th>
                  <th className="py-2 pr-4">Framework</th>
                  <th className="py-2 pr-4">Service</th>
                  <th className="py-2 pr-4">Failing</th>
                  <th className="py-2 pr-4">Passing</th>
                  <th className="py-2 pr-4"></th>
                </tr>
              </thead>
              <tbody>
                {data.controls.map((c, i) => (
                  <Fragment key={i}>
                    <tr
                      className="border-b border-bg-grid-border/40 cursor-pointer hover:bg-bg-breadcrumb-bar"
                      onClick={() => setExpanded(expanded === i ? null : i)}
                    >
                      <td className="py-2 pr-4 text-text-input-value">
                        {c.resources.length ? (
                          <span className="text-gray-500 mr-1">{expanded === i ? '▾' : '▸'}</span>
                        ) : null}
                        {c.control}
                      </td>
                      <td className="py-2 pr-4 text-gray-500 dark:text-gray-400">{fwLabel(c.framework)}</td>
                      <td className="py-2 pr-4 text-gray-500 dark:text-gray-400 uppercase">{c.service || '—'}</td>
                      <td className="py-2 pr-4 text-red-400">{c.alarm}</td>
                      <td className="py-2 pr-4 text-status-success">{c.ok}</td>
                      <td className="py-2 pr-4" onClick={(e) => e.stopPropagation()}>
                        {c.alarm > 0 ? (
                          <PromoteToRemediationButton
                            task={{
                              finding_id: `compliance:${c.control}`,
                              finding_type: 'compliance',
                              title: c.control,
                              severity: c.severity || 'medium',
                              risk_score: c.alarm > 20 ? 70 : 50,
                              fix: `Remediate "${c.control}" across ${c.alarm} resource(s).`,
                            }}
                          />
                        ) : null}
                      </td>
                    </tr>
                    {expanded === i && c.resources.length ? (
                      <tr className="border-b border-bg-grid-border/40 bg-bg-page">
                        <td colSpan={6} className="py-2 px-6">
                          <div className="text-p6 text-gray-500 dark:text-gray-400 mb-1">Affected resources (sample):</div>
                          <div className="flex flex-wrap gap-2">
                            {c.resources.map((r, j) => (
                              <span
                                key={j}
                                className="font-mono text-p6 px-2 py-0.5 rounded bg-bg-card text-gray-500 dark:text-gray-300"
                              >
                                {r}
                              </span>
                            ))}
                          </div>
                        </td>
                      </tr>
                    ) : null}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </>
        )
      ) : null}
    </div>
  );
};

export const module = {
  element: <ComplianceExplorer />,
};

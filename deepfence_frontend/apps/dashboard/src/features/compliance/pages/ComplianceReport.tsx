import { useQuery } from '@tanstack/react-query';

import { PromoteToRemediationButton } from '@/features/remediation/PromoteToRemediationButton';
import { authedJSONPost } from '@/utils/feedFetch';

// severity → 0-100 risk score for promoting a failing control to remediation.
function severityScore(sev: string): number {
  switch (sev.toLowerCase()) {
    case 'critical':
      return 90;
    case 'high':
      return 70;
    case 'medium':
      return 50;
    case 'low':
      return 30;
    default:
      return 40;
  }
}

// Compliance Report — per-framework posture (SOC2/PCI/NIST/CIS/AWS-FSBP/GDPR)
// from real findings, with CSV export for auditors.
// POST /deepfence/lookup/compliance-report.

type Benchmark = {
  benchmark: string;
  total: number;
  passed: number;
  failed: number;
  skipped: number;
  compliance_percent: number;
};
type ControlRow = { control: string; service: string; severity: string; failed: number };
type Report = { benchmarks: Benchmark[]; top_failing_controls: ControlRow[] };

function fetchReport(): Promise<Report> {
  return authedJSONPost<Report>('/deepfence/lookup/compliance-report');
}

const FRAMEWORK_LABEL: Record<string, string> = {
  soc_2: 'SOC 2',
  aws_foundational_security: 'AWS FSBP',
  cis: 'CIS',
  nist: 'NIST',
  pci: 'PCI DSS',
  gdpr: 'GDPR',
  hipaa: 'HIPAA',
};

function pctColor(p: number): string {
  if (p >= 80) return 'text-status-success';
  if (p >= 50) return 'text-yellow-400';
  return 'text-red-500';
}

function exportCSV(report: Report) {
  const lines: string[] = [];
  lines.push('Section,Benchmark,Item,Service,Severity,Passed,Failed,CompliancePercent');
  for (const b of report.benchmarks) {
    lines.push(
      `Summary,${FRAMEWORK_LABEL[b.benchmark] ?? b.benchmark},,,,${b.passed},${b.failed},${b.compliance_percent.toFixed(1)}`,
    );
  }
  for (const c of report.top_failing_controls) {
    const ctrl = `"${(c.control ?? '').replace(/"/g, '""')}"`;
    lines.push(`Failing Control,,${ctrl},${c.service},${c.severity},,${c.failed},`);
  }
  const blob = new Blob([lines.join('\n')], { type: 'text/csv' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `compliance-report-${new Date().toISOString().slice(0, 10)}.csv`;
  a.click();
  URL.revokeObjectURL(url);
}

const ComplianceReport = () => {
  const { data, isLoading, error } = useQuery({
    queryKey: ['compliance-report'],
    queryFn: fetchReport,
  });

  return (
    <div className="p-5 text-text-text-and-icon">
      <div className="flex items-center justify-between mb-1">
        <h1 className="text-h3">Compliance</h1>
        {data ? (
          <button
            onClick={() => exportCSV(data)}
            className="px-3 py-1.5 rounded bg-accent-accent text-white text-p5"
          >
            Export CSV
          </button>
        ) : null}
      </div>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Compliance posture by framework, from your latest posture findings.
      </p>

      {isLoading ? <div className="text-p3">Loading…</div> : null}
      {error ? (
        <div className="text-status-error text-p3">Failed to load compliance report.</div>
      ) : null}

      {data ? (
        <>
          <div className="flex flex-wrap gap-4 mb-7">
            {data.benchmarks.map((b) => (
              <div key={b.benchmark} className="rounded-lg bg-bg-card px-5 py-4 min-w-[190px]">
                <div className="text-p4 text-text-input-value">
                  {FRAMEWORK_LABEL[b.benchmark] ?? b.benchmark}
                </div>
                <div className={'text-h2 my-1 ' + pctColor(b.compliance_percent)}>
                  {b.compliance_percent.toFixed(1)}%
                </div>
                <div className="text-p7 text-gray-500 dark:text-gray-400">
                  {b.passed} passed · {b.failed} failed
                </div>
              </div>
            ))}
          </div>

          <h2 className="text-h5 mb-2">
            Top Failing Controls{' '}
            <span className="text-p6 text-gray-500 dark:text-gray-400">— across all frameworks</span>
          </h2>
          <table className="w-full text-left text-p4">
            <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
              <tr>
                <th className="py-2 pr-4">Control</th>
                <th className="py-2 pr-4">Service</th>
                <th className="py-2 pr-4">Severity</th>
                <th className="py-2 pr-4"># Failing</th>
                <th className="py-2 pr-4"></th>
              </tr>
            </thead>
            <tbody>
              {data.top_failing_controls.map((c, i) => (
                <tr key={i} className="border-b border-bg-grid-border/40">
                  <td className="py-2 pr-4">{c.control}</td>
                  <td className="py-2 pr-4 text-gray-500 dark:text-gray-400 uppercase">{c.service || '—'}</td>
                  <td className="py-2 pr-4 text-gray-500 dark:text-gray-400">{c.severity || '—'}</td>
                  <td className="py-2 pr-4 text-orange-400">{c.failed}</td>
                  <td className="py-2 pr-4">
                    <PromoteToRemediationButton
                      task={{
                        finding_id: `compliance:${c.control}`,
                        finding_type: 'compliance',
                        title: c.control,
                        severity: c.severity || 'medium',
                        risk_score: severityScore(c.severity || ''),
                        fix: `Remediate failing control across ${c.failed} resource(s)${
                          c.service ? ` in ${c.service}` : ''
                        }.`,
                      }}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      ) : null}
    </div>
  );
};

export const module = {
  element: <ComplianceReport />,
};

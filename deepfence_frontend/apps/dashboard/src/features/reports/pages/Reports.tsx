import { useQuery } from '@tanstack/react-query';

import { authedJSONPost } from '@/utils/feedFetch';

// Reports — an executive, audit-ready posture report generated from the live
// graph, with client-side export. POST /deepfence/lookup/posture-report.

type Metric = { label: string; value: number };
type Benchmark = {
  benchmark: string;
  passed: number;
  failed: number;
  compliance_percent: number;
};
type Report = {
  generated_at: string;
  grade: string;
  security_score: number;
  compliance_percent: number;
  metrics: Metric[];
  top_frameworks: Benchmark[];
};

const FRAMEWORK_LABEL: Record<string, string> = {
  soc_2: 'SOC 2',
  aws_foundational_security: 'AWS FSBP',
  cis: 'CIS',
  nist: 'NIST',
  pci: 'PCI DSS',
  gdpr: 'GDPR',
  hipaa: 'HIPAA',
};

function fetchReport(): Promise<Report> {
  return authedJSONPost<Report>('/deepfence/lookup/posture-report');
}

function gradeColor(g: string): string {
  if (g === 'A' || g === 'B') return 'text-status-success';
  if (g === 'C') return 'text-yellow-400';
  if (g === 'D') return 'text-orange-400';
  return 'text-red-500';
}

function download(report: Report) {
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `kyro9-posture-report-${new Date().toISOString().slice(0, 10)}.json`;
  a.click();
  URL.revokeObjectURL(url);
}

const Reports = () => {
  const { data, isLoading, error } = useQuery({ queryKey: ['posture-report'], queryFn: fetchReport });

  return (
    <div className="p-5 text-text-text-and-icon">
      <div className="flex items-center justify-between mb-1">
        <h1 className="text-h3">Reports</h1>
        {data ? (
          <div className="flex gap-2">
            <button
              onClick={() => download(data)}
              className="px-3 py-1.5 rounded bg-accent-accent text-white text-p5"
            >
              Download JSON
            </button>
            <button
              onClick={() => window.print()}
              className="px-3 py-1.5 rounded border border-bg-grid-border text-p5 text-gray-500 dark:text-gray-300"
            >
              Print / PDF
            </button>
          </div>
        ) : null}
      </div>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Executive security posture report — a point-in-time snapshot for leadership and auditors.
      </p>

      {isLoading ? <div className="text-p3">Loading…</div> : null}
      {error ? <div className="text-status-error text-p3">Failed to generate report.</div> : null}

      {data ? (
        <>
          <div className="flex items-center gap-6 rounded-lg bg-bg-card px-6 py-5 mb-6">
            <div className={'text-[64px] leading-none font-bold ' + gradeColor(data.grade)}>
              {data.grade}
            </div>
            <div>
              <div className="text-p3 text-text-input-value">
                Security posture score: <span className="font-bold">{data.security_score}/100</span>
              </div>
              <div className="text-p5 text-gray-500 dark:text-gray-400 mt-1">
                Compliance {data.compliance_percent.toFixed(1)}% · generated{' '}
                {data.generated_at?.replace('T', ' ').replace('Z', ' UTC')}
              </div>
            </div>
          </div>

          <h2 className="text-h5 mb-2">Key metrics</h2>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-7">
            {data.metrics.map((m, i) => (
              <div key={i} className="rounded-lg bg-bg-card px-4 py-3">
                <div className="text-p6 text-gray-500 dark:text-gray-400">{m.label}</div>
                <div className="text-h3 mt-0.5">{m.value.toLocaleString()}</div>
              </div>
            ))}
          </div>

          {data.top_frameworks.length ? (
            <>
              <h2 className="text-h5 mb-2">Compliance by framework</h2>
              <table className="w-full text-left text-p4">
                <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                  <tr>
                    <th className="py-2 pr-4">Framework</th>
                    <th className="py-2 pr-4">Passed</th>
                    <th className="py-2 pr-4">Failed</th>
                    <th className="py-2 pr-4">Compliance</th>
                  </tr>
                </thead>
                <tbody>
                  {data.top_frameworks.map((b, i) => (
                    <tr key={i} className="border-b border-bg-grid-border/40">
                      <td className="py-2 pr-4 text-text-input-value">
                        {FRAMEWORK_LABEL[b.benchmark] ?? b.benchmark}
                      </td>
                      <td className="py-2 pr-4 text-status-success">{b.passed}</td>
                      <td className="py-2 pr-4 text-red-400">{b.failed}</td>
                      <td className="py-2 pr-4 font-mono">{b.compliance_percent.toFixed(1)}%</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          ) : null}
        </>
      ) : null}
    </div>
  );
};

export const module = {
  element: <Reports />,
};

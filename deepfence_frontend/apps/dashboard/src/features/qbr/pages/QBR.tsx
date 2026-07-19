import { useQuery } from '@tanstack/react-query';

import { authedJSONPost } from '@/utils/feedFetch';

// Quarterly Business Review (QBR) — executive rollup: grade, headline metrics,
// platform coverage/adoption, score trend, strategic recommendations.
// POST /deepfence/lookup/qbr.

type Coverage = { module: string; active: boolean; detail: string };
type Recommendation = { title: string; detail: string; severity: string };
type TrendPoint = { label: string; score: number };
type Resp = {
  quarter: string;
  generated_at: number;
  grade: string;
  security_score: number;
  compliance_percent: number;
  metrics: Record<string, number>;
  coverage: Coverage[];
  recommendations: Recommendation[];
  trend: TrendPoint[];
};

function fetchQBR(): Promise<Resp> {
  return authedJSONPost<Resp>('/deepfence/lookup/qbr');
}

function gradeColor(g: string): string {
  if (g === 'A') return 'text-status-success';
  if (g === 'B') return 'text-green-400';
  if (g === 'C') return 'text-yellow-400';
  if (g === 'D') return 'text-orange-400';
  return 'text-red-500';
}
function sevColor(s: string): string {
  if (s === 'critical') return 'text-red-500';
  if (s === 'high') return 'text-orange-400';
  if (s === 'medium') return 'text-yellow-400';
  return 'text-gray-500 dark:text-gray-400';
}

const METRIC_LABELS: [string, string][] = [
  ['resources', 'Cloud resources'],
  ['identities', 'Identities'],
  ['internet_exposed', 'Internet-exposed'],
  ['toxic_identities', 'Toxic identities'],
  ['kev', 'Exploitable (KEV)'],
  ['critical_vulns', 'Critical vulns'],
  ['compliance_alarms', 'Failing controls'],
  ['open_remediations', 'Open remediations'],
];

const QBR = () => {
  const { data, isLoading, error } = useQuery({ queryKey: ['qbr'], queryFn: fetchQBR });
  const trendMax = Math.max(1, ...(data?.trend ?? []).map((t) => t.score));

  return (
    <div className="p-5 text-text-text-and-icon">
      <div className="flex items-start justify-between flex-wrap gap-3">
        <div>
          <h1 className="text-h3 mb-1">Quarterly Business Review</h1>
          <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
            Executive security summary{data ? ` · ${data.quarter}` : ''} — posture, risk, coverage
            and where to focus next quarter.
          </p>
        </div>
        {data ? (
          <button
            onClick={() => window.print()}
            className="px-3 py-1.5 rounded border border-bg-grid-border text-p5 hover:bg-bg-card"
          >
            Print / PDF
          </button>
        ) : null}
      </div>

      {isLoading ? <div className="text-p3">Loading…</div> : null}
      {error ? <div className="text-status-error text-p3">Failed to load QBR.</div> : null}

      {data ? (
        <>
          {/* grade banner */}
          <div className="rounded-lg bg-bg-card p-5 mb-7 flex items-center gap-6 flex-wrap">
            <div className="text-center">
              <div className={'text-[54px] leading-none font-extrabold ' + gradeColor(data.grade)}>
                {data.grade}
              </div>
              <div className="text-p6 text-gray-500 dark:text-gray-400 mt-1">Security grade</div>
            </div>
            <div className="h-14 w-px bg-bg-grid-border" />
            <div>
              <div className="text-h2 text-text-input-value">{data.security_score}/100</div>
              <div className="text-p6 text-gray-500 dark:text-gray-400">Security score</div>
            </div>
            <div>
              <div className="text-h2 text-text-input-value">{data.compliance_percent}%</div>
              <div className="text-p6 text-gray-500 dark:text-gray-400">Compliance</div>
            </div>
            {/* trend */}
            <div className="flex items-end gap-2 h-[70px] ml-auto">
              {data.trend.map((t) => (
                <div key={t.label} className="flex flex-col items-center justify-end">
                  <div
                    className="w-8 rounded-t bg-accent-accent/70"
                    style={{ height: `${Math.max(6, (t.score / trendMax) * 52)}px` }}
                  />
                  <div className="text-[10px] text-gray-500 dark:text-gray-400 mt-1">{t.label}</div>
                </div>
              ))}
            </div>
          </div>

          {/* headline metrics */}
          <div className="text-p3 text-text-input-value mb-2">Key metrics</div>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-7">
            {METRIC_LABELS.map(([k, label]) => (
              <div key={k} className="rounded-lg bg-bg-card p-4">
                <div className="text-h3 text-text-input-value">{data.metrics[k] ?? 0}</div>
                <div className="text-p6 text-gray-500 dark:text-gray-400 mt-1">{label}</div>
              </div>
            ))}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-7">
            {/* recommendations */}
            <div>
              <div className="text-p3 text-text-input-value mb-2">Strategic recommendations</div>
              <div className="flex flex-col gap-2">
                {data.recommendations.map((r, i) => (
                  <div key={i} className="rounded-lg bg-bg-card p-3 flex gap-3">
                    <span
                      className={
                        'text-p6 uppercase font-mono mt-0.5 w-16 flex-none ' + sevColor(r.severity)
                      }
                    >
                      {r.severity}
                    </span>
                    <div>
                      <div className="text-p4 text-text-input-value">{r.title}</div>
                      <div className="text-p6 text-gray-500 dark:text-gray-400 mt-0.5">
                        {r.detail}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* coverage / adoption */}
            <div>
              <div className="text-p3 text-text-input-value mb-2">Platform coverage</div>
              <div className="rounded-lg border border-bg-grid-border overflow-hidden">
                <table className="w-full text-left text-p5">
                  <tbody>
                    {data.coverage.map((cov) => (
                      <tr key={cov.module} className="border-b border-bg-grid-border/40">
                        <td className="py-2 px-3">
                          <span
                            className={
                              'inline-block w-2 h-2 rounded-full mr-2 ' +
                              (cov.active ? 'bg-status-success' : 'bg-gray-500')
                            }
                          />
                          <span className="text-text-input-value">{cov.module}</span>
                        </td>
                        <td className="py-2 px-3 text-p6 text-gray-500 dark:text-gray-400 text-right">
                          {cov.detail}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </>
      ) : null}
    </div>
  );
};

export const module = {
  element: <QBR />,
};

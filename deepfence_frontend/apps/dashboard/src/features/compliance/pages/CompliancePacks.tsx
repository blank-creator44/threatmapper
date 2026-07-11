import { useQuery } from '@tanstack/react-query';

import { ReactECharts } from '@/components/ReactEcharts';
import type { ECOption } from '@/components/ReactEcharts';
import { DFLink } from '@/components/DFLink';
import { authedJSONPost } from '@/utils/feedFetch';

// Audit-ready Compliance Packs — framework-mapped posture bundles with control
// status, letter grade, failing-control evidence, and a score-over-time trend.
// POST /deepfence/lookup/compliance/packs.

type FailingControl = { control: string; service: string; severity: string; count: number };
type Pack = {
  framework: string;
  standard: string;
  total: number;
  passed: number;
  failed: number;
  score: number;
  grade: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  top_failing: FailingControl[];
};
type TrendPoint = { framework: string; score: number; ts: number };
type Resp = { packs: Pack[]; trend: TrendPoint[]; overall: number; generated_at: number };

function getPacks(): Promise<Resp> {
  return authedJSONPost<Resp>('/deepfence/lookup/compliance/packs');
}

function gradeColor(g: string): string {
  switch (g) {
    case 'A':
      return 'text-status-success';
    case 'B':
      return 'text-lime-500';
    case 'C':
      return 'text-yellow-500';
    case 'D':
      return 'text-orange-500';
    default:
      return 'text-red-500';
  }
}
function sevColor(s: string): string {
  const v = s.toLowerCase();
  if (v === 'critical') return 'text-red-500';
  if (v === 'high') return 'text-orange-400';
  if (v === 'medium') return 'text-yellow-500 dark:text-yellow-400';
  return 'text-gray-500 dark:text-gray-400';
}

function downloadPack(data: Resp) {
  const report = {
    report: 'Kyro9 Compliance Audit Pack',
    generated_at: new Date(data.generated_at || Date.now()).toISOString(),
    overall_compliance_pct: data.overall,
    frameworks: data.packs.map((p) => ({
      standard: p.standard,
      score_pct: p.score,
      grade: p.grade,
      controls_passed: p.passed,
      controls_failed: p.failed,
      failing_by_severity: { critical: p.critical, high: p.high, medium: p.medium, low: p.low },
      top_failing_controls: p.top_failing,
    })),
  };
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `kyro9-compliance-audit-pack-${new Date().toISOString().slice(0, 10)}.json`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

function TrendChart({ trend, labelOf }: { trend: TrendPoint[]; labelOf: (fw: string) => string }) {
  const frameworks = Array.from(new Set(trend.map((t) => t.framework)));
  const series = frameworks.map((fw) => ({
    name: labelOf(fw),
    type: 'line' as const,
    smooth: true,
    showSymbol: true,
    symbolSize: 6,
    data: trend
      .filter((t) => t.framework === fw)
      .map((t) => [t.ts, t.score] as [number, number]),
  }));
  const option: ECOption = {
    tooltip: { trigger: 'axis' },
    legend: { top: 0, type: 'scroll' },
    grid: { left: 44, right: 16, top: 34, bottom: 28 },
    xAxis: { type: 'time' },
    yAxis: { type: 'value', min: 0, max: 100, axisLabel: { formatter: '{value}%' } },
    series,
  };
  return (
    <div style={{ width: '100%', height: 260 }}>
      <ReactECharts option={option} style={{ width: '100%', height: 260 }} />
    </div>
  );
}

const CompliancePacks = () => {
  const { data, isLoading, error } = useQuery({ queryKey: ['compliancePacks'], queryFn: getPacks });

  const labelOf = (fw: string) =>
    data?.packs.find((p) => p.framework === fw)?.standard ?? fw;

  return (
    <div className="p-5 text-text-text-and-icon">
      <div className="flex items-start justify-between gap-4 mb-1">
        <h1 className="text-h3">Compliance Packs</h1>
        {data ? (
          <button
            onClick={() => downloadPack(data)}
            className="px-3 py-1.5 rounded bg-accent-accent text-white text-p5 shrink-0"
          >
            Export audit pack
          </button>
        ) : null}
      </div>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5 max-w-[820px]">
        Audit-ready, framework-mapped posture — control status, a letter grade, and failing-control
        evidence per standard, plus a compliance-score trend. Export the pack for your auditor.
      </p>

      {isLoading ? <div className="text-p3">Loading…</div> : null}
      {error ? (
        <div className="text-status-error text-p3">Failed to load compliance packs.</div>
      ) : null}

      {data && data.packs.length === 0 ? (
        <div className="rounded-lg bg-bg-card px-5 py-6 text-gray-500 dark:text-gray-400 text-p4">
          No compliance benchmarks found yet. Run a cloud compliance scan (CIS, PCI, HIPAA, SOC 2,
          NIST…) and the audit packs will populate here.
        </div>
      ) : null}

      {data && data.packs.length > 0 ? (
        <>
          <div className="rounded-lg bg-bg-card border border-bg-grid-border px-5 py-3 mb-6 flex items-baseline gap-3">
            <span className="text-p5 text-gray-500 dark:text-gray-400">Overall compliance</span>
            <span className="text-h2 text-text-input-value">{data.overall}%</span>
            <span className={'text-h4 ' + gradeColor(gradeFromScore(data.overall))}>
              {gradeFromScore(data.overall)}
            </span>
            <span className="text-p6 text-gray-500 dark:text-gray-400 ml-auto">
              Generated {new Date(data.generated_at || Date.now()).toLocaleString()}
            </span>
          </div>

          {/* framework pack cards */}
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-4 mb-8">
            {data.packs.map((p) => (
              <div
                key={p.framework}
                className="rounded-lg bg-bg-card border border-bg-grid-border p-4"
              >
                <div className="flex items-start gap-4">
                  <div className={'text-[40px] leading-none font-semibold ' + gradeColor(p.grade)}>
                    {p.grade}
                  </div>
                  <div className="flex-1 min-w-0">
                    <div className="text-text-input-value text-h5">{p.standard}</div>
                    <div className="text-p6 text-gray-500 dark:text-gray-400">
                      {p.score}% compliant · {p.passed} passed · {p.failed} failed
                    </div>
                    <div className="mt-2 h-1.5 w-full rounded bg-gray-200 dark:bg-slate-700 overflow-hidden">
                      <div
                        className="h-full rounded bg-status-success"
                        style={{ width: `${p.score}%` }}
                      />
                    </div>
                  </div>
                </div>

                {(p.critical || p.high || p.medium || p.low) > 0 ? (
                  <div className="flex gap-3 mt-3 text-p6">
                    {p.critical > 0 ? (
                      <span className="text-red-500">{p.critical} critical</span>
                    ) : null}
                    {p.high > 0 ? <span className="text-orange-400">{p.high} high</span> : null}
                    {p.medium > 0 ? (
                      <span className="text-yellow-500 dark:text-yellow-400">{p.medium} medium</span>
                    ) : null}
                    {p.low > 0 ? (
                      <span className="text-gray-500 dark:text-gray-400">{p.low} low</span>
                    ) : null}
                  </div>
                ) : null}

                {p.top_failing.length > 0 ? (
                  <div className="mt-3 border-t border-bg-grid-border/50 pt-2">
                    <div className="text-p6 text-gray-500 dark:text-gray-400 mb-1">
                      Top failing controls (evidence)
                    </div>
                    <ul className="space-y-1">
                      {p.top_failing.map((f, i) => (
                        <li key={i} className="text-p6 flex items-start gap-2">
                          <span className={sevColor(f.severity) + ' shrink-0'}>●</span>
                          <span className="text-text-input-value flex-1 min-w-0">{f.control}</span>
                          <span className="text-gray-500 dark:text-gray-400 shrink-0">
                            {f.service ? `${f.service} · ` : ''}
                            {f.count}
                          </span>
                        </li>
                      ))}
                    </ul>
                    <DFLink
                      to="/compliance-explorer"
                      className="text-p6 text-accent-accent hover:underline mt-2 inline-block"
                    >
                      View all controls in Explorer →
                    </DFLink>
                  </div>
                ) : null}
              </div>
            ))}
          </div>

          {/* score trend */}
          <h2 className="text-h5 mb-1">Compliance score trend</h2>
          <p className="text-p6 text-gray-500 dark:text-gray-400 mb-2">
            Score per framework over time. Snapshots are recorded automatically as your posture
            changes.
          </p>
          {data.trend.length > 0 ? (
            <div className="rounded-lg bg-bg-card border border-bg-grid-border p-3">
              <TrendChart trend={data.trend} labelOf={labelOf} />
            </div>
          ) : (
            <div className="text-p5 text-gray-500 dark:text-gray-400">
              Trend is building — the first snapshot has just been recorded. Check back as your
              posture is re-scanned.
            </div>
          )}
        </>
      ) : null}
    </div>
  );
};

function gradeFromScore(score: number): string {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 60) return 'D';
  return 'F';
}

export const module = {
  element: <CompliancePacks />,
};

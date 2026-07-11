import { useQuery } from '@tanstack/react-query';

import { PromoteToRemediationButton } from '@/features/remediation/PromoteToRemediationButton';
import { authedJSONPost } from '@/utils/feedFetch';

// ASPM (Application Security Posture Management) — per-service application
// posture rollup. POST /deepfence/lookup/aspm.

type App = {
  name: string;
  failing: number;
  passing: number;
  compliance_percent: number;
  grade: string;
};
type Resp = { total_apps: number; at_risk: number; apps: App[] };

function fetchASPM(): Promise<Resp> {
  return authedJSONPost<Resp>('/deepfence/lookup/aspm');
}

function gradeColor(g: string): string {
  if (g === 'A' || g === 'B') return 'text-status-success';
  if (g === 'C') return 'text-yellow-400';
  if (g === 'D') return 'text-orange-400';
  return 'text-red-500';
}

const ASPM = () => {
  const { data, isLoading, error } = useQuery({ queryKey: ['aspm'], queryFn: fetchASPM });

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">Application Posture (ASPM)</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Security posture rolled up per application service — each component graded by its
        compliance and open findings.
      </p>

      {isLoading ? <div className="text-p3">Loading…</div> : null}
      {error ? <div className="text-status-error text-p3">Failed to load ASPM.</div> : null}

      {data ? (
        <>
          <div className="flex flex-wrap gap-4 mb-7">
            <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[150px]">
              <div className="text-p5 text-text-input-value">Services</div>
              <div className="text-h2 my-1">{data.total_apps}</div>
            </div>
            <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[150px]">
              <div className="text-p5 text-text-input-value">At risk (D/F)</div>
              <div className={'text-h2 my-1 ' + (data.at_risk > 0 ? 'text-red-500' : '')}>
                {data.at_risk}
              </div>
            </div>
          </div>

          {data.apps.length === 0 ? (
            <div className="rounded-lg bg-bg-card px-5 py-8 text-center text-gray-500 dark:text-gray-400 text-p4">
              No application services found.
            </div>
          ) : (
            <table className="w-full text-left text-p4">
              <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                <tr>
                  <th className="py-2 pr-4">Grade</th>
                  <th className="py-2 pr-4">Service / Component</th>
                  <th className="py-2 pr-4">Compliance</th>
                  <th className="py-2 pr-4">Failing</th>
                  <th className="py-2 pr-4">Passing</th>
                  <th className="py-2 pr-4"></th>
                </tr>
              </thead>
              <tbody>
                {data.apps.map((a, i) => (
                  <tr key={i} className="border-b border-bg-grid-border/40">
                    <td className={'py-2 pr-4 text-h4 font-bold ' + gradeColor(a.grade)}>
                      {a.grade}
                    </td>
                    <td className="py-2 pr-4 text-text-input-value uppercase font-mono text-p5">
                      {a.name}
                    </td>
                    <td className="py-2 pr-4 font-mono">{a.compliance_percent.toFixed(1)}%</td>
                    <td className="py-2 pr-4 text-red-400">{a.failing}</td>
                    <td className="py-2 pr-4 text-status-success">{a.passing}</td>
                    <td className="py-2 pr-4">
                      {a.failing > 0 ? (
                        <PromoteToRemediationButton
                          task={{
                            finding_id: `aspm:${a.name}`,
                            finding_type: 'application',
                            title: `Harden ${a.name} (${a.failing} failing controls)`,
                            severity: a.grade === 'F' ? 'high' : 'medium',
                            risk_score: a.grade === 'F' ? 70 : 50,
                            fix: `Improve ${a.name} posture; ${a.failing} failing controls.`,
                          }}
                        />
                      ) : null}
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
  element: <ASPM />,
};

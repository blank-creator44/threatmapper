import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';

import { PromoteToRemediationButton } from '@/features/remediation/PromoteToRemediationButton';
import { authedJSONPost } from '@/utils/feedFetch';

// Runtime Protection (CDR) — runtime detection & response. Alerts come from the
// detection engine over ingested runtime telemetry.
// POST /deepfence/lookup/runtime/{alerts,simulate,respond}.

type Alert = {
  id: string;
  title: string;
  severity: string;
  technique: string;
  host: string;
  process: string;
  detail: string;
  status: string;
  created_at: number;
};
type ListResp = { critical: number; high: number; open: number; alerts: Alert[] };

const STATUSES = [
  { key: 'open', label: 'Open' },
  { key: 'investigating', label: 'Investigating' },
  { key: 'contained', label: 'Contained' },
  { key: 'resolved', label: 'Resolved' },
];

function listAlerts(): Promise<ListResp> {
  return authedJSONPost<ListResp>('/deepfence/lookup/runtime/alerts');
}
function simulate(): Promise<unknown> {
  return authedJSONPost('/deepfence/lookup/runtime/simulate');
}
function respond(body: { id: string; status: string }): Promise<unknown> {
  return authedJSONPost('/deepfence/lookup/runtime/respond', JSON.stringify(body));
}

function sevColor(s: string): string {
  if (s === 'critical') return 'text-red-500';
  if (s === 'high') return 'text-orange-400';
  return 'text-yellow-400';
}

const RuntimeProtection = () => {
  const qc = useQueryClient();
  const { data, isLoading, error } = useQuery({ queryKey: ['runtime-alerts'], queryFn: listAlerts });
  const invalidate = () => qc.invalidateQueries({ queryKey: ['runtime-alerts'] });
  const sim = useMutation({ mutationFn: simulate, onSuccess: invalidate });
  const resp = useMutation({ mutationFn: respond, onSuccess: invalidate });

  return (
    <div className="p-5 text-text-text-and-icon">
      <div className="flex items-center justify-between mb-1">
        <h1 className="text-h3">Runtime Protection (CDR)</h1>
        <button
          onClick={() => sim.mutate()}
          disabled={sim.isLoading}
          className="px-3 py-1.5 rounded border border-bg-grid-border text-p5 text-gray-500 dark:text-gray-300 disabled:opacity-40"
        >
          {sim.isLoading ? 'Simulating…' : 'Simulate runtime activity'}
        </button>
      </div>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Real-time detection &amp; response over runtime telemetry (process, network, file events).
        Network activity is correlated against the malware-IOC feed for C2 detection.
      </p>

      {isLoading ? <div className="text-p3">Loading…</div> : null}
      {error ? <div className="text-status-error text-p3">Failed to load runtime alerts.</div> : null}

      {data ? (
        <>
          <div className="flex flex-wrap gap-4 mb-7">
            <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[150px]">
              <div className="text-p5 text-text-input-value">Critical</div>
              <div className="text-h2 my-1 text-red-500">{data.critical}</div>
            </div>
            <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[150px]">
              <div className="text-p5 text-text-input-value">High</div>
              <div className="text-h2 my-1 text-orange-400">{data.high}</div>
            </div>
            <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[150px]">
              <div className="text-p5 text-text-input-value">Open</div>
              <div className="text-h2 my-1">{data.open}</div>
            </div>
          </div>

          {data.alerts.length === 0 ? (
            <div className="rounded-lg bg-bg-card px-5 py-8 text-center text-gray-500 dark:text-gray-400 text-p4">
              No runtime alerts. Connect a runtime sensor (or click “Simulate runtime activity”
              to see the detection engine in action).
            </div>
          ) : (
            <table className="w-full text-left text-p4">
              <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                <tr>
                  <th className="py-2 pr-4">Severity</th>
                  <th className="py-2 pr-4">Detection</th>
                  <th className="py-2 pr-4">Technique</th>
                  <th className="py-2 pr-4">Host</th>
                  <th className="py-2 pr-4">Response</th>
                  <th className="py-2 pr-4"></th>
                </tr>
              </thead>
              <tbody>
                {data.alerts.map((a) => (
                  <tr key={a.id} className="border-b border-bg-grid-border/40 align-top">
                    <td className={'py-2 pr-4 uppercase font-mono text-p6 ' + sevColor(a.severity)}>
                      {a.severity}
                    </td>
                    <td className="py-2 pr-4">
                      <div className="text-text-input-value">{a.title}</div>
                      <div className="font-mono text-p6 text-gray-500 mt-0.5">{a.detail}</div>
                    </td>
                    <td className="py-2 pr-4 text-gray-500 dark:text-gray-400">{a.technique}</td>
                    <td className="py-2 pr-4 font-mono text-p5">{a.host}</td>
                    <td className="py-2 pr-4">
                      <select
                        value={a.status}
                        disabled={resp.isLoading}
                        onChange={(e) => resp.mutate({ id: a.id, status: e.target.value })}
                        className="bg-bg-card border border-bg-grid-border rounded px-2 py-1 text-p5"
                      >
                        {STATUSES.map((s) => (
                          <option key={s.key} value={s.key}>
                            {s.label}
                          </option>
                        ))}
                      </select>
                    </td>
                    <td className="py-2 pr-4">
                      <PromoteToRemediationButton
                        task={{
                          finding_id: `runtime:${a.id}`,
                          finding_type: 'runtime',
                          title: `${a.title} on ${a.host}`,
                          severity: a.severity,
                          risk_score: a.severity === 'critical' ? 95 : 75,
                          fix: `Investigate ${a.host}; ${a.technique}.`,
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
  element: <RuntimeProtection />,
};

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';

import { authedJSONPost } from '@/utils/feedFetch';

// Remediation Board — finding→fix lifecycle tracking. Tasks live as
// RemediationTask nodes in neo4j (survive rescans), keyed by finding id.
// POST /deepfence/lookup/remediation/list   (read)
// POST /deepfence/lookup/remediation/upsert (write)

type Task = {
  finding_id: string;
  finding_type: string;
  title: string;
  severity: string;
  risk_score: number;
  status: string;
  assignee: string;
  fix: string;
  notes: string;
  created_at: number;
  updated_at: number;
};
type ListResp = { counts: Record<string, number>; tasks: Task[] };

const STATUSES: { key: string; label: string }[] = [
  { key: 'open', label: 'Open' },
  { key: 'in_progress', label: 'In Progress' },
  { key: 'resolved', label: 'Resolved' },
  { key: 'risk_accepted', label: 'Risk Accepted' },
  { key: 'wont_fix', label: "Won't Fix" },
];

function fetchTasks(): Promise<ListResp> {
  return authedJSONPost<ListResp>('/deepfence/lookup/remediation/list');
}
function upsertTask(task: Task): Promise<unknown> {
  return authedJSONPost('/deepfence/lookup/remediation/upsert', JSON.stringify(task));
}

function sevColor(s: string): string {
  const v = s.toLowerCase();
  if (v === 'critical') return 'text-red-500';
  if (v === 'high') return 'text-orange-400';
  if (v === 'medium') return 'text-yellow-400';
  return 'text-gray-500 dark:text-gray-400';
}

const RemediationBoard = () => {
  const qc = useQueryClient();
  const { data, isLoading, error } = useQuery({
    queryKey: ['remediation-list'],
    queryFn: fetchTasks,
  });

  const mutation = useMutation({
    mutationFn: upsertTask,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['remediation-list'] }),
  });

  const setStatus = (task: Task, status: string) => {
    mutation.mutate({ ...task, status });
  };

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">Remediation</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Track findings through their fix lifecycle. Status persists across rescans.
      </p>

      {isLoading ? <div className="text-p3">Loading…</div> : null}
      {error ? (
        <div className="text-status-error text-p3">Failed to load remediation tasks.</div>
      ) : null}

      {data ? (
        <>
          <div className="flex flex-wrap gap-3 mb-7">
            {STATUSES.map((s) => (
              <div key={s.key} className="rounded-lg bg-bg-card px-4 py-3 min-w-[130px]">
                <div className="text-p6 text-gray-500 dark:text-gray-400">{s.label}</div>
                <div className="text-h3 mt-0.5">{data.counts[s.key] ?? 0}</div>
              </div>
            ))}
          </div>

          {data.tasks.length === 0 ? (
            <div className="rounded-lg bg-bg-card px-5 py-8 text-center text-gray-500 dark:text-gray-400 text-p4">
              No remediation tasks yet. Promote a finding from Vulnerabilities, Compliance,
              or IOC Matches to start tracking it here.
            </div>
          ) : (
            <table className="w-full text-left text-p4">
              <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                <tr>
                  <th className="py-2 pr-4">Finding</th>
                  <th className="py-2 pr-4">Type</th>
                  <th className="py-2 pr-4">Severity</th>
                  <th className="py-2 pr-4">Risk</th>
                  <th className="py-2 pr-4">Assignee</th>
                  <th className="py-2 pr-4">Status</th>
                </tr>
              </thead>
              <tbody>
                {data.tasks.map((t) => (
                  <tr key={t.finding_id} className="border-b border-bg-grid-border/40">
                    <td className="py-2 pr-4 text-text-input-value max-w-[360px] truncate">
                      {t.title || t.finding_id}
                    </td>
                    <td className="py-2 pr-4 text-gray-500 dark:text-gray-400">{t.finding_type || '—'}</td>
                    <td className={'py-2 pr-4 ' + sevColor(t.severity)}>
                      {t.severity || '—'}
                    </td>
                    <td className="py-2 pr-4 font-mono">{t.risk_score || '—'}</td>
                    <td className="py-2 pr-4 text-gray-500 dark:text-gray-400">{t.assignee || '—'}</td>
                    <td className="py-2 pr-4">
                      <select
                        value={t.status}
                        disabled={mutation.isLoading}
                        onChange={(e) => setStatus(t, e.target.value)}
                        className="bg-bg-card border border-bg-grid-border rounded px-2 py-1 text-p5"
                      >
                        {STATUSES.map((s) => (
                          <option key={s.key} value={s.key}>
                            {s.label}
                          </option>
                        ))}
                      </select>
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
  element: <RemediationBoard />,
};

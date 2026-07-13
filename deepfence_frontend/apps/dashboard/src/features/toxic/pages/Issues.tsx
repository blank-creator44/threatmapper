import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';

import { PromoteToRemediationButton } from '@/features/remediation/PromoteToRemediationButton';
import { authedJSONPost } from '@/utils/feedFetch';

// Unified Issues inbox — single pane aggregating findings across every module
// (posture, exposure, threat, vulnerabilities, runtime, policy) with triage
// state. POST /deepfence/lookup/issues + /issues/update.

type Issue = {
  id: string;
  source: string;
  title: string;
  severity: string;
  entity: string;
  detail: string;
  risk_score: number;
  status: string;
  assignee: string;
};
type Resp = {
  critical: number;
  high: number;
  medium: number;
  low: number;
  open: number;
  issues: Issue[];
};

function fetchIssues(): Promise<Resp> {
  return authedJSONPost<Resp>('/deepfence/lookup/issues');
}
function updateIssue(p: { id: string; status: string; assignee: string }): Promise<unknown> {
  return authedJSONPost('/deepfence/lookup/issues/update', JSON.stringify(p));
}

function sevColor(s: string): string {
  if (s === 'critical') return 'text-red-500';
  if (s === 'high') return 'text-orange-400';
  if (s === 'medium') return 'text-yellow-400';
  return 'text-gray-500 dark:text-gray-400';
}
function sourceColor(s: string): string {
  switch (s) {
    case 'Threat':
      return 'text-red-400';
    case 'Runtime':
      return 'text-red-300';
    case 'Vulnerability':
      return 'text-orange-300';
    case 'Exposure':
      return 'text-yellow-300';
    case 'Policy':
      return 'text-purple-300';
    default:
      return 'text-blue-300';
  }
}

const STATUSES = [
  { v: 'open', label: 'Open' },
  { v: 'in_progress', label: 'In progress' },
  { v: 'resolved', label: 'Resolved' },
  { v: 'risk_accepted', label: 'Risk accepted' },
];
const SEV_FILTERS = ['all', 'critical', 'high', 'medium', 'low'];
const STATUS_FILTERS = [
  { v: 'active', label: 'Active' },
  { v: 'open', label: 'Open' },
  { v: 'in_progress', label: 'In progress' },
  { v: 'resolved', label: 'Resolved' },
  { v: 'risk_accepted', label: 'Risk accepted' },
  { v: 'all', label: 'All' },
];

const Issues = () => {
  const qc = useQueryClient();
  const { data, isLoading, error } = useQuery({ queryKey: ['issues'], queryFn: fetchIssues });
  const update = useMutation({
    mutationFn: updateIssue,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['issues'] }),
  });
  const [sev, setSev] = useState('all');
  const [status, setStatus] = useState('active');

  const shown = data
    ? data.issues.filter((i) => {
        if (sev !== 'all' && i.severity !== sev) return false;
        const st = i.status || 'open';
        if (status === 'all') return true;
        if (status === 'active') return st !== 'resolved' && st !== 'risk_accepted';
        return st === status;
      })
    : [];

  const setIssueStatus = (i: Issue, newStatus: string) =>
    update.mutate({ id: i.id, status: newStatus, assignee: i.assignee || '' });
  const setIssueAssignee = (i: Issue, assignee: string) => {
    if (assignee === (i.assignee || '')) return;
    update.mutate({ id: i.id, status: i.status || 'open', assignee });
  };

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">Issues</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Every finding across posture, exposure, threats, vulnerabilities, runtime and policy —
        unified, prioritized and triageable in one place.
      </p>

      {isLoading ? <div className="text-p3">Loading…</div> : null}
      {error ? <div className="text-status-error text-p3">Failed to load issues.</div> : null}

      {data ? (
        <>
          {/* severity filter + counts */}
          <div className="flex flex-wrap gap-2 mb-3">
            {SEV_FILTERS.map((f) => {
              const count =
                f === 'all'
                  ? data.issues.length
                  : f === 'critical'
                    ? data.critical
                    : f === 'high'
                      ? data.high
                      : f === 'medium'
                        ? data.medium
                        : data.low;
              return (
                <button
                  key={f}
                  onClick={() => setSev(f)}
                  className={
                    'px-3 py-1.5 rounded text-p5 capitalize border ' +
                    (sev === f
                      ? 'border-accent-accent text-text-input-value'
                      : 'border-bg-grid-border text-gray-500 dark:text-gray-400')
                  }
                >
                  {f} <span className="font-mono">{count}</span>
                </button>
              );
            })}
          </div>

          {/* status filter */}
          <div className="flex flex-wrap gap-2 mb-6 items-center">
            <span className="text-p6 text-gray-500 dark:text-gray-400 mr-1">Status:</span>
            {STATUS_FILTERS.map((f) => (
              <button
                key={f.v}
                onClick={() => setStatus(f.v)}
                className={
                  'px-2.5 py-1 rounded text-p6 border ' +
                  (status === f.v
                    ? 'border-accent-accent text-text-input-value'
                    : 'border-bg-grid-border text-gray-500 dark:text-gray-400')
                }
              >
                {f.label}
                {f.v === 'active' ? <span className="font-mono"> {data.open}</span> : null}
              </button>
            ))}
          </div>

          {shown.length === 0 ? (
            <div className="rounded-lg bg-bg-card px-5 py-8 text-center text-gray-500 dark:text-gray-400 text-p4">
              No issues for this filter. ✓
            </div>
          ) : (
            <table className="w-full text-left text-p4">
              <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                <tr>
                  <th className="py-2 pr-4">Source</th>
                  <th className="py-2 pr-4">Severity</th>
                  <th className="py-2 pr-4">Issue</th>
                  <th className="py-2 pr-4">Entity</th>
                  <th className="py-2 pr-4">Risk</th>
                  <th className="py-2 pr-4">Status</th>
                  <th className="py-2 pr-4">Assignee</th>
                  <th className="py-2 pr-4"></th>
                </tr>
              </thead>
              <tbody>
                {shown.map((i) => {
                  const resolved = i.status === 'resolved' || i.status === 'risk_accepted';
                  return (
                    <tr
                      key={i.id}
                      className={'border-b border-bg-grid-border/40 ' + (resolved ? 'opacity-50' : '')}
                    >
                      <td className={'py-2 pr-4 font-mono text-p6 ' + sourceColor(i.source)}>
                        {i.source}
                      </td>
                      <td
                        className={'py-2 pr-4 uppercase font-mono text-p6 ' + sevColor(i.severity)}
                      >
                        {i.severity}
                      </td>
                      <td className="py-2 pr-4 text-text-input-value">{i.title}</td>
                      <td className="py-2 pr-4 font-mono text-p6 text-gray-500 dark:text-gray-400 max-w-[240px] truncate">
                        {i.entity || '—'}
                      </td>
                      <td className={'py-2 pr-4 font-mono ' + sevColor(i.severity)}>
                        {i.risk_score}
                      </td>
                      <td className="py-2 pr-4">
                        <select
                          value={i.status || 'open'}
                          onChange={(e) => setIssueStatus(i, e.target.value)}
                          className="bg-bg-page border border-bg-grid-border rounded px-1.5 py-1 text-p6"
                        >
                          {STATUSES.map((s) => (
                            <option key={s.v} value={s.v}>
                              {s.label}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td className="py-2 pr-4">
                        <input
                          defaultValue={i.assignee || ''}
                          placeholder="unassigned"
                          onBlur={(e) => setIssueAssignee(i, e.target.value.trim())}
                          className="bg-bg-page border border-bg-grid-border rounded px-1.5 py-1 text-p6 w-[110px]"
                        />
                      </td>
                      <td className="py-2 pr-4">
                        <PromoteToRemediationButton
                          task={{
                            finding_id: `issue:${i.id}`,
                            finding_type: i.source.toLowerCase(),
                            title: `${i.title}${i.entity ? ` · ${i.entity}` : ''}`,
                            severity: i.severity,
                            risk_score: i.risk_score,
                          }}
                        />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </>
      ) : null}
    </div>
  );
};

export const module = {
  element: <Issues />,
};

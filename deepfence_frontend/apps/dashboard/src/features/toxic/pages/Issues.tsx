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

// ThreatRx — one-tap AI remediation for any issue. POST /deepfence/lookup/ai-autofix.
type RxResp = { fix: string; source: 'ai' | 'graph' };
function generateRx(i: Issue): Promise<RxResp> {
  return authedJSONPost<RxResp>(
    '/deepfence/lookup/ai-autofix',
    JSON.stringify({
      title: i.title,
      finding_type: i.source.toLowerCase(),
      detail: [i.detail, i.entity].filter(Boolean).join(' · '),
    }),
  );
}

// renderFix turns the model's markdown-ish output into text blocks + code blocks.
function renderFix(text: string) {
  const out: JSX.Element[] = [];
  const re = /```(\w*)\n([\s\S]*?)```/g;
  let last = 0;
  let k = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const before = text.slice(last, m.index).trim();
    if (before) {
      out.push(
        <p key={k++} className="text-p5 whitespace-pre-wrap mb-3 text-text-text-and-icon">
          {before}
        </p>,
      );
    }
    out.push(
      <pre
        key={k++}
        className="bg-bg-card border border-bg-grid-border rounded p-3 overflow-x-auto text-p6 font-mono mb-3"
      >
        {m[2].trim()}
      </pre>,
    );
    last = re.lastIndex;
  }
  const rest = text.slice(last).trim();
  if (rest) {
    out.push(
      <p key={k++} className="text-p5 whitespace-pre-wrap text-text-text-and-icon">
        {rest}
      </p>,
    );
  }
  return out;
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

  const [rxIssue, setRxIssue] = useState<Issue | null>(null);
  const rx = useMutation({ mutationFn: generateRx });
  const openRx = (i: Issue) => {
    setRxIssue(i);
    rx.reset();
    rx.mutate(i);
  };
  const closeRx = () => setRxIssue(null);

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
                        <div className="flex items-center gap-2">
                          <button
                            onClick={() => openRx(i)}
                            title="Get an AI-generated remediation"
                            className="flex items-center gap-1 text-p5 px-2 py-0.5 rounded bg-accent-accent/15 text-accent-accent hover:bg-accent-accent/25 whitespace-nowrap"
                          >
                            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                              <path d="M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10z" />
                            </svg>
                            ThreatRx
                          </button>
                          <PromoteToRemediationButton
                            task={{
                              finding_id: `issue:${i.id}`,
                              finding_type: i.source.toLowerCase(),
                              title: `${i.title}${i.entity ? ` · ${i.entity}` : ''}`,
                              severity: i.severity,
                              risk_score: i.risk_score,
                            }}
                          />
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </>
      ) : null}

      {rxIssue ? (
        <div
          className="fixed inset-0 z-[200] flex items-center justify-center bg-black/60 p-4"
          onClick={closeRx}
        >
          <div
            className="bg-bg-card border border-bg-grid-border rounded-lg w-full max-w-[720px] max-h-[86vh] overflow-auto p-5"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-4 mb-2">
              <div>
                <div className="flex items-center gap-2 text-h5 text-text-input-value">
                  <span className="flex items-center gap-1 text-accent-accent">
                    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                      <path d="M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10z" />
                    </svg>
                    ThreatRx
                  </span>
                </div>
                <div className="text-p5 text-gray-500 dark:text-gray-400 mt-1">
                  AI remediation for <b className="text-text-input-value">{rxIssue.title}</b>
                  {rxIssue.entity ? ` · ${rxIssue.entity}` : ''}
                </div>
              </div>
              <button
                onClick={closeRx}
                className="text-gray-500 hover:text-text-input-value text-p2 leading-none"
                aria-label="Close"
              >
                ✕
              </button>
            </div>

            {rx.isLoading ? (
              <div className="text-p4 py-10 text-center text-gray-500 dark:text-gray-400">
                Generating remediation…
              </div>
            ) : null}
            {rx.isError ? (
              <div className="text-status-error text-p4 py-6">
                Couldn&apos;t generate a fix. Configure a GenAI integration under Settings, or try
                again.
              </div>
            ) : null}
            {rx.data ? (
              <>
                <div className="flex items-center gap-2 mb-3">
                  <span
                    className={
                      'text-p6 px-2 py-0.5 rounded ' +
                      (rx.data.source === 'ai'
                        ? 'bg-accent-accent/15 text-accent-accent'
                        : 'bg-gray-500/15 text-gray-500 dark:text-gray-400')
                    }
                  >
                    {rx.data.source === 'ai' ? 'AI-generated' : 'Template (connect a model for AI)'}
                  </span>
                  <button
                    onClick={() => navigator.clipboard?.writeText(rx.data?.fix ?? '')}
                    className="text-p6 px-2 py-0.5 rounded border border-bg-grid-border hover:bg-bg-page"
                  >
                    Copy
                  </button>
                  <button
                    onClick={() => rx.mutate(rxIssue)}
                    className="text-p6 px-2 py-0.5 rounded border border-bg-grid-border hover:bg-bg-page"
                  >
                    Regenerate
                  </button>
                </div>
                <div className="rounded bg-bg-page border border-bg-grid-border p-3">
                  {renderFix(rx.data.fix)}
                </div>
              </>
            ) : null}
          </div>
        </div>
      ) : null}
    </div>
  );
};

export const module = {
  element: <Issues />,
};

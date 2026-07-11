import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';

import { PromoteToRemediationButton } from '@/features/remediation/PromoteToRemediationButton';
import { authedJSONPost } from '@/utils/feedFetch';

// Unified Issues — single pane aggregating findings across every module.
// POST /deepfence/lookup/issues.

type Issue = {
  source: string;
  title: string;
  severity: string;
  entity: string;
  detail: string;
  risk_score: number;
};
type Resp = {
  critical: number;
  high: number;
  medium: number;
  low: number;
  issues: Issue[];
};

function fetchIssues(): Promise<Resp> {
  return authedJSONPost<Resp>('/deepfence/lookup/issues');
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
    default:
      return 'text-blue-300';
  }
}

const FILTERS = ['all', 'critical', 'high', 'medium', 'low'];

const Issues = () => {
  const { data, isLoading, error } = useQuery({ queryKey: ['issues'], queryFn: fetchIssues });
  const [filter, setFilter] = useState('all');

  const shown = data ? data.issues.filter((i) => filter === 'all' || i.severity === filter) : [];

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">Issues</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Every finding across posture, exposure, threats, vulnerabilities and runtime — unified
        and prioritized in one place.
      </p>

      {isLoading ? <div className="text-p3">Loading…</div> : null}
      {error ? <div className="text-status-error text-p3">Failed to load issues.</div> : null}

      {data ? (
        <>
          <div className="flex flex-wrap gap-2 mb-6">
            {FILTERS.map((f) => {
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
                  onClick={() => setFilter(f)}
                  className={
                    'px-3 py-1.5 rounded text-p5 capitalize border ' +
                    (filter === f
                      ? 'border-accent-accent text-text-input-value'
                      : 'border-bg-grid-border text-gray-500 dark:text-gray-400')
                  }
                >
                  {f} <span className="font-mono">{count}</span>
                </button>
              );
            })}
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
                  <th className="py-2 pr-4"></th>
                </tr>
              </thead>
              <tbody>
                {shown.map((i, idx) => (
                  <tr key={idx} className="border-b border-bg-grid-border/40">
                    <td className={'py-2 pr-4 font-mono text-p6 ' + sourceColor(i.source)}>
                      {i.source}
                    </td>
                    <td className={'py-2 pr-4 uppercase font-mono text-p6 ' + sevColor(i.severity)}>
                      {i.severity}
                    </td>
                    <td className="py-2 pr-4 text-text-input-value">{i.title}</td>
                    <td className="py-2 pr-4 font-mono text-p6 text-gray-500 dark:text-gray-400 max-w-[240px] truncate">
                      {i.entity || '—'}
                    </td>
                    <td className={'py-2 pr-4 font-mono ' + sevColor(i.severity)}>{i.risk_score}</td>
                    <td className="py-2 pr-4">
                      <PromoteToRemediationButton
                        task={{
                          finding_id: `issue:${i.source}:${i.title}:${i.entity}`,
                          finding_type: i.source.toLowerCase(),
                          title: `${i.title}${i.entity ? ` · ${i.entity}` : ''}`,
                          severity: i.severity,
                          risk_score: i.risk_score,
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
  element: <Issues />,
};

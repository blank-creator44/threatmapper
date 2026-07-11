import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';

import { authedJSONPost } from '@/utils/feedFetch';

// Policy Management — define & enforce security policies (built-in + custom).
// POST /deepfence/lookup/policy/{list,upsert,delete}.

type Policy = {
  id: string;
  name: string;
  description: string;
  category: string;
  severity: string;
  enabled: boolean;
  builtin: boolean;
};
type ListResp = { policies: Policy[] };

const SEVERITIES = ['critical', 'high', 'medium', 'low'];

function listPolicies(): Promise<ListResp> {
  return authedJSONPost<ListResp>('/deepfence/lookup/policy/list');
}
function upsertPolicy(p: Partial<Policy>): Promise<unknown> {
  return authedJSONPost('/deepfence/lookup/policy/upsert', JSON.stringify(p));
}
function deletePolicy(id: string): Promise<unknown> {
  return authedJSONPost('/deepfence/lookup/policy/delete', JSON.stringify({ id }));
}

function sevColor(s: string): string {
  const v = s.toLowerCase();
  if (v === 'critical') return 'text-red-500';
  if (v === 'high') return 'text-orange-400';
  if (v === 'medium') return 'text-yellow-400';
  return 'text-gray-500 dark:text-gray-400';
}

const PolicyManagement = () => {
  const qc = useQueryClient();
  const { data, isLoading, error } = useQuery({ queryKey: ['policies'], queryFn: listPolicies });
  const invalidate = () => qc.invalidateQueries({ queryKey: ['policies'] });

  const upsert = useMutation({ mutationFn: upsertPolicy, onSuccess: invalidate });
  const del = useMutation({ mutationFn: deletePolicy, onSuccess: invalidate });

  const [name, setName] = useState('');
  const [category, setCategory] = useState('');
  const [severity, setSeverity] = useState('medium');

  const createPolicy = () => {
    if (!name.trim()) return;
    upsert.mutate({ name, category, severity, enabled: true });
    setName('');
    setCategory('');
  };

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">Policy Management</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Define and enforce security policies across your environment. Built-in policies ship
        enabled; add your own custom policies below.
      </p>

      <div className="rounded-lg bg-bg-card p-4 mb-7 flex flex-wrap gap-3 items-end">
        <div>
          <div className="text-p6 text-gray-500 dark:text-gray-400 mb-1">Policy name</div>
          <input
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. No unencrypted EBS volumes"
            className="bg-bg-page border border-bg-grid-border rounded px-2 py-1.5 text-p5 w-[280px]"
          />
        </div>
        <div>
          <div className="text-p6 text-gray-500 dark:text-gray-400 mb-1">Category</div>
          <input
            value={category}
            onChange={(e) => setCategory(e.target.value)}
            placeholder="e.g. Data Protection"
            className="bg-bg-page border border-bg-grid-border rounded px-2 py-1.5 text-p5 w-[200px]"
          />
        </div>
        <div>
          <div className="text-p6 text-gray-500 dark:text-gray-400 mb-1">Severity</div>
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="bg-bg-page border border-bg-grid-border rounded px-2 py-1.5 text-p5"
          >
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </div>
        <button
          onClick={createPolicy}
          disabled={!name.trim() || upsert.isLoading}
          className="px-3 py-1.5 rounded bg-accent-accent text-white text-p5 disabled:opacity-40"
        >
          Add policy
        </button>
      </div>

      {isLoading ? <div className="text-p3">Loading…</div> : null}
      {error ? <div className="text-status-error text-p3">Failed to load policies.</div> : null}

      {data ? (
        <table className="w-full text-left text-p4">
          <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
            <tr>
              <th className="py-2 pr-4">Policy</th>
              <th className="py-2 pr-4">Category</th>
              <th className="py-2 pr-4">Severity</th>
              <th className="py-2 pr-4">Status</th>
              <th className="py-2 pr-4"></th>
            </tr>
          </thead>
          <tbody>
            {data.policies.map((p) => (
              <tr key={p.id} className="border-b border-bg-grid-border/40 align-top">
                <td className="py-2 pr-4">
                  <div className="text-text-input-value">
                    {p.name}{' '}
                    {p.builtin ? (
                      <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-blue-500/15 text-blue-300 ml-1">
                        BUILT-IN
                      </span>
                    ) : null}
                  </div>
                  <div className="text-p6 text-gray-500 mt-0.5 max-w-[520px]">{p.description}</div>
                </td>
                <td className="py-2 pr-4 text-gray-500 dark:text-gray-400">{p.category || '—'}</td>
                <td className={'py-2 pr-4 ' + sevColor(p.severity)}>{p.severity}</td>
                <td className="py-2 pr-4">
                  <button
                    onClick={() => upsert.mutate({ ...p, enabled: !p.enabled })}
                    className={
                      'text-p5 px-2 py-0.5 rounded ' +
                      (p.enabled
                        ? 'bg-status-success/15 text-status-success'
                        : 'bg-gray-500/15 text-gray-500 dark:text-gray-400')
                    }
                  >
                    {p.enabled ? 'Enabled' : 'Disabled'}
                  </button>
                </td>
                <td className="py-2 pr-4">
                  {!p.builtin ? (
                    <button
                      onClick={() => del.mutate(p.id)}
                      className="text-p5 text-red-400 hover:text-red-300"
                    >
                      Delete
                    </button>
                  ) : null}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
    </div>
  );
};

export const module = {
  element: <PolicyManagement />,
};

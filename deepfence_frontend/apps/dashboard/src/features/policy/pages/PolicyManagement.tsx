import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Fragment, useRef, useState } from 'react';

import { authedJSONPost } from '@/utils/feedFetch';

// Policy Management — define, enforce & evaluate security policies (built-in +
// custom). POST /deepfence/lookup/policy/{list,evaluate,upsert,delete,import}.

type Policy = {
  id: string;
  name: string;
  description: string;
  category: string;
  severity: string;
  enabled: boolean;
  builtin: boolean;
  check_kind: string;
};
type CheckKind = { kind: string; label: string };
type ListResp = { policies: Policy[]; checks: CheckKind[] };

type EvalResult = {
  id: string;
  check_kind: string;
  status: 'pass' | 'fail' | 'no_data' | 'manual' | 'disabled';
  violations: number;
  scope: number;
  sample: { name: string; type: string }[];
};
type EvalResp = { results: EvalResult[]; summary: Record<string, number> };
type ImportResp = { imported: number; skipped: number; errors: string[] };

const SEVERITIES = ['critical', 'high', 'medium', 'low'];

function listPolicies(): Promise<ListResp> {
  return authedJSONPost<ListResp>('/deepfence/lookup/policy/list');
}
function evaluatePolicies(): Promise<EvalResp> {
  return authedJSONPost<EvalResp>('/deepfence/lookup/policy/evaluate');
}
function upsertPolicy(p: Partial<Policy>): Promise<unknown> {
  return authedJSONPost('/deepfence/lookup/policy/upsert', JSON.stringify(p));
}
function deletePolicy(id: string): Promise<unknown> {
  return authedJSONPost('/deepfence/lookup/policy/delete', JSON.stringify({ id }));
}
function importPolicies(rawJson: string): Promise<ImportResp> {
  return authedJSONPost<ImportResp>('/deepfence/lookup/policy/import', rawJson);
}

function sevColor(s: string): string {
  const v = s.toLowerCase();
  if (v === 'critical') return 'text-red-500';
  if (v === 'high') return 'text-orange-400';
  if (v === 'medium') return 'text-yellow-400';
  return 'text-gray-500 dark:text-gray-400';
}

// visual treatment for each evaluation status
const STATUS_STYLE: Record<EvalResult['status'], { label: string; cls: string }> = {
  pass: { label: 'Pass', cls: 'bg-status-success/15 text-status-success' },
  fail: { label: 'Fail', cls: 'bg-status-error/15 text-status-error' },
  no_data: { label: 'No data', cls: 'bg-gray-500/15 text-gray-500 dark:text-gray-400' },
  manual: { label: 'Advisory', cls: 'bg-blue-500/15 text-blue-300' },
  disabled: { label: 'Disabled', cls: 'bg-gray-500/10 text-gray-500 dark:text-gray-500' },
};

const PolicyManagement = () => {
  const qc = useQueryClient();
  const { data, isLoading, error } = useQuery({ queryKey: ['policies'], queryFn: listPolicies });
  const { data: evalData, isFetching: evaluating } = useQuery({
    queryKey: ['policies-eval'],
    queryFn: evaluatePolicies,
  });
  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ['policies'] });
    qc.invalidateQueries({ queryKey: ['policies-eval'] });
  };

  const upsert = useMutation({ mutationFn: upsertPolicy, onSuccess: invalidate });
  const del = useMutation({ mutationFn: deletePolicy, onSuccess: invalidate });
  const doImport = useMutation({
    mutationFn: importPolicies,
    onSuccess: (r) => {
      invalidate();
      setImportMsg(
        `Imported ${r.imported}, skipped ${r.skipped}` +
          (r.errors.length ? ` — ${r.errors.slice(0, 3).join('; ')}` : ''),
      );
    },
    onError: () => setImportMsg('Import failed — check the file is valid JSON.'),
  });

  const [name, setName] = useState('');
  const [category, setCategory] = useState('');
  const [severity, setSeverity] = useState('medium');
  const [checkKind, setCheckKind] = useState('');
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [importMsg, setImportMsg] = useState('');
  const fileRef = useRef<HTMLInputElement>(null);

  const evalById = new Map((evalData?.results ?? []).map((r) => [r.id, r]));
  const checks = data?.checks ?? [];
  const summary = evalData?.summary ?? {};

  const createPolicy = () => {
    if (!name.trim()) return;
    upsert.mutate({ name, category, severity, check_kind: checkKind, enabled: true });
    setName('');
    setCategory('');
    setCheckKind('');
  };

  const toggleExpand = (id: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  };

  const onImportFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    doImport.mutate(text);
    e.target.value = '';
  };

  const exportPolicies = () => {
    const payload = {
      policies: (data?.policies ?? []).map((p) => ({
        name: p.name,
        description: p.description,
        category: p.category,
        severity: p.severity,
        enabled: p.enabled,
        check_kind: p.check_kind,
      })),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'kyro9-policies.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="p-5 text-text-text-and-icon">
      <div className="flex items-start justify-between flex-wrap gap-3">
        <div>
          <h1 className="text-h3 mb-1">Policy Management</h1>
          <p className="text-p5 text-gray-500 dark:text-gray-400 mb-3 max-w-[640px]">
            Define, enforce and continuously evaluate security policies. Built-in policies are
            scored against your live environment; add or import your own below.
          </p>
        </div>
        <div className="flex gap-2 items-center">
          <button
            onClick={exportPolicies}
            className="px-3 py-1.5 rounded border border-bg-grid-border text-p5 hover:bg-bg-card"
          >
            Export
          </button>
          <button
            onClick={() => fileRef.current?.click()}
            disabled={doImport.isLoading}
            className="px-3 py-1.5 rounded border border-bg-grid-border text-p5 hover:bg-bg-card disabled:opacity-40"
          >
            {doImport.isLoading ? 'Importing…' : 'Import'}
          </button>
          <input
            ref={fileRef}
            type="file"
            accept="application/json,.json"
            className="hidden"
            onChange={onImportFile}
          />
        </div>
      </div>

      {importMsg ? (
        <div className="text-p6 text-gray-500 dark:text-gray-400 mb-3">{importMsg}</div>
      ) : null}

      {/* evaluation summary */}
      {evalData ? (
        <div className="flex flex-wrap gap-2 mb-5 text-p6">
          <span className="px-2 py-1 rounded bg-status-error/15 text-status-error">
            {summary.fail ?? 0} failing
          </span>
          <span className="px-2 py-1 rounded bg-status-success/15 text-status-success">
            {summary.pass ?? 0} passing
          </span>
          <span className="px-2 py-1 rounded bg-gray-500/15 text-gray-500 dark:text-gray-400">
            {summary.no_data ?? 0} awaiting data
          </span>
          <span className="px-2 py-1 rounded bg-blue-500/15 text-blue-300">
            {summary.manual ?? 0} advisory
          </span>
          {evaluating ? <span className="px-2 py-1 text-gray-500">Evaluating…</span> : null}
        </div>
      ) : null}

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
        <div>
          <div className="text-p6 text-gray-500 dark:text-gray-400 mb-1">
            Automated check (optional)
          </div>
          <select
            value={checkKind}
            onChange={(e) => setCheckKind(e.target.value)}
            className="bg-bg-page border border-bg-grid-border rounded px-2 py-1.5 text-p5 w-[260px]"
          >
            <option value="">Advisory (no automated check)</option>
            {checks.map((c) => (
              <option key={c.kind} value={c.kind}>
                {c.label}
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
              <th className="py-2 pr-4">Compliance</th>
              <th className="py-2 pr-4">Status</th>
              <th className="py-2 pr-4"></th>
            </tr>
          </thead>
          <tbody>
            {data.policies.map((p) => {
              const ev = evalById.get(p.id);
              const st = ev ? STATUS_STYLE[ev.status] : null;
              const isOpen = expanded.has(p.id);
              return (
                <Fragment key={p.id}>
                  <tr className="border-b border-bg-grid-border/40 align-top">
                    <td className="py-2 pr-4">
                      <div className="text-text-input-value">
                        {p.name}{' '}
                        {p.builtin ? (
                          <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-blue-500/15 text-blue-300 ml-1">
                            BUILT-IN
                          </span>
                        ) : null}
                      </div>
                      <div className="text-p6 text-gray-500 mt-0.5 max-w-[520px]">
                        {p.description}
                      </div>
                    </td>
                    <td className="py-2 pr-4 text-gray-500 dark:text-gray-400">
                      {p.category || '—'}
                    </td>
                    <td className={'py-2 pr-4 ' + sevColor(p.severity)}>{p.severity}</td>
                    <td className="py-2 pr-4">
                      {st ? (
                        <button
                          onClick={() =>
                            ev && ev.status === 'fail' ? toggleExpand(p.id) : undefined
                          }
                          className={'text-p5 px-2 py-0.5 rounded ' + st.cls}
                          title={ev && ev.status === 'fail' ? 'Click to see offenders' : ''}
                        >
                          {st.label}
                          {ev && ev.status === 'fail' ? ` · ${ev.violations}` : ''}
                        </button>
                      ) : (
                        <span className="text-gray-500">—</span>
                      )}
                    </td>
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
                  {isOpen && ev && ev.sample.length ? (
                    <tr className="border-b border-bg-grid-border/40">
                      <td colSpan={6} className="py-2 pr-4 bg-bg-page/40">
                        <div className="text-p6 text-gray-500 dark:text-gray-400 mb-1">
                          {ev.violations} violating asset{ev.violations === 1 ? '' : 's'}
                          {ev.violations > ev.sample.length
                            ? ` (showing first ${ev.sample.length})`
                            : ''}
                          :
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {ev.sample.map((s, i) => (
                            <span
                              key={i}
                              className="text-p6 px-2 py-0.5 rounded bg-bg-card border border-bg-grid-border"
                            >
                              {s.name || '(unnamed)'}
                              {s.type ? (
                                <span className="text-gray-500"> · {s.type}</span>
                              ) : null}
                            </span>
                          ))}
                        </div>
                      </td>
                    </tr>
                  ) : null}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      ) : null}
    </div>
  );
};

export const module = {
  element: <PolicyManagement />,
};

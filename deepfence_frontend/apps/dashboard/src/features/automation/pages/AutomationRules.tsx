import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';

import { authedJSONPost } from '@/utils/feedFetch';

// Automation / Alert Rules — trigger (finding source + severity) → action
// (route to a configured integration). POST /deepfence/lookup/automation/*.

type Rule = {
  id: string;
  name: string;
  description: string;
  trigger_source: string;
  min_severity: string;
  integration_id: number;
  integration_label: string;
  enabled: boolean;
  builtin: boolean;
};
type IntegrationOption = { id: number; type: string; label: string };
type ListResp = { rules: Rule[]; integrations: IntegrationOption[] };
type Activity = {
  rule_id: string;
  rule_name: string;
  title: string;
  severity: string;
  source: string;
  entity: string;
  target: string;
  status: string;
  error: string;
  fired_at: number;
};
type EvalResp = { fired: number; matched: number; activities: Activity[] };

const SOURCES = ['any', 'Posture', 'Exposure', 'Threat', 'Vulnerability', 'Runtime'];
const SEVERITIES = ['critical', 'high', 'medium', 'low'];

function listRules(): Promise<ListResp> {
  return authedJSONPost<ListResp>('/deepfence/lookup/automation/rules/list');
}
function upsertRule(p: Partial<Rule>): Promise<unknown> {
  return authedJSONPost('/deepfence/lookup/automation/rules/upsert', JSON.stringify(p));
}
function deleteRule(id: string): Promise<unknown> {
  return authedJSONPost('/deepfence/lookup/automation/rules/delete', JSON.stringify({ id }));
}
function evaluateNow(): Promise<EvalResp> {
  return authedJSONPost<EvalResp>('/deepfence/lookup/automation/evaluate');
}
function listActivity(): Promise<{ activities: Activity[] }> {
  return authedJSONPost<{ activities: Activity[] }>('/deepfence/lookup/automation/activity');
}

function sevColor(s: string): string {
  const v = s.toLowerCase();
  if (v === 'critical') return 'text-red-500';
  if (v === 'high') return 'text-orange-400';
  if (v === 'medium') return 'text-yellow-500 dark:text-yellow-400';
  return 'text-gray-500 dark:text-gray-400';
}
function statusBadge(s: string): string {
  if (s === 'sent') return 'bg-status-success/15 text-status-success';
  if (s === 'failed') return 'bg-red-500/15 text-red-500';
  return 'bg-gray-500/15 text-gray-500 dark:text-gray-400';
}
function fmtTime(ms: number): string {
  if (!ms) return '—';
  try {
    return new Date(ms).toLocaleString();
  } catch {
    return '—';
  }
}

const AutomationRules = () => {
  const qc = useQueryClient();
  const { data, isLoading, error } = useQuery({ queryKey: ['automationRules'], queryFn: listRules });
  const activityQ = useQuery({ queryKey: ['ruleActivity'], queryFn: listActivity });
  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ['automationRules'] });
    qc.invalidateQueries({ queryKey: ['ruleActivity'] });
  };

  const upsert = useMutation({ mutationFn: upsertRule, onSuccess: invalidate });
  const del = useMutation({ mutationFn: deleteRule, onSuccess: invalidate });
  const evalM = useMutation({ mutationFn: evaluateNow, onSuccess: invalidate });

  const [name, setName] = useState('');
  const [source, setSource] = useState('any');
  const [severity, setSeverity] = useState('high');
  const [integrationId, setIntegrationId] = useState(0);

  const integrations = data?.integrations ?? [];

  const createRule = () => {
    if (!name.trim()) return;
    upsert.mutate({
      name,
      trigger_source: source,
      min_severity: severity,
      integration_id: integrationId,
      enabled: true,
    });
    setName('');
    setIntegrationId(0);
  };

  return (
    <div className="p-5 text-text-text-and-icon">
      <div className="flex items-start justify-between gap-4 mb-1">
        <h1 className="text-h3">Automation Rules</h1>
        <button
          onClick={() => evalM.mutate()}
          disabled={evalM.isLoading}
          className="px-3 py-1.5 rounded bg-accent-accent text-white text-p5 disabled:opacity-40 shrink-0"
        >
          {evalM.isLoading ? 'Evaluating…' : 'Evaluate now'}
        </button>
      </div>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-4 max-w-[820px]">
        When a finding matches a rule (source + severity threshold), Kyro9 fires an action —
        routing the alert to a configured integration (Slack, Teams, PagerDuty, Jira, HTTP…).
        Rules with no integration run in <span className="font-medium">log-only</span> mode so you
        can validate matches before wiring them to a channel.
      </p>

      {evalM.data ? (
        <div className="rounded-lg bg-bg-card border border-bg-grid-border px-4 py-2.5 mb-5 text-p5">
          Evaluation complete — <span className="text-text-input-value font-medium">{evalM.data.fired}</span>{' '}
          action(s) fired, <span className="text-text-input-value font-medium">{evalM.data.matched}</span>{' '}
          finding-match(es) evaluated.{' '}
          {evalM.data.fired === 0 ? 'No new findings to action (already fired, or none matched).' : ''}
        </div>
      ) : null}
      {evalM.isError ? (
        <div className="text-status-error text-p5 mb-4">Evaluation failed.</div>
      ) : null}

      {/* create rule */}
      <div className="rounded-lg bg-bg-card p-4 mb-7 flex flex-wrap gap-3 items-end">
        <div>
          <div className="text-p6 text-gray-500 dark:text-gray-400 mb-1">Rule name</div>
          <input
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. Page on internet-exposed DB"
            className="bg-bg-page border border-bg-grid-border rounded px-2 py-1.5 text-p5 w-[260px]"
          />
        </div>
        <div>
          <div className="text-p6 text-gray-500 dark:text-gray-400 mb-1">Trigger source</div>
          <select
            value={source}
            onChange={(e) => setSource(e.target.value)}
            className="bg-bg-page border border-bg-grid-border rounded px-2 py-1.5 text-p5"
          >
            {SOURCES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </div>
        <div>
          <div className="text-p6 text-gray-500 dark:text-gray-400 mb-1">Min severity</div>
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
          <div className="text-p6 text-gray-500 dark:text-gray-400 mb-1">Action target</div>
          <select
            value={integrationId}
            onChange={(e) => setIntegrationId(Number(e.target.value))}
            className="bg-bg-page border border-bg-grid-border rounded px-2 py-1.5 text-p5 max-w-[240px]"
          >
            <option value={0}>Log only (no integration)</option>
            {integrations.map((i) => (
              <option key={i.id} value={i.id}>
                {i.label}
              </option>
            ))}
          </select>
        </div>
        <button
          onClick={createRule}
          disabled={!name.trim() || upsert.isLoading}
          className="px-3 py-1.5 rounded bg-accent-accent text-white text-p5 disabled:opacity-40"
        >
          Add rule
        </button>
      </div>

      {isLoading ? <div className="text-p3">Loading…</div> : null}
      {error ? <div className="text-status-error text-p3">Failed to load rules.</div> : null}

      {data ? (
        <table className="w-full text-left text-p4 mb-8">
          <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
            <tr>
              <th className="py-2 pr-4">Rule</th>
              <th className="py-2 pr-4">Trigger</th>
              <th className="py-2 pr-4">Action</th>
              <th className="py-2 pr-4">Status</th>
              <th className="py-2 pr-4"></th>
            </tr>
          </thead>
          <tbody>
            {data.rules.map((rl) => (
              <tr key={rl.id} className="border-b border-bg-grid-border/40 align-top">
                <td className="py-2 pr-4">
                  <div className="text-text-input-value">
                    {rl.name}{' '}
                    {rl.builtin ? (
                      <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-blue-500/15 text-blue-500 dark:text-blue-300 ml-1">
                        BUILT-IN
                      </span>
                    ) : null}
                  </div>
                  <div className="text-p6 text-gray-500 dark:text-gray-400 mt-0.5 max-w-[460px]">
                    {rl.description}
                  </div>
                </td>
                <td className="py-2 pr-4">
                  <span className="text-gray-500 dark:text-gray-400">{rl.trigger_source}</span>
                  <span className="text-gray-400 dark:text-gray-500"> · ≥ </span>
                  <span className={sevColor(rl.min_severity)}>{rl.min_severity}</span>
                </td>
                <td className="py-2 pr-4 text-gray-500 dark:text-gray-400">
                  {rl.integration_id > 0 ? (
                    rl.integration_label || `integration #${rl.integration_id}`
                  ) : (
                    <span className="italic">Log only</span>
                  )}
                </td>
                <td className="py-2 pr-4">
                  <button
                    onClick={() => upsert.mutate({ ...rl, enabled: !rl.enabled })}
                    className={
                      'text-p5 px-2 py-0.5 rounded ' +
                      (rl.enabled
                        ? 'bg-status-success/15 text-status-success'
                        : 'bg-gray-500/15 text-gray-500 dark:text-gray-400')
                    }
                  >
                    {rl.enabled ? 'Enabled' : 'Disabled'}
                  </button>
                </td>
                <td className="py-2 pr-4">
                  {!rl.builtin ? (
                    <button
                      onClick={() => del.mutate(rl.id)}
                      className="text-p5 text-red-500 dark:text-red-400 hover:opacity-80"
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

      {/* recent activity */}
      <h2 className="text-h5 mb-1">Recent activity</h2>
      <p className="text-p6 text-gray-500 dark:text-gray-400 mb-3">
        Actions fired by your rules. Each finding fires a rule once.
      </p>
      {activityQ.data && activityQ.data.activities.length > 0 ? (
        <table className="w-full text-left text-p5">
          <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
            <tr>
              <th className="py-2 pr-4">When</th>
              <th className="py-2 pr-4">Rule</th>
              <th className="py-2 pr-4">Finding</th>
              <th className="py-2 pr-4">Severity</th>
              <th className="py-2 pr-4">Target</th>
              <th className="py-2 pr-4">Status</th>
            </tr>
          </thead>
          <tbody>
            {activityQ.data.activities.map((a, idx) => (
              <tr key={idx} className="border-b border-bg-grid-border/40 align-top">
                <td className="py-2 pr-4 text-gray-500 dark:text-gray-400 whitespace-nowrap">
                  {fmtTime(a.fired_at)}
                </td>
                <td className="py-2 pr-4 text-text-input-value">{a.rule_name}</td>
                <td className="py-2 pr-4">
                  <div className="text-text-input-value">{a.title}</div>
                  <div className="text-p6 text-gray-500 dark:text-gray-400">
                    {a.source}
                    {a.entity ? ` · ${a.entity}` : ''}
                  </div>
                </td>
                <td className={'py-2 pr-4 ' + sevColor(a.severity)}>{a.severity}</td>
                <td className="py-2 pr-4 text-gray-500 dark:text-gray-400">{a.target || '—'}</td>
                <td className="py-2 pr-4">
                  <span className={'text-p6 px-2 py-0.5 rounded ' + statusBadge(a.status)}>
                    {a.status}
                  </span>
                  {a.error ? (
                    <div className="text-p6 text-red-500 dark:text-red-400 mt-0.5 max-w-[240px]">
                      {a.error}
                    </div>
                  ) : null}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <div className="text-p5 text-gray-500 dark:text-gray-400">
          No actions fired yet. Click <span className="font-medium">Evaluate now</span> to run your
          enabled rules against current findings.
        </div>
      )}
    </div>
  );
};

export const module = {
  element: <AutomationRules />,
};

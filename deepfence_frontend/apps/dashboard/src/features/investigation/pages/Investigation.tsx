import { useMutation } from '@tanstack/react-query';
import { useState } from 'react';

import { PromoteToRemediationButton } from '@/features/remediation/PromoteToRemediationButton';
import { authedJSONPost } from '@/utils/feedFetch';

// Incident Investigation — drill into one entity and gather all context.
// POST /deepfence/lookup/investigation.

type Item = { category: string; label: string; detail: string; severity: string };
type Resp = {
  found: boolean;
  name: string;
  kind: string;
  detail: string;
  context: Item[];
  next_steps: string[];
};

function investigate(entity: string): Promise<Resp> {
  return authedJSONPost<Resp>('/deepfence/lookup/investigation', JSON.stringify({ entity }));
}

function catColor(c: string): string {
  if (c === 'Threat') return 'text-red-400';
  if (c === 'Exposure') return 'text-orange-300';
  if (c === 'Remediation') return 'text-blue-300';
  return 'text-gray-500 dark:text-gray-400';
}

const Investigation = () => {
  const [entity, setEntity] = useState('');
  const mutation = useMutation({ mutationFn: investigate });
  const data = mutation.data;
  const go = () => {
    if (entity.trim().length >= 2) mutation.mutate(entity.trim());
  };

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">Incident Investigation</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Investigate any asset, identity, or finding — pull together its exposure, threat
        indicators, and remediation context in one place.
      </p>

      <div className="flex gap-3 mb-6">
        <input
          value={entity}
          onChange={(e) => setEntity(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && go()}
          placeholder="Asset name, resource id, or finding (e.g. arif-ccp)"
          className="flex-1 bg-bg-card border border-bg-grid-border rounded px-3 py-2 text-p4 font-mono text-text-input-value"
        />
        <button
          onClick={go}
          disabled={entity.trim().length < 2 || mutation.isLoading}
          className="px-4 py-2 rounded bg-accent-accent text-white text-p4 disabled:opacity-40"
        >
          {mutation.isLoading ? 'Investigating…' : 'Investigate'}
        </button>
      </div>

      {data ? (
        !data.found ? (
          <div className="rounded-lg bg-bg-card px-5 py-8 text-center text-gray-500 dark:text-gray-400 text-p4">
            No entity found matching “{data.name}”.
          </div>
        ) : (
          <>
            <div className="rounded-lg bg-bg-card px-5 py-4 mb-5 flex items-center justify-between">
              <div>
                <div className="text-p6 text-gray-500 dark:text-gray-400">{data.kind}</div>
                <div className="text-h3 text-text-input-value font-mono">{data.name}</div>
                <div className="text-p5 text-gray-500 dark:text-gray-400 mt-1">{data.detail}</div>
              </div>
              <PromoteToRemediationButton
                task={{
                  finding_id: `investigation:${data.name}`,
                  finding_type: data.kind.toLowerCase().replace(/\s+/g, '_'),
                  title: `Investigate ${data.name}`,
                  severity: data.context.some((c) => c.severity === 'critical')
                    ? 'critical'
                    : 'high',
                  risk_score: data.context.some((c) => c.severity === 'critical') ? 90 : 70,
                }}
              />
            </div>

            <h2 className="text-h5 mb-2">Context</h2>
            {data.context.length === 0 ? (
              <div className="text-p4 text-gray-500 dark:text-gray-400 mb-5">
                No risk context found — entity appears clean.
              </div>
            ) : (
              <div className="flex flex-col gap-2 mb-6">
                {data.context.map((c, i) => (
                  <div key={i} className="rounded bg-bg-card px-4 py-3 flex items-start gap-3">
                    <span className={'font-mono text-p6 uppercase w-24 shrink-0 ' + catColor(c.category)}>
                      {c.category}
                    </span>
                    <div>
                      <div className="text-text-input-value">{c.label}</div>
                      <div className="text-p6 text-gray-500 dark:text-gray-400">{c.detail}</div>
                    </div>
                  </div>
                ))}
              </div>
            )}

            {data.next_steps.length ? (
              <>
                <h2 className="text-h5 mb-2">Recommended next steps</h2>
                <ul className="list-disc pl-6 text-p4 text-gray-500 dark:text-gray-300">
                  {data.next_steps.map((s, i) => (
                    <li key={i} className="mb-1">
                      {s}
                    </li>
                  ))}
                </ul>
              </>
            ) : null}
          </>
        )
      ) : null}
    </div>
  );
};

export const module = {
  element: <Investigation />,
};

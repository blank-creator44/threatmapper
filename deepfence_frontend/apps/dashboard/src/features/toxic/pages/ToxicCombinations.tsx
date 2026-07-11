import { useQuery } from '@tanstack/react-query';

import { PromoteToRemediationButton } from '@/features/remediation/PromoteToRemediationButton';
import { authedJSONPost } from '@/utils/feedFetch';

// Toxic Combination Detection — multiple individually-tolerable risks stacked
// on one entity into a critical issue. POST /deepfence/lookup/toxic-combinations.

type Combo = {
  title: string;
  entity: string;
  entity_type: string;
  severity: string;
  risk_score: number;
  factors: string[];
};
type Resp = { critical: number; high: number; combinations: Combo[] };

function fetchCombos(): Promise<Resp> {
  return authedJSONPost<Resp>('/deepfence/lookup/toxic-combinations');
}

function sevColor(s: string): string {
  if (s === 'critical') return 'text-red-500';
  if (s === 'high') return 'text-orange-400';
  return 'text-yellow-400';
}

const ToxicCombinations = () => {
  const { data, isLoading, error } = useQuery({
    queryKey: ['toxic-combinations'],
    queryFn: fetchCombos,
  });

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">Toxic Combinations</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Individually-tolerable risks that become critical when stacked on the same entity —
        the attack chains an adversary would actually exploit.
      </p>

      {isLoading ? <div className="text-p3">Loading…</div> : null}
      {error ? (
        <div className="text-status-error text-p3">Failed to load toxic combinations.</div>
      ) : null}

      {data ? (
        <>
          <div className="flex flex-wrap gap-4 mb-7">
            <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[160px]">
              <div className="text-p5 text-text-input-value">Critical</div>
              <div className="text-h2 my-1 text-red-500">{data.critical}</div>
            </div>
            <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[160px]">
              <div className="text-p5 text-text-input-value">High</div>
              <div className="text-h2 my-1 text-orange-400">{data.high}</div>
            </div>
          </div>

          {data.combinations.length === 0 ? (
            <div className="rounded-lg bg-bg-card px-5 py-8 text-center text-gray-500 dark:text-gray-400 text-p4">
              No toxic combinations detected. ✓
            </div>
          ) : (
            <div className="flex flex-col gap-3">
              {data.combinations.map((c, i) => (
                <div
                  key={i}
                  className="rounded-lg bg-bg-card border-l-4 px-5 py-4 flex items-start gap-4"
                  style={{
                    borderColor: c.severity === 'critical' ? '#FB5B5B' : '#F6B23B',
                  }}
                >
                  <div className="flex-1">
                    <div className="flex items-center gap-3">
                      <span className={'font-mono text-p6 uppercase ' + sevColor(c.severity)}>
                        {c.severity}
                      </span>
                      <span className="text-p3 text-text-input-value">{c.title}</span>
                    </div>
                    <div className="text-p5 text-gray-500 dark:text-gray-400 mt-1">
                      {c.entity_type}: <span className="font-mono">{c.entity}</span>
                    </div>
                    <div className="flex flex-wrap gap-2 mt-2">
                      {c.factors.map((f, j) => (
                        <span
                          key={j}
                          className="font-mono text-[11px] px-2 py-0.5 rounded bg-bg-grid-border/40 text-gray-500 dark:text-gray-300"
                        >
                          {f}
                        </span>
                      ))}
                    </div>
                  </div>
                  <div className="flex flex-col items-end gap-2">
                    <div className={'text-h2 font-mono ' + sevColor(c.severity)}>
                      {c.risk_score}
                    </div>
                    <PromoteToRemediationButton
                      task={{
                        finding_id: `toxic:${c.title}:${c.entity}`,
                        finding_type: 'toxic_combination',
                        title: `${c.title}: ${c.entity}`,
                        severity: c.severity,
                        risk_score: c.risk_score,
                        fix: `Break the toxic combination — address: ${c.factors.join(', ')}.`,
                      }}
                    />
                  </div>
                </div>
              ))}
            </div>
          )}
        </>
      ) : null}
    </div>
  );
};

export const module = {
  element: <ToxicCombinations />,
};

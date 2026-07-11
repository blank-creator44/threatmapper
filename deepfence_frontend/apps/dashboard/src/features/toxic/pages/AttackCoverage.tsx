import { useQuery } from '@tanstack/react-query';

import { authedJSONPost } from '@/utils/feedFetch';

// MITRE ATT&CK Coverage Matrix — what Kyro9 detects, mapped to capabilities.
// POST /deepfence/lookup/attack-coverage.

type Technique = {
  id: string;
  name: string;
  covered: boolean;
  capability: string;
  active: number;
};
type Tactic = { tactic: string; techniques: Technique[] };
type Resp = {
  covered_count: number;
  total_count: number;
  coverage_percent: number;
  tactics: Tactic[];
};

function fetchCoverage(): Promise<Resp> {
  return authedJSONPost<Resp>('/deepfence/lookup/attack-coverage');
}

const AttackCoverage = () => {
  const { data, isLoading, error } = useQuery({
    queryKey: ['attack-coverage'],
    queryFn: fetchCoverage,
  });

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">ATT&CK Coverage</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Which MITRE ATT&CK techniques Kyro9 detects, mapped to the capability that covers each.
        Green = covered; live runtime detections are badged.
      </p>

      {isLoading ? <div className="text-p3">Loading…</div> : null}
      {error ? <div className="text-status-error text-p3">Failed to load coverage.</div> : null}

      {data ? (
        <>
          <div className="flex flex-wrap gap-4 mb-7 items-center">
            <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[190px]">
              <div className="text-p5 text-text-input-value">Technique coverage</div>
              <div className="text-h1 my-1 text-status-success">
                {data.coverage_percent.toFixed(0)}%
              </div>
              <div className="text-p7 text-gray-500">
                {data.covered_count} of {data.total_count} mapped techniques
              </div>
            </div>
          </div>

          <div className="flex gap-3 overflow-x-auto pb-3">
            {data.tactics.map((t, i) => (
              <div key={i} className="min-w-[200px] flex-1">
                <div className="text-p6 text-gray-500 dark:text-gray-400 font-mono uppercase mb-2 h-10">
                  {t.tactic}
                </div>
                <div className="flex flex-col gap-2">
                  {t.techniques.map((tech, j) => (
                    <div
                      key={j}
                      className={
                        'rounded-md border px-3 py-2 ' +
                        (tech.covered
                          ? 'border-status-success/40 bg-status-success/10'
                          : 'border-bg-grid-border bg-bg-card opacity-60')
                      }
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-mono text-p6 text-gray-500 dark:text-gray-400">{tech.id}</span>
                        {tech.active > 0 ? (
                          <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-red-500/15 text-red-400">
                            {tech.active} live
                          </span>
                        ) : null}
                      </div>
                      <div className="text-p5 text-text-input-value mt-0.5">{tech.name}</div>
                      {tech.covered ? (
                        <div className="text-p7 text-status-success mt-1">✓ {tech.capability}</div>
                      ) : (
                        <div className="text-p7 text-gray-500 mt-1">not covered</div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </>
      ) : null}
    </div>
  );
};

export const module = {
  element: <AttackCoverage />,
};

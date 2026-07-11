import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';

import { authedJSONPost } from '@/utils/feedFetch';

// Drift Detection — snapshot the approved inventory as a baseline, then detect
// resources added/removed since. POST /deepfence/lookup/drift/{baseline,check}.

type CheckResp = {
  has_baseline: boolean;
  baseline_at: number;
  baseline_size: number;
  added: string[];
  removed: string[];
  added_count: number;
  removed_count: number;
};

function checkDrift(): Promise<CheckResp> {
  return authedJSONPost<CheckResp>('/deepfence/lookup/drift/check');
}
function setBaseline(): Promise<unknown> {
  return authedJSONPost('/deepfence/lookup/drift/baseline');
}

const DriftDetection = () => {
  const qc = useQueryClient();
  const { data, isLoading, error } = useQuery({ queryKey: ['drift'], queryFn: checkDrift });
  const baseline = useMutation({
    mutationFn: setBaseline,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['drift'] }),
  });

  const clean = data && data.has_baseline && data.added_count === 0 && data.removed_count === 0;

  return (
    <div className="p-5 text-text-text-and-icon">
      <div className="flex items-center justify-between mb-1">
        <h1 className="text-h3">Drift Detection</h1>
        <button
          onClick={() => baseline.mutate()}
          disabled={baseline.isLoading}
          className="px-3 py-1.5 rounded bg-accent-accent text-white text-p5 disabled:opacity-40"
        >
          {baseline.isLoading ? 'Snapshotting…' : 'Set baseline'}
        </button>
      </div>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Snapshot your approved cloud inventory, then detect resources that appear or disappear —
        infrastructure drift from the approved state.
      </p>

      {isLoading ? <div className="text-p3">Loading…</div> : null}
      {error ? <div className="text-status-error text-p3">Failed to load drift status.</div> : null}

      {data ? (
        !data.has_baseline ? (
          <div className="rounded-lg bg-bg-card px-5 py-8 text-center text-gray-500 dark:text-gray-400 text-p4">
            No baseline set yet. Click <b>Set baseline</b> to snapshot the current inventory
            ({data.baseline_size || 0} resources) as your approved state.
          </div>
        ) : (
          <>
            <div className="flex flex-wrap gap-4 mb-7">
              <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[160px]">
                <div className="text-p5 text-text-input-value">Baseline size</div>
                <div className="text-h2 my-1">{data.baseline_size}</div>
              </div>
              <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[160px]">
                <div className="text-p5 text-text-input-value">Added (drift)</div>
                <div className={'text-h2 my-1 ' + (data.added_count ? 'text-orange-400' : '')}>
                  {data.added_count}
                </div>
              </div>
              <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[160px]">
                <div className="text-p5 text-text-input-value">Removed (drift)</div>
                <div className={'text-h2 my-1 ' + (data.removed_count ? 'text-red-500' : '')}>
                  {data.removed_count}
                </div>
              </div>
            </div>

            {clean ? (
              <div className="rounded-lg bg-bg-card px-5 py-6 text-center text-status-success text-p4">
                No drift detected — inventory matches the approved baseline. ✓
              </div>
            ) : (
              <div className="grid grid-cols-1 xl:grid-cols-2 gap-8">
                <div>
                  <h2 className="text-h5 mb-2 text-orange-400">Added since baseline</h2>
                  {data.added.length ? (
                    <ul className="font-mono text-p5 text-gray-500 dark:text-gray-300">
                      {data.added.map((a, i) => (
                        <li key={i} className="py-1 border-b border-bg-grid-border/40">
                          + {a}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <div className="text-p5 text-gray-500">None</div>
                  )}
                </div>
                <div>
                  <h2 className="text-h5 mb-2 text-red-400">Removed since baseline</h2>
                  {data.removed.length ? (
                    <ul className="font-mono text-p5 text-gray-500 dark:text-gray-300">
                      {data.removed.map((a, i) => (
                        <li key={i} className="py-1 border-b border-bg-grid-border/40">
                          − {a}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <div className="text-p5 text-gray-500">None</div>
                  )}
                </div>
              </div>
            )}
          </>
        )
      ) : null}
    </div>
  );
};

export const module = {
  element: <DriftDetection />,
};

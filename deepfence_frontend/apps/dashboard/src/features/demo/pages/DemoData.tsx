import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';

import { authedJSONPost } from '@/utils/feedFetch';

// Demo Data — one-switch synthetic environment so every module shows realistic
// data with no cloud account connected. POST /deepfence/lookup/demo/{status,enable,disable}.

type Status = { enabled: boolean; node_count: number };

function demoStatus(): Promise<Status> {
  return authedJSONPost<Status>('/deepfence/lookup/demo/status');
}
function enableDemo(): Promise<Status> {
  return authedJSONPost<Status>('/deepfence/lookup/demo/enable');
}
function disableDemo(): Promise<Status> {
  return authedJSONPost<Status>('/deepfence/lookup/demo/disable');
}

const DemoData = () => {
  const qc = useQueryClient();
  const { data, isLoading } = useQuery({ queryKey: ['demo-status'], queryFn: demoStatus });
  const invalidate = () => qc.invalidateQueries({ queryKey: ['demo-status'] });
  const enable = useMutation({ mutationFn: enableDemo, onSuccess: invalidate });
  const disable = useMutation({ mutationFn: disableDemo, onSuccess: invalidate });

  const on = data?.enabled ?? false;
  const busy = enable.isLoading || disable.isLoading;

  return (
    <div className="p-5 text-text-text-and-icon max-w-[720px]">
      <h1 className="text-h3 mb-1">Demo Data</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-6">
        Populate the console with a realistic synthetic AWS environment — cloud resources,
        identities, vulnerabilities, secrets, compliance results and toxic combinations — so every
        module shows meaningful data before a real cloud account is connected. Demo data is clearly
        tagged and never mixes with real findings; turn it off to remove it completely.
      </p>

      <div className="rounded-lg bg-bg-card p-5">
        <div className="flex items-center justify-between gap-4">
          <div>
            <div className="text-p3 text-text-input-value">
              Demo data is{' '}
              <span className={on ? 'text-status-success' : 'text-gray-500 dark:text-gray-400'}>
                {isLoading ? '…' : on ? 'ON' : 'OFF'}
              </span>
            </div>
            <div className="text-p6 text-gray-500 dark:text-gray-400 mt-1">
              {on ? `${data?.node_count ?? 0} synthetic nodes loaded` : 'No demo data loaded'}
            </div>
          </div>
          {on ? (
            <button
              onClick={() => disable.mutate()}
              disabled={busy}
              className="px-4 py-2 rounded bg-status-error/15 text-status-error text-p4 disabled:opacity-40"
            >
              {disable.isLoading ? 'Removing…' : 'Turn off & remove'}
            </button>
          ) : (
            <button
              onClick={() => enable.mutate()}
              disabled={busy}
              className="px-4 py-2 rounded bg-accent-accent text-white text-p4 disabled:opacity-40"
            >
              {enable.isLoading ? 'Loading…' : 'Turn on demo data'}
            </button>
          )}
        </div>

        {enable.isError || disable.isError ? (
          <div className="text-status-error text-p6 mt-3">
            Something went wrong. Please try again.
          </div>
        ) : null}
      </div>

      <div className="text-p6 text-gray-500 dark:text-gray-400 mt-4">
        Tip: after toggling, reload the dashboard pages to see the new data. Re-enabling refreshes
        the synthetic environment.
      </div>
    </div>
  );
};

export const module = {
  element: <DemoData />,
};

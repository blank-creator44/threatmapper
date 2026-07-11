import { useQuery } from '@tanstack/react-query';

import { PromoteToRemediationButton } from '@/features/remediation/PromoteToRemediationButton';
import { authedJSONPost } from '@/utils/feedFetch';

// Effective Access Analysis (CIEM) — each identity's computed blast radius via
// assume-role trust chains. POST /deepfence/lookup/effective-access.

type Identity = {
  name: string;
  type: string;
  is_admin: boolean;
  toxic: boolean;
  risk: number;
  direct_assumable: number;
  reach_count: number;
  access_level: string;
  reachable: string[];
};
type Resp = { total: number; admin_wide: number; identities: Identity[] };

function fetchAccess(): Promise<Resp> {
  return authedJSONPost<Resp>('/deepfence/lookup/effective-access');
}

function levelColor(l: string): string {
  if (l.includes('admin')) return 'text-red-500';
  if (l.includes('Lateral')) return 'text-orange-400';
  if (l.includes('Toxic')) return 'text-red-400';
  return 'text-gray-500 dark:text-gray-400';
}

const EffectiveAccess = () => {
  const { data, isLoading, error } = useQuery({
    queryKey: ['effective-access'],
    queryFn: fetchAccess,
  });

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">Effective Access</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Each identity's real blast radius — computed by following assume-role trust chains,
        not just its directly-attached permissions.
      </p>

      {isLoading ? <div className="text-p3">Loading…</div> : null}
      {error ? <div className="text-status-error text-p3">Failed to load effective access.</div> : null}

      {data ? (
        <>
          <div className="flex flex-wrap gap-4 mb-7">
            <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[150px]">
              <div className="text-p5 text-text-input-value">Identities</div>
              <div className="text-h2 my-1">{data.total}</div>
            </div>
            <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[150px]">
              <div className="text-p5 text-text-input-value">Account-wide (admin)</div>
              <div className={'text-h2 my-1 ' + (data.admin_wide > 0 ? 'text-red-500' : '')}>
                {data.admin_wide}
              </div>
            </div>
          </div>

          {data.identities.length === 0 ? (
            <div className="rounded-lg bg-bg-card px-5 py-8 text-center text-gray-500 dark:text-gray-400 text-p4">
              No cloud identities found. Run the CIEM collector to populate identity data.
            </div>
          ) : (
            <table className="w-full text-left text-p4">
              <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                <tr>
                  <th className="py-2 pr-4">Identity</th>
                  <th className="py-2 pr-4">Type</th>
                  <th className="py-2 pr-4">Effective access</th>
                  <th className="py-2 pr-4">Assumable</th>
                  <th className="py-2 pr-4">Reach</th>
                  <th className="py-2 pr-4">Risk</th>
                  <th className="py-2 pr-4"></th>
                </tr>
              </thead>
              <tbody>
                {data.identities.map((i, idx) => (
                  <tr key={idx} className="border-b border-bg-grid-border/40 align-top">
                    <td className="py-2 pr-4 text-text-input-value">
                      {i.name}
                      {i.is_admin ? (
                        <span className="ml-2 font-mono text-[10px] px-1.5 py-0.5 rounded bg-red-500/15 text-red-400">
                          ADMIN
                        </span>
                      ) : null}
                      {i.toxic ? (
                        <span className="ml-1 font-mono text-[10px] px-1.5 py-0.5 rounded bg-orange-400/15 text-orange-300">
                          TOXIC
                        </span>
                      ) : null}
                    </td>
                    <td className="py-2 pr-4 text-gray-500 dark:text-gray-400">{i.type}</td>
                    <td className={'py-2 pr-4 ' + levelColor(i.access_level)}>
                      {i.access_level}
                      {i.reachable.length ? (
                        <div className="text-p7 text-gray-500 font-mono mt-0.5 max-w-[340px] truncate">
                          → {i.reachable.join(', ')}
                        </div>
                      ) : null}
                    </td>
                    <td className="py-2 pr-4 font-mono">{i.direct_assumable}</td>
                    <td className="py-2 pr-4 font-mono">{i.reach_count}</td>
                    <td className="py-2 pr-4 font-mono">{i.risk || '—'}</td>
                    <td className="py-2 pr-4">
                      {i.is_admin || i.toxic ? (
                        <PromoteToRemediationButton
                          task={{
                            finding_id: `access:${i.name}`,
                            finding_type: 'identity',
                            title: `Excessive access: ${i.name}`,
                            severity: i.is_admin ? 'critical' : 'high',
                            risk_score: i.risk || (i.is_admin ? 90 : 70),
                            fix: `Right-size ${i.name}; remove admin / break assume-role chains.`,
                          }}
                        />
                      ) : null}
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
  element: <EffectiveAccess />,
};

import { useQuery } from '@tanstack/react-query';

import { PromoteToRemediationButton } from '@/features/remediation/PromoteToRemediationButton';
import { authedJSONPost } from '@/utils/feedFetch';

// DSPM (Data Security Posture Management) — discovered cloud data stores,
// classified by sensitivity, with public-exposure flags.
// POST /deepfence/lookup/dspm.

type DataStore = {
  name: string;
  type: string;
  sensitivity: string;
  public: boolean;
  account: string;
  region: string;
};
type Resp = {
  total_stores: number;
  public_stores: number;
  sensitive_stores: number;
  exposed_secrets: number;
  data_stores: DataStore[];
};

function fetchDSPM(): Promise<Resp> {
  return authedJSONPost<Resp>('/deepfence/lookup/dspm');
}

const Stat = ({ label, value, danger }: { label: string; value: number; danger?: boolean }) => (
  <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[170px]">
    <div className="text-p5 text-text-input-value">{label}</div>
    <div className={'text-h2 my-1 ' + (danger ? 'text-red-500' : '')}>{value}</div>
  </div>
);

const DSPM = () => {
  const { data, isLoading, error } = useQuery({ queryKey: ['dspm'], queryFn: fetchDSPM });

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">Data Security (DSPM)</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Discover cloud data stores, classify them by sensitivity, and surface publicly
        exposed or unprotected data.
      </p>

      {isLoading ? <div className="text-p3">Loading…</div> : null}
      {error ? <div className="text-status-error text-p3">Failed to load DSPM data.</div> : null}

      {data ? (
        <>
          <div className="flex flex-wrap gap-4 mb-7">
            <Stat label="Data stores" value={data.total_stores} />
            <Stat label="Publicly exposed" value={data.public_stores} danger={data.public_stores > 0} />
            <Stat
              label="Sensitive stores"
              value={data.sensitive_stores}
              danger={data.sensitive_stores > 0}
            />
            <Stat
              label="Exposed secrets"
              value={data.exposed_secrets}
              danger={data.exposed_secrets > 0}
            />
          </div>

          {data.data_stores.length === 0 ? (
            <div className="rounded-lg bg-bg-card px-5 py-8 text-center text-gray-500 dark:text-gray-400 text-p4">
              No data stores discovered in the connected cloud accounts.
            </div>
          ) : (
            <table className="w-full text-left text-p4">
              <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                <tr>
                  <th className="py-2 pr-4">Data store</th>
                  <th className="py-2 pr-4">Type</th>
                  <th className="py-2 pr-4">Sensitivity</th>
                  <th className="py-2 pr-4">Exposure</th>
                  <th className="py-2 pr-4">Account</th>
                  <th className="py-2 pr-4">Region</th>
                  <th className="py-2 pr-4"></th>
                </tr>
              </thead>
              <tbody>
                {data.data_stores.map((d, i) => (
                  <tr key={i} className="border-b border-bg-grid-border/40">
                    <td className="py-2 pr-4 text-text-input-value">{d.name}</td>
                    <td className="py-2 pr-4 font-mono text-p5 text-gray-500 dark:text-gray-400">{d.type}</td>
                    <td className="py-2 pr-4">
                      {d.sensitivity === 'sensitive' ? (
                        <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-orange-400/15 text-orange-300">
                          SENSITIVE
                        </span>
                      ) : (
                        <span className="text-gray-500">standard</span>
                      )}
                    </td>
                    <td className="py-2 pr-4">
                      {d.public ? (
                        <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-red-500/15 text-red-400">
                          PUBLIC
                        </span>
                      ) : (
                        <span className="text-gray-500">private</span>
                      )}
                    </td>
                    <td className="py-2 pr-4 text-gray-500 dark:text-gray-400">{d.account || '—'}</td>
                    <td className="py-2 pr-4 text-gray-500 dark:text-gray-400">{d.region || '—'}</td>
                    <td className="py-2 pr-4">
                      {d.public ? (
                        <PromoteToRemediationButton
                          task={{
                            finding_id: `dspm:${d.name}`,
                            finding_type: 'data_exposure',
                            title: `Public data store: ${d.name}`,
                            severity: d.sensitivity === 'sensitive' ? 'critical' : 'high',
                            risk_score: d.sensitivity === 'sensitive' ? 90 : 75,
                            fix: `Remove public access from ${d.name}; restrict to authorized principals.`,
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
  element: <DSPM />,
};

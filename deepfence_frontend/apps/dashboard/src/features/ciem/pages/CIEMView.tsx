import { useQuery } from '@tanstack/react-query';

import storage from '@/utils/storage';

// CIEM (Cloud Infrastructure Entitlement Management) view — lists IAM identities
// ranked by toxicity/privilege. Self-contained (plain fetch + tailwind) for
// robustness, hitting POST /deepfence/lookup/cloud-iam-identities.

type Identity = {
  arn: string;
  name: string;
  identity_type: string;
  account_id: string;
  is_admin: boolean;
  has_wildcard: boolean;
  mfa_enabled: boolean;
  directly_attached: boolean;
  ciem_risk_score: number;
  toxic: boolean;
};

type CIEMResponse = {
  total: number;
  toxic: number;
  admin: number;
  identities: Identity[];
};

async function fetchCIEM(): Promise<CIEMResponse> {
  const auth = storage.getAuth();
  const res = await fetch('/deepfence/lookup/cloud-iam-identities', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${auth?.accessToken ?? ''}`,
    },
    body: '{}',
  });
  if (!res.ok) {
    throw new Error(`Request failed: ${res.status}`);
  }
  return res.json();
}

function riskColor(score: number): string {
  if (score >= 50) return 'text-red-500';
  if (score >= 25) return 'text-orange-400';
  if (score > 0) return 'text-yellow-400';
  return 'text-gray-400';
}

function Badge({ on, label }: { on: boolean; label: string }) {
  return (
    <span
      className={
        'inline-block px-2 py-0.5 rounded text-xs ' +
        (on ? 'bg-red-900/50 text-red-300' : 'bg-gray-700/40 text-gray-400')
      }
    >
      {on ? label : '—'}
    </span>
  );
}

const CIEMView = () => {
  const { data, isLoading, error } = useQuery({
    queryKey: ['ciem-identities'],
    queryFn: fetchCIEM,
  });

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">Identities (CIEM)</h1>
      <p className="text-p5 text-gray-400 mb-5">
        Cloud IAM identities ranked by privilege &amp; toxicity. Powered by the CIEM
        collector.
      </p>

      {isLoading ? <div className="text-p3">Loading identities…</div> : null}
      {error ? (
        <div className="text-status-error text-p3">
          Failed to load identities. Run the CIEM collector to populate data.
        </div>
      ) : null}

      {data ? (
        <>
          <div className="flex gap-4 mb-6">
            <div className="rounded-lg bg-bg-card px-5 py-3 min-w-[120px]">
              <div className="text-p7 text-gray-400">Identities</div>
              <div className="text-h2">{data.total}</div>
            </div>
            <div className="rounded-lg bg-bg-card px-5 py-3 min-w-[120px]">
              <div className="text-p7 text-gray-400">Toxic</div>
              <div className="text-h2 text-red-500">{data.toxic}</div>
            </div>
            <div className="rounded-lg bg-bg-card px-5 py-3 min-w-[120px]">
              <div className="text-p7 text-gray-400">Admin</div>
              <div className="text-h2 text-orange-400">{data.admin}</div>
            </div>
          </div>

          <table className="w-full text-left text-p4">
            <thead className="text-p6 text-gray-400 border-b border-bg-grid-border">
              <tr>
                <th className="py-2 pr-4">Risk</th>
                <th className="py-2 pr-4">Name</th>
                <th className="py-2 pr-4">Type</th>
                <th className="py-2 pr-4">Admin</th>
                <th className="py-2 pr-4">Wildcard</th>
                <th className="py-2 pr-4">MFA</th>
                <th className="py-2 pr-4">Direct policy</th>
                <th className="py-2 pr-4">ARN</th>
              </tr>
            </thead>
            <tbody>
              {data.identities.map((i) => (
                <tr key={i.arn} className="border-b border-bg-grid-border/40">
                  <td className={'py-2 pr-4 font-bold ' + riskColor(i.ciem_risk_score)}>
                    {i.ciem_risk_score}
                    {i.toxic ? ' ⚠' : ''}
                  </td>
                  <td className="py-2 pr-4">{i.name}</td>
                  <td className="py-2 pr-4">{i.identity_type}</td>
                  <td className="py-2 pr-4">
                    <Badge on={i.is_admin} label="ADMIN" />
                  </td>
                  <td className="py-2 pr-4">
                    <Badge on={i.has_wildcard} label="wildcard" />
                  </td>
                  <td className="py-2 pr-4">
                    {i.identity_type === 'user' ? (
                      <Badge on={!i.mfa_enabled} label="no MFA" />
                    ) : (
                      '—'
                    )}
                  </td>
                  <td className="py-2 pr-4">
                    <Badge on={i.directly_attached} label="direct" />
                  </td>
                  <td className="py-2 pr-4 text-p6 text-gray-400 break-all">{i.arn}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {data.identities.length === 0 ? (
            <div className="text-p3 text-gray-400 mt-4">
              No identities yet. Run the CIEM collector against a connected cloud account.
            </div>
          ) : null}
        </>
      ) : null}
    </div>
  );
};

export const module = {
  element: <CIEMView />,
};

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';

import { authedJSONPost } from '@/utils/feedFetch';

// Business Risk Quantification — tag assets with business value, then see
// board-ready $ financial exposure. POST /deepfence/lookup/business-risk +
// /business-context/upsert.

type Item = {
  asset_id: string;
  name: string;
  crown_jewel: boolean;
  data_sensitivity: string;
  business_value: number;
  risk_factor: number;
  at_risk: number;
  reason: string;
};
type AssetOption = { id: string; name: string; type: string };
type Resp = {
  total_at_risk: number;
  total_value: number;
  crown_jewels: number;
  items: Item[];
  available_assets: AssetOption[];
};

function fetchRisk(): Promise<Resp> {
  return authedJSONPost<Resp>('/deepfence/lookup/business-risk');
}
function tag(body: {
  asset_id: string;
  asset_name: string;
  crown_jewel: boolean;
  data_sensitivity: string;
  business_value: number;
}): Promise<unknown> {
  return authedJSONPost('/deepfence/lookup/business-context/upsert', JSON.stringify(body));
}

const money = (n: number) => '$' + (n || 0).toLocaleString();

const BusinessRisk = () => {
  const qc = useQueryClient();
  const { data, isLoading, error } = useQuery({ queryKey: ['business-risk'], queryFn: fetchRisk });
  const mutation = useMutation({
    mutationFn: tag,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['business-risk'] }),
  });

  const [assetId, setAssetId] = useState('');
  const [value, setValue] = useState('100000');
  const [crown, setCrown] = useState(false);
  const [sens, setSens] = useState('confidential');

  const save = () => {
    if (!assetId) return;
    const opt = data?.available_assets.find((a) => a.id === assetId);
    mutation.mutate({
      asset_id: assetId,
      asset_name: opt?.name ?? assetId,
      crown_jewel: crown,
      data_sensitivity: sens,
      business_value: parseInt(value || '0', 10),
    });
  };

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">Business Risk</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Tag assets with business value and translate technical exposure into board-ready
        financial risk — so you can say “$X at risk,” not just “high severity.”
      </p>

      <div className="rounded-lg bg-bg-card p-4 mb-7 flex flex-wrap gap-3 items-end">
        <div>
          <div className="text-p6 text-gray-500 dark:text-gray-400 mb-1">Asset</div>
          <select
            value={assetId}
            onChange={(e) => setAssetId(e.target.value)}
            className="bg-bg-page border border-bg-grid-border rounded px-2 py-1.5 text-p5 w-[260px]"
          >
            <option value="">Select an asset…</option>
            {(data?.available_assets ?? []).map((a) => (
              <option key={a.id} value={a.id}>
                {a.name} ({a.type})
              </option>
            ))}
          </select>
        </div>
        <div>
          <div className="text-p6 text-gray-500 dark:text-gray-400 mb-1">Business value ($)</div>
          <input
            type="number"
            value={value}
            onChange={(e) => setValue(e.target.value)}
            className="bg-bg-page border border-bg-grid-border rounded px-2 py-1.5 text-p5 w-[140px] font-mono"
          />
        </div>
        <div>
          <div className="text-p6 text-gray-500 dark:text-gray-400 mb-1">Sensitivity</div>
          <select
            value={sens}
            onChange={(e) => setSens(e.target.value)}
            className="bg-bg-page border border-bg-grid-border rounded px-2 py-1.5 text-p5"
          >
            <option value="public">Public</option>
            <option value="internal">Internal</option>
            <option value="confidential">Confidential</option>
            <option value="restricted">Restricted (PII/PHI)</option>
          </select>
        </div>
        <label className="flex items-center gap-2 text-p5 text-gray-500 dark:text-gray-300">
          <input type="checkbox" checked={crown} onChange={(e) => setCrown(e.target.checked)} />
          Crown jewel
        </label>
        <button
          onClick={save}
          disabled={!assetId || mutation.isLoading}
          className="px-4 py-1.5 rounded bg-accent-accent text-white text-p5 disabled:opacity-40"
        >
          Tag asset
        </button>
      </div>

      {isLoading ? <div className="text-p3">Loading…</div> : null}
      {error ? <div className="text-status-error text-p3">Failed to load business risk.</div> : null}

      {data ? (
        <>
          <div className="flex flex-wrap gap-4 mb-7">
            <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[180px]">
              <div className="text-p5 text-text-input-value">Financial risk exposure</div>
              <div className="text-h1 my-1 text-red-500">{money(data.total_at_risk)}</div>
              <div className="text-p7 text-gray-500">of {money(data.total_value)} tagged value</div>
            </div>
            <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[150px]">
              <div className="text-p5 text-text-input-value">Crown jewels</div>
              <div className="text-h2 my-1">{data.crown_jewels}</div>
            </div>
          </div>

          {data.items.length === 0 ? (
            <div className="rounded-lg bg-bg-card px-5 py-8 text-center text-gray-500 dark:text-gray-400 text-p4">
              No assets tagged yet. Tag your crown-jewel assets above to quantify business risk.
            </div>
          ) : (
            <table className="w-full text-left text-p4">
              <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                <tr>
                  <th className="py-2 pr-4">Asset</th>
                  <th className="py-2 pr-4">Sensitivity</th>
                  <th className="py-2 pr-4">Business value</th>
                  <th className="py-2 pr-4">Exposure likelihood</th>
                  <th className="py-2 pr-4">$ at risk</th>
                  <th className="py-2 pr-4">Why</th>
                </tr>
              </thead>
              <tbody>
                {data.items
                  .slice()
                  .sort((a, b) => b.at_risk - a.at_risk)
                  .map((it, i) => (
                    <tr key={i} className="border-b border-bg-grid-border/40">
                      <td className="py-2 pr-4 text-text-input-value">
                        {it.name}
                        {it.crown_jewel ? (
                          <span className="ml-2 font-mono text-[10px] px-1.5 py-0.5 rounded bg-yellow-400/15 text-yellow-300">
                            CROWN JEWEL
                          </span>
                        ) : null}
                      </td>
                      <td className="py-2 pr-4 text-gray-500 dark:text-gray-400">{it.data_sensitivity || '—'}</td>
                      <td className="py-2 pr-4 font-mono">{money(it.business_value)}</td>
                      <td className="py-2 pr-4 font-mono">{(it.risk_factor * 100).toFixed(0)}%</td>
                      <td className="py-2 pr-4 font-mono text-red-400">{money(it.at_risk)}</td>
                      <td className="py-2 pr-4 text-gray-500 dark:text-gray-400 text-p6">{it.reason}</td>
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
  element: <BusinessRisk />,
};

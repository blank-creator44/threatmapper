import { useQuery } from '@tanstack/react-query';

import { authedJSONPost } from '@/utils/feedFetch';

// Cloud Cost / FinOps — estimated monthly spend (resource-type cost model),
// where the money goes, and graph-derived waste/savings. Estimates, not billing.
// POST /deepfence/lookup/cloud-cost.

type Breakdown = { name: string; cost: number; count: number };
type CostResource = {
  name: string;
  type: string;
  account: string;
  region: string;
  cost: number;
  saving?: number;
  reason?: string;
};
type TrendPoint = { label: string; cost: number };
type Resp = {
  total_monthly: number;
  projected_annual: number;
  potential_savings: number;
  resource_count: number;
  by_service: Breakdown[];
  by_account: Breakdown[];
  by_region: Breakdown[];
  top_resources: CostResource[];
  savings: CostResource[];
  trend: TrendPoint[];
};

function fetchCost(): Promise<Resp> {
  return authedJSONPost<Resp>('/deepfence/lookup/cloud-cost');
}

const usd = (n: number) =>
  '$' + (n ?? 0).toLocaleString(undefined, { maximumFractionDigits: 0 });

const CloudCost = () => {
  const { data, isLoading, error } = useQuery({ queryKey: ['cloud-cost'], queryFn: fetchCost });

  const svcMax = Math.max(1, ...(data?.by_service ?? []).map((s) => s.cost));
  const trendMax = Math.max(1, ...(data?.trend ?? []).map((t) => t.cost));

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">Cloud Cost · FinOps</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5 max-w-[720px]">
        Estimated monthly cloud spend, where it goes, and where you can save — derived from your
        inventory with a resource-type cost model. <span className="text-gray-400">Estimates;
        connect a billing feed for actuals.</span>
      </p>

      {isLoading ? <div className="text-p3">Loading…</div> : null}
      {error ? <div className="text-status-error text-p3">Failed to load cost data.</div> : null}

      {data ? (
        <>
          {/* KPI tiles */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-7">
            <div className="rounded-lg bg-bg-card p-4">
              <div className="text-h2 text-text-input-value">{usd(data.total_monthly)}</div>
              <div className="text-p6 text-gray-500 dark:text-gray-400 mt-1">Est. monthly spend</div>
            </div>
            <div className="rounded-lg bg-bg-card p-4">
              <div className="text-h2 text-text-input-value">{usd(data.projected_annual)}</div>
              <div className="text-p6 text-gray-500 dark:text-gray-400 mt-1">Projected annual</div>
            </div>
            <div className="rounded-lg bg-bg-card p-4">
              <div className="text-h2 text-status-success">{usd(data.potential_savings)}</div>
              <div className="text-p6 text-gray-500 dark:text-gray-400 mt-1">Potential savings / mo</div>
            </div>
            <div className="rounded-lg bg-bg-card p-4">
              <div className="text-h2 text-text-input-value">{data.resource_count}</div>
              <div className="text-p6 text-gray-500 dark:text-gray-400 mt-1">Resources costed</div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-7">
            {/* trend */}
            <div className="rounded-lg bg-bg-card p-4">
              <div className="text-p4 text-text-input-value mb-3">Estimated spend (run-rate)</div>
              <div className="flex items-end gap-3 h-[120px]">
                {data.trend.map((t) => (
                  <div key={t.label} className="flex-1 flex flex-col items-center justify-end">
                    <div className="text-p6 text-gray-500 dark:text-gray-400 mb-1">
                      {usd(t.cost)}
                    </div>
                    <div
                      className="w-full rounded-t bg-accent-accent/70"
                      style={{ height: `${Math.max(6, (t.cost / trendMax) * 90)}px` }}
                    />
                    <div className="text-p6 text-gray-500 dark:text-gray-400 mt-1">{t.label}</div>
                  </div>
                ))}
              </div>
            </div>

            {/* by service */}
            <div className="rounded-lg bg-bg-card p-4">
              <div className="text-p4 text-text-input-value mb-3">Spend by service</div>
              <div className="flex flex-col gap-2">
                {data.by_service.map((s) => (
                  <div key={s.name} className="flex items-center gap-3 text-p6">
                    <div className="w-24 text-gray-500 dark:text-gray-400">{s.name}</div>
                    <div className="flex-1 bg-bg-page rounded h-4 overflow-hidden">
                      <div
                        className="h-4 bg-accent-accent/70 rounded"
                        style={{ width: `${(s.cost / svcMax) * 100}%` }}
                      />
                    </div>
                    <div className="w-16 text-right font-mono text-text-input-value">
                      {usd(s.cost)}
                    </div>
                    <div className="w-8 text-right text-gray-500">{s.count}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* savings opportunities */}
          <div className="mb-7">
            <div className="text-p3 text-text-input-value mb-2">
              Savings opportunities{' '}
              <span className="text-p5 text-status-success">
                ({usd(data.potential_savings)}/mo potential)
              </span>
            </div>
            {data.savings.length === 0 ? (
              <div className="rounded-lg bg-bg-card px-5 py-6 text-center text-gray-500 dark:text-gray-400 text-p5">
                No obvious waste detected. ✓
              </div>
            ) : (
              <table className="w-full text-left text-p5">
                <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                  <tr>
                    <th className="py-2 pr-4">Resource</th>
                    <th className="py-2 pr-4">Type</th>
                    <th className="py-2 pr-4">Reason</th>
                    <th className="py-2 pr-4">Cost / mo</th>
                    <th className="py-2 pr-4">Est. saving</th>
                  </tr>
                </thead>
                <tbody>
                  {data.savings.map((s, i) => (
                    <tr key={i} className="border-b border-bg-grid-border/40">
                      <td className="py-2 pr-4 text-text-input-value">{s.name || '(unnamed)'}</td>
                      <td className="py-2 pr-4 font-mono text-p6 text-gray-500 dark:text-gray-400">
                        {s.type}
                      </td>
                      <td className="py-2 pr-4 text-gray-500 dark:text-gray-400">{s.reason}</td>
                      <td className="py-2 pr-4 font-mono">{usd(s.cost)}</td>
                      <td className="py-2 pr-4 font-mono text-status-success">{usd(s.saving ?? 0)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          {/* top cost drivers */}
          <div className="mb-6">
            <div className="text-p3 text-text-input-value mb-2">Top cost drivers</div>
            <table className="w-full text-left text-p5">
              <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                <tr>
                  <th className="py-2 pr-4">Resource</th>
                  <th className="py-2 pr-4">Type</th>
                  <th className="py-2 pr-4">Account</th>
                  <th className="py-2 pr-4">Region</th>
                  <th className="py-2 pr-4">Est. cost / mo</th>
                </tr>
              </thead>
              <tbody>
                {data.top_resources.map((rsc, i) => (
                  <tr key={i} className="border-b border-bg-grid-border/40">
                    <td className="py-2 pr-4 text-text-input-value">{rsc.name || '(unnamed)'}</td>
                    <td className="py-2 pr-4 font-mono text-p6 text-gray-500 dark:text-gray-400">
                      {rsc.type}
                    </td>
                    <td className="py-2 pr-4 font-mono text-p6 text-gray-500 dark:text-gray-400">
                      {rsc.account || '—'}
                    </td>
                    <td className="py-2 pr-4 font-mono text-p6 text-gray-500 dark:text-gray-400">
                      {rsc.region || '—'}
                    </td>
                    <td className="py-2 pr-4 font-mono text-text-input-value">{usd(rsc.cost)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* by account / region */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div>
              <div className="text-p4 text-text-input-value mb-2">By account</div>
              <div className="flex flex-wrap gap-2">
                {data.by_account.map((a) => (
                  <span
                    key={a.name}
                    className="text-p6 px-2.5 py-1 rounded bg-bg-card border border-bg-grid-border"
                  >
                    {a.name} · <b className="text-text-input-value">{usd(a.cost)}</b>
                  </span>
                ))}
              </div>
            </div>
            <div>
              <div className="text-p4 text-text-input-value mb-2">By region</div>
              <div className="flex flex-wrap gap-2">
                {data.by_region.map((rg) => (
                  <span
                    key={rg.name}
                    className="text-p6 px-2.5 py-1 rounded bg-bg-card border border-bg-grid-border"
                  >
                    {rg.name} · <b className="text-text-input-value">{usd(rg.cost)}</b>
                  </span>
                ))}
              </div>
            </div>
          </div>
        </>
      ) : null}
    </div>
  );
};

export const module = {
  element: <CloudCost />,
};

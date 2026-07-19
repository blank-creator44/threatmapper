import { useQuery } from '@tanstack/react-query';

import { authedJSONPost } from '@/utils/feedFetch';

// Threat-Intel Sources registry — every public data source Kyro9 draws vuln /
// exploit / threat intel from, with honest provenance. POST /deepfence/lookup/threat-intel-sources.

type Source = {
  name: string;
  status: 'live' | 'vulndb' | 'planned';
  auth: 'none' | 'key';
  tier: string;
  count?: number;
  note?: string;
};
type Category = { name: string; sources: Source[] };
type Resp = {
  categories: Category[];
  summary: { total: number; live: number; vulndb: number; planned: number };
};

function fetchSources(): Promise<Resp> {
  return authedJSONPost<Resp>('/deepfence/lookup/threat-intel-sources');
}

const STATUS: Record<Source['status'], { label: string; cls: string }> = {
  live: { label: 'Live feed', cls: 'bg-status-success/15 text-status-success' },
  vulndb: { label: 'Active · via vuln DB', cls: 'bg-blue-500/15 text-blue-300' },
  planned: { label: 'Planned', cls: 'bg-gray-500/15 text-gray-500 dark:text-gray-400' },
};

const ThreatIntelSources = () => {
  const { data, isLoading, error } = useQuery({
    queryKey: ['threat-intel-sources'],
    queryFn: fetchSources,
  });
  const sm = data?.summary;

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">Threat Intel Sources</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5 max-w-[720px]">
        Every public vulnerability, exploit and threat-intelligence source Kyro9 draws from — and
        exactly how each one reaches your environment.
      </p>

      {isLoading ? <div className="text-p3">Loading…</div> : null}
      {error ? <div className="text-status-error text-p3">Failed to load sources.</div> : null}

      {data ? (
        <>
          {/* summary + legend */}
          <div className="flex flex-wrap gap-2 mb-4 text-p6">
            <span className="px-2 py-1 rounded bg-bg-card border border-bg-grid-border">
              {sm?.total ?? 0} sources
            </span>
            <span className="px-2 py-1 rounded bg-status-success/15 text-status-success">
              {sm?.live ?? 0} live feeds
            </span>
            <span className="px-2 py-1 rounded bg-blue-500/15 text-blue-300">
              {sm?.vulndb ?? 0} via vuln DB
            </span>
            <span className="px-2 py-1 rounded bg-gray-500/15 text-gray-500 dark:text-gray-400">
              {sm?.planned ?? 0} planned
            </span>
          </div>
          <div className="text-p6 text-gray-500 dark:text-gray-400 mb-6 max-w-[760px]">
            <b>Live feed</b> = pulled directly by our feed aggregator. <b>Via vuln DB</b> = ingested
            into the Grype vulnerability database (Anchore vunnel providers) that powers scan
            matching. <b>Tier A</b> = redistribute-safe · <b>Tier B</b> = derive-only (license-gated).
          </div>

          {data.categories.map((cat) => (
            <div key={cat.name} className="mb-7">
              <h2 className="text-p3 text-text-input-value mb-2">{cat.name}</h2>
              <div className="rounded-lg border border-bg-grid-border overflow-hidden">
                <table className="w-full text-left text-p5">
                  <thead className="text-p6 text-gray-500 dark:text-gray-400 bg-bg-card">
                    <tr>
                      <th className="py-2 px-3">Source</th>
                      <th className="py-2 px-3">Status</th>
                      <th className="py-2 px-3">Auth</th>
                      <th className="py-2 px-3">Tier</th>
                      <th className="py-2 px-3">Records</th>
                    </tr>
                  </thead>
                  <tbody>
                    {cat.sources.map((src) => {
                      const st = STATUS[src.status];
                      return (
                        <tr key={src.name} className="border-t border-bg-grid-border/40">
                          <td className="py-2 px-3">
                            <span className="text-text-input-value">{src.name}</span>
                            {src.note ? (
                              <span className="text-p6 text-gray-500 dark:text-gray-400">
                                {' '}
                                · {src.note}
                              </span>
                            ) : null}
                          </td>
                          <td className="py-2 px-3">
                            <span className={'text-p6 px-2 py-0.5 rounded whitespace-nowrap ' + st.cls}>
                              {st.label}
                            </span>
                          </td>
                          <td className="py-2 px-3 text-gray-500 dark:text-gray-400 font-mono text-p6">
                            {src.auth === 'key' ? 'API key' : 'no key'}
                          </td>
                          <td className="py-2 px-3 font-mono text-p6 text-gray-500 dark:text-gray-400">
                            {src.tier}
                          </td>
                          <td className="py-2 px-3 font-mono text-p6">
                            {src.count ? src.count.toLocaleString() : '—'}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          ))}
        </>
      ) : null}
    </div>
  );
};

export const module = {
  element: <ThreatIntelSources />,
};

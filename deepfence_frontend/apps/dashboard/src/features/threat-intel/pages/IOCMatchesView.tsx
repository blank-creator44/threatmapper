import { useQuery } from '@tanstack/react-query';

import { PromoteToRemediationButton } from '@/features/remediation/PromoteToRemediationButton';
import { authedJSONPost } from '@/utils/feedFetch';

// Malware IOC Matches — assets that matched a network indicator from the
// self-hosted malware-intel feed (abuse.ch ThreatFox), as correlated by the
// malware_ioc_correlate cron. POST /deepfence/lookup/malware-ioc-matches.

type IOCMatch = {
  asset_id: string;
  asset_name: string;
  asset_type: string;
  ioc_value: string;
  ioc_type: string;
  malware: string;
  confidence: number;
};
type Resp = {
  configured: boolean;
  match_count: number;
  asset_count: number;
  matches: IOCMatch[];
};

function fetchMatches(): Promise<Resp> {
  return authedJSONPost<Resp>('/deepfence/lookup/malware-ioc-matches');
}

function confColor(c: number): string {
  if (c >= 75) return 'text-red-500';
  if (c >= 50) return 'text-yellow-400';
  return 'text-gray-500 dark:text-gray-400';
}

const IOCMatchesView = () => {
  const { data, isLoading, error } = useQuery({
    queryKey: ['malware-ioc-matches'],
    queryFn: fetchMatches,
  });

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">Malware IOC Matches</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Assets observed in your estate that match a live malware indicator of compromise
        from the threat-intel feed.
      </p>

      {isLoading ? <div className="text-p3">Loading…</div> : null}
      {error ? (
        <div className="text-status-error text-p3">Failed to load IOC matches.</div>
      ) : null}

      {data ? (
        <>
          <div className="flex flex-wrap gap-4 mb-7">
            <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[160px]">
              <div className="text-p4 text-text-input-value">Matched assets</div>
              <div className="text-h2 my-1 text-red-500">{data.asset_count}</div>
            </div>
            <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[160px]">
              <div className="text-p4 text-text-input-value">Total IOC matches</div>
              <div className="text-h2 my-1">{data.match_count}</div>
            </div>
          </div>

          {data.match_count === 0 ? (
            <div className="rounded-lg bg-bg-card px-5 py-8 text-center text-gray-500 dark:text-gray-400 text-p4">
              {data.configured
                ? 'No assets currently match a known malware IOC. ✓'
                : 'Correlation has not run yet — IOC matches appear after the next malware-intel cycle.'}
            </div>
          ) : (
            <table className="w-full text-left text-p4">
              <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                <tr>
                  <th className="py-2 pr-4">Asset</th>
                  <th className="py-2 pr-4">Type</th>
                  <th className="py-2 pr-4">Indicator</th>
                  <th className="py-2 pr-4">Malware</th>
                  <th className="py-2 pr-4">Confidence</th>
                  <th className="py-2 pr-4"></th>
                </tr>
              </thead>
              <tbody>
                {data.matches.map((m, i) => (
                  <tr key={i} className="border-b border-bg-grid-border/40">
                    <td className="py-2 pr-4 text-text-input-value">{m.asset_name}</td>
                    <td className="py-2 pr-4 text-gray-500 dark:text-gray-400">{m.asset_type}</td>
                    <td className="py-2 pr-4 font-mono text-p5">
                      {m.ioc_value}{' '}
                      <span className="text-gray-500">({m.ioc_type})</span>
                    </td>
                    <td className="py-2 pr-4 text-orange-400">{m.malware || '—'}</td>
                    <td className={'py-2 pr-4 font-mono ' + confColor(m.confidence)}>
                      {m.confidence}%
                    </td>
                    <td className="py-2 pr-4">
                      <PromoteToRemediationButton
                        task={{
                          finding_id: `ioc:${m.ioc_value}:${m.asset_id}`,
                          finding_type: 'malware_ioc',
                          title: `${m.malware || 'Malware IOC'} on ${m.asset_name}`,
                          severity:
                            m.confidence >= 75
                              ? 'critical'
                              : m.confidence >= 50
                                ? 'high'
                                : 'medium',
                          risk_score: m.confidence,
                          fix: `Investigate ${m.asset_name}; block IOC ${m.ioc_value} and rotate exposed credentials.`,
                        }}
                      />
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
  element: <IOCMatchesView />,
};

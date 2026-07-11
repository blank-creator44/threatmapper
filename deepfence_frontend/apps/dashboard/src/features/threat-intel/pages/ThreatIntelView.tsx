import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';

import { authedJSONPost } from '@/utils/feedFetch';

// Threat Intel view — tabbed: Exploit CVEs (the high-value exploited set),
// Recent CVEs (real-time CVE Program delta), Malware IOCs (abuse.ch). Each tab
// is a paginated table over the full feed. POST /deepfence/lookup/threat-intel-feeds.

type Feed = { type: string; source: string; count: number; built: string; url: string };
type ExploitCVE = {
  cve: string;
  epss: number;
  cisa_kev: boolean;
  vulncheck_kev: boolean;
  known_ransomware: boolean;
};
type IOC = { value: string; type: string; malware: string; confidence: number; source: string };
type RecentCVE = {
  cve: string;
  state: string;
  date_updated: string;
  title: string;
  description: string;
};
type Response = {
  configured: boolean;
  listing_url: string;
  feeds: Feed[];
  exploit_cves: ExploitCVE[];
  malware_iocs: IOC[];
  recent_cves: RecentCVE[];
};

function fetchFeeds(): Promise<Response> {
  return authedJSONPost<Response>('/deepfence/lookup/threat-intel-feeds');
}

function fmtBuilt(s: string): string {
  if (!s) return '—';
  try {
    return new Date(s).toLocaleString();
  } catch {
    return s;
  }
}

const PAGE_SIZE = 50;

type TabKey = 'exploit' | 'recent' | 'malware';

const ThreatIntelView = () => {
  const { data, isLoading, error } = useQuery({
    queryKey: ['threat-intel-feeds'],
    queryFn: fetchFeeds,
  });
  const [tab, setTab] = useState<TabKey>('exploit');
  const [page, setPage] = useState(0);

  const switchTab = (t: TabKey) => {
    setTab(t);
    setPage(0);
  };

  const tabs: { key: TabKey; label: string; count: number }[] = [
    { key: 'exploit', label: 'Exploit CVEs', count: data?.exploit_cves?.length ?? 0 },
    { key: 'recent', label: 'Recent CVEs', count: data?.recent_cves?.length ?? 0 },
    { key: 'malware', label: 'Malware IOCs', count: data?.malware_iocs?.length ?? 0 },
  ];

  const rows: unknown[] =
    tab === 'exploit'
      ? (data?.exploit_cves ?? [])
      : tab === 'recent'
        ? (data?.recent_cves ?? [])
        : (data?.malware_iocs ?? []);
  const total = rows.length;
  const pageRows = rows.slice(page * PAGE_SIZE, page * PAGE_SIZE + PAGE_SIZE);
  const maxPage = Math.max(0, Math.ceil(total / PAGE_SIZE) - 1);

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">Threat Intel</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Self-hosted threat-intel feeds and live indicators of compromise.
      </p>

      {isLoading ? <div className="text-p3">Loading feeds…</div> : null}
      {error ? (
        <div className="text-status-error text-p3">Failed to load threat-intel feeds.</div>
      ) : null}

      {data && !data.configured ? (
        <div className="text-p3 text-gray-500 dark:text-gray-400">
          No threat-intel feed configured. Set <code>DEEPFENCE_EXPLOIT_INTEL_LISTING_URL</code>.
        </div>
      ) : null}

      {data && data.configured ? (
        <>
          {/* feed source summary cards */}
          <div className="flex flex-wrap gap-4 mb-6">
            {data.feeds.map((f) => (
              <div key={f.type} className="rounded-lg bg-bg-card px-5 py-4 min-w-[240px]">
                <div className="text-p3 text-text-input-value capitalize">
                  {f.type.replace('-', ' ')}
                </div>
                <div className="text-h2 my-1">{f.count.toLocaleString()}</div>
                <div className="text-p7 text-gray-500 dark:text-gray-400">{f.source}</div>
                <div className="text-p7 text-gray-500 mt-1">Updated {fmtBuilt(f.built)}</div>
              </div>
            ))}
          </div>

          {/* tab bar */}
          <div className="flex gap-1 border-b border-bg-grid-border mb-3">
            {tabs.map((t) => (
              <button
                key={t.key}
                onClick={() => switchTab(t.key)}
                className={
                  'px-4 py-2 text-p4 border-b-2 -mb-px ' +
                  (tab === t.key
                    ? 'border-accent-accent text-text-input-value'
                    : 'border-transparent text-gray-500 dark:text-gray-400 hover:text-gray-200')
                }
              >
                {t.label}{' '}
                <span className="text-p7 text-gray-500">({t.count.toLocaleString()})</span>
              </button>
            ))}
          </div>

          {/* pagination header */}
          <div className="flex items-center justify-between mb-2 text-p6 text-gray-500 dark:text-gray-400">
            <span>
              {total === 0
                ? 'No entries'
                : `Showing ${page * PAGE_SIZE + 1}–${Math.min(
                    (page + 1) * PAGE_SIZE,
                    total,
                  )} of ${total.toLocaleString()}`}
            </span>
            <span className="flex gap-2">
              <button
                disabled={page <= 0}
                onClick={() => setPage((p) => Math.max(0, p - 1))}
                className="px-2 py-0.5 rounded bg-bg-card disabled:opacity-40"
              >
                Prev
              </button>
              <button
                disabled={page >= maxPage}
                onClick={() => setPage((p) => Math.min(maxPage, p + 1))}
                className="px-2 py-0.5 rounded bg-bg-card disabled:opacity-40"
              >
                Next
              </button>
            </span>
          </div>

          {/* tab tables */}
          {tab === 'exploit' ? (
            <table className="w-full text-left text-p4">
              <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                <tr>
                  <th className="py-2 pr-4">CVE</th>
                  <th className="py-2 pr-4">EPSS</th>
                  <th className="py-2 pr-4">CISA KEV</th>
                  <th className="py-2 pr-4">VulnCheck KEV</th>
                  <th className="py-2 pr-4">Ransomware</th>
                </tr>
              </thead>
              <tbody>
                {(pageRows as ExploitCVE[]).map((c) => (
                  <tr key={c.cve} className="border-b border-bg-grid-border/40">
                    <td className="py-2 pr-4 font-mono whitespace-nowrap">{c.cve}</td>
                    <td className="py-2 pr-4">{(c.epss * 100).toFixed(1)}%</td>
                    <td className="py-2 pr-4">{c.cisa_kev ? '✓' : '—'}</td>
                    <td className="py-2 pr-4">{c.vulncheck_kev ? '✓' : '—'}</td>
                    <td className="py-2 pr-4">
                      {c.known_ransomware ? (
                        <span className="text-status-error">⚠ ransomware</span>
                      ) : (
                        '—'
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : null}

          {tab === 'recent' ? (
            <table className="w-full text-left text-p4">
              <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                <tr>
                  <th className="py-2 pr-4">CVE</th>
                  <th className="py-2 pr-4">State</th>
                  <th className="py-2 pr-4">Published/Updated</th>
                  <th className="py-2 pr-4">Description</th>
                </tr>
              </thead>
              <tbody>
                {(pageRows as RecentCVE[]).map((c) => (
                  <tr key={c.cve} className="border-b border-bg-grid-border/40">
                    <td className="py-2 pr-4 font-mono whitespace-nowrap">{c.cve}</td>
                    <td className="py-2 pr-4">{c.state}</td>
                    <td className="py-2 pr-4 text-gray-500 dark:text-gray-400 whitespace-nowrap">
                      {fmtBuilt(c.date_updated)}
                    </td>
                    <td className="py-2 pr-4 text-gray-500 dark:text-gray-300">{c.title || c.description || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : null}

          {tab === 'malware' ? (
            <table className="w-full text-left text-p4">
              <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                <tr>
                  <th className="py-2 pr-4">Type</th>
                  <th className="py-2 pr-4">Indicator</th>
                  <th className="py-2 pr-4">Malware</th>
                  <th className="py-2 pr-4">Confidence</th>
                  <th className="py-2 pr-4">Source</th>
                </tr>
              </thead>
              <tbody>
                {(pageRows as IOC[]).map((i, idx) => (
                  <tr key={idx} className="border-b border-bg-grid-border/40">
                    <td className="py-2 pr-4 text-gray-500 dark:text-gray-400">{i.type}</td>
                    <td className="py-2 pr-4 break-all">{i.value}</td>
                    <td className="py-2 pr-4 text-status-warning">{i.malware || '—'}</td>
                    <td className="py-2 pr-4">{i.confidence ? `${i.confidence}%` : '—'}</td>
                    <td className="py-2 pr-4 text-gray-500 dark:text-gray-400">{i.source}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : null}
        </>
      ) : null}
    </div>
  );
};

export const module = {
  element: <ThreatIntelView />,
};

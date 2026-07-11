import { useQuery } from '@tanstack/react-query';
import { useMemo, useState } from 'react';

import { authedJSONPost } from '@/utils/feedFetch';

// Threat Intel Explorer — searchable, filterable view over the self-hosted
// exploited-CVE (KEV/EPSS/ransomware) and malware-IOC feeds.
// POST /deepfence/lookup/threat-intel-feeds.

type ExploitCVE = {
  cve: string;
  epss: number;
  cisa_kev: boolean;
  vulncheck_kev: boolean;
  known_ransomware: boolean;
};
type IOC = { value: string; type: string; malware: string; confidence: number; source: string };
type Resp = {
  configured: boolean;
  exploit_cves: ExploitCVE[];
  malware_iocs: IOC[];
};

function fetchFeeds(): Promise<Resp> {
  return authedJSONPost<Resp>('/deepfence/lookup/threat-intel-feeds');
}

const PAGE = 50;

const ThreatIntelExplorer = () => {
  const { data, isLoading, error } = useQuery({ queryKey: ['ti-explorer'], queryFn: fetchFeeds });
  const [tab, setTab] = useState<'cve' | 'ioc'>('cve');
  const [q, setQ] = useState('');
  const [kevOnly, setKevOnly] = useState(false);
  const [ransomOnly, setRansomOnly] = useState(false);
  const [page, setPage] = useState(0);

  const cves = data?.exploit_cves ?? [];
  const iocs = data?.malware_iocs ?? [];
  const query = q.trim().toLowerCase();

  const filteredCves = useMemo(
    () =>
      cves.filter((c) => {
        if (kevOnly && !(c.cisa_kev || c.vulncheck_kev)) return false;
        if (ransomOnly && !c.known_ransomware) return false;
        if (query && !c.cve.toLowerCase().includes(query)) return false;
        return true;
      }),
    [cves, kevOnly, ransomOnly, query],
  );
  const filteredIocs = useMemo(
    () =>
      iocs.filter((i) => {
        if (!query) return true;
        return (
          i.value.toLowerCase().includes(query) ||
          (i.malware ?? '').toLowerCase().includes(query) ||
          (i.type ?? '').toLowerCase().includes(query)
        );
      }),
    [iocs, query],
  );

  const rows = tab === 'cve' ? filteredCves : filteredIocs;
  const pageRows = rows.slice(page * PAGE, page * PAGE + PAGE);
  const totalPages = Math.max(1, Math.ceil(rows.length / PAGE));
  const resetPage = () => setPage(0);

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">Threat Intel Explorer</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Search and filter the self-hosted threat-intel feeds — actively-exploited CVEs
        (CISA/VulnCheck KEV, EPSS, ransomware) and live malware indicators.
      </p>

      {isLoading ? <div className="text-p3">Loading feeds…</div> : null}
      {error ? <div className="text-status-error text-p3">Failed to load feeds.</div> : null}

      {data ? (
        !data.configured ? (
          <div className="rounded-lg bg-bg-card px-5 py-8 text-center text-gray-500 dark:text-gray-400 text-p4">
            Threat-intel feed not configured (DEEPFENCE_EXPLOIT_INTEL_LISTING_URL).
          </div>
        ) : (
          <>
            <div className="flex gap-2 mb-4">
              <button
                onClick={() => {
                  setTab('cve');
                  resetPage();
                }}
                className={
                  'px-3 py-1.5 rounded text-p5 border ' +
                  (tab === 'cve'
                    ? 'border-accent-accent text-text-input-value'
                    : 'border-bg-grid-border text-gray-500 dark:text-gray-400')
                }
              >
                Exploited CVEs <span className="font-mono">{cves.length}</span>
              </button>
              <button
                onClick={() => {
                  setTab('ioc');
                  resetPage();
                }}
                className={
                  'px-3 py-1.5 rounded text-p5 border ' +
                  (tab === 'ioc'
                    ? 'border-accent-accent text-text-input-value'
                    : 'border-bg-grid-border text-gray-500 dark:text-gray-400')
                }
              >
                Malware IOCs <span className="font-mono">{iocs.length}</span>
              </button>
            </div>

            <div className="flex flex-wrap gap-3 items-center mb-4">
              <input
                value={q}
                onChange={(e) => {
                  setQ(e.target.value);
                  resetPage();
                }}
                placeholder={tab === 'cve' ? 'Search CVE id…' : 'Search IOC value / malware / type…'}
                className="bg-bg-card border border-bg-grid-border rounded px-3 py-1.5 text-p5 font-mono w-[320px]"
              />
              {tab === 'cve' ? (
                <>
                  <label className="flex items-center gap-2 text-p5 text-gray-500 dark:text-gray-300">
                    <input
                      type="checkbox"
                      checked={kevOnly}
                      onChange={(e) => {
                        setKevOnly(e.target.checked);
                        resetPage();
                      }}
                    />
                    KEV only
                  </label>
                  <label className="flex items-center gap-2 text-p5 text-gray-500 dark:text-gray-300">
                    <input
                      type="checkbox"
                      checked={ransomOnly}
                      onChange={(e) => {
                        setRansomOnly(e.target.checked);
                        resetPage();
                      }}
                    />
                    Ransomware only
                  </label>
                </>
              ) : null}
              <span className="text-p6 text-gray-500 ml-auto">
                {rows.length} results
              </span>
            </div>

            {tab === 'cve' ? (
              <table className="w-full text-left text-p4">
                <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                  <tr>
                    <th className="py-2 pr-4">CVE</th>
                    <th className="py-2 pr-4">EPSS</th>
                    <th className="py-2 pr-4">Signals</th>
                  </tr>
                </thead>
                <tbody>
                  {(pageRows as ExploitCVE[]).map((c, i) => (
                    <tr key={i} className="border-b border-bg-grid-border/40">
                      <td className="py-2 pr-4 font-mono text-p5 text-text-input-value">{c.cve}</td>
                      <td className="py-2 pr-4 font-mono">
                        {c.epss ? `${(c.epss * 100).toFixed(0)}%` : '—'}
                      </td>
                      <td className="py-2 pr-4">
                        {c.cisa_kev || c.vulncheck_kev ? (
                          <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-red-500/15 text-red-400 mr-1">
                            KEV
                          </span>
                        ) : null}
                        {c.known_ransomware ? (
                          <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-orange-400/15 text-orange-300">
                            RANSOMWARE
                          </span>
                        ) : null}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <table className="w-full text-left text-p4">
                <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                  <tr>
                    <th className="py-2 pr-4">Indicator</th>
                    <th className="py-2 pr-4">Type</th>
                    <th className="py-2 pr-4">Malware</th>
                    <th className="py-2 pr-4">Confidence</th>
                  </tr>
                </thead>
                <tbody>
                  {(pageRows as IOC[]).map((io, i) => (
                    <tr key={i} className="border-b border-bg-grid-border/40">
                      <td className="py-2 pr-4 font-mono text-p5 text-text-input-value">{io.value}</td>
                      <td className="py-2 pr-4 text-gray-500 dark:text-gray-400 font-mono text-p6">{io.type}</td>
                      <td className="py-2 pr-4 text-orange-400">{io.malware || '—'}</td>
                      <td className="py-2 pr-4 font-mono">{io.confidence ? `${io.confidence}%` : '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}

            <div className="flex items-center gap-3 mt-4 text-p5">
              <button
                onClick={() => setPage((p) => Math.max(0, p - 1))}
                disabled={page === 0}
                className="px-3 py-1 rounded border border-bg-grid-border disabled:opacity-40"
              >
                Prev
              </button>
              <span className="text-gray-500 dark:text-gray-400">
                Page {page + 1} / {totalPages}
              </span>
              <button
                onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
                disabled={page >= totalPages - 1}
                className="px-3 py-1 rounded border border-bg-grid-border disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </>
        )
      ) : null}
    </div>
  );
};

export const module = {
  element: <ThreatIntelExplorer />,
};

import { useMutation } from '@tanstack/react-query';
import { useState } from 'react';

import { authedJSONPost } from '@/utils/feedFetch';

// Threat Hunting — free-text hunt across the security graph.
// POST /deepfence/lookup/threat-hunt.

type HuntResult = { kind: string; name: string; detail: string; badge: string };
type Resp = { query: string; total: number; results: HuntResult[] };

function hunt(query: string): Promise<Resp> {
  return authedJSONPost<Resp>('/deepfence/lookup/threat-hunt', JSON.stringify({ query }));
}

function kindColor(k: string): string {
  switch (k) {
    case 'Malware IOC':
      return 'text-red-400';
    case 'Vulnerability':
      return 'text-orange-300';
    case 'Identity':
      return 'text-blue-300';
    case 'Cloud Resource':
      return 'text-status-success';
    default:
      return 'text-gray-500 dark:text-gray-400';
  }
}
function badgeColor(b: string): string {
  if (b === 'PUBLIC' || b === 'IOC') return 'bg-red-500/15 text-red-400';
  if (b === 'ADMIN') return 'bg-orange-400/15 text-orange-300';
  return 'bg-bg-grid-border/40 text-gray-500 dark:text-gray-300';
}

const ThreatHunt = () => {
  const [query, setQuery] = useState('');
  const mutation = useMutation({ mutationFn: hunt });
  const data = mutation.data;

  const go = () => {
    if (query.trim().length >= 2) mutation.mutate(query.trim());
  };

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">Threat Hunting</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Hunt across your entire estate — search an IP, domain, CVE, asset name, account, or
        malware family and see everywhere it appears.
      </p>

      <div className="flex gap-3 mb-6">
        <input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') go();
          }}
          placeholder="e.g. 0.0.0.0/0, CVE-2024-3094, s3, admin, 103.181.34.161…"
          className="flex-1 bg-bg-card border border-bg-grid-border rounded px-3 py-2 text-p4 font-mono text-text-input-value"
        />
        <button
          onClick={go}
          disabled={query.trim().length < 2 || mutation.isLoading}
          className="px-4 py-2 rounded bg-accent-accent text-white text-p4 disabled:opacity-40"
        >
          {mutation.isLoading ? 'Hunting…' : 'Hunt'}
        </button>
      </div>

      {mutation.isError ? (
        <div className="text-status-error text-p4 mb-4">Hunt failed.</div>
      ) : null}

      {data ? (
        data.total === 0 ? (
          <div className="rounded-lg bg-bg-card px-5 py-8 text-center text-gray-500 dark:text-gray-400 text-p4">
            No matches for “{data.query}” across the estate.
          </div>
        ) : (
          <>
            <div className="text-p5 text-gray-500 dark:text-gray-400 mb-3">
              {data.total} match{data.total === 1 ? '' : 'es'} for “{data.query}”
            </div>
            <table className="w-full text-left text-p4">
              <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                <tr>
                  <th className="py-2 pr-4">Kind</th>
                  <th className="py-2 pr-4">Entity</th>
                  <th className="py-2 pr-4">Detail</th>
                  <th className="py-2 pr-4"></th>
                </tr>
              </thead>
              <tbody>
                {data.results.map((r, i) => (
                  <tr key={i} className="border-b border-bg-grid-border/40">
                    <td className={'py-2 pr-4 ' + kindColor(r.kind)}>{r.kind}</td>
                    <td className="py-2 pr-4 font-mono text-p5 text-text-input-value">{r.name}</td>
                    <td className="py-2 pr-4 text-gray-500 dark:text-gray-400">{r.detail}</td>
                    <td className="py-2 pr-4">
                      {r.badge ? (
                        <span
                          className={
                            'font-mono text-[10px] px-1.5 py-0.5 rounded ' + badgeColor(r.badge)
                          }
                        >
                          {r.badge}
                        </span>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )
      ) : null}
    </div>
  );
};

export const module = {
  element: <ThreatHunt />,
};

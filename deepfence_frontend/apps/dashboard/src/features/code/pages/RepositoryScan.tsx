import { useMutation } from '@tanstack/react-query';
import { useState } from 'react';

import { PromoteToRemediationButton } from '@/features/remediation/PromoteToRemediationButton';
import { authedJSONPost } from '@/utils/feedFetch';

// Repository Scanning — GitHub/GitLab connector. Fetches a repo and runs its
// files through the IaC + SAST engines. Public repos need no token.
// POST /deepfence/lookup/repo-scan.

type Finding = { file: string; rule_id: string; title: string; severity: string; line: number };
type Resp = {
  repo: string;
  ref: string;
  files_scanned: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  findings: Finding[];
  note: string;
};

function scan(body: {
  provider: string;
  repo: string;
  ref: string;
  token: string;
}): Promise<Resp> {
  return authedJSONPost<Resp>('/deepfence/lookup/repo-scan', JSON.stringify(body));
}

function sevColor(s: string): string {
  const v = s.toLowerCase();
  if (v === 'critical') return 'text-red-500';
  if (v === 'high') return 'text-orange-400';
  if (v === 'medium') return 'text-yellow-400';
  return 'text-gray-500 dark:text-gray-400';
}

const RepositoryScan = () => {
  const [provider, setProvider] = useState('github');
  const [repo, setRepo] = useState('');
  const [ref, setRef] = useState('main');
  const [token, setToken] = useState('');
  const mutation = useMutation({ mutationFn: scan });
  const data = mutation.data;

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">Repository Scanning</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Connect a GitHub or GitLab repository — Kyro9 fetches it and runs the IaC + SAST
        engines over its files. Public repos need no token.
      </p>

      <div className="rounded-lg bg-bg-card p-4 mb-6 flex flex-wrap gap-3 items-end">
        <div>
          <div className="text-p6 text-gray-500 dark:text-gray-400 mb-1">Provider</div>
          <select
            value={provider}
            onChange={(e) => setProvider(e.target.value)}
            className="bg-bg-page border border-bg-grid-border rounded px-2 py-1.5 text-p5"
          >
            <option value="github">GitHub</option>
            <option value="gitlab">GitLab</option>
          </select>
        </div>
        <div>
          <div className="text-p6 text-gray-500 dark:text-gray-400 mb-1">Repository (owner/name)</div>
          <input
            value={repo}
            onChange={(e) => setRepo(e.target.value)}
            placeholder="e.g. bridgecrewio/terragoat"
            className="bg-bg-page border border-bg-grid-border rounded px-2 py-1.5 text-p5 w-[280px] font-mono"
          />
        </div>
        <div>
          <div className="text-p6 text-gray-500 dark:text-gray-400 mb-1">Ref</div>
          <input
            value={ref}
            onChange={(e) => setRef(e.target.value)}
            className="bg-bg-page border border-bg-grid-border rounded px-2 py-1.5 text-p5 w-[90px] font-mono"
          />
        </div>
        <div>
          <div className="text-p6 text-gray-500 dark:text-gray-400 mb-1">Token (optional)</div>
          <input
            type="password"
            value={token}
            onChange={(e) => setToken(e.target.value)}
            placeholder="private repos only"
            className="bg-bg-page border border-bg-grid-border rounded px-2 py-1.5 text-p5 w-[180px]"
          />
        </div>
        <button
          onClick={() => mutation.mutate({ provider, repo, ref, token })}
          disabled={!repo.trim() || mutation.isLoading}
          className="px-4 py-1.5 rounded bg-accent-accent text-white text-p5 disabled:opacity-40"
        >
          {mutation.isLoading ? 'Scanning…' : 'Scan repo'}
        </button>
      </div>

      {mutation.isError ? (
        <div className="text-status-error text-p4 mb-4">Scan request failed.</div>
      ) : null}

      {data ? (
        <>
          <div className="flex flex-wrap gap-3 mb-2">
            {[
              ['Critical', data.critical, 'text-red-500'],
              ['High', data.high, 'text-orange-400'],
              ['Medium', data.medium, 'text-yellow-400'],
              ['Low', data.low, ''],
              ['Files scanned', data.files_scanned, ''],
            ].map(([label, val, tone]) => (
              <div key={label as string} className="rounded-lg bg-bg-card px-4 py-3 min-w-[110px]">
                <div className="text-p6 text-gray-500 dark:text-gray-400">{label}</div>
                <div className={'text-h3 ' + (tone as string)}>{val}</div>
              </div>
            ))}
          </div>
          {data.note ? <div className="text-p6 text-gray-500 mb-4">{data.note}</div> : null}

          {data.findings.length === 0 ? (
            <div className="rounded-lg bg-bg-card px-5 py-6 text-center text-gray-500 dark:text-gray-400 text-p4">
              {data.files_scanned > 0
                ? 'No misconfigurations or code issues found. ✓'
                : 'No scannable files found (or repo/ref not reachable).'}
            </div>
          ) : (
            <table className="w-full text-left text-p4">
              <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                <tr>
                  <th className="py-2 pr-4">File</th>
                  <th className="py-2 pr-4">Line</th>
                  <th className="py-2 pr-4">Rule</th>
                  <th className="py-2 pr-4">Severity</th>
                  <th className="py-2 pr-4">Finding</th>
                  <th className="py-2 pr-4"></th>
                </tr>
              </thead>
              <tbody>
                {data.findings.map((f, i) => (
                  <tr key={i} className="border-b border-bg-grid-border/40">
                    <td className="py-2 pr-4 font-mono text-p6 text-text-input-value max-w-[280px] truncate">
                      {f.file}
                    </td>
                    <td className="py-2 pr-4 font-mono">{f.line}</td>
                    <td className="py-2 pr-4 font-mono text-p6 text-gray-500 dark:text-gray-400">{f.rule_id}</td>
                    <td className={'py-2 pr-4 ' + sevColor(f.severity)}>{f.severity}</td>
                    <td className="py-2 pr-4">{f.title}</td>
                    <td className="py-2 pr-4">
                      <PromoteToRemediationButton
                        task={{
                          finding_id: `repo:${data.repo}:${f.file}:${f.line}`,
                          finding_type: 'repository',
                          title: `${f.title} — ${f.file}:${f.line}`,
                          severity: f.severity,
                          risk_score:
                            f.severity === 'critical'
                              ? 90
                              : f.severity === 'high'
                                ? 70
                                : f.severity === 'medium'
                                  ? 50
                                  : 30,
                          fix: `Fix ${f.rule_id} in ${f.file} (line ${f.line}).`,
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
  element: <RepositoryScan />,
};

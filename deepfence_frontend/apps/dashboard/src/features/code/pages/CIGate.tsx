import { useMutation } from '@tanstack/react-query';
import { useState } from 'react';

import { authedJSONPost } from '@/utils/feedFetch';

// CI/CD Security Gate & Developer Guardrails — evaluate a repo/PR against
// enabled policies → pass/fail + blocking findings. POST /deepfence/lookup/ci-gate.

type Finding = { file: string; rule_id: string; title: string; severity: string; line: number };
type Resp = {
  repo: string;
  ref: string;
  pass: boolean;
  score: number;
  files_scanned: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  blocking: Finding[];
  fail_on: string;
  note: string;
};

function evalGate(body: { provider: string; repo: string; ref: string; token: string }): Promise<Resp> {
  return authedJSONPost<Resp>('/deepfence/lookup/ci-gate', JSON.stringify(body));
}

const ciSnippet = (repo: string) => `# .github/workflows/kyro9-gate.yml
name: Kyro9 Security Gate
on: [pull_request]
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - name: Kyro9 gate
        run: |
          verdict=$(curl -sk -X POST "$KYRO9_URL/deepfence/lookup/ci-gate" \\
            -H "Authorization: Bearer $KYRO9_TOKEN" -H "Content-Type: application/json" \\
            -d '{"provider":"github","repo":"${repo || 'owner/name'}","ref":"\${{ github.sha }}"}')
          echo "$verdict" | jq .
          [ "$(echo "$verdict" | jq -r .pass)" = "true" ] || { echo "::error::Kyro9 gate failed"; exit 1; }`;

const CIGate = () => {
  const [provider, setProvider] = useState('github');
  const [repo, setRepo] = useState('');
  const [ref, setRef] = useState('main');
  const [token, setToken] = useState('');
  const mutation = useMutation({ mutationFn: evalGate });
  const data = mutation.data;

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">CI/CD Security Gate</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Evaluate a repository or pull request against your enabled security policies. Wire the
        endpoint into CI to block risky merges before they reach production.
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
            className="bg-bg-page border border-bg-grid-border rounded px-2 py-1.5 text-p5 w-[160px]"
          />
        </div>
        <button
          onClick={() => mutation.mutate({ provider, repo, ref, token })}
          disabled={!repo.trim() || mutation.isLoading}
          className="px-4 py-1.5 rounded bg-accent-accent text-white text-p5 disabled:opacity-40"
        >
          {mutation.isLoading ? 'Evaluating…' : 'Evaluate gate'}
        </button>
      </div>

      {data ? (
        <>
          <div
            className="rounded-lg px-5 py-4 mb-5 flex items-center gap-4"
            style={{ background: data.pass ? 'rgba(52,211,154,.12)' : 'rgba(251,91,91,.12)' }}
          >
            <div
              className={
                'text-h1 font-bold ' + (data.pass ? 'text-status-success' : 'text-red-500')
              }
            >
              {data.pass ? 'PASS' : 'FAIL'}
            </div>
            <div>
              <div className="text-p3 text-text-input-value">
                Gate score {data.score}/100 · blocks on {data.fail_on}+
              </div>
              <div className="text-p5 text-gray-500 dark:text-gray-400 mt-0.5">
                {data.files_scanned} files · {data.critical} critical · {data.high} high ·{' '}
                {data.medium} medium
                {data.note ? ` · ${data.note}` : ''}
              </div>
            </div>
          </div>

          {data.blocking.length ? (
            <>
              <h2 className="text-h5 mb-2 text-red-400">Blocking findings</h2>
              <table className="w-full text-left text-p4 mb-6">
                <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                  <tr>
                    <th className="py-2 pr-4">File</th>
                    <th className="py-2 pr-4">Line</th>
                    <th className="py-2 pr-4">Severity</th>
                    <th className="py-2 pr-4">Finding</th>
                  </tr>
                </thead>
                <tbody>
                  {data.blocking.map((f, i) => (
                    <tr key={i} className="border-b border-bg-grid-border/40">
                      <td className="py-2 pr-4 font-mono text-p6 text-text-input-value">{f.file}</td>
                      <td className="py-2 pr-4 font-mono">{f.line}</td>
                      <td className="py-2 pr-4 text-red-400">{f.severity}</td>
                      <td className="py-2 pr-4">{f.title}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          ) : null}
        </>
      ) : null}

      <h2 className="text-h5 mb-2">CI integration</h2>
      <pre className="bg-bg-card border border-bg-grid-border rounded p-4 text-p6 font-mono text-gray-500 dark:text-gray-300 overflow-x-auto">
        {ciSnippet(repo)}
      </pre>
    </div>
  );
};

export const module = {
  element: <CIGate />,
};

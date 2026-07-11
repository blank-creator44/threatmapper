import { useMutation } from '@tanstack/react-query';
import { useState } from 'react';

import { authedJSONPost } from '@/utils/feedFetch';

// Code-to-Cloud Correlation — link IaC resource declarations to the live cloud
// inventory. POST /deepfence/lookup/code-to-cloud.

type Link = {
  iac_type: string;
  iac_name: string;
  iac_file: string;
  cloud_type: string;
  cloud_count: number;
  exact_match: boolean;
  deployed: boolean;
};
type Resp = {
  repo: string;
  iac_resources: number;
  linked: number;
  links: Link[];
  note: string;
};

function correlate(body: { provider: string; repo: string; ref: string; token: string }): Promise<Resp> {
  return authedJSONPost<Resp>('/deepfence/lookup/code-to-cloud', JSON.stringify(body));
}

const CodeToCloud = () => {
  const [provider, setProvider] = useState('github');
  const [repo, setRepo] = useState('');
  const [ref, setRef] = useState('main');
  const [token, setToken] = useState('');
  const mutation = useMutation({ mutationFn: correlate });
  const data = mutation.data;

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">Code-to-Cloud</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Correlate Infrastructure-as-Code with your live cloud inventory — see which deployed
        resources trace back to which Terraform definitions, so findings point to the source.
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
          {mutation.isLoading ? 'Correlating…' : 'Correlate'}
        </button>
      </div>

      {mutation.isError ? (
        <div className="text-status-error text-p4 mb-4">Correlation failed.</div>
      ) : null}

      {data ? (
        <>
          <div className="flex flex-wrap gap-3 mb-2">
            <div className="rounded-lg bg-bg-card px-4 py-3 min-w-[150px]">
              <div className="text-p6 text-gray-500 dark:text-gray-400">IaC resources</div>
              <div className="text-h3">{data.iac_resources}</div>
            </div>
            <div className="rounded-lg bg-bg-card px-4 py-3 min-w-[150px]">
              <div className="text-p6 text-gray-500 dark:text-gray-400">Linked to cloud</div>
              <div className="text-h3 text-status-success">{data.linked}</div>
            </div>
          </div>
          {data.note ? <div className="text-p6 text-gray-500 mb-4">{data.note}</div> : null}

          {data.links.length === 0 ? (
            <div className="rounded-lg bg-bg-card px-5 py-6 text-center text-gray-500 dark:text-gray-400 text-p4">
              No IaC resources found to correlate.
            </div>
          ) : (
            <table className="w-full text-left text-p4">
              <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                <tr>
                  <th className="py-2 pr-4">IaC resource</th>
                  <th className="py-2 pr-4">Defined in</th>
                  <th className="py-2 pr-4">Cloud type</th>
                  <th className="py-2 pr-4">Deployed</th>
                  <th className="py-2 pr-4">Link</th>
                </tr>
              </thead>
              <tbody>
                {data.links.map((l, i) => (
                  <tr key={i} className="border-b border-bg-grid-border/40">
                    <td className="py-2 pr-4 font-mono text-p5 text-text-input-value">
                      {l.iac_type} · {l.iac_name}
                    </td>
                    <td className="py-2 pr-4 font-mono text-p6 text-gray-500 dark:text-gray-400">{l.iac_file}</td>
                    <td className="py-2 pr-4 font-mono text-p6 text-gray-500 dark:text-gray-400">
                      {l.cloud_type || '—'}
                    </td>
                    <td className="py-2 pr-4">{l.deployed ? l.cloud_count : '—'}</td>
                    <td className="py-2 pr-4">
                      {l.exact_match ? (
                        <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-status-success/15 text-status-success">
                          EXACT
                        </span>
                      ) : l.deployed ? (
                        <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-blue-500/15 text-blue-300">
                          TYPE MATCH
                        </span>
                      ) : (
                        <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-gray-500/15 text-gray-500 dark:text-gray-400">
                          NOT DEPLOYED
                        </span>
                      )}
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
  element: <CodeToCloud />,
};

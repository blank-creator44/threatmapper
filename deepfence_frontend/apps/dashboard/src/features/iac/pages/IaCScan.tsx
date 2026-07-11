import { useMutation } from '@tanstack/react-query';
import { useState } from 'react';

import { PromoteToRemediationButton } from '@/features/remediation/PromoteToRemediationButton';
import { authedJSONPost } from '@/utils/feedFetch';

// IaC Scanning — paste Terraform / CloudFormation / Kubernetes / Dockerfile
// and run the misconfiguration rules engine. POST /deepfence/lookup/iac-scan.

type Finding = {
  rule_id: string;
  title: string;
  severity: string;
  line: number;
  snippet: string;
  remediation: string;
};
type ScanResp = {
  type: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  findings: Finding[];
};

const TYPES = [
  { key: 'auto', label: 'Auto-detect' },
  { key: 'terraform', label: 'Terraform' },
  { key: 'cloudformation', label: 'CloudFormation' },
  { key: 'kubernetes', label: 'Kubernetes' },
  { key: 'dockerfile', label: 'Dockerfile' },
];

const SAMPLE = `resource "aws_s3_bucket" "data" {
  bucket = "my-data"
  acl    = "public-read"
}
resource "aws_security_group" "web" {
  ingress {
    from_port   = 22
    to_port     = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_db_instance" "db" {
  publicly_accessible = true
  password            = "SuperSecret123"
}`;

function scan(body: { content: string; type: string }): Promise<ScanResp> {
  return authedJSONPost<ScanResp>('/deepfence/lookup/iac-scan', JSON.stringify(body));
}

function sevColor(s: string): string {
  const v = s.toLowerCase();
  if (v === 'critical') return 'text-red-500';
  if (v === 'high') return 'text-orange-400';
  if (v === 'medium') return 'text-yellow-400';
  return 'text-gray-500 dark:text-gray-400';
}

const IaCScan = () => {
  const [content, setContent] = useState('');
  const [type, setType] = useState('auto');
  const mutation = useMutation({ mutationFn: scan });
  const data = mutation.data;

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">IaC Scanning</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Scan Infrastructure-as-Code for misconfigurations before deployment — Terraform,
        CloudFormation, Kubernetes manifests and Dockerfiles.
      </p>

      <div className="flex gap-3 items-center mb-3">
        <select
          value={type}
          onChange={(e) => setType(e.target.value)}
          className="bg-bg-card border border-bg-grid-border rounded px-2 py-1.5 text-p5"
        >
          {TYPES.map((t) => (
            <option key={t.key} value={t.key}>
              {t.label}
            </option>
          ))}
        </select>
        <button
          onClick={() => mutation.mutate({ content, type })}
          disabled={!content.trim() || mutation.isLoading}
          className="px-3 py-1.5 rounded bg-accent-accent text-white text-p5 disabled:opacity-40"
        >
          {mutation.isLoading ? 'Scanning…' : 'Scan'}
        </button>
        <button
          onClick={() => setContent(SAMPLE)}
          className="px-3 py-1.5 rounded border border-bg-grid-border text-p5 text-gray-500 dark:text-gray-300"
        >
          Load sample
        </button>
      </div>

      <textarea
        value={content}
        onChange={(e) => setContent(e.target.value)}
        placeholder="Paste Terraform / CloudFormation / Kubernetes YAML / Dockerfile here…"
        spellCheck={false}
        className="w-full h-56 bg-bg-card border border-bg-grid-border rounded p-3 font-mono text-p5 text-text-input-value mb-5"
      />

      {mutation.isError ? (
        <div className="text-status-error text-p4 mb-4">Scan failed.</div>
      ) : null}

      {data ? (
        <>
          <div className="flex flex-wrap gap-3 mb-5">
            <div className="rounded-lg bg-bg-card px-4 py-3 min-w-[110px]">
              <div className="text-p6 text-gray-500 dark:text-gray-400">Critical</div>
              <div className="text-h3 text-red-500">{data.critical}</div>
            </div>
            <div className="rounded-lg bg-bg-card px-4 py-3 min-w-[110px]">
              <div className="text-p6 text-gray-500 dark:text-gray-400">High</div>
              <div className="text-h3 text-orange-400">{data.high}</div>
            </div>
            <div className="rounded-lg bg-bg-card px-4 py-3 min-w-[110px]">
              <div className="text-p6 text-gray-500 dark:text-gray-400">Medium</div>
              <div className="text-h3 text-yellow-400">{data.medium}</div>
            </div>
            <div className="rounded-lg bg-bg-card px-4 py-3 min-w-[110px]">
              <div className="text-p6 text-gray-500 dark:text-gray-400">Low</div>
              <div className="text-h3">{data.low}</div>
            </div>
          </div>

          {data.findings.length === 0 ? (
            <div className="rounded-lg bg-bg-card px-5 py-6 text-center text-gray-500 dark:text-gray-400 text-p4">
              No misconfigurations found. ✓
            </div>
          ) : (
            <table className="w-full text-left text-p4">
              <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                <tr>
                  <th className="py-2 pr-4">Rule</th>
                  <th className="py-2 pr-4">Severity</th>
                  <th className="py-2 pr-4">Line</th>
                  <th className="py-2 pr-4">Finding</th>
                  <th className="py-2 pr-4"></th>
                </tr>
              </thead>
              <tbody>
                {data.findings.map((f, i) => (
                  <tr key={i} className="border-b border-bg-grid-border/40 align-top">
                    <td className="py-2 pr-4 font-mono text-p6 text-gray-500 dark:text-gray-400">{f.rule_id}</td>
                    <td className={'py-2 pr-4 ' + sevColor(f.severity)}>{f.severity}</td>
                    <td className="py-2 pr-4 font-mono">{f.line}</td>
                    <td className="py-2 pr-4">
                      <div className="text-text-input-value">{f.title}</div>
                      <div className="font-mono text-p6 text-gray-500 mt-0.5">{f.snippet}</div>
                      <div className="text-p6 text-gray-500 dark:text-gray-400 mt-0.5">→ {f.remediation}</div>
                    </td>
                    <td className="py-2 pr-4">
                      <PromoteToRemediationButton
                        task={{
                          finding_id: `iac:${f.rule_id}:${f.line}`,
                          finding_type: 'iac',
                          title: `${f.title} (line ${f.line})`,
                          severity: f.severity,
                          risk_score:
                            f.severity === 'critical'
                              ? 90
                              : f.severity === 'high'
                                ? 70
                                : f.severity === 'medium'
                                  ? 50
                                  : 30,
                          fix: f.remediation,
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
  element: <IaCScan />,
};

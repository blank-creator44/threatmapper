import { useQuery } from '@tanstack/react-query';

import { PromoteToRemediationButton } from '@/features/remediation/PromoteToRemediationButton';
import { authedJSONPost } from '@/utils/feedFetch';

// Security Graph / Attack Paths — visual attack chains across the graph.
// POST /deepfence/lookup/attack-paths.

type Node = { label: string; type: string; detail: string };
type Path = { title: string; severity: string; risk: number; nodes: Node[] };
type Resp = { critical: number; high: number; paths: Path[] };

function fetchPaths(): Promise<Resp> {
  return authedJSONPost<Resp>('/deepfence/lookup/attack-paths');
}

const NODE_STYLE: Record<string, string> = {
  internet: 'border-gray-500 text-gray-500 dark:text-gray-300',
  asset: 'border-orange-400 text-orange-300',
  identity: 'border-blue-400 text-blue-300',
  vuln: 'border-red-500 text-red-400',
  data: 'border-cyan-400 text-cyan-300',
  threat: 'border-red-500 text-red-400',
};

function sevColor(s: string): string {
  return s === 'critical' ? 'text-red-500' : 'text-orange-400';
}

const AttackPaths = () => {
  const { data, isLoading, error } = useQuery({ queryKey: ['attack-paths'], queryFn: fetchPaths });

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">Attack Paths</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        The exploitable chains an attacker would traverse — internet, exposed resources,
        over-privileged identities and vulnerabilities to your crown-jewel data.
      </p>

      {isLoading ? <div className="text-p3">Loading…</div> : null}
      {error ? <div className="text-status-error text-p3">Failed to load attack paths.</div> : null}

      {data ? (
        <>
          <div className="flex flex-wrap gap-4 mb-7">
            <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[150px]">
              <div className="text-p5 text-text-input-value">Critical paths</div>
              <div className="text-h2 my-1 text-red-500">{data.critical}</div>
            </div>
            <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[150px]">
              <div className="text-p5 text-text-input-value">High paths</div>
              <div className="text-h2 my-1 text-orange-400">{data.high}</div>
            </div>
          </div>

          {data.paths.length === 0 ? (
            <div className="rounded-lg bg-bg-card px-5 py-8 text-center text-gray-500 dark:text-gray-400 text-p4">
              No attack paths detected. ✓
            </div>
          ) : (
            <div className="flex flex-col gap-4">
              {data.paths.map((p, i) => (
                <div
                  key={i}
                  className="rounded-lg bg-bg-card border-l-4 px-5 py-4"
                  style={{ borderColor: p.severity === 'critical' ? '#FB5B5B' : '#F6B23B' }}
                >
                  <div className="flex items-center justify-between mb-3">
                    <div className="flex items-center gap-3">
                      <span className={'font-mono text-p6 uppercase ' + sevColor(p.severity)}>
                        {p.severity}
                      </span>
                      <span className="text-p3 text-text-input-value">{p.title}</span>
                      <span className={'font-mono text-p5 ' + sevColor(p.severity)}>
                        risk {p.risk}
                      </span>
                    </div>
                    <PromoteToRemediationButton
                      task={{
                        finding_id: `attackpath:${p.title}`,
                        finding_type: 'attack_path',
                        title: p.title,
                        severity: p.severity,
                        risk_score: p.risk,
                        fix: `Break the attack path: ${p.nodes.map((n) => n.label).join(' → ')}.`,
                      }}
                    />
                  </div>
                  <div className="flex items-center flex-wrap gap-1">
                    {p.nodes.map((n, j) => (
                      <div key={j} className="flex items-center">
                        <div
                          className={
                            'rounded-md border px-3 py-2 bg-bg-page ' +
                            (NODE_STYLE[n.type] ?? 'border-bg-grid-border text-gray-500 dark:text-gray-300')
                          }
                        >
                          <div className="text-p5 font-mono">{n.label}</div>
                          <div className="text-p7 text-gray-500">{n.detail}</div>
                        </div>
                        {j < p.nodes.length - 1 ? (
                          <span className="mx-1 text-gray-500 font-mono">→</span>
                        ) : null}
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </>
      ) : null}
    </div>
  );
};

export const module = {
  element: <AttackPaths />,
};

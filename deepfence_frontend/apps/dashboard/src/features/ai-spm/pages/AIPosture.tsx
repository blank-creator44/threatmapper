import { useQuery } from '@tanstack/react-query';

import { authedJSONPost } from '@/utils/feedFetch';

// AI-SPM (AI Security Posture Management) — discovered managed AI services +
// AI-BOM of AI/ML libraries, with a shadow-AI signal.
// POST /deepfence/lookup/ai-posture.

type AIService = { name: string; type: string; account: string; region: string };
type AIComponent = { package: string; vuln_count: number; max_risk: number };
type Resp = {
  ai_service_count: number;
  ai_component_count: number;
  shadow_ai: number;
  ai_services: AIService[];
  ai_components: AIComponent[];
};

function fetchAI(): Promise<Resp> {
  return authedJSONPost<Resp>('/deepfence/lookup/ai-posture');
}

const Stat = ({ label, value, danger }: { label: string; value: number; danger?: boolean }) => (
  <div className="rounded-lg bg-bg-card px-5 py-4 min-w-[170px]">
    <div className="text-p5 text-text-input-value">{label}</div>
    <div className={'text-h2 my-1 ' + (danger ? 'text-red-500' : '')}>{value}</div>
  </div>
);

const AIPosture = () => {
  const { data, isLoading, error } = useQuery({ queryKey: ['ai-posture'], queryFn: fetchAI });

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">AI Security Posture (AI-SPM)</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Managed AI/ML services discovered in your cloud estate, plus an AI-BOM of AI/ML
        libraries detected in your workloads — with a shadow-AI signal.
      </p>

      {isLoading ? <div className="text-p3">Loading…</div> : null}
      {error ? (
        <div className="text-status-error text-p3">Failed to load AI posture.</div>
      ) : null}

      {data ? (
        <>
          <div className="flex flex-wrap gap-4 mb-7">
            <Stat label="AI services" value={data.ai_service_count} />
            <Stat label="AI/ML components (AI-BOM)" value={data.ai_component_count} />
            <Stat label="Shadow AI" value={data.shadow_ai} danger={data.shadow_ai > 0} />
          </div>

          <h2 className="text-h5 mb-2">
            Managed AI Services{' '}
            <span className="text-p6 text-gray-500 dark:text-gray-400">— discovered in cloud inventory</span>
          </h2>
          {data.ai_services.length === 0 ? (
            <div className="rounded-lg bg-bg-card px-5 py-6 text-center text-gray-500 dark:text-gray-400 text-p4 mb-8">
              No managed AI/ML services (SageMaker, Bedrock, Vertex AI, etc.) found in the
              connected cloud accounts.
            </div>
          ) : (
            <table className="w-full text-left text-p4 mb-8">
              <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                <tr>
                  <th className="py-2 pr-4">Service</th>
                  <th className="py-2 pr-4">Type</th>
                  <th className="py-2 pr-4">Account</th>
                  <th className="py-2 pr-4">Region</th>
                </tr>
              </thead>
              <tbody>
                {data.ai_services.map((s, i) => (
                  <tr key={i} className="border-b border-bg-grid-border/40">
                    <td className="py-2 pr-4 text-text-input-value">{s.name}</td>
                    <td className="py-2 pr-4 font-mono text-p5 text-gray-500 dark:text-gray-400">{s.type}</td>
                    <td className="py-2 pr-4 text-gray-500 dark:text-gray-400">{s.account || '—'}</td>
                    <td className="py-2 pr-4 text-gray-500 dark:text-gray-400">{s.region || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}

          <h2 className="text-h5 mb-2">
            AI-BOM{' '}
            <span className="text-p6 text-gray-500 dark:text-gray-400">
              — AI/ML libraries detected in workloads {data.shadow_ai > 0 ? '· ⚠ shadow AI' : ''}
            </span>
          </h2>
          {data.ai_components.length === 0 ? (
            <div className="rounded-lg bg-bg-card px-5 py-6 text-center text-gray-500 dark:text-gray-400 text-p4">
              No AI/ML libraries (openai, anthropic, langchain, tensorflow, pytorch, …) detected
              yet. Run a vulnerability scan on hosts/images — AI dependencies are inventoried here.
            </div>
          ) : (
            <table className="w-full text-left text-p4">
              <thead className="text-p6 text-gray-500 dark:text-gray-400 border-b border-bg-grid-border">
                <tr>
                  <th className="py-2 pr-4">Library</th>
                  <th className="py-2 pr-4">Known CVEs</th>
                  <th className="py-2 pr-4">Max risk</th>
                </tr>
              </thead>
              <tbody>
                {data.ai_components.map((c, i) => (
                  <tr key={i} className="border-b border-bg-grid-border/40">
                    <td className="py-2 pr-4 font-mono text-p5 text-text-input-value">
                      {c.package}
                    </td>
                    <td className="py-2 pr-4 text-orange-400">{c.vuln_count}</td>
                    <td className="py-2 pr-4 font-mono">{c.max_risk || '—'}</td>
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
  element: <AIPosture />,
};

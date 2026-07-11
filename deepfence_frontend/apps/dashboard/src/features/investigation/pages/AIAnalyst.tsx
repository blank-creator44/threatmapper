import { useMutation } from '@tanstack/react-query';
import { useState } from 'react';
import Markdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import { cn } from 'tailwind-preset';

import { authedJSONPost } from '@/utils/feedFetch';

// Kyro9 AI Security Analyst — bring-your-own-model AI grounded in the security
// graph. POST /deepfence/lookup/ai-analyst.

type Resp = { answer: string; source: string; context: string };

function ask(question: string): Promise<Resp> {
  return authedJSONPost<Resp>('/deepfence/lookup/ai-analyst', JSON.stringify({ question }));
}

const SUGGESTIONS = [
  'What are my top security risks right now?',
  'What is exposed to the internet and why does it matter?',
  'If an attacker got in, what could they reach?',
  'What should I fix first to reduce the most risk?',
];

const AIAnalyst = () => {
  const [question, setQuestion] = useState('');
  const mutation = useMutation({ mutationFn: ask });
  const data = mutation.data;

  const run = (q: string) => {
    setQuestion(q);
    if (q.trim()) mutation.mutate(q.trim());
  };

  return (
    <div className="p-5 text-text-text-and-icon">
      <h1 className="text-h3 mb-1">AI Security Analyst</h1>
      <p className="text-p5 text-gray-500 dark:text-gray-400 mb-5">
        Ask about your environment in plain language. Grounded in your live security graph and
        powered by your own model (self-hosted / Groq / OpenRouter) — no data leaves your control.
      </p>

      <div className="flex gap-3 mb-3">
        <input
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && run(question)}
          placeholder="Ask a security question…"
          className="flex-1 bg-bg-card border border-bg-grid-border rounded px-3 py-2 text-p4"
        />
        <button
          onClick={() => run(question)}
          disabled={!question.trim() || mutation.isLoading}
          className="px-4 py-2 rounded bg-accent-accent text-white text-p4 disabled:opacity-40"
        >
          {mutation.isLoading ? 'Analyzing…' : 'Ask'}
        </button>
      </div>

      <div className="flex flex-wrap gap-2 mb-6">
        {SUGGESTIONS.map((s) => (
          <button
            key={s}
            onClick={() => run(s)}
            className="text-p6 px-2.5 py-1 rounded-full border border-bg-grid-border text-gray-500 dark:text-gray-400 hover:text-text-input-value hover:border-accent-accent"
          >
            {s}
          </button>
        ))}
      </div>

      {mutation.isError ? (
        <div className="text-status-error text-p4 mb-4">Analysis failed.</div>
      ) : null}

      {mutation.isLoading ? (
        <div className="rounded-lg bg-bg-card px-5 py-6 text-gray-500 dark:text-gray-400 text-p4 animate-pulse">
          Reading your security graph and reasoning…
        </div>
      ) : null}

      {data ? (
        <div className="rounded-lg bg-bg-card border border-bg-grid-border px-6 py-5">
          <div className="flex items-center gap-2 mb-3">
            <span className="text-h5">Analysis</span>
            <span
              className={
                'font-mono text-[10px] px-1.5 py-0.5 rounded ' +
                (data.source === 'ai'
                  ? 'bg-blue-500/15 text-blue-300'
                  : 'bg-gray-500/15 text-gray-500 dark:text-gray-400')
              }
            >
              {data.source === 'ai' ? 'AI-GENERATED' : 'GRAPH ANALYSIS'}
            </span>
          </div>
          <div
            className={cn(
              'text-p4 text-text-input-value leading-relaxed',
              'prose prose-sm max-w-none dark:prose-invert',
              'prose-headings:text-text-text-and-icon prose-p:break-words',
              'prose-ul:list-disc prose-ul:list-inside prose-ol:list-decimal prose-ol:list-inside',
              'prose-table:w-full prose-table:border-collapse prose-table:my-2',
              'prose-th:border prose-th:border-gray-200 dark:prose-th:border-bg-grid-border',
              'prose-th:bg-gray-50 dark:prose-th:bg-slate-800 prose-th:px-2 prose-th:py-1',
              'prose-th:text-left prose-th:font-semibold',
              'prose-td:border prose-td:border-gray-200 dark:prose-td:border-bg-grid-border',
              'prose-td:px-2 prose-td:py-1 prose-td:align-top',
            )}
          >
            <Markdown skipHtml remarkPlugins={[remarkGfm]}>
              {data.answer}
            </Markdown>
          </div>
          {data.context ? (
            <details className="mt-4">
              <summary className="text-p6 text-gray-500 cursor-pointer">
                Graph context used
              </summary>
              <pre className="text-p6 font-mono text-gray-500 dark:text-gray-400 whitespace-pre-wrap mt-2">
                {data.context}
              </pre>
            </details>
          ) : null}
        </div>
      ) : null}
    </div>
  );
};

export const module = {
  element: <AIAnalyst />,
};

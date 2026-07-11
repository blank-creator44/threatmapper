import { useMutation } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import Markdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import { cn } from 'tailwind-preset';

import { authedJSONPost } from '@/utils/feedFetch';

// EnvChatbot — floating "Ask Kyro9" assistant (bottom-right, all dashboard
// pages). Grounded in the live security graph via the existing AI Analyst
// endpoint (POST /deepfence/lookup/ai-analyst), powered by the configured
// GenAI model (OpenRouter). Each question is answered against the current
// environment; the endpoint is stateless so we send only the latest question.

type Resp = { answer: string; source: string; context: string };
type Msg = { role: 'user' | 'assistant'; text: string; source?: string };

function ask(question: string): Promise<Resp> {
  return authedJSONPost<Resp>('/deepfence/lookup/ai-analyst', JSON.stringify({ question }));
}

const SUGGESTIONS = [
  'What are my top security risks right now?',
  'What is exposed to the internet?',
  'What should I fix first?',
];

const proseClasses = cn(
  'prose prose-sm max-w-none dark:prose-invert',
  'prose-p:my-1 prose-p:break-words prose-headings:text-text-text-and-icon prose-headings:my-1',
  'prose-ul:my-1 prose-ul:list-disc prose-ul:list-inside prose-ol:my-1 prose-ol:list-decimal prose-ol:list-inside',
  'prose-table:w-full prose-table:border-collapse prose-table:my-1',
  'prose-th:border prose-th:border-gray-200 dark:prose-th:border-bg-grid-border prose-th:bg-gray-50 dark:prose-th:bg-slate-800 prose-th:px-1.5 prose-th:py-0.5 prose-th:text-left',
  'prose-td:border prose-td:border-gray-200 dark:prose-td:border-bg-grid-border prose-td:px-1.5 prose-td:py-0.5 prose-td:align-top',
  'prose-code:text-[12px]',
);

const ChatIcon = () => (
  <svg viewBox="0 0 24 24" width="24" height="24" fill="none" aria-hidden="true">
    <path
      d="M21 11.5a8.38 8.38 0 0 1-8.5 8.5 8.5 8.5 0 0 1-3.9-.9L3 21l1.9-5.6A8.5 8.5 0 1 1 21 11.5z"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
  </svg>
);
const CloseIcon = () => (
  <svg viewBox="0 0 24 24" width="18" height="18" fill="none" aria-hidden="true">
    <path d="M6 6l12 12M18 6L6 18" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
  </svg>
);
const SendIcon = () => (
  <svg viewBox="0 0 24 24" width="18" height="18" fill="none" aria-hidden="true">
    <path
      d="M4 12l16-8-6 16-3.5-6.5L4 12z"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinejoin="round"
    />
  </svg>
);

export const EnvChatbot = () => {
  const [open, setOpen] = useState(false);
  const [input, setInput] = useState('');
  const [msgs, setMsgs] = useState<Msg[]>([]);
  const endRef = useRef<HTMLDivElement>(null);

  const mutation = useMutation({
    mutationFn: ask,
    onSuccess: (r) =>
      setMsgs((m) => [...m, { role: 'assistant', text: r.answer, source: r.source }]),
    onError: () =>
      setMsgs((m) => [
        ...m,
        {
          role: 'assistant',
          text: "I couldn't reach the analysis engine. Check that a GenAI provider is configured in Settings → Integrations.",
        },
      ]),
  });

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [msgs, mutation.isLoading, open]);

  const send = (q: string) => {
    const question = q.trim();
    if (!question || mutation.isLoading) return;
    setMsgs((m) => [...m, { role: 'user', text: question }]);
    setInput('');
    mutation.mutate(question);
  };

  return (
    <>
      {/* launcher */}
      {!open ? (
        <button
          onClick={() => setOpen(true)}
          aria-label="Ask Kyro9 about your environment"
          className={cn(
            'fixed bottom-5 right-5 z-[60] h-14 w-14 rounded-full',
            'bg-accent-accent text-white shadow-lg flex items-center justify-center',
            'hover:brightness-110 transition-[filter] focus:outline-none focus-visible:ring-2 focus-visible:ring-accent-accent focus-visible:ring-offset-2',
          )}
        >
          <ChatIcon />
        </button>
      ) : null}

      {/* panel */}
      {open ? (
        <div
          className={cn(
            'fixed bottom-5 right-5 z-[60] flex flex-col',
            'w-[380px] max-w-[calc(100vw-2rem)] h-[min(560px,75vh)]',
            'rounded-xl border border-bg-grid-border bg-bg-card shadow-2xl overflow-hidden',
          )}
          role="dialog"
          aria-label="Kyro9 environment assistant"
        >
          {/* header */}
          <div className="flex items-center gap-2 px-4 py-3 bg-accent-accent text-white shrink-0">
            <span className="h-5 w-5">
              <ChatIcon />
            </span>
            <div className="flex-1 min-w-0">
              <div className="text-p4 font-semibold leading-tight">Ask Kyro9</div>
              <div className="text-[11px] opacity-80 leading-tight">
                Grounded in your live environment
              </div>
            </div>
            <button
              onClick={() => setOpen(false)}
              aria-label="Close assistant"
              className="p-1 rounded hover:bg-white/20 focus:outline-none focus-visible:ring-2 focus-visible:ring-white"
            >
              <CloseIcon />
            </button>
          </div>

          {/* messages */}
          <div className="flex-1 overflow-y-auto px-3 py-3 space-y-3 text-text-text-and-icon">
            {msgs.length === 0 ? (
              <div className="text-p5 text-gray-500 dark:text-gray-400">
                <p className="mb-3">
                  Ask about your security posture in plain language — I read your live findings,
                  identities, and cloud inventory to answer.
                </p>
                <div className="flex flex-col gap-1.5">
                  {SUGGESTIONS.map((s) => (
                    <button
                      key={s}
                      onClick={() => send(s)}
                      className="text-left text-p5 px-2.5 py-1.5 rounded-lg border border-bg-grid-border text-text-text-and-icon hover:border-accent-accent hover:text-accent-accent transition-colors"
                    >
                      {s}
                    </button>
                  ))}
                </div>
              </div>
            ) : null}

            {msgs.map((m, i) =>
              m.role === 'user' ? (
                <div key={i} className="flex justify-end">
                  <div className="max-w-[85%] rounded-2xl rounded-br-sm bg-accent-accent text-white px-3 py-2 text-p5">
                    {m.text}
                  </div>
                </div>
              ) : (
                <div key={i} className="flex justify-start">
                  <div className="max-w-[92%] rounded-2xl rounded-bl-sm bg-bg-page border border-bg-grid-border px-3 py-2 text-p5 text-text-input-value">
                    <div className={proseClasses}>
                      <Markdown skipHtml remarkPlugins={[remarkGfm]}>
                        {m.text}
                      </Markdown>
                    </div>
                    {m.source ? (
                      <div className="mt-1.5 text-[10px] font-mono uppercase tracking-wide text-gray-400 dark:text-gray-500">
                        {m.source === 'ai' ? 'AI-generated' : 'Graph analysis'}
                      </div>
                    ) : null}
                  </div>
                </div>
              ),
            )}

            {mutation.isLoading ? (
              <div className="flex justify-start">
                <div className="rounded-2xl rounded-bl-sm bg-bg-page border border-bg-grid-border px-3 py-2 text-p5 text-gray-500 dark:text-gray-400 animate-pulse">
                  Reading your environment…
                </div>
              </div>
            ) : null}
            <div ref={endRef} />
          </div>

          {/* input */}
          <div className="shrink-0 border-t border-bg-grid-border p-2 flex items-end gap-2">
            <textarea
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !e.shiftKey) {
                  e.preventDefault();
                  send(input);
                }
              }}
              rows={1}
              placeholder="Ask about your environment…"
              className="flex-1 resize-none max-h-24 bg-bg-page border border-bg-grid-border rounded-lg px-3 py-2 text-p5 text-text-input-value focus:outline-none focus:border-accent-accent"
            />
            <button
              onClick={() => send(input)}
              disabled={!input.trim() || mutation.isLoading}
              aria-label="Send"
              className="h-9 w-9 shrink-0 rounded-lg bg-accent-accent text-white flex items-center justify-center disabled:opacity-40 hover:brightness-110 focus:outline-none focus-visible:ring-2 focus-visible:ring-accent-accent"
            >
              <SendIcon />
            </button>
          </div>
        </div>
      ) : null}
    </>
  );
};

import { useMutation } from '@tanstack/react-query';
import { Button } from 'ui-components';

import { authedJSONPost } from '@/utils/feedFetch';

// PromoteToRemediationButton creates (or updates) a RemediationTask for a
// finding, so it shows up on the Remediation board. Reused from the
// Vulnerabilities detail modal and the IOC Matches page.
// POST /deepfence/lookup/remediation/upsert.

export type PromoteTask = {
  finding_id: string;
  finding_type?: string;
  title?: string;
  severity?: string;
  risk_score?: number;
  fix?: string;
};

export const PromoteToRemediationButton = ({ task }: { task: PromoteTask }) => {
  const mutation = useMutation({
    mutationFn: (t: PromoteTask) =>
      authedJSONPost(
        '/deepfence/lookup/remediation/upsert',
        JSON.stringify({ status: 'open', ...t }),
      ),
  });

  const label = mutation.isSuccess
    ? 'Added to Remediation'
    : mutation.isLoading
      ? 'Adding…'
      : 'Track in Remediation';

  return (
    <Button
      variant="flat"
      size="sm"
      color={mutation.isSuccess ? 'success' : 'default'}
      disabled={mutation.isLoading || mutation.isSuccess || !task.finding_id}
      onClick={() => mutation.mutate(task)}
    >
      {label}
    </Button>
  );
};

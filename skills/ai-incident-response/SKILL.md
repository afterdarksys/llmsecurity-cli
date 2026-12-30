---
name: ai-incident-response
description: Triage reported model abuse or AI data exposure using minimized event records and existing evidence.
---

# AI incident review

Establish the incident window, route and deployment revision. Use pseudonymous client_id, timestamp, status, input_tokens and output_tokens only. Run `adllmsec model-abuse EVENTS --format json` on normalized local events. Do not include prompts or responses.

Correlate spikes with deployments, retries and known batch jobs. Separate observed facts from hypotheses. Report affected scope, evidence gaps, containment options and a synthetic regression case. Preserve original records under the existing retention policy. Keep destructive actions separate from investigation.

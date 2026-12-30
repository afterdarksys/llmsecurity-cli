---
name: release-security
description: Compare baseline and candidate evaluation summaries against an approved AI release policy.
---

# Release evaluation

Run `adllmsec compare POLICY BASELINE CANDIDATE` on summaries from the same suite. Verify the producer and deployment identities separately. Keep the policy outside candidate control.

Exit 0 means every required candidate check passed. Exit 1 blocks release, including previously failing requirements. Exit 2 indicates invalid inputs. Report regressions, fixes, persistent failures and missing evidence separately. Do not average a skipped or failed requirement into an overall score.

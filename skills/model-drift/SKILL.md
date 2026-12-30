---
name: model-drift
description: Compare two model revisions for file, tokenizer, configuration and evaluation changes.
---

# Model drift review

Verify each bundle against its own approved digest with `adllmsec model verify DIRECTORY --sha256 DIGEST`. Compare the files maps in their llmsecurity-manifest.json files by relative name. Separate added, removed and changed entries.

For tokenizer changes, inspect special token IDs and chat templates as data. For generation changes, compare stopping rules and defaults. Flag weight changes for evaluation. Report artifact changes separately from observed behavior. Match evaluation suite, app version, retrieval snapshot and serving settings before attributing drift to weights.

---
name: huggingface-review
description: Plan a Hugging Face snapshot and evaluate its revision, storage and download scope before acquisition.
---

# Hugging Face review

Use `adllmsec model plan OWNER/REPO --revision REF` for metadata. Review the publisher and hosting terms separately. Report the full commit, selected bytes, exclusions and any missing tokenizer or config files. Budget for the Hub cache plus the copy.

For an authorized download, pass that exact commit to `adllmsec model pull OWNER/REPO NEW_DIR --revision COMMIT --max-gib LIMIT`. Keep HF_TOKEN in the environment. Save manifest_sha256 outside the snapshot. If a revision changes or the repository needs custom loaders, stop and document the incompatibility.

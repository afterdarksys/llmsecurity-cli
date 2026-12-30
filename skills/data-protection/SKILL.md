---
name: data-protection
description: Count sensitive documents and prepare a filtered local export for ingestion.
---

# Data protection

Use data_inventory with a path or `adllmsec data SOURCE`. Report discovered, scanned, flagged, skipped and errors. Category counts overlap. Do not count a scan as a protection action.

For a requested export, run `adllmsec data SOURCE --export NEW_DIRECTORY` outside the source. The CLI prints JSON to stdout. Save it with `> export.json` outside the source. Counts alone cannot identify a skipped file. Exit 1 indicates findings or skips. Exit 2 indicates an error or no coverage. Hold incomplete exports for review. Only count withheld documents from an export response. Originals remain unchanged and copies need review before use. Open summaries in LLMSecurity.dev under Resources → Data protection.

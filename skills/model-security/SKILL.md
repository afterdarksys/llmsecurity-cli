---
name: model-security
description: Inspect a downloaded model directory for code, unsafe serialization and unexpected files before loading weights.
---

# Local model review

Run `adllmsec model inspect DIRECTORY` on the local snapshot. Keep the relative paths local. Treat code, executable bits, symlinks and pickle candidates as reasons for review. Do not import modules or load tensors to identify them.

If layout findings stop metadata checks, label the remaining checks unperformed. For a supported bundle, record the weight count, whether a trusted digest was available and which issues require review. A layout pass says nothing about model behavior.

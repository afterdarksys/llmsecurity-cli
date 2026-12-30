---
name: model-provenance
description: Verify the chain from a reviewed Hub commit to a copied or deployed model bundle.
---

# Model provenance

Retrieve the expected manifest digest from the original approval record. Run `adllmsec model verify DIRECTORY --sha256 DIGEST`. Check repo and revision in llmsecurity-manifest.json against the approved source.

Report the expected and observed identity, target environment and verdict. If the only digest comes from the target, label the result self-consistent at best. On mismatch preserve the evidence and block promotion. Never regenerate the approval digest from the disputed copy.

---
name: secure-model-hosting
description: Stage a verified model bundle on an existing Vast.ai instance and optionally serve it privately.
---

# Private GPU staging

Confirm the intended instance, available storage, model terms and trusted SSH host key. Verify the digest from the approval record with `adllmsec model verify DIRECTORY --sha256 DIGEST`. Check the remote Python version and vLLM compatibility.

For an authorized transfer use `adllmsec vast stage DIRECTORY --sha256 DIGEST --instance ID`. Add --serve only when requested and the host is isolated. Require successful remote verification before reporting the model staged. Keep the Hub token local. Check loopback readiness separately. On failure report possible partial copies and ongoing instance cost.

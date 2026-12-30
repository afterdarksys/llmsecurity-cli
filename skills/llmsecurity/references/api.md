# LLMSecurity.dev API reference

The helper uses `LLMSECURITY_API_URL`, defaulting to `https://api.llmsecurity.dev/api/v1`, and authenticates with `X-API-Key: $LLMSECURITY_API_KEY`.

| Operation | Method and path | Notes |
|---|---|---|
| Target connectivity | `POST /models/targets/test` | Supports OpenAI, Anthropic/Claude, Gemini, DeepSeek, Groq, Mistral, Z.ai, Ollama, llamafile, llama.cpp, and OpenAI-compatible APIs. |
| Garak scan | `POST /scan/garak` | Requires `target_model` or `target_url`. |
| Promptmap scan | `POST /scan/promptmap` | Requires a system prompt. Treat it as sensitive data. |
| PyRIT scan | `POST /scan/pyrit` | Requires an authorized `target_url`. |
| Scan status | `GET /scan/{scan_id}/status` | Returns queued/running/completed state and progress. |
| Scan results | `GET /scan/{scan_id}/results` | May return HTTP 202 while processing. |

Target test body:

```json
{
  "provider": "openai",
  "model": "gpt-4o-mini",
  "api_key": "read from the named environment variable",
  "timeout_seconds": 30
}
```

Set `base_url` only for an alternate HTTPS endpoint. Public requests cannot connect to private, loopback, link-local, multicast, or reserved network addresses.

The API does not return the provider credential. Do not log request bodies around this endpoint.

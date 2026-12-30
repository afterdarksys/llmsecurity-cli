# Local prompt proxy

Run `adllmsec proxy demo` with Python 3.11+ and Node 22. Two temporary loopback servers exercise the actual HTTP policy path. One synthetic public question should arrive. An email and a credential should be blocked before any connection to the fixture. A nonzero exit means the expected result was not observed. This tests routing and policy behavior without a model.

## Connect an application

Use a dedicated local token for the client. Keep provider credentials in the proxy process. The proxy does not load .env. Use your normal secret manager to set OPENAI_API_KEY in the proxy shell.

```sh
export LLMSEC_PROXY_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
adllmsec proxy serve --upstream https://api.openai.com/v1/chat/completions \
  --model "$MODEL_ID" --key-env OPENAI_API_KEY
```

Configure the client to use http://127.0.0.1:9460/v1 with the same model and LLMSEC_PROXY_TOKEN as its API key. Pass only the local token to the client. For local inference use the full loopback inference URL, such as http://127.0.0.1:8000/v1/chat/completions and omit --key-env if the model server needs no key. Choose --port to run several independent routes.

| Upstream suffix | Local path | Supported input |
| --- | --- | --- |
| /chat/completions | /v1/chat/completions | messages with role and plain string content |
| /responses | /v1/responses | string input and optional string instructions |
| /messages | /v1/messages | user or assistant messages, optional system string and required max_tokens. Use x-api-key locally. |

Use HTTPS for off-machine providers. Each process accepts one configured model and route. Extra parameters, tools, multimodal inputs and payloads over 64 KiB are rejected. Clients that add unsupported fields may need a minimal HTTP payload. Streaming passes through. The proxy checks text inputs only. It does not inspect responses, execute tools, stop clients from bypassing the proxy or guarantee detection. It is for local development on a trusted machine.

Per-request stderr events report detector IDs, decision, route and check time for supported requests. They omit bodies and credentials. Use synthetic test data. A false positive can block useful content and unmatched sensitive content may reach the provider. Keep the service on loopback and stop with Ctrl+C.

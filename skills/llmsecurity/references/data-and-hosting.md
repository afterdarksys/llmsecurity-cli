# Local data and GPU hosting

Use Python 3.11 or newer. The Node CLI invokes python3 from PATH. For model downloads install huggingface_hub in that environment. Use a read-only HF_TOKEN environment variable only for repositories requiring it. Review model terms and permissions before hosting.

## Document inventory

```sh
adllmsec data ./documents > scan.json
adllmsec data ./documents --export ./filtered > export.json
```

Keep reports outside the source. Open either file under Resources → Data protection. The read-only MCP tool data_inventory takes a path and produces the same scan summary. In the platform checkout use python3 -m workers.data_security.cli ./documents --summary or add --export ./filtered.

The report counts files encountered outside ignored dependency, build and VCS directories. Detection covers UTF-8 text, Markdown, HTML, CSV, JSON/JSONL and YAML up to 1,000,000 bytes each. Unsupported files and file symlinks are skipped. Directory symlinks are not followed. Errors include unreadable directories, so they may exceed the number of files. Categories count each flagged document once per category. Exit 0 means complete without findings, 1 means findings or skips, 2 means an error or no scanned documents. Check the exit status before consuming an export. Discard partial directories on failure.

Export copies unchanged bytes of unflagged documents into a new private directory with numbered txt names. Treat all copies as untrusted text. Only ingest the filtered directory. Detection can miss sensitive material. Originals are never redacted or quarantined. To locate findings locally use the existing scan_rag_source tool, whose detailed results include paths and partial samples. Keep detailed reports private.

## Inspect a local model

Run `adllmsec model inspect ./model` before loading an unfamiliar directory. It reports relative paths for code, possible pickle formats, symlinks and unexpected files. Keep this output local. A flagged layout stops deeper checks. For a supported layout it checks metadata and any included manifest. This is a file policy check and does not execute the model.

## Stage a model

```sh
adllmsec model plan org/model
adllmsec model pull org/model ./bundle --revision "$COMMIT" --max-gib 32
adllmsec model verify ./bundle --sha256 "$MANIFEST_SHA256"
adllmsec vast stage ./bundle --sha256 "$MANIFEST_SHA256" --instance "$INSTANCE_ID"
```

Use the full commit from plan and preserve manifest_sha256 from pull separately in trusted storage. The size cap applies to selected files. Allow space for both Hub cache and copy. Only conventional root model.safetensors or numbered shards and selected tokenizer/config files are supported. Python code and pickle weights are excluded. The helper checks file sizes, shard names, basic header structure, custom-loader settings and available LFS weight digests. It does not establish model behavior, license compliance, tensor validity or publisher trust. Verify without --sha256 checks internal consistency only.

Stage uses the same vastai show instances --raw lookup as ADS Model Maker. Configure the Vast CLI locally or replace --instance with --host user@host --port 12345 from the existing provider. Verify the SSH key independently and provision known_hosts beforehand. The instance requires SSH, writable /workspace and Python 3.11+. It receives the selected files and manifest via SCP and runs the verifier over SSH. Inspect /workspace for partial uploads after a failure. No rental or deletion is performed.

Add --serve to stage only on a trusted, isolated GPU instance with compatible vLLM installed. This starts a foreground server after remote verification. The server binds to loopback on port 8000 without application authentication. Use only on a dedicated instance, restrict access and connect through an SSH tunnel.

```sh
ssh -N -L 127.0.0.1:18000:127.0.0.1:8000 -p "$SSH_PORT" "$SSH_USER_HOST"
```

Stop the serving process and manage instance billing through the existing fleet tools. The helper does not select GPU capacity or guarantee compatibility with a specific model.

See [Hub downloads](https://huggingface.co/docs/huggingface_hub/en/guides/download), [Vast SSH](https://docs.vast.ai/guides/instances/connect/ssh) and [vLLM serve](https://docs.vllm.ai/en/latest/cli/serve/).

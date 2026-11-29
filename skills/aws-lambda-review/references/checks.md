# lambda_audit.py checks

| Check | Severity | Notes |
| --- | --- | --- |
| `lambda.deprecated_runtime` | high | Runtime past AWS deprecation: no patches, then function updates are blocked |
| `lambda.runtime_ending` | medium | Deprecated recently or close to it; verify the date |
| `lambda.secret_in_env` | high | Variable names that look like secrets (`*_PASSWORD`, `*_TOKEN`, `*_API_KEY`, `*SECRET*`, `DSN`...). Names ending in `_ARN`, `_NAME`, `_ID`, `_PARAM`, `_SECRET_ID`, `_PATH` are ignored because they usually point to a secret |
| `lambda.env_error` | high | Environment could not be decrypted (KMS key policy, deleted key) |
| `lambda.failed_state` | high | `State` or `LastUpdateStatus` is Failed |
| `lambda.public_invoke` | high | Resource policy allows any principal without `aws:SourceArn`/`aws:SourceAccount` |
| `lambda.public_url` | medium | Function URL with `AuthType NONE` (fine for webhooks that verify signatures) |
| `lambda.service_no_source` | medium | Service principal (s3, sns, events) without source condition: confused deputy |
| `lambda.single_subnet` | medium | VPC function in one subnet |
| `lambda.max_timeout` | low | 900 s timeout |
| `lambda.no_dlq` | low | Only matters for asynchronous invocations (S3, SNS, EventBridge, async invoke) |
| `lambda.debug_logs` | low | Advanced logging level DEBUG/TRACE |
| `lambda.default_timeout`, `lambda.min_memory`, `lambda.x86`, `lambda.no_tracing`, `lambda.ephemeral`, `lambda.no_role` | info | Tuning hints |

## Runtime list

The lists in the script were reviewed in November 2026 against the
[Lambda runtimes page](https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html).
AWS publishes deprecation dates months ahead; when in doubt, check the page and update the
`DEPRECATED` / `ENDING_SOON` sets (a good first contribution).

Supported targets to recommend: the newest Python, Node.js LTS, Java LTS, .NET LTS and
`provided.al2023` for custom runtimes (Go, Rust).

## Not visible in list-functions

- Reserved and provisioned concurrency: `aws lambda get-function-concurrency`,
  `aws lambda list-provisioned-concurrency-configs`
- Event source mappings (SQS batch size, `ReportBatchItemFailures`, maximum concurrency):
  `aws lambda list-event-source-mappings --function-name NAME`
- Async config (retry attempts, max event age, destinations):
  `aws lambda get-function-event-invoke-config --function-name NAME`
- Function URL auth type: `aws lambda get-function-url-config --function-name NAME`

Ask for these when the finding depends on them.

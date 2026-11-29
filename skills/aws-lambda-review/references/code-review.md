# Lambda handler code review

## Performance and cost

- Create SDK clients, DB connections and config **outside** the handler (init phase), reuse
  them across invocations.
- Load secrets once and cache (Parameters and Secrets Lambda Extension, Powertools
  Parameters utility) instead of calling Secrets Manager on every request.
- Set timeouts on every outbound call (HTTP, DB) shorter than the function timeout, so the
  code can return a clean error instead of being killed.
- Tune memory with AWS Lambda Power Tuning; more memory also means more CPU.
- Package size: drop dev dependencies; use layers for shared libraries; for Node.js bundle
  with esbuild; for Python avoid shipping boto3 unless you pin a newer version.
- Cold starts: SnapStart (Java, Python, .NET) or provisioned concurrency only where latency
  matters; avoid heavy frameworks at import time.

## Reliability

- Triggers like SQS, SNS, EventBridge, S3 and Kinesis deliver **at least once**: make the
  handler idempotent (idempotency key in DynamoDB with a conditional write, or Powertools
  Idempotency).
- SQS: return `batchItemFailures` with `ReportBatchItemFailures` enabled so one bad message
  does not retry the whole batch; set a DLQ on the queue (redrive policy), not on the function.
- Async invocations: configure `MaximumRetryAttempts`, `MaximumEventAgeInSeconds` and an
  on-failure destination.
- API Gateway REST APIs have a 29 s integration timeout by default; long work belongs in a
  queue or Step Functions.
- Do not catch and swallow exceptions; re-raise so Lambda records an error and retries.

## Security

- Never log full events if they contain tokens, cookies or personal data; mask fields.
- Validate input (API events are user input); do not build shell commands or SQL from it.
- Webhooks on function URLs: verify the provider signature over the raw body with a
  constant-time compare before doing anything.
- One execution role per function, scoped to its resources.
- `/tmp` persists between invocations of the same environment: do not leave other users'
  data there.

## Observability

- Structured JSON logs (Lambda advanced logging controls, or Powertools Logger) with a
  correlation id.
- Metrics with Embedded Metric Format instead of `PutMetricData` calls.
- X-Ray or OpenTelemetry tracing for request-path functions.

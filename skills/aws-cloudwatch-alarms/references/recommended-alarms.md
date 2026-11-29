# Recommended alarms

Defaults used by `cw_alarms.py generate`. Thresholds are starting points; tune them with a
week of real data (`aws cloudwatch get-metric-statistics` or the console graph).

| Resource | Metric | Statistic | Alarm when | Period x evals | Missing data |
| --- | --- | --- | --- | --- | --- |
| Lambda | `Errors` | Sum | >= 1 | 5 min x 1 | notBreaching |
| Lambda | `Throttles` | Sum | >= 1 | 5 min x 1 | notBreaching |
| Lambda | `Duration` | p95 | >= 80% of timeout | 5 min, 2 of 3 | notBreaching |
| ALB | `HTTPCode_ELB_5XX_Count` | Sum | >= 10 | 5 min x 1 | notBreaching |
| ALB | `HTTPCode_Target_5XX_Count` | Sum | >= 10 | 5 min x 1 | notBreaching |
| ALB | `TargetResponseTime` | p95 | >= 1 s | 5 min, 2 of 3 | notBreaching |
| API Gateway (REST) | `5XXError` | Sum | >= 5 | 5 min x 1 | notBreaching |
| API Gateway (REST) | `Latency` | p95 | >= 2000 ms | 5 min, 2 of 3 | notBreaching |
| RDS | `CPUUtilization` | Average | >= 80% | 5 min x 3 | missing |
| RDS | `FreeStorageSpace` | Minimum | <= 10 GiB | 5 min x 1 | missing |
| RDS | `FreeableMemory` | Minimum | <= 256 MiB | 5 min x 3 | missing |
| SQS | `ApproximateAgeOfOldestMessage` | Maximum | >= 300 s | 5 min x 1 | notBreaching |
| SQS DLQ | `ApproximateNumberOfMessagesVisible` | Maximum | >= 1 | 5 min x 1 | notBreaching |
| EC2 | `StatusCheckFailed` | Maximum | >= 1 | 1 min x 2 | breaching |
| EC2 | `CPUUtilization` | Average | >= 90% | 5 min x 3 | missing |
| DynamoDB | `ReadThrottleEvents` / `WriteThrottleEvents` / `SystemErrors` | Sum | >= 1 | 5 min x 1 | notBreaching |

## Why these

- **Errors and 5xx** are what users feel. Alarm on counts for low-traffic services and on
  rates for busy ones (below), or a busy service pages on every single failure.
- **Latency p95/p99**, not Average: averages hide the slow tail.
- **Lambda duration near timeout** warns before timeouts become errors.
- **SQS age of oldest message** catches stuck consumers better than queue depth.
- **Any DLQ message** is a failed job someone must look at.
- **Capacity running out** (storage, memory) gives time to act before an outage.
- `TreatMissingData`: error metrics publish no data when nothing fails, so `notBreaching`;
  capacity metrics that vanish mean something is wrong, so `missing` or `breaching`.

## Error rate with metric math (busy services)

```yaml
OrdersApiErrorRate:
  Type: AWS::CloudWatch::Alarm
  Properties:
    AlarmName: prod-lambda-orders-api-error-rate
    ComparisonOperator: GreaterThanOrEqualToThreshold
    Threshold: 2          # percent
    EvaluationPeriods: 3
    DatapointsToAlarm: 2
    TreatMissingData: notBreaching
    AlarmActions: [!Ref AlarmTopicArn]
    Metrics:
      - Id: rate
        Expression: "100 * errors / MAX([errors, invocations])"
        Label: error rate %
      - Id: errors
        ReturnData: false
        MetricStat:
          Metric: {Namespace: AWS/Lambda, MetricName: Errors, Dimensions: [{Name: FunctionName, Value: orders-api}]}
          Period: 300
          Stat: Sum
      - Id: invocations
        ReturnData: false
        MetricStat:
          Metric: {Namespace: AWS/Lambda, MetricName: Invocations, Dimensions: [{Name: FunctionName, Value: orders-api}]}
          Period: 300
          Stat: Sum
```

The audit's coverage check also counts metrics used inside metric math alarms.

## Keep it humane

- Page only for user-facing symptoms; send capacity warnings to a ticket queue.
- Every alarm description says what it means and links a runbook.
- Composite alarms can suppress child alarms during a known incident or deployment.
- Delete alarms for deleted resources (they sit in INSUFFICIENT_DATA forever).
- CloudWatch alarm pricing is per alarm metric per month; high-resolution alarms cost more.

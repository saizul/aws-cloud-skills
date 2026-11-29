# Inventory format for cw_alarms.py

A JSON object; every key is optional. Items are either a name string or an object with
`name` plus per-resource settings.

| Key | Item name is | Settings |
| --- | --- | --- |
| `lambda` | function name | `timeout_seconds` (default 3) for the p95 duration alarm |
| `alb` | the `LoadBalancer` dimension: `app/NAME/ID` (the part of the ARN after `loadbalancer/`) | - |
| `apigateway` | REST API name (`ApiName` dimension) | - |
| `rds` | DB instance identifier | `free_storage_gb` (default 10) |
| `sqs` | queue name | `max_age_seconds` (default 300) |
| `sqs_dlq` | dead-letter queue name | - |
| `ec2` | instance id | - |
| `dynamodb` | table name | - |
| `sns_topic_arn` | default for the template's `AlarmTopicArn` parameter | - |

Any item can override thresholds by metric name: `{"name": "x", "thresholds": {"Errors": 5}}`.

## Building it from CLI output

```bash
aws lambda list-functions --query 'Functions[].{name:FunctionName,timeout_seconds:Timeout}' > lambda.json
aws elbv2 describe-load-balancers --query 'LoadBalancers[?Type==`application`].LoadBalancerArn' --output text \
  | tr '\t' '\n' | sed 's#.*loadbalancer/##'
aws rds describe-db-instances --query 'DBInstances[].DBInstanceIdentifier'
aws sqs list-queues --query 'QueueUrls' | sed 's#.*/##'
```

Paste the results into the matching keys. Leave out resources nobody would act on.

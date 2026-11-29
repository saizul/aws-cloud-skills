# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | yes |

## What counts as a vulnerability

These skills are run by AI agents against real AWS accounts, so unsafe guidance is treated
like a code vulnerability:

- A script that prints a secret value (Lambda environment variable values, template
  literals, parameter defaults) instead of only its name and location
- A script that makes network calls, calls AWS APIs, or writes files it was not asked to
- Command or code injection: crafted JSON, CSV or YAML that makes a script execute something
- A `SKILL.md` workflow that tells the agent to change, delete or expose AWS resources, or
  to ask for credentials, without the user's explicit confirmation
- Security advice that is wrong in a way that leaves users exposed, e.g. a policy snippet
  that grants more than it says, or a check that reports a public bucket as private

A check that misses a problem (false negative) is a normal bug: please open an issue.

## Reporting

Please **do not** open a public issue. Use
[GitHub private vulnerability reporting](https://github.com/saizul/aws-cloud-skills/security/advisories/new)
with the affected skill, version, impact and steps to reproduce. Remove real account ids,
ARNs, hostnames and secrets from examples.

You will get an answer within 5 working days. Fixes are released as soon as possible and
credited in the changelog unless you prefer otherwise.

Vulnerabilities in AWS services themselves should be reported to AWS
(https://aws.amazon.com/security/vulnerability-reporting/), not here.

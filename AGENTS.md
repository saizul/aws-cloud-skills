# AGENTS.md

Guidance for Codex CLI and other coding agents that use or work on this repository.

## Using the skills

The skills live in `skills/<name>/SKILL.md` and follow the Agent Skills format. Codex
discovers them when they are copied to `~/.agents/skills/` or `.agents/skills/` (see
README "Install"). If you are reading this file inside the repository instead:

1. Pick the skill whose `description` matches the user's request:

   | Request is about | Skill |
   | --- | --- |
   | IAM policies, roles, trust policies, least privilege, GitHub Actions OIDC | `aws-iam-policy-review` |
   | S3 bucket public access, bucket policies, ACLs, encryption, versioning | `aws-s3-bucket-security` |
   | AWS bill, Cost Explorer CSV, savings, NAT/data transfer cost, Savings Plans | `aws-cost-reduction` |
   | CloudWatch alarms, alerting, INSUFFICIENT_DATA, noisy alarms | `aws-cloudwatch-alarms` |
   | Lambda configuration, runtimes, env var secrets, timeouts, function URLs | `aws-lambda-review` |
   | Security groups, open ports, SSH/RDP exposure, VPC flow logs | `aws-vpc-security-groups` |
   | CloudFormation, SAM, CDK templates, change sets | `aws-iac-template-review` |
   | Backups, AWS Backup plans, RPO/RTO, disaster recovery | `aws-backup-dr-plan` |

2. Read that `SKILL.md` completely and follow its Workflow section in order.
3. Paths such as `scripts/x.py`, `references/y.md` and `assets/z.json` are relative to the
   skill folder. `${CLAUDE_SKILL_DIR}` in the text means that folder; Codex does not expand it.
4. Read files in `references/` only when a workflow step points to them.

## Safety rules (apply to every skill)

- The scripts are read-only and work on saved files. Never ask the user for access keys,
  secret keys or session tokens, and never put them in commands, files or chat.
- Do not run AWS CLI commands that change anything (`put-*`, `create-*`, `delete-*`,
  `modify-*`, `authorize-*`, `revoke-*`, `update-*`, `attach-*`, `detach-*`). Show the exact
  command or IaC diff, explain the impact and rollback, and let the user run it.
- Read-only collection commands (`describe-*`, `get-*`, `list-*`) are for the user to run
  with their own credentials; you may suggest them.
- Never print secret values found in inputs (Lambda environment variables, template
  literals, parameter defaults). The scripts report names and locations only; keep it that
  way when summarising. Tell the user to rotate anything exposed.
- Warn before irreversible steps (deleting volumes or snapshots, AWS Backup Vault Lock in
  compliance mode, removing the only route to a production system).
- Exports can contain account ids, ARNs and internal names. Quote only what is needed.

## Working on this repository

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
python tools/validate_skills.py   # frontmatter, sections, links, marketplace listing
ruff check . && ruff format --check .
pytest
```

- Scripts: Python 3.8+ standard library only (PyYAML is optional for YAML templates),
  `#!/usr/bin/env python3`, `argparse` with `--help`, `--json` where output is structured,
  exit 0/1/2 (ok / findings / error). No network calls.
- Scripts must stay standalone (one file each, no shared module) so a single skill folder
  can be copied on its own.
- Every script needs tests in `tests/test_<skill_with_underscores>.py` with fixtures in
  `tests/fixtures/<area>/`. Use AWS documentation account ids (`111122223333`,
  `444455556666`), `example.com`, documentation IP ranges and fake secrets built from
  pieces so secret scanners do not match them.
- SKILL.md `description`: max 1024 characters, contains "Use when", and must not contain
  `": "` or `" #"` (the validator rejects them because they break plain YAML scalars).
- Keep each `SKILL.md` under 400 lines; move detail to `references/`.
- A new skill must be added to `.claude-plugin/marketplace.json` (`plugins[0].skills`), the
  README table, the table above and `CHANGELOG.md`. The validator enforces the manifest.

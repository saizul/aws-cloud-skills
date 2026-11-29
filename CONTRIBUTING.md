# Contributing to aws-cloud-skills

Thank you for helping! New checks, new skills, fixes, fixtures from real (redacted) AWS
exports and clearer docs are all welcome.

- [Ways to contribute](#ways-to-contribute)
- [Good first issues](#good-first-issues)
- [Development setup](#development-setup)
- [Repository layout](#repository-layout)
- [Write a new skill](#write-a-new-skill)
- [Quality bar](#quality-bar)
- [Pull request process](#pull-request-process)

## Ways to contribute

| Size | Idea |
| --- | --- |
| 10 minutes | Fix a typo, clarify a workflow step, update a deprecated runtime date |
| 30 minutes | Add a fixture that triggers a false positive or a missed finding |
| 1-2 hours | Add a check to an existing script (see below) |
| Half a day | Write a new skill from the template |

Comment on an issue before you start so nobody else picks the same one.

## Good first issues

Each of these is self-contained and touches one script and its test file.

1. **aws-lambda-review: refresh the runtime lists.** Compare `DEPRECATED` and
   `ENDING_SOON` in `lambda_audit.py` with the AWS Lambda runtimes page and add a test for
   each change.
2. **aws-iam-policy-review: `iam.passrole_no_service`.** Report `low` when `iam:PassRole`
   is scoped to ARNs but has no `iam:PassedToService` condition.
3. **aws-iam-policy-review: `--baseline` file.** Accept a JSON file of accepted findings
   (check + policy + statement) and report only new ones, for gradual adoption in CI.
4. **aws-s3-bucket-security: website configuration.** Read `get-bucket-website` output
   (`website.json`) and explain that the website endpoint is HTTP-only and needs a public
   policy; suggest CloudFront + OAC.
5. **aws-s3-bucket-security: Object Lock.** Read `get-object-lock-configuration` and
   report backup buckets without Object Lock as `info`.
6. **aws-cost-reduction: `--group-by-period quarter`.** Roll monthly data up to quarters
   and compare the last two quarters.
7. **aws-cloudwatch-alarms: ECS service alarms.** Add `ecs` to the catalog (CPU and memory
   utilisation with `ClusterName` + `ServiceName` dimensions) with tests for both
   subcommands.
8. **aws-vpc-security-groups: egress review flag.** Add `--strict-egress` to report
   all-traffic egress on groups whose name contains `db` or `data`.
9. **aws-vpc-security-groups: network ACLs.** Read `describe-network-acls` and report
   inbound allow-all entries before deny entries.
10. **aws-iac-template-review: `AWS::Serverless::Function`.** Apply the Lambda runtime and
    environment checks to SAM function resources.
11. **aws-iac-template-review: ElastiCache and OpenSearch encryption.** Check
    `AtRestEncryptionEnabled` / `TransitEncryptionEnabled` and
    `EncryptionAtRestOptions` / `NodeToNodeEncryptionOptions`.
12. **aws-backup-dr-plan: `ScheduleExpressionTimezone`.** Show the timezone in the schedule
    finding and accept it in the plan JSON.
13. **New skill: `aws-account-baseline`** (see the roadmap in the README).

## Development setup

```bash
git clone https://github.com/saizul/aws-cloud-skills.git
cd aws-cloud-skills
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt

python tools/validate_skills.py   # SKILL.md frontmatter, sections, links, marketplace listing
ruff check . && ruff format --check .
pytest
```

PyYAML is optional; without it the YAML template tests are skipped.

To try your changes in Claude Code, either copy a skill to `~/.claude/skills/` or add your
checkout as a local marketplace:

```bash
claude plugin marketplace add ./aws-cloud-skills
claude plugin install aws-cloud-skills@aws-cloud-skills
```

For Codex, copy the skill folder to `~/.agents/skills/`.

## Repository layout

```
.claude-plugin/
  marketplace.json      marketplace + plugin entry listing every skill
  plugin.json           plugin manifest (name, version, author)
skills/<name>/
  SKILL.md              frontmatter + workflow (the part agents read)
  scripts/*.py          standalone helpers, Python 3.8+ stdlib only
  references/*.md       detail loaded on demand
  assets/               templates and examples to copy
templates/skill/        copy this to start a new skill
tests/
  test_<skill>.py       one test module per skill
  fixtures/<area>/      saved CLI output, CSV exports and templates (good and bad)
tools/validate_skills.py
```

## Write a new skill

1. Open a "New skill proposal" issue first so we can agree on scope.
2. Copy the template:
   ```bash
   cp -r templates/skill skills/aws-my-skill
   mv skills/aws-my-skill/scripts/your_script.py skills/aws-my-skill/scripts/my_check.py
   ```
3. Edit `SKILL.md`:
   - `name` equals the folder name: lowercase letters, digits, single hyphens, max 64 chars.
   - `description` (max 1024 chars) says **what** it does with concrete keywords and **when**
     to use it, starting the second part with "Use when ...". This text decides whether
     the agent picks the skill, so list the phrases and error messages users actually type.
     Do not use `": "` or `" #"` in it (the validator rejects both); use a dash instead.
   - Required sections: `## When to use`, `## When not to use`, `## Workflow`, `## Output`.
   - Workflow steps are imperative and numbered, with exact commands, decision points and
     the point where the agent must stop and let the user apply a change.
   - Keep it under 400 lines; move tables, snippets and long configs to `references/`.
4. Write the script: `argparse` with a useful `--help`, `--json` output, exit codes
   0 (ok) / 1 (findings) / 2 (error), read-only, **no network and no AWS SDK calls**, never
   print secret values. Accept the shapes the AWS CLI actually prints (for example both
   `{"Functions": [...]}` and a single configuration).
5. Add `tests/test_aws_my_skill.py` with fixtures in `tests/fixtures/<area>/`. Cover a bad
   input, a good input with no findings, edge cases and the CLI exit codes.
6. Add the skill to `.claude-plugin/marketplace.json` (`plugins[0].skills`), the README
   skills table, the table in `AGENTS.md`, the bug report dropdown and `CHANGELOG.md`
   under "Unreleased".
7. Run the validator, ruff and pytest.

## Quality bar

- **Grounded in real AWS output.** Field names must match what the AWS CLI returns. When
  you add a check, add a fixture made from real (redacted) output that shows it.
- **Safety first.** A skill must never tell the agent to change resources, ask for keys or
  run mutating CLI commands without showing the change and getting confirmation.
- **Deterministic where it matters.** If a step is "parse this JSON and find X", write a
  script and test it instead of relying on the model reading a 5,000-line export.
- **Low false positives.** If a check is often wrong, make it `info` or drop it, and
  document known false positives in the skill's references.
- **Fake data only.** Use AWS documentation account ids (`111122223333`), `example.com`
  and fake secrets built from pieces in test code so secret scanners do not match them.

## Pull request process

1. Fork, create a branch, make focused commits.
2. Make sure CI passes locally (validator, ruff, pytest).
3. Fill in the pull request template.
4. A maintainer reviews within a few days. Small, focused pull requests are merged fastest.

By contributing you agree that your contributions are licensed under the MIT License.

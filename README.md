
# Cloud IAM Auditor

A defensive, academic cloud-security project that audits AWS IAM identities and policies, identifies selected access-control risks, calculates a transparent prioritisation score, and exports JSON/CSV reports.

## Features

- Offline demo mode with synthetic IAM identities and policies.
- Optional AWS IAM inventory scan using Boto3 and the local AWS credential chain.
- Checks for broad wildcard permissions, AdministratorAccess attachment, missing MFA, old/inactive access keys, and stale console/key usage.
- Dashboard with severity summaries and remediation guidance.
- JSON and CSV report export.
- AWS collection is read-only: the application does not change users, policies, keys, MFA devices, or roles.

## Requirements

- Python 3.10+
- For AWS mode only: AWS CLI configured with an authorised profile and read-only IAM permissions.

## Run locally

```bash
python -m venv .venv
# macOS/Linux:
source .venv/bin/activate
# Windows PowerShell:
# .venv\Scripts\Activate.ps1

pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000` and run **Demo inventory** first. Demo mode requires no AWS account or internet access after dependencies are installed.

## Run an AWS scan

1. Configure the AWS CLI using a named profile or the default profile. Do not paste access keys into the application or source files.
2. Attach a narrowly scoped read-only policy equivalent to `data/aws_read_only_policy.json` to the scanning principal. AWS IAM may require additional list/get permissions if you extend the collector.
3. Run the app and select **AWS account (read-only scan)**. Enter the AWS CLI profile name if using a named profile.
4. Verify the account ID shown in the report before sharing results.

The AWS collector calls IAM list/get operations and STS `GetCallerIdentity`. It does not call write or mutation APIs. Review the source code and permissions before running it in any account.

## Project rules

| Rule | Meaning | Default severity |
|---|---|---|
| IAM001 | Allowed `Action: "*"` | Critical |
| IAM002 | Allowed `Resource: "*"` without wildcard Action | High |
| IAM003 | AWS `AdministratorAccess` policy attached | Critical |
| IAM004 | IAM user has no registered MFA device | High |
| IAM005 | Inactive access key exists | Low |
| IAM006 | Console password use older than threshold | Medium |
| IAM007 | Sensitive IAM/role-management action appears in an Allow statement | High |
| IAM008 | Access key older than threshold | Medium |
| IAM009 | Active access key has no recorded last-use timestamp | Medium |
| IAM010 | Active access key last used beyond inactivity threshold | Medium |

Thresholds can be changed with `KEY_AGE_DAYS` and `INACTIVE_DAYS` environment variables. The default is 90 days.

## Scoring

The score starts at 100 and subtracts finding weights (Critical 10, High 7, Medium 4, Low 1), capped at 100 penalty points. It is a project-specific heuristic for prioritisation, not a formal AWS score, compliance certification, or proof of security. Findings can overlap because one configuration can trigger multiple rules.

## Important limitations

- This is an educational baseline, not a replacement for AWS IAM Access Analyzer, AWS Security Hub, a professional audit, or a full CSPM product.
- It analyses selected identity and policy signals; it does not fully evaluate every AWS policy feature, including all condition logic, permission boundaries, service control policies, resource policies, session policies, trust-policy attack paths, or effective permissions across every AWS service.
- `Resource: "*"` is not inherently unsafe for every AWS action. The rule is a review signal, and severity must be interpreted in context.
- The demo inventory is synthetic. Demo findings are not evidence about a real cloud account.
- Access-key last-used data may be unavailable or delayed. Never deactivate a key solely because this tool reports it as unused; verify application dependencies first.
- Use AWS scans only on accounts you own or are explicitly authorised to assess. Start with read-only access.

## Suggested academic evaluation

1. Run the demo scan and record expected findings.
2. Modify synthetic policies to add/remove wildcard actions and compare results.
3. Test MFA and key-age boundary conditions.
4. Run unit tests with `python -m pytest` after installing pytest.
5. If authorised, compare results against AWS IAM Access Analyzer or a manual review.
6. Report false positives, false negatives, limitations, and future improvements.

## Architecture

Browser -> Flask routes -> AWS collector or demo inventory -> IAM analyser/rules -> risk summary -> JSON/CSV report.

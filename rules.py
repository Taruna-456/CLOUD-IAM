
"""Rule definitions and policy inspection helpers for defensive IAM auditing."""
from datetime import datetime, timezone

SEVERITY_POINTS = {"Critical": 10, "High": 7, "Medium": 4, "Low": 1, "Info": 0}
SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}

DANGEROUS_ACTIONS = {
    "iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile",
    "iam:AttachUserPolicy", "iam:AttachRolePolicy", "iam:AttachGroupPolicy",
    "iam:PutUserPolicy", "iam:PutRolePolicy", "iam:PutGroupPolicy",
    "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion",
    "iam:PassRole", "iam:CreateRole", "iam:UpdateAssumeRolePolicy",
    "sts:AssumeRole",
}

def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]

def inspect_policy(policy, identity_name, identity_type="User", source="policy"):
    """Return policy-related findings. Handles AWS policy Statement object or list."""
    findings = []
    if not isinstance(policy, dict):
        return findings

    statements = _as_list(policy.get("Statement"))
    for index, statement in enumerate(statements, start=1):
        if not isinstance(statement, dict) or statement.get("Effect", "Allow") != "Allow":
            continue

        actions = _as_list(statement.get("Action"))
        resources = _as_list(statement.get("Resource"))
        action_wildcard = any(a == "*" for a in actions)
        resource_wildcard = any(r == "*" for r in resources)

        if action_wildcard:
            findings.append({
                "rule_id": "IAM001", "severity": "Critical",
                "title": "Wildcard action permission",
                "identity": identity_name, "identity_type": identity_type,
                "details": f"{source}, statement {index}, allows Action '*'.",
                "recommendation": "Replace '*' with only the API actions required by the workload."
            })
        elif resource_wildcard:
            findings.append({
                "rule_id": "IAM002", "severity": "High",
                "title": "Wildcard resource scope",
                "identity": identity_name, "identity_type": identity_type,
                "details": f"{source}, statement {index}, allows access to Resource '*'.",
                "recommendation": "Restrict the policy to specific resource ARNs where supported."
            })

        if any(a in DANGEROUS_ACTIONS or a == "*" for a in actions):
            findings.append({
                "rule_id": "IAM007", "severity": "High",
                "title": "Sensitive IAM or role-management action",
                "identity": identity_name, "identity_type": identity_type,
                "details": f"{source}, statement {index}, includes potentially sensitive actions: "
                           f"{', '.join(str(a) for a in actions[:8])}.",
                "recommendation": "Review whether these actions are necessary and constrain them by resource and conditions."
            })
    return findings

def age_in_days(when, now=None):
    if not when:
        return None
    if isinstance(when, str):
        try:
            when = datetime.fromisoformat(when.replace("Z", "+00:00"))
        except ValueError:
            return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    now = now or datetime.now(timezone.utc)
    return max(0, (now - when).days)

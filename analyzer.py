
"""IAM inventory analysis and risk scoring."""
from datetime import datetime, timezone
from .rules import inspect_policy, age_in_days, SEVERITY_POINTS, SEVERITY_ORDER

def _iso(value):
    if isinstance(value, datetime):
        return value.isoformat()
    return value

def analyze_inventory(inventory, key_age_days=90, inactive_days=90):
    findings = []
    users = inventory.get("users", [])
    roles = inventory.get("roles", [])

    for user in users:
        name = user.get("UserName", "unknown")
        policies = user.get("AttachedPolicies", []) + user.get("InlinePolicies", [])
        policy_names = [p.get("PolicyName", "") for p in policies]

        if any(p.lower() == "administratoraccess" for p in policy_names):
            findings.append({
                "rule_id": "IAM003", "severity": "Critical",
                "title": "AdministratorAccess policy attached",
                "identity": name, "identity_type": "User",
                "details": "The user has the AWS managed AdministratorAccess policy attached.",
                "recommendation": "Replace broad administrative access with a narrowly scoped role or policy."
            })

        if not user.get("MFADevices"):
            findings.append({
                "rule_id": "IAM004", "severity": "High",
                "title": "User has no MFA device",
                "identity": name, "identity_type": "User",
                "details": "No MFA device is registered for this IAM user.",
                "recommendation": "Enable MFA, prioritising privileged and human interactive accounts."
            })

        last_login = user.get("PasswordLastUsed")
        if last_login:
            days = age_in_days(last_login)
            if days is not None and days >= inactive_days:
                findings.append({
                    "rule_id": "IAM006", "severity": "Medium",
                    "title": "Console account appears inactive",
                    "identity": name, "identity_type": "User",
                    "details": f"Last console password use was {days} days ago.",
                    "recommendation": "Confirm ownership and business need; disable or remove access if no longer required."
                })

        for key in user.get("AccessKeys", []):
            key_id = key.get("AccessKeyId", "unknown")
            created_days = age_in_days(key.get("CreateDate"))
            used_days = age_in_days(key.get("LastUsedDate"))
            if key.get("Status") == "Inactive":
                findings.append({
                    "rule_id": "IAM005", "severity": "Low",
                    "title": "Inactive access key exists",
                    "identity": name, "identity_type": "User",
                    "details": f"Access key {key_id} is marked Inactive.",
                    "recommendation": "Verify it is no longer needed and delete it through an approved change process."
                })
            elif created_days is not None and created_days >= key_age_days:
                findings.append({
                    "rule_id": "IAM008", "severity": "Medium",
                    "title": "Access key is older than policy threshold",
                    "identity": name, "identity_type": "User",
                    "details": f"Access key {key_id} was created {created_days} days ago.",
                    "recommendation": "Review usage and rotate the key using a controlled, zero-downtime process."
                })
            if key.get("Status") == "Active" and not key.get("LastUsedDate"):
                findings.append({
                    "rule_id": "IAM009", "severity": "Medium",
                    "title": "Active access key has no recorded use",
                    "identity": name, "identity_type": "User",
                    "details": f"Access key {key_id} has no recorded last-used timestamp.",
                    "recommendation": "Confirm whether the key is required; deactivate only after validating dependent workloads."
                })
            elif key.get("Status") == "Active" and used_days is not None and used_days >= inactive_days:
                findings.append({
                    "rule_id": "IAM010", "severity": "Medium",
                    "title": "Access key appears unused",
                    "identity": name, "identity_type": "User",
                    "details": f"Access key {key_id} was last used {used_days} days ago.",
                    "recommendation": "Confirm ownership and workload dependency, then rotate or deactivate through change control."
                })

        for policy in policies:
            doc = policy.get("PolicyDocument")
            if doc:
                findings.extend(inspect_policy(doc, name, "User", policy.get("PolicyName", "policy")))

    for role in roles:
        name = role.get("RoleName", "unknown")
        policies = role.get("AttachedPolicies", []) + role.get("InlinePolicies", [])
        for policy in policies:
            doc = policy.get("PolicyDocument")
            if doc:
                findings.extend(inspect_policy(doc, name, "Role", policy.get("PolicyName", "policy")))
            if policy.get("PolicyName", "").lower() == "administratoraccess":
                findings.append({
                    "rule_id": "IAM003", "severity": "Critical",
                    "title": "AdministratorAccess policy attached",
                    "identity": name, "identity_type": "Role",
                    "details": "The role has the AWS managed AdministratorAccess policy attached.",
                    "recommendation": "Restrict the role to the minimum actions and resources required."
                })

    # Remove exact duplicate findings that can arise from repeated policy paths.
    unique = {}
    for f in findings:
        key = (f["rule_id"], f["identity_type"], f["identity"], f["title"], f["details"])
        unique[key] = f
    findings = list(unique.values())
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 99), f["identity"]))
    counts = {s: sum(1 for f in findings if f["severity"] == s)
              for s in ["Critical", "High", "Medium", "Low", "Info"]}
    total_points = sum(SEVERITY_POINTS[f["severity"]] for f in findings)
    # A transparent, capped heuristic: it is a prioritisation score, not a compliance certification.
    score = max(0, 100 - min(100, total_points))
    return {
        "account_id": inventory.get("account_id", "unknown"),
        "source": inventory.get("source", "unknown"),
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "user_count": len(users), "role_count": len(roles),
        "finding_count": len(findings), "severity_counts": counts,
        "risk_score": score, "risk_label": (
            "Good" if score >= 90 else "Needs attention" if score >= 70 else
            "High risk" if score >= 40 else "Critical risk"
        ),
        "findings": findings
    }

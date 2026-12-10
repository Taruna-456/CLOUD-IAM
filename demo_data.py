
"""Synthetic IAM inventory for safe offline demonstration."""
from datetime import datetime, timedelta, timezone

NOW = datetime.now(timezone.utc)

def sample_inventory():
    return {
        "account_id": "123456789012",
        "source": "Demo data (synthetic; not a real AWS account)",
        "users": [
            {
                "UserName": "admin-demo", "Arn": "arn:aws:iam::123456789012:user/admin-demo",
                "CreateDate": (NOW - timedelta(days=420)).isoformat(),
                "PasswordLastUsed": (NOW - timedelta(days=2)).isoformat(),
                "MFADevices": [],
                "AttachedPolicies": [{"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}],
                "InlinePolicies": [],
                "AccessKeys": [{"AccessKeyId": "DEMOACCESSKEY0001", "Status": "Active",
                                "CreateDate": (NOW - timedelta(days=160)).isoformat(),
                                "LastUsedDate": (NOW - timedelta(days=120)).isoformat()}]
            },
            {
                "UserName": "employee-readonly", "Arn": "arn:aws:iam::123456789012:user/employee-readonly",
                "CreateDate": (NOW - timedelta(days=100)).isoformat(),
                "PasswordLastUsed": (NOW - timedelta(days=1)).isoformat(),
                "MFADevices": [{"SerialNumber": "demo-mfa"}],
                "AttachedPolicies": [{"PolicyName": "ReadOnlyAccess", "PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}],
                "InlinePolicies": [],
                "AccessKeys": []
            },
            {
                "UserName": "developer-demo", "Arn": "arn:aws:iam::123456789012:user/developer-demo",
                "CreateDate": (NOW - timedelta(days=210)).isoformat(),
                "PasswordLastUsed": None,
                "MFADevices": [{"SerialNumber": "demo-mfa-2"}],
                "AttachedPolicies": [{"PolicyName": "PowerUserAccess", "PolicyArn": "arn:aws:iam::aws:policy/PowerUserAccess"}],
                "InlinePolicies": [{"PolicyName": "CustomDeployPolicy", "PolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": ["iam:PassRole", "iam:CreateAccessKey"], "Resource": "*"}]
                }}],
                "AccessKeys": [{"AccessKeyId": "DEMOACCESSKEY0002", "Status": "Active",
                                "CreateDate": (NOW - timedelta(days=35)).isoformat(),
                                "LastUsedDate": None}]
            },
            {
                "UserName": "inactive-user", "Arn": "arn:aws:iam::123456789012:user/inactive-user",
                "CreateDate": (NOW - timedelta(days=500)).isoformat(),
                "PasswordLastUsed": (NOW - timedelta(days=180)).isoformat(),
                "MFADevices": [],
                "AttachedPolicies": [],
                "InlinePolicies": [],
                "AccessKeys": [{"AccessKeyId": "DEMOACCESSKEY0003", "Status": "Inactive",
                                "CreateDate": (NOW - timedelta(days=200)).isoformat(),
                                "LastUsedDate": None}]
            }
        ],
        "roles": [
            {
                "RoleName": "app-runtime-role",
                "Arn": "arn:aws:iam::123456789012:role/app-runtime-role",
                "AttachedPolicies": [],
                "InlinePolicies": [{"PolicyName": "RuntimePolicy", "PolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "*"}]
                }}]
            }
        ]
    }

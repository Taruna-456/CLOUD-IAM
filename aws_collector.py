
"""Read-only AWS IAM inventory collector. Uses the normal boto3 credential chain."""
import boto3
from botocore.exceptions import BotoCoreError, ClientError

def _policy_document(iam, policy_arn):
    try:
        meta = iam.get_policy(PolicyArn=policy_arn)["Policy"]
        version_id = meta["DefaultVersionId"]
        return iam.get_policy_version(PolicyArn=policy_arn, VersionId=version_id)["PolicyVersion"]["Document"]
    except (ClientError, BotoCoreError, KeyError):
        return None

def collect_aws_inventory(profile_name=None, region_name="us-east-1"):
    session = boto3.Session(profile_name=profile_name, region_name=region_name)
    iam = session.client("iam")
    sts = session.client("sts")
    account_id = sts.get_caller_identity()["Account"]
    inventory = {"account_id": account_id, "source": "AWS read-only API scan", "users": [], "roles": []}

    for page in iam.get_paginator("list_users").paginate():
        for user in page.get("Users", []):
            name = user["UserName"]
            record = {
                "UserName": name, "Arn": user.get("Arn"),
                "CreateDate": user.get("CreateDate"),
                "PasswordLastUsed": user.get("PasswordLastUsed"),
                "MFADevices": iam.list_mfa_devices(UserName=name).get("MFADevices", []),
                "AttachedPolicies": [], "InlinePolicies": [], "AccessKeys": []
            }
            for p in iam.list_attached_user_policies(UserName=name).get("AttachedPolicies", []):
                record["AttachedPolicies"].append({
                    "PolicyName": p["PolicyName"], "PolicyArn": p["PolicyArn"],
                    "PolicyDocument": _policy_document(iam, p["PolicyArn"])
                })
            for policy_name in iam.list_user_policies(UserName=name).get("PolicyNames", []):
                doc = iam.get_user_policy(UserName=name, PolicyName=policy_name).get("PolicyDocument")
                record["InlinePolicies"].append({"PolicyName": policy_name, "PolicyDocument": doc})
            for key in iam.list_access_keys(UserName=name).get("AccessKeyMetadata", []):
                key_record = {"AccessKeyId": key.get("AccessKeyId"), "Status": key.get("Status"),
                              "CreateDate": key.get("CreateDate"), "LastUsedDate": None}
                try:
                    used = iam.get_access_key_last_used(AccessKeyId=key["AccessKeyId"]).get("AccessKeyLastUsed", {})
                    key_record["LastUsedDate"] = used.get("LastUsedDate")
                    key_record["LastUsedService"] = used.get("ServiceName")
                except (ClientError, BotoCoreError):
                    pass
                record["AccessKeys"].append(key_record)
            inventory["users"].append(record)

    for page in iam.get_paginator("list_roles").paginate():
        for role in page.get("Roles", []):
            name = role["RoleName"]
            record = {"RoleName": name, "Arn": role.get("Arn"),
                      "AttachedPolicies": [], "InlinePolicies": []}
            for p in iam.list_attached_role_policies(RoleName=name).get("AttachedPolicies", []):
                record["AttachedPolicies"].append({
                    "PolicyName": p["PolicyName"], "PolicyArn": p["PolicyArn"],
                    "PolicyDocument": _policy_document(iam, p["PolicyArn"])
                })
            for policy_name in iam.list_role_policies(RoleName=name).get("PolicyNames", []):
                doc = iam.get_role_policy(RoleName=name, PolicyName=policy_name).get("PolicyDocument")
                record["InlinePolicies"].append({"PolicyName": policy_name, "PolicyDocument": doc})
            inventory["roles"].append(record)
    return inventory

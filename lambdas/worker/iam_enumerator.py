"""
IAM Enumerator
──────────────
Collects all IAM data from a target account using read-only API calls.
Assumes credentials have already been obtained via STS AssumeRole.

Collects:
  - Users (with attached/inline policies, group memberships)
  - Roles (with attached/inline policies, trust policies)
  - Groups (with attached/inline policies)
  - All managed policy documents
  - Access Advisor (last service access) per principal
"""

import json
import logging
from typing import Any

logger = logging.getLogger(__name__)


class IAMEnumerator:
    def __init__(self, iam_client, account_id: str):
        self.iam = iam_client
        self.account_id = account_id
        self._policy_cache: dict[str, dict] = {}

    # ──────────────────────────────────────────
    # Main enumeration
    # ──────────────────────────────────────────

    def enumerate_all(self) -> dict[str, Any]:
        """Full IAM enumeration. Returns structured data dict."""
        logger.info(f"Starting IAM enumeration for account {self.account_id}")

        users = self._enumerate_users()
        roles = self._enumerate_roles()
        groups = self._enumerate_groups()

        # Resolve group policies into users
        group_policies = {g["GroupName"]: g for g in groups}
        for user in users:
            for gname in user.get("GroupNames", []):
                g = group_policies.get(gname, {})
                user.setdefault("GroupPolicies", []).extend(
                    g.get("AttachedPolicies", [])
                )
                user.setdefault("GroupInlinePolicies", []).extend(
                    g.get("InlinePolicies", [])
                )

        return {
            "accountId": self.account_id,
            "users": users,
            "roles": roles,
            "groups": groups,
            "stats": {
                "userCount": len(users),
                "roleCount": len(roles),
                "groupCount": len(groups),
            }
        }

    # ──────────────────────────────────────────
    # Users
    # ──────────────────────────────────────────

    def _enumerate_users(self) -> list[dict]:
        logger.info("Enumerating IAM users...")
        users = []
        paginator = self.iam.get_paginator("list_users")
        for page in paginator.paginate():
            for user in page["Users"]:
                username = user["UserName"]
                user_arn = user["Arn"]

                attached = self._list_attached_user_policies(username)
                inline = self._list_inline_user_policies(username)
                groups = self._list_user_groups(username)
                access_advisor = self._get_access_advisor(user_arn)

                users.append({
                    "Type": "User",
                    "Arn": user_arn,
                    "Name": username,
                    "Path": user.get("Path", "/"),
                    "CreateDate": str(user.get("CreateDate", "")),
                    "PasswordLastUsed": str(user.get("PasswordLastUsed", "Never")),
                    "AttachedPolicies": attached,
                    "InlinePolicies": inline,
                    "GroupNames": [g["GroupName"] for g in groups],
                    "GroupPolicies": [],       # filled in later
                    "GroupInlinePolicies": [], # filled in later
                    "AccessAdvisor": access_advisor,
                    "Tags": self._list_user_tags(username),
                })

        logger.info(f"Found {len(users)} users")
        return users

    def _list_attached_user_policies(self, username: str) -> list[dict]:
        paginator = self.iam.get_paginator("list_attached_user_policies")
        policies = []
        for page in paginator.paginate(UserName=username):
            for p in page["AttachedPolicies"]:
                doc = self._get_policy_document(p["PolicyArn"])
                policies.append({
                    "PolicyName": p["PolicyName"],
                    "PolicyArn": p["PolicyArn"],
                    "Document": doc,
                })
        return policies

    def _list_inline_user_policies(self, username: str) -> list[dict]:
        paginator = self.iam.get_paginator("list_user_policies")
        policies = []
        for page in paginator.paginate(UserName=username):
            for pname in page["PolicyNames"]:
                doc = self.iam.get_user_policy(
                    UserName=username, PolicyName=pname
                )["PolicyDocument"]
                policies.append({"PolicyName": pname, "Document": doc})
        return policies

    def _list_user_groups(self, username: str) -> list[dict]:
        paginator = self.iam.get_paginator("list_groups_for_user")
        groups = []
        for page in paginator.paginate(UserName=username):
            groups.extend(page["Groups"])
        return groups

    def _list_user_tags(self, username: str) -> list[dict]:
        try:
            return self.iam.list_user_tags(UserName=username)["Tags"]
        except Exception:
            return []

    # ──────────────────────────────────────────
    # Roles
    # ──────────────────────────────────────────

    def _enumerate_roles(self) -> list[dict]:
        logger.info("Enumerating IAM roles...")
        roles = []
        paginator = self.iam.get_paginator("list_roles")
        for page in paginator.paginate():
            for role in page["Roles"]:
                role_name = role["RoleName"]
                role_arn = role["Arn"]

                # Skip AWS service-linked roles (too many, low risk signal)
                if "/aws-service-role/" in role.get("Path", ""):
                    continue

                attached = self._list_attached_role_policies(role_name)
                inline = self._list_inline_role_policies(role_name)
                access_advisor = self._get_access_advisor(role_arn)

                roles.append({
                    "Type": "Role",
                    "Arn": role_arn,
                    "Name": role_name,
                    "Path": role.get("Path", "/"),
                    "CreateDate": str(role.get("CreateDate", "")),
                    "Description": role.get("Description", ""),
                    "MaxSessionDuration": role.get("MaxSessionDuration", 3600),
                    "TrustPolicy": role.get("AssumeRolePolicyDocument", {}),
                    "AttachedPolicies": attached,
                    "InlinePolicies": inline,
                    "AccessAdvisor": access_advisor,
                    "Tags": role.get("Tags", []),
                })

        logger.info(f"Found {len(roles)} roles (excluding service-linked)")
        return roles

    def _list_attached_role_policies(self, role_name: str) -> list[dict]:
        paginator = self.iam.get_paginator("list_attached_role_policies")
        policies = []
        for page in paginator.paginate(RoleName=role_name):
            for p in page["AttachedPolicies"]:
                doc = self._get_policy_document(p["PolicyArn"])
                policies.append({
                    "PolicyName": p["PolicyName"],
                    "PolicyArn": p["PolicyArn"],
                    "Document": doc,
                })
        return policies

    def _list_inline_role_policies(self, role_name: str) -> list[dict]:
        paginator = self.iam.get_paginator("list_role_policies")
        policies = []
        for page in paginator.paginate(RoleName=role_name):
            for pname in page["PolicyNames"]:
                doc = self.iam.get_role_policy(
                    RoleName=role_name, PolicyName=pname
                )["PolicyDocument"]
                policies.append({"PolicyName": pname, "Document": doc})
        return policies

    # ──────────────────────────────────────────
    # Groups
    # ──────────────────────────────────────────

    def _enumerate_groups(self) -> list[dict]:
        logger.info("Enumerating IAM groups...")
        groups = []
        paginator = self.iam.get_paginator("list_groups")
        for page in paginator.paginate():
            for group in page["Groups"]:
                gname = group["GroupName"]
                attached = self._list_attached_group_policies(gname)
                inline = self._list_inline_group_policies(gname)
                groups.append({
                    "Type": "Group",
                    "Arn": group["Arn"],
                    "GroupName": gname,
                    "Path": group.get("Path", "/"),
                    "AttachedPolicies": attached,
                    "InlinePolicies": inline,
                })
        logger.info(f"Found {len(groups)} groups")
        return groups

    def _list_attached_group_policies(self, group_name: str) -> list[dict]:
        paginator = self.iam.get_paginator("list_attached_group_policies")
        policies = []
        for page in paginator.paginate(GroupName=group_name):
            for p in page["AttachedPolicies"]:
                doc = self._get_policy_document(p["PolicyArn"])
                policies.append({
                    "PolicyName": p["PolicyName"],
                    "PolicyArn": p["PolicyArn"],
                    "Document": doc,
                })
        return policies

    def _list_inline_group_policies(self, group_name: str) -> list[dict]:
        paginator = self.iam.get_paginator("list_group_policies")
        policies = []
        for page in paginator.paginate(GroupName=group_name):
            for pname in page["PolicyNames"]:
                doc = self.iam.get_group_policy(
                    GroupName=group_name, PolicyName=pname
                )["PolicyDocument"]
                policies.append({"PolicyName": pname, "Document": doc})
        return policies

    # ──────────────────────────────────────────
    # Policy document resolution
    # ──────────────────────────────────────────

    def _get_policy_document(self, policy_arn: str) -> dict:
        """Fetches and caches the default version of a managed policy."""
        if policy_arn in self._policy_cache:
            return self._policy_cache[policy_arn]

        try:
            policy = self.iam.get_policy(PolicyArn=policy_arn)["Policy"]
            version_id = policy["DefaultVersionId"]
            doc = self.iam.get_policy_version(
                PolicyArn=policy_arn, VersionId=version_id
            )["PolicyVersion"]["Document"]
            self._policy_cache[policy_arn] = doc
            return doc
        except self.iam.exceptions.NoSuchEntityException:
            logger.warning(f"Policy not found: {policy_arn}")
            return {}
        except Exception as e:
            logger.warning(f"Error fetching policy {policy_arn}: {e}")
            return {}

    # ──────────────────────────────────────────
    # Access Advisor
    # ──────────────────────────────────────────

    def _get_access_advisor(self, arn: str) -> list[dict]:
        """Retrieves last-accessed service data for a principal."""
        try:
            response = self.iam.generate_service_last_accessed_details(Arn=arn)
            job_id = response["JobId"]

            # Poll until complete (usually < 5 seconds)
            import time
            for _ in range(30):  # max 30 * 1s = 30s wait
                details = self.iam.get_service_last_accessed_details(JobId=job_id)
                if details["JobStatus"] == "COMPLETED":
                    services = details.get("ServicesLastAccessed", [])
                    return [
                        {
                            "ServiceName": s.get("ServiceName", ""),
                            "ServiceNamespace": s.get("ServiceNamespace", ""),
                            "LastAuthenticated": str(s.get("LastAuthenticated", "Never")),
                            "TotalAuthenticatedEntities": s.get("TotalAuthenticatedEntities", 0),
                        }
                        for s in services
                    ]
                elif details["JobStatus"] == "FAILED":
                    logger.warning(f"Access advisor job failed for {arn}")
                    return []
                time.sleep(1)

            logger.warning(f"Access advisor timed out for {arn}")
            return []
        except Exception as e:
            logger.debug(f"Access advisor error for {arn}: {e}")
            return []

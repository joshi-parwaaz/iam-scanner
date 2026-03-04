"""
Privilege Escalation Detector
──────────────────────────────
Detects known privilege escalation technique combinations in IAM policies.

Based on research by Bishop Fox, Rhino Security, and AWS security advisories.
Each technique is a named pattern with required actions that, in combination,
allow a lower-privileged principal to gain higher privileges.

References:
  - https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/
  - https://bishopfox.com/blog/privilege-escalation-in-aws
"""

import logging
from typing import Any

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────
# Escalation technique definitions
# Each technique requires ALL actions in the "required" set.
# "and_one_of" means any one of those actions is also needed.
# ─────────────────────────────────────────────

ESCALATION_TECHNIQUES = [
    {
        "id": "ESC-001",
        "name": "Create Admin Policy + Attach to Self",
        "severity": "CRITICAL",
        "required": {"iam:createpolicy", "iam:attachuserpolicy"},
        "description": (
            "Can create a new IAM policy with admin permissions and attach it to "
            "themselves, gaining full AWS access."
        ),
        "reference": "Rhino Security / Method 1",
    },
    {
        "id": "ESC-002",
        "name": "Create Policy Version (Overwrite)",
        "severity": "CRITICAL",
        "required": {"iam:createpolicyversion"},
        "description": (
            "Can create a new version of an existing policy with elevated permissions "
            "and set it as the default version."
        ),
        "reference": "Rhino Security / Method 2",
    },
    {
        "id": "ESC-003",
        "name": "Set Default Policy Version",
        "severity": "HIGH",
        "required": {"iam:setdefaultpolicyversion"},
        "description": (
            "Can switch an existing policy's default version to a previously created "
            "version with elevated permissions."
        ),
        "reference": "Rhino Security / Method 3",
    },
    {
        "id": "ESC-004",
        "name": "Create EC2 Instance with Admin Role",
        "severity": "CRITICAL",
        "required": {"ec2:runinstances", "iam:passrole"},
        "description": (
            "Can launch an EC2 instance with an admin IAM instance profile, then use "
            "the instance's metadata service to obtain admin credentials."
        ),
        "reference": "Rhino Security / Method 4",
    },
    {
        "id": "ESC-005",
        "name": "Create Lambda with Admin Role",
        "severity": "CRITICAL",
        "required": {"lambda:createfunction", "iam:passrole", "lambda:invokefunction"},
        "description": (
            "Can create a Lambda function with an admin execution role and invoke it "
            "to perform privileged actions."
        ),
        "reference": "Rhino Security / Method 5",
    },
    {
        "id": "ESC-006",
        "name": "Update Lambda Function Code",
        "severity": "HIGH",
        "required": {"lambda:updatefunctioncode"},
        "description": (
            "Can update an existing Lambda function's code. If that function has a "
            "privileged role, can execute arbitrary code under that role."
        ),
        "reference": "Rhino Security / Method 6",
    },
    {
        "id": "ESC-007",
        "name": "Add User to Admin Group",
        "severity": "CRITICAL",
        "required": {"iam:addusertogroup"},
        "description": (
            "Can add themselves or any user to an IAM group with admin permissions."
        ),
        "reference": "Rhino Security / Method 7",
    },
    {
        "id": "ESC-008",
        "name": "Attach Admin Policy to User/Role",
        "severity": "CRITICAL",
        "required_any": [
            {"iam:attachuserpolicy"},
            {"iam:attachrolepolicy"},
            {"iam:attachuserpolicy"},
        ],
        "description": (
            "Can attach an existing admin-level managed policy to a user or role."
        ),
        "reference": "Rhino Security / Method 8-9",
    },
    {
        "id": "ESC-009",
        "name": "Put Inline Policy on User/Role",
        "severity": "CRITICAL",
        "required_any": [
            {"iam:putuserpolicy"},
            {"iam:putrolepolicy"},
        ],
        "description": (
            "Can create or overwrite an inline policy on a user or role, potentially "
            "granting admin permissions."
        ),
        "reference": "Rhino Security / Method 10-11",
    },
    {
        "id": "ESC-010",
        "name": "Update AssumeRole Policy (Trust Policy)",
        "severity": "CRITICAL",
        "required": {"iam:updateassumerolepolicy"},
        "description": (
            "Can modify a role's trust policy to allow themselves to assume it, "
            "potentially gaining access to a more privileged role."
        ),
        "reference": "Rhino Security / Method 12",
    },
    {
        "id": "ESC-011",
        "name": "CloudFormation StackSet Deployment",
        "severity": "HIGH",
        "required": {"cloudformation:createstack", "iam:passrole"},
        "description": (
            "Can deploy a CloudFormation stack with a privileged role, executing "
            "arbitrary resource creation under that role."
        ),
        "reference": "Bishop Fox",
    },
    {
        "id": "ESC-012",
        "name": "CodeBuild Project with Admin Role",
        "severity": "HIGH",
        "required": {"codebuild:createproject", "iam:passrole", "codebuild:startbuild"},
        "description": (
            "Can create a CodeBuild project with an admin execution role and start "
            "a build to execute arbitrary code."
        ),
        "reference": "Bishop Fox",
    },
    {
        "id": "ESC-013",
        "name": "SSM Send Command to EC2",
        "severity": "HIGH",
        "required": {"ssm:sendcommand"},
        "description": (
            "Can use SSM to run arbitrary commands on EC2 instances. If those "
            "instances have privileged instance profiles, can escalate."
        ),
        "reference": "Bishop Fox",
    },
    {
        "id": "ESC-014",
        "name": "Glue Development Endpoint with Admin Role",
        "severity": "HIGH",
        "required": {"glue:createdevendpoint", "iam:passrole"},
        "description": (
            "Can create a Glue development endpoint with an admin role, providing "
            "SSH access and code execution under that role."
        ),
        "reference": "Rhino Security / Method 15",
    },
    {
        "id": "ESC-015",
        "name": "Update Glue Job",
        "severity": "MEDIUM",
        "required": {"glue:updatejob"},
        "description": (
            "Can update an existing Glue job's script to execute arbitrary code "
            "under the job's execution role."
        ),
        "reference": "Rhino Security / Method 16",
    },
    {
        "id": "ESC-016",
        "name": "SageMaker Notebook with Admin Role",
        "severity": "HIGH",
        "required": {"sagemaker:createnotebookinstance", "iam:passrole"},
        "description": (
            "Can create a SageMaker notebook instance with a privileged execution "
            "role to execute arbitrary code."
        ),
        "reference": "Rhino Security / Method 17",
    },
    {
        "id": "ESC-017",
        "name": "ECS Task Definition Override",
        "severity": "HIGH",
        "required": {"ecs:registertaskdefinition", "iam:passrole", "ecs:runtask"},
        "description": (
            "Can register a malicious ECS task definition and run it with a "
            "privileged task execution role."
        ),
        "reference": "Bishop Fox",
    },
    {
        "id": "ESC-018",
        "name": "Secrets Manager Exfiltration",
        "severity": "MEDIUM",
        "required": {"secretsmanager:getsecretvalue"},
        "description": (
            "Can read secrets from Secrets Manager. If high-privilege credentials "
            "are stored there, can escalate."
        ),
        "reference": "AWS Security",
    },
    {
        "id": "ESC-019",
        "name": "Parameter Store Credential Exfiltration",
        "severity": "MEDIUM",
        "required": {"ssm:getparameter"},
        "description": (
            "Can read SSM Parameter Store values including SecureString parameters "
            "that may contain credentials or API keys."
        ),
        "reference": "AWS Security",
    },
    {
        "id": "ESC-020",
        "name": "KMS Key Policy Modification",
        "severity": "HIGH",
        "required": {"kms:putkeypolicy"},
        "description": (
            "Can modify KMS key policies to grant themselves or others decryption "
            "access to potentially sensitive data."
        ),
        "reference": "AWS Security",
    },
]


class EscalationDetector:
    def __init__(self):
        pass

    def detect(self, principal: dict, effective_permissions: dict) -> list[dict]:
        """
        Runs all escalation technique checks against a principal's effective permissions.
        Returns list of escalation finding dicts.
        """
        # Build flat set of all allowed actions (lowercase)
        allowed_actions = self._get_allowed_actions(effective_permissions)

        findings = []
        for technique in ESCALATION_TECHNIQUES:
            if self._technique_matches(technique, allowed_actions):
                findings.append({
                    "type": "PRIVILEGE_ESCALATION",
                    "techniqueId": technique["id"],
                    "severity": technique["severity"],
                    "title": f"[{technique['id']}] {technique['name']}",
                    "description": technique["description"],
                    "reference": technique.get("reference", ""),
                    "matchedActions": self._get_matched_actions(technique, allowed_actions),
                    "remediation": (
                        f"Remove or restrict the permissions required for this escalation path: "
                        f"{', '.join(self._get_matched_actions(technique, allowed_actions))}"
                    ),
                })

        return findings

    def _get_allowed_actions(self, effective: dict) -> set[str]:
        """Flattens effective permissions into a lowercase action set."""
        actions = set()
        for service, data in effective.items():
            if service == "*" or data.get("has_wildcard_action"):
                # Wildcard — add known dangerous actions
                actions.add(f"{service}:*")
                if service == "*":
                    actions.add("*")
            for action in data.get("actions", []):
                actions.add(action.lower())
        return actions

    def _action_is_allowed(self, action: str, allowed: set[str]) -> bool:
        """Checks if an action is covered by allowed actions (including wildcards)."""
        action_lower = action.lower()
        if action_lower in allowed:
            return True
        if "*" in allowed:
            return True
        service = action_lower.split(":")[0]
        if f"{service}:*" in allowed:
            return True
        # Check wildcard matches
        for a in allowed:
            if "*" in a:
                import fnmatch
                if fnmatch.fnmatch(action_lower, a):
                    return True
        return False

    def _technique_matches(self, technique: dict, allowed: set[str]) -> bool:
        """Returns True if the principal has enough permissions for this technique."""
        # All required actions must be allowed
        required = technique.get("required", set())
        for action in required:
            if not self._action_is_allowed(action, allowed):
                return False

        # For required_any, at least one set must fully match
        required_any = technique.get("required_any", [])
        if required_any:
            for action_set in required_any:
                if all(self._action_is_allowed(a, allowed) for a in action_set):
                    return True
            if not required:  # Only required_any with no required
                return False

        return bool(required) or not required_any

    def _get_matched_actions(self, technique: dict, allowed: set[str]) -> list[str]:
        """Returns the specific actions that matched for this technique."""
        matched = []
        for action in technique.get("required", set()):
            if self._action_is_allowed(action, allowed):
                matched.append(action)
        for action_set in technique.get("required_any", []):
            for action in action_set:
                if self._action_is_allowed(action, allowed):
                    matched.append(action)
        return list(set(matched))

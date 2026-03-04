"""
Policy Analyzer
───────────────
Models effective permissions per principal by:
  1. Merging all policy sources (attached managed, inline, group)
  2. Resolving wildcard actions/resources
  3. Applying deny precedence
  4. Scoring risk based on permission scope

Also detects:
  - Wildcard actions (*)
  - Wildcard resources
  - Admin-level access
  - Overly permissive trust relationships
  - Unused service permissions (via Access Advisor)
"""

import fnmatch
import logging
import re
from datetime import datetime, timezone, timedelta
from typing import Any

logger = logging.getLogger(__name__)

# Services considered "high-risk" for wildcards
HIGH_RISK_SERVICES = {
    "iam", "sts", "s3", "ec2", "lambda", "kms",
    "secretsmanager", "ssm", "cloudformation", "organizations",
    "codecommit", "codecommit", "ecr", "eks", "rds"
}

# Known admin-equivalent managed policies
ADMIN_POLICY_ARNS = {
    "arn:aws:iam::aws:policy/AdministratorAccess",
    "arn:aws:iam::aws:policy/PowerUserAccess",
}

# Known admin-equivalent actions
ADMIN_ACTIONS = {
    "*",
    "iam:*",
    "sts:*",
    "organizations:*",
}


class PolicyAnalyzer:
    def __init__(self, account_id: str):
        self.account_id = account_id

    # ──────────────────────────────────────────
    # Per-principal analysis
    # ──────────────────────────────────────────

    def analyze_principal(self, principal: dict) -> dict:
        """Produces effective permission model + risk findings for one principal."""
        findings = []

        # Collect all allow/deny statements
        allow_statements, deny_statements = self._collect_statements(principal)

        # Model effective permissions
        effective = self._model_effective_permissions(allow_statements, deny_statements)

        # Run risk checks
        findings += self._check_wildcard_actions(effective, principal)
        findings += self._check_admin_access(effective, principal)
        findings += self._check_unused_permissions(principal, effective)
        findings += self._check_trust_policy(principal)
        findings += self._check_policy_hygiene(effective, principal)

        risk_score = self._compute_risk_score(findings)

        return {
            "principalArn": principal["Arn"],
            "principalName": principal["Name"],
            "principalType": principal["Type"],
            "effectivePermissions": effective,
            "findings": findings,
            "riskScore": risk_score,
            "severity": self._severity_from_score(risk_score),
            "findingCount": len(findings),
        }

    # ──────────────────────────────────────────
    # Statement collection
    # ──────────────────────────────────────────

    def _collect_statements(self, principal: dict) -> tuple[list, list]:
        """Flattens all policy sources into allow/deny statement lists."""
        all_statements = []

        def add_policy(policy: dict):
            doc = policy.get("Document", {})
            if isinstance(doc, str):
                import json
                try:
                    doc = json.loads(doc)
                except Exception:
                    return
            stmts = doc.get("Statement", [])
            if isinstance(stmts, dict):
                stmts = [stmts]
            all_statements.extend(stmts)

        # Attached managed policies
        for p in principal.get("AttachedPolicies", []):
            add_policy(p)

        # Inline policies
        for p in principal.get("InlinePolicies", []):
            add_policy(p)

        # Group policies (users only)
        for p in principal.get("GroupPolicies", []):
            add_policy(p)
        for p in principal.get("GroupInlinePolicies", []):
            add_policy(p)

        allows = [s for s in all_statements if s.get("Effect") == "Allow"]
        denies = [s for s in all_statements if s.get("Effect") == "Deny"]
        return allows, denies

    # ──────────────────────────────────────────
    # Effective permission modeling
    # ──────────────────────────────────────────

    def _model_effective_permissions(
        self,
        allow_statements: list,
        deny_statements: list
    ) -> dict:
        """
        Produces a structured map of:
          service → { actions: [...], resources: [...], has_wildcard_action, has_wildcard_resource }

        Deny statements are recorded and factored into is_denied flag.
        """
        effective: dict[str, dict] = {}
        denied_actions: set[str] = set()

        # Collect explicit denies first
        for stmt in deny_statements:
            actions = self._normalize_list(stmt.get("Action", []))
            for action in actions:
                denied_actions.add(action.lower())

        # Process allows
        for stmt in allow_statements:
            actions = self._normalize_list(stmt.get("Action", []))
            resources = self._normalize_list(stmt.get("Resource", ["*"]))
            condition = stmt.get("Condition", None)

            for action in actions:
                action_lower = action.lower()

                # Check explicit deny
                is_denied = any(
                    fnmatch.fnmatch(action_lower, d) for d in denied_actions
                )
                if is_denied:
                    continue

                # Parse service prefix
                if ":" in action:
                    service, act = action.lower().split(":", 1)
                elif action == "*":
                    service, act = "*", "*"
                else:
                    continue

                if service not in effective:
                    effective[service] = {
                        "service": service,
                        "actions": [],
                        "resources": set(),
                        "has_wildcard_action": False,
                        "has_wildcard_resource": False,
                        "has_condition": False,
                        "action_count": 0,
                    }

                svc = effective[service]

                if act == "*" or action == "*":
                    svc["has_wildcard_action"] = True

                for res in resources:
                    svc["resources"].add(res)
                    if res == "*":
                        svc["has_wildcard_resource"] = True

                if condition:
                    svc["has_condition"] = True

                if action_lower not in [a.lower() for a in svc["actions"]]:
                    svc["actions"].append(action)

                svc["action_count"] += 1

        # Convert sets to lists for JSON serialization
        for svc in effective.values():
            svc["resources"] = list(svc["resources"])

        return effective

    # ──────────────────────────────────────────
    # Risk detectors
    # ──────────────────────────────────────────

    def _check_wildcard_actions(self, effective: dict, principal: dict) -> list:
        findings = []

        if "*" in effective:
            findings.append({
                "type": "WILDCARD_ALL_ACTIONS",
                "severity": "CRITICAL",
                "title": "Full admin wildcard action (*)",
                "description": (
                    f"{principal['Name']} has a policy with Action: '*' granting "
                    "unrestricted access to all AWS services and actions."
                ),
                "remediation": (
                    "Replace '*' with explicit actions required for the principal's function. "
                    "Use IAM Access Analyzer to generate least-privilege policies."
                ),
            })

        for service, data in effective.items():
            if service == "*":
                continue
            if data["has_wildcard_action"]:
                severity = "HIGH" if service in HIGH_RISK_SERVICES else "MEDIUM"
                findings.append({
                    "type": "WILDCARD_SERVICE_ACTIONS",
                    "severity": severity,
                    "title": f"Wildcard actions on {service}:",
                    "description": (
                        f"{principal['Name']} has {service}:* allowing all actions on "
                        f"the {service} service."
                    ),
                    "service": service,
                    "remediation": (
                        f"Replace '{service}:*' with the specific {service} actions needed."
                    ),
                })

            if data["has_wildcard_resource"] and not data["has_condition"]:
                severity = "HIGH" if service in HIGH_RISK_SERVICES else "MEDIUM"
                findings.append({
                    "type": "WILDCARD_RESOURCE",
                    "severity": severity,
                    "title": f"Wildcard resource (*) for {service}",
                    "description": (
                        f"{principal['Name']} can perform {service} actions on all "
                        "resources (Resource: '*') without condition."
                    ),
                    "service": service,
                    "remediation": "Scope resource ARNs to specific resources.",
                })

        return findings

    def _check_admin_access(self, effective: dict, principal: dict) -> list:
        findings = []

        # Check attached admin policies
        all_policies = (
            principal.get("AttachedPolicies", []) +
            principal.get("GroupPolicies", [])
        )
        for p in all_policies:
            if p.get("PolicyArn") in ADMIN_POLICY_ARNS:
                findings.append({
                    "type": "ADMIN_POLICY_ATTACHED",
                    "severity": "CRITICAL",
                    "title": f"Admin policy attached: {p['PolicyName']}",
                    "description": (
                        f"{principal['Name']} has the AWS-managed administrator policy "
                        f"'{p['PolicyName']}' attached, granting full AWS access."
                    ),
                    "policyArn": p.get("PolicyArn"),
                    "remediation": (
                        "Replace AdministratorAccess with a scoped policy granting "
                        "only the required permissions."
                    ),
                })

        # Check for IAM write access (potential escalation)
        iam_svc = effective.get("iam", {})
        if iam_svc.get("has_wildcard_action") or any(
            a.lower() in {"iam:createpolicy", "iam:attachrolepolicy",
                          "iam:putuserpolicy", "iam:putrolepolicy",
                          "iam:createpolicyversion", "iam:setrefinementpolicies"}
            for a in iam_svc.get("actions", [])
        ):
            findings.append({
                "type": "IAM_WRITE_ACCESS",
                "severity": "HIGH",
                "title": "IAM write permissions detected",
                "description": (
                    f"{principal['Name']} has IAM write permissions that could be used "
                    "to modify policies or escalate privileges."
                ),
                "remediation": "Restrict IAM permissions to read-only unless explicitly required.",
            })

        return findings

    def _check_unused_permissions(self, principal: dict, effective: dict) -> list:
        findings = []
        advisor = principal.get("AccessAdvisor", [])
        if not advisor:
            return findings

        # Build set of services used in last 90 days
        cutoff = datetime.now(timezone.utc) - timedelta(days=90)
        recently_used = set()
        for svc in advisor:
            last_auth = svc.get("LastAuthenticated", "Never")
            if last_auth == "Never" or not last_auth:
                continue
            try:
                # Handle various datetime string formats
                dt_str = str(last_auth)
                if "+" in dt_str:
                    dt_str = dt_str.split("+")[0]
                dt_str = dt_str.replace("T", " ").strip()
                dt = datetime.fromisoformat(dt_str).replace(tzinfo=timezone.utc)
                if dt > cutoff:
                    recently_used.add(svc.get("ServiceNamespace", "").lower())
            except Exception:
                pass

        # Check which effective permissions cover unused services
        for service in effective:
            if service == "*":
                continue
            if service not in recently_used:
                data = effective[service]
                if data.get("has_wildcard_action") or data.get("has_wildcard_resource"):
                    findings.append({
                        "type": "UNUSED_BROAD_PERMISSION",
                        "severity": "MEDIUM",
                        "title": f"Broad {service} access unused in 90 days",
                        "description": (
                            f"{principal['Name']} has broad {service} permissions "
                            "but has not used this service in 90 days."
                        ),
                        "service": service,
                        "remediation": (
                            f"Consider removing or narrowing {service} permissions "
                            "if no longer needed."
                        ),
                    })

        return findings

    def _check_trust_policy(self, principal: dict) -> list:
        findings = []
        if principal.get("Type") != "Role":
            return findings

        trust = principal.get("TrustPolicy", {})
        stmts = trust.get("Statement", [])
        if isinstance(stmts, dict):
            stmts = [stmts]

        for stmt in stmts:
            principal_block = stmt.get("Principal", {})
            conditions = stmt.get("Condition", {})

            # Check for overly broad trust (public/*)
            if principal_block == "*":
                findings.append({
                    "type": "TRUST_POLICY_PUBLIC",
                    "severity": "CRITICAL",
                    "title": "Trust policy allows any AWS principal",
                    "description": (
                        f"Role {principal['Name']} trust policy has Principal: '*' "
                        "allowing any entity to assume this role."
                    ),
                    "remediation": "Restrict trust policy to specific AWS principals.",
                })
                continue

            # Check AWS account-level trust without conditions
            aws_principals = []
            if isinstance(principal_block, dict):
                aws_principals = self._normalize_list(principal_block.get("AWS", []))
            elif isinstance(principal_block, str):
                aws_principals = [principal_block]

            for p in aws_principals:
                # Account-level trust (arn:aws:iam::123456789012:root) without condition
                if re.match(r"arn:aws:iam::\d+:root", p) and not conditions:
                    findings.append({
                        "type": "TRUST_POLICY_ACCOUNT_ROOT",
                        "severity": "HIGH",
                        "title": f"Trust policy allows account root without condition",
                        "description": (
                            f"Role {principal['Name']} trusts account-level principal "
                            f"'{p}' without an ExternalId or MFA condition."
                        ),
                        "remediation": (
                            "Add an ExternalId condition or restrict to specific IAM principals."
                        ),
                    })

        return findings

    def _check_policy_hygiene(self, effective: dict, principal: dict) -> list:
        findings = []

        # Check for STS:AssumeRole on * without conditions (confused deputy risk)
        sts_svc = effective.get("sts", {})
        if sts_svc:
            for action in sts_svc.get("actions", []):
                if "assumerole" in action.lower():
                    if sts_svc.get("has_wildcard_resource") and not sts_svc.get("has_condition"):
                        findings.append({
                            "type": "STS_ASSUMEROLE_WILDCARD",
                            "severity": "HIGH",
                            "title": "Can assume any role without condition",
                            "description": (
                                f"{principal['Name']} can call sts:AssumeRole on all "
                                "roles (*) without a condition, enabling potential "
                                "privilege escalation."
                            ),
                            "remediation": (
                                "Scope AssumeRole resource to specific role ARNs, "
                                "or add a condition requiring ExternalId."
                            ),
                        })
                    break

        return findings

    # ──────────────────────────────────────────
    # Scoring
    # ──────────────────────────────────────────

    SEVERITY_WEIGHTS = {
        "CRITICAL": 100,
        "HIGH": 40,
        "MEDIUM": 15,
        "LOW": 5,
    }

    def _compute_risk_score(self, findings: list) -> int:
        score = 0
        for f in findings:
            score += self.SEVERITY_WEIGHTS.get(f.get("severity", "LOW"), 5)
        return min(score, 1000)  # Cap at 1000

    def _severity_from_score(self, score: int) -> str:
        if score >= 100:
            return "CRITICAL"
        elif score >= 40:
            return "HIGH"
        elif score >= 15:
            return "MEDIUM"
        elif score > 0:
            return "LOW"
        return "NONE"

    # ──────────────────────────────────────────
    # Helpers
    # ──────────────────────────────────────────

    def _normalize_list(self, value) -> list:
        if isinstance(value, list):
            return value
        if isinstance(value, str):
            return [value]
        return []

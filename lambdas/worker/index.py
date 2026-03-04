"""
Worker Lambda — IAM Analysis Engine
─────────────────────────────────────
Triggered by SQS messages from the Orchestrator.

Each message contains a scan job with:
  - scanId
  - accountId (target AWS account to scan)
  - roleName  (role to assume in target account)
  - region

Execution flow:
  1. Assume target role via STS
  2. Enumerate all IAM data
  3. Analyze effective permissions per principal
  4. Run privilege escalation detection
  5. Compute executive summary
  6. Write results to DynamoDB
"""

import json
import logging
import os
import time
from datetime import datetime, timezone

import boto3
from iam_enumerator import IAMEnumerator
from policy_analyzer import PolicyAnalyzer
from escalation import EscalationDetector

logger = logging.getLogger()
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

dynamodb = boto3.resource("dynamodb")
sts = boto3.client("sts")
table = dynamodb.Table(os.environ["DYNAMODB_TABLE"])


# ─────────────────────────────────────────────
# SQS event handler
# ─────────────────────────────────────────────

def handler(event, context):
    for record in event.get("Records", []):
        try:
            body = json.loads(record["body"])
            process_scan_job(body, context)
        except Exception as e:
            logger.exception(f"Failed to process scan job: {e}")
            # Re-raise to signal SQS message failure (goes to DLQ after max retries)
            raise


# ─────────────────────────────────────────────
# Main scan processing
# ─────────────────────────────────────────────

def process_scan_job(job: dict, context):
    scan_id = job["scanId"]
    account_id = job["accountId"]
    role_name = job.get("roleName", "ReadOnlyAuditRole")
    region = job.get("region", "us-east-1")
    created_at = job.get("createdAt")

    logger.info(f"Processing scan {scan_id} for account {account_id}")

    # ── Update status to RUNNING ──────────────
    _update_scan_status(scan_id, created_at, "RUNNING", {
        "startedAt": datetime.now(timezone.utc).isoformat()
    })

    try:
        # ── Assume target role ─────────────────
        logger.info(f"Assuming role {role_name} in account {account_id}")
        role_arn = f"arn:aws:iam::{account_id}:role/{role_name}"

        assumed = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName=f"IAMScanner-{scan_id[:8]}",
            DurationSeconds=3600,
        )
        creds = assumed["Credentials"]

        # ── Build IAM client with assumed credentials ──
        iam = boto3.client(
            "iam",
            region_name=region,
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )

        # ── Enumerate IAM ──────────────────────
        logger.info("Starting IAM enumeration...")
        enumerator = IAMEnumerator(iam, account_id)
        iam_data = enumerator.enumerate_all()

        # ── Analyze each principal ─────────────
        logger.info(f"Analyzing {len(iam_data['users'])} users and {len(iam_data['roles'])} roles...")
        analyzer = PolicyAnalyzer(account_id)
        escalation_detector = EscalationDetector()

        analyzed_principals = []
        all_findings = []

        for principal in iam_data["users"] + iam_data["roles"]:
            analysis = analyzer.analyze_principal(principal)

            # Run escalation detection
            escalation_findings = escalation_detector.detect(
                principal,
                analysis["effectivePermissions"]
            )
            analysis["findings"] += escalation_findings
            analysis["escalationCount"] = len(escalation_findings)

            # Recompute score with escalation findings
            analysis["riskScore"] = analyzer._compute_risk_score(analysis["findings"])
            analysis["severity"] = analyzer._severity_from_score(analysis["riskScore"])
            analysis["findingCount"] = len(analysis["findings"])

            # Strip effectivePermissions from stored data (too large, rebuild on demand)
            # Store a compact summary instead
            analysis["serviceCount"] = len(analysis["effectivePermissions"])
            analysis["wildcardServices"] = [
                svc for svc, data in analysis["effectivePermissions"].items()
                if data.get("has_wildcard_action") or svc == "*"
            ]
            del analysis["effectivePermissions"]

            analyzed_principals.append(analysis)
            all_findings.extend(analysis["findings"])

        # ── Build executive summary ────────────
        summary = _build_summary(analyzed_principals, all_findings, iam_data)

        # ── Write results to DynamoDB ──────────
        logger.info("Writing scan results to DynamoDB...")
        completed_at = datetime.now(timezone.utc).isoformat()

        # Sort principals by risk score descending
        analyzed_principals.sort(key=lambda x: x.get("riskScore", 0), reverse=True)

        # Store top 200 principals (DynamoDB 400KB limit)
        principals_to_store = analyzed_principals[:200]

        _update_scan_status(scan_id, created_at, "COMPLETED", {
            "completedAt": completed_at,
            "summary": summary,
            "principals": principals_to_store,
            "stats": iam_data["stats"],
            "accountId": account_id,
        })

        logger.info(
            f"Scan {scan_id} complete: "
            f"{summary['totalFindings']} findings, "
            f"{summary['criticalCount']} critical"
        )

    except sts.exceptions.ClientError as e:
        error_code = e.response["Error"]["Code"]
        if error_code in ("AccessDenied", "NoSuchEntity"):
            msg = (
                f"Cannot assume role '{role_name}' in account {account_id}. "
                f"Ensure the role exists and its trust policy allows this scanner. "
                f"Error: {error_code}"
            )
        else:
            msg = str(e)
        logger.error(f"AssumeRole failed for scan {scan_id}: {msg}")
        _update_scan_status(scan_id, created_at, "FAILED", {"error": msg})
        raise

    except Exception as e:
        logger.exception(f"Scan {scan_id} failed: {e}")
        _update_scan_status(scan_id, created_at, "FAILED", {"error": str(e)})
        raise


# ─────────────────────────────────────────────
# Executive summary builder
# ─────────────────────────────────────────────

def _build_summary(principals: list, all_findings: list, iam_data: dict) -> dict:
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    finding_type_counts = {}
    high_risk_principals = []
    escalation_paths = []

    for p in principals:
        sev = p.get("severity", "NONE")
        if sev in severity_counts:
            severity_counts[sev] += 1
        if p.get("riskScore", 0) >= 40:
            high_risk_principals.append({
                "arn": p["principalArn"],
                "name": p["principalName"],
                "type": p["principalType"],
                "severity": sev,
                "riskScore": p.get("riskScore", 0),
                "findingCount": p.get("findingCount", 0),
            })

    for f in all_findings:
        ftype = f.get("type", "UNKNOWN")
        finding_type_counts[ftype] = finding_type_counts.get(ftype, 0) + 1
        if f.get("type") == "PRIVILEGE_ESCALATION":
            escalation_paths.append({
                "techniqueId": f.get("techniqueId"),
                "name": f.get("title"),
                "severity": f.get("severity"),
            })

    # Deduplicate escalation paths by techniqueId
    seen = set()
    unique_escalations = []
    for e in escalation_paths:
        tid = e.get("techniqueId")
        if tid and tid not in seen:
            seen.add(tid)
            unique_escalations.append(e)

    return {
        "totalFindings": len(all_findings),
        "criticalCount": severity_counts["CRITICAL"],
        "highCount": severity_counts["HIGH"],
        "mediumCount": severity_counts["MEDIUM"],
        "lowCount": severity_counts["LOW"],
        "principalCount": len(principals),
        "highRiskPrincipalCount": len(high_risk_principals),
        "escalationPathCount": len(unique_escalations),
        "findingTypeBreakdown": finding_type_counts,
        "highRiskPrincipals": sorted(
            high_risk_principals,
            key=lambda x: x["riskScore"],
            reverse=True
        )[:20],  # Top 20
        "escalationPaths": unique_escalations[:20],
        "overallRisk": _overall_risk(severity_counts),
        "userCount": iam_data["stats"]["userCount"],
        "roleCount": iam_data["stats"]["roleCount"],
    }


def _overall_risk(severity_counts: dict) -> str:
    if severity_counts["CRITICAL"] > 0:
        return "CRITICAL"
    elif severity_counts["HIGH"] > 0:
        return "HIGH"
    elif severity_counts["MEDIUM"] > 0:
        return "MEDIUM"
    elif severity_counts["LOW"] > 0:
        return "LOW"
    return "NONE"


# ─────────────────────────────────────────────
# DynamoDB helpers
# ─────────────────────────────────────────────

def _update_scan_status(scan_id: str, created_at: str, status: str, extra: dict = None):
    update_expr = "SET #status = :status, updatedAt = :updatedAt"
    expr_names = {"#status": "status"}
    expr_values = {
        ":status": status,
        ":updatedAt": datetime.now(timezone.utc).isoformat(),
    }

    if extra:
        for k, v in extra.items():
            if v is not None:
                safe_key = f"#{k}"
                expr_names[safe_key] = k
                expr_values[f":{k}"] = v
                update_expr += f", {safe_key} = :{k}"

    # We need createdAt for the sort key — if we don't have it, query first
    if not created_at:
        resp = table.query(
            KeyConditionExpression=boto3.dynamodb.conditions.Key("scanId").eq(scan_id),
            Limit=1
        )
        items = resp.get("Items", [])
        if not items:
            logger.warning(f"Cannot find scan {scan_id} to update")
            return
        created_at = items[0]["createdAt"]

    table.update_item(
        Key={"scanId": scan_id, "createdAt": created_at},
        UpdateExpression=update_expr,
        ExpressionAttributeNames=expr_names,
        ExpressionAttributeValues=expr_values,
    )

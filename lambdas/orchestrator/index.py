"""
Orchestrator Lambda
───────────────────
Handles API Gateway events:
  POST /scans        → Submit a new scan job
  GET  /scans/{id}   → Fetch scan results
  GET  /scans        → List recent scans

Writes scan metadata to DynamoDB and enqueues job to SQS.
"""

import json
import os
import time
import uuid
import boto3
import logging
from datetime import datetime, timezone

logger = logging.getLogger()
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

dynamodb = boto3.resource("dynamodb")
sqs = boto3.client("sqs")

TABLE_NAME = os.environ["DYNAMODB_TABLE"]
QUEUE_URL = os.environ["SQS_QUEUE_URL"]
table = dynamodb.Table(TABLE_NAME)


# ─────────────────────────────────────────────
# Main handler
# ─────────────────────────────────────────────

def handler(event, context):
    http_method = event.get("httpMethod", "")
    path = event.get("path", "")
    path_params = event.get("pathParameters") or {}

    logger.info(f"{http_method} {path}")

    try:
        if http_method == "POST" and path == "/scans":
            return submit_scan(event, context)
        elif http_method == "GET" and "scanId" in path_params:
            return get_scan(path_params["scanId"])
        elif http_method == "GET" and path == "/scans":
            return list_scans(event)
        elif http_method == "OPTIONS":
            return cors_response()
        else:
            return error_response(404, "Not found")
    except Exception as e:
        logger.exception("Unhandled error")
        return error_response(500, str(e))


# ─────────────────────────────────────────────
# POST /scans — Submit new scan
# ─────────────────────────────────────────────

def submit_scan(event, context):
    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return error_response(400, "Invalid JSON body")

    target_account_id = body.get("accountId", "").strip()
    target_role_name = body.get("roleName", "ReadOnlyAuditRole").strip()
    target_region = body.get("region", "us-east-1").strip()
    label = body.get("label", f"Scan {target_account_id}").strip()

    if not target_account_id:
        return error_response(400, "accountId is required")
    if not target_account_id.isdigit() or len(target_account_id) != 12:
        return error_response(400, "accountId must be a 12-digit AWS account number")

    scan_id = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc).isoformat()
    ttl = int(time.time()) + (30 * 24 * 3600)  # 30-day TTL

    # Write initial record to DynamoDB
    item = {
        "scanId": scan_id,
        "createdAt": created_at,
        "accountId": target_account_id,
        "roleName": target_role_name,
        "region": target_region,
        "label": label,
        "status": "QUEUED",
        "ttl": ttl,
        "summary": {},
        "findings": [],
        "principals": [],
        "metadata": {
            "submittedAt": created_at,
            "lambdaRequestId": context.aws_request_id,
        }
    }

    table.put_item(Item=item)

    # Enqueue to SQS
    sqs.send_message(
        QueueUrl=QUEUE_URL,
        MessageBody=json.dumps({
            "scanId": scan_id,
            "accountId": target_account_id,
            "roleName": target_role_name,
            "region": target_region,
            "createdAt": created_at,
        }),
        MessageAttributes={
            "scanId": {
                "StringValue": scan_id,
                "DataType": "String"
            }
        }
    )

    logger.info(f"Scan {scan_id} queued for account {target_account_id}")

    return success_response(202, {
        "scanId": scan_id,
        "status": "QUEUED",
        "message": "Scan queued successfully. Poll GET /scans/{scanId} for results.",
        "accountId": target_account_id,
        "createdAt": created_at,
    })


# ─────────────────────────────────────────────
# GET /scans/{scanId} — Fetch scan results
# ─────────────────────────────────────────────

def get_scan(scan_id):
    # Query by scanId — we need to scan since we don't know createdAt
    response = table.query(
        KeyConditionExpression=boto3.dynamodb.conditions.Key("scanId").eq(scan_id),
        Limit=1
    )

    items = response.get("Items", [])
    if not items:
        return error_response(404, f"Scan {scan_id} not found")

    item = items[0]
    # Convert Decimal types for JSON serialization
    item = _sanitize_dynamodb_item(item)

    return success_response(200, item)


# ─────────────────────────────────────────────
# GET /scans — List recent scans
# ─────────────────────────────────────────────

def list_scans(event):
    query_params = event.get("queryStringParameters") or {}
    account_id = query_params.get("accountId")
    limit = min(int(query_params.get("limit", 20)), 100)

    if account_id:
        response = table.query(
            IndexName="AccountIndex",
            KeyConditionExpression=boto3.dynamodb.conditions.Key("accountId").eq(account_id),
            ScanIndexForward=False,  # Newest first
            Limit=limit
        )
    else:
        # Full table scan for listing all scans (acceptable for small datasets)
        response = table.scan(Limit=limit)

    items = response.get("Items", [])
    items = [_sanitize_dynamodb_item(i) for i in items]

    # Sort by createdAt descending
    items.sort(key=lambda x: x.get("createdAt", ""), reverse=True)

    return success_response(200, {
        "scans": items,
        "count": len(items),
    })


# ─────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────

def _sanitize_dynamodb_item(item):
    """Recursively convert Decimal to int/float for JSON serialization."""
    from decimal import Decimal
    if isinstance(item, dict):
        return {k: _sanitize_dynamodb_item(v) for k, v in item.items()}
    elif isinstance(item, list):
        return [_sanitize_dynamodb_item(i) for i in item]
    elif isinstance(item, Decimal):
        return int(item) if item % 1 == 0 else float(item)
    return item


def _cors_headers():
    return {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Headers": "Content-Type,Authorization",
        "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
    }


def success_response(status_code, body):
    return {
        "statusCode": status_code,
        "headers": {**_cors_headers(), "Content-Type": "application/json"},
        "body": json.dumps(body, default=str),
    }


def error_response(status_code, message):
    return {
        "statusCode": status_code,
        "headers": {**_cors_headers(), "Content-Type": "application/json"},
        "body": json.dumps({"error": message}),
    }


def cors_response():
    return {
        "statusCode": 200,
        "headers": _cors_headers(),
        "body": "",
    }

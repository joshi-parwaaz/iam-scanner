#!/bin/bash
set -euo pipefail

# ─────────────────────────────────────────────
# Deploy ReadOnlyAuditRole into a target account
# ─────────────────────────────────────────────
# Usage: ./deploy-target-role.sh <SCANNER_ACCOUNT_ID> [ROLE_NAME] [EXTERNAL_ID]
#
# Prerequisites: AWS CLI must be configured for the TARGET account
#                (the account you want the scanner to analyze)

SCANNER_ACCOUNT_ID="${1:?Usage: $0 <SCANNER_ACCOUNT_ID> [ROLE_NAME] [EXTERNAL_ID]}"
ROLE_NAME="${2:-ReadOnlyAuditRole}"
EXTERNAL_ID="${3:-}"
REGION="${AWS_DEFAULT_REGION:-us-east-1}"
STACK_NAME="iam-scanner-audit-role"

echo "🔒 Deploying IAM Audit Role"
echo "==========================="

# Verify we're targeting the right account
TARGET_ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
echo "Target account: $TARGET_ACCOUNT"
echo "Scanner account: $SCANNER_ACCOUNT_ID"
echo "Role name: $ROLE_NAME"
echo ""

# Build parameter overrides
PARAMS="ScannerAccountId=$SCANNER_ACCOUNT_ID RoleName=$ROLE_NAME"
if [ -n "$EXTERNAL_ID" ]; then
  PARAMS="$PARAMS ExternalId=$EXTERNAL_ID"
fi

echo "📦 Deploying CloudFormation stack: $STACK_NAME"
aws cloudformation deploy \
  --template-file "$(dirname "$0")/target-role-template.yaml" \
  --stack-name "$STACK_NAME" \
  --parameter-overrides $PARAMS \
  --capabilities CAPABILITY_NAMED_IAM \
  --region "$REGION"

# Fetch role ARN from outputs
ROLE_ARN=$(aws cloudformation describe-stacks \
  --stack-name "$STACK_NAME" \
  --query "Stacks[0].Outputs[?OutputKey=='AuditRoleArn'].OutputValue" \
  --output text \
  --region "$REGION")

echo ""
echo "✅ Audit role deployed successfully!"
echo ""
echo "Role ARN: $ROLE_ARN"
echo ""
echo "To scan this account, submit a scan with:"
echo "  accountId: $TARGET_ACCOUNT"
echo "  roleName: $ROLE_NAME"
if [ -n "$EXTERNAL_ID" ]; then
  echo "  Note: This role requires ExternalId: $EXTERNAL_ID"
fi

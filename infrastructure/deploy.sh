#!/bin/bash
set -euo pipefail

# ─────────────────────────────────────────────
# IAM Scanner - Infrastructure Deployment Script
# ─────────────────────────────────────────────

STACK_NAME="iam-scanner"
REGION="${AWS_DEFAULT_REGION:-us-east-1}"
ENV="${ENVIRONMENT:-prod}"
SAM_BUCKET="${SAM_ARTIFACT_BUCKET:-}"

echo "🔍 IAM Least Privilege Scanner - Deployment"
echo "============================================"
echo "Stack:  $STACK_NAME-$ENV"
echo "Region: $REGION"
echo ""

# ── Validate AWS credentials ──────────────────
echo "✅ Validating AWS credentials..."
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
echo "   Account: $ACCOUNT_ID"
echo ""

# ── Create SAM artifact bucket if not provided ─
if [ -z "$SAM_BUCKET" ]; then
  SAM_BUCKET="iam-scanner-sam-artifacts-${ACCOUNT_ID}-${REGION}"
  if ! aws s3 ls "s3://$SAM_BUCKET" 2>/dev/null; then
    echo "📦 Creating SAM artifact bucket: $SAM_BUCKET"
    aws s3 mb "s3://$SAM_BUCKET" --region "$REGION"
    aws s3api put-bucket-versioning \
      --bucket "$SAM_BUCKET" \
      --versioning-configuration Status=Enabled
  fi
fi

# ── Install Lambda dependencies ───────────────
echo "📦 Installing Lambda dependencies..."

echo "   → Orchestrator"
pip install -r ../lambdas/orchestrator/requirements.txt \
  -t ../lambdas/orchestrator/vendor/ --quiet

echo "   → Worker"
pip install -r ../lambdas/worker/requirements.txt \
  -t ../lambdas/worker/vendor/ --quiet

# ── SAM Build ─────────────────────────────────
echo ""
echo "🔨 Building SAM application..."
sam build \
  --template-file template.yaml \
  --build-dir .aws-sam/build

# ── SAM Deploy ────────────────────────────────
echo ""
echo "🚀 Deploying stack..."
sam deploy \
  --template-file .aws-sam/build/template.yaml \
  --stack-name "${STACK_NAME}-${ENV}" \
  --s3-bucket "$SAM_BUCKET" \
  --capabilities CAPABILITY_NAMED_IAM \
  --region "$REGION" \
  --parameter-overrides \
    Environment="$ENV" \
  --no-fail-on-empty-changeset

# ── Fetch outputs ─────────────────────────────
echo ""
echo "📋 Stack outputs:"
aws cloudformation describe-stacks \
  --stack-name "${STACK_NAME}-${ENV}" \
  --query "Stacks[0].Outputs" \
  --output table

# ── Print next steps ──────────────────────────
API_URL=$(aws cloudformation describe-stacks \
  --stack-name "${STACK_NAME}-${ENV}" \
  --query "Stacks[0].Outputs[?OutputKey=='ApiEndpoint'].OutputValue" \
  --output text)

FRONTEND_BUCKET=$(aws cloudformation describe-stacks \
  --stack-name "${STACK_NAME}-${ENV}" \
  --query "Stacks[0].Outputs[?OutputKey=='FrontendBucketName'].OutputValue" \
  --output text)

WORKER_ROLE=$(aws cloudformation describe-stacks \
  --stack-name "${STACK_NAME}-${ENV}" \
  --query "Stacks[0].Outputs[?OutputKey=='WorkerRoleArn'].OutputValue" \
  --output text)

echo ""
echo "✅ Deployment complete!"
echo ""
echo "Next steps:"
echo "  1. Deploy target role in accounts you want to scan:"
echo "     SCANNER_ACCOUNT_ID=$ACCOUNT_ID"
echo "     cd ../scripts && ./deploy-target-role.sh $ACCOUNT_ID"
echo ""
echo "  2. Deploy the frontend:"
echo "     cd ../frontend"
echo "     ./deploy-frontend.sh $FRONTEND_BUCKET $API_URL"
echo ""
echo "  3. The Worker Lambda role ARN (use in target trust policies):"
echo "     $WORKER_ROLE"

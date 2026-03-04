#!/bin/bash
set -euo pipefail

# ─────────────────────────────────────────────
# Deploy frontend to S3
# ─────────────────────────────────────────────
# Usage: ./deploy-frontend.sh <S3_BUCKET_NAME> <API_GATEWAY_URL>

BUCKET="${1:?Usage: $0 <S3_BUCKET_NAME> <API_GATEWAY_URL>}"
API_URL="${2:?Usage: $0 <S3_BUCKET_NAME> <API_GATEWAY_URL>}"
REGION="${AWS_DEFAULT_REGION:-us-east-1}"

echo "🌐 Deploying IAM Scanner Frontend"
echo "=================================="
echo "Bucket: $BUCKET"
echo "API:    $API_URL"
echo ""

# Inject the API URL into the HTML
echo "📝 Injecting API URL into index.html..."
sed "s|let API_URL = localStorage.getItem('iam_scanner_api_url') \|\| '';|let API_URL = localStorage.getItem('iam_scanner_api_url') || '${API_URL}';|g" \
  index.html > index.html.tmp && mv index.html.tmp /tmp/index-deployed.html

echo "☁️  Uploading to S3..."
aws s3 cp /tmp/index-deployed.html "s3://${BUCKET}/index.html" \
  --content-type "text/html" \
  --cache-control "max-age=60" \
  --region "$REGION"

echo ""
echo "✅ Frontend deployed!"
echo ""
echo "Website URL:"
echo "  http://${BUCKET}.s3-website-${REGION}.amazonaws.com"
echo ""
echo "Note: For production, consider using CloudFront in front of S3 for HTTPS."

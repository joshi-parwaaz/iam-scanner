# AWS IAM Least Privilege Scanner

A serverless, event-driven AWS security platform that analyzes IAM identities, detects over-permissive access, and flags privilege escalation paths — operating strictly via cross-account AssumeRole with zero stored credentials.

## Architecture

```
Frontend (S3 static hosting)
        ↓
API Gateway (REST)
        ↓
Orchestrator Lambda  ──→  SQS Queue
                                ↓
                         Worker Lambda (IAM analysis engine)
                                ↓
                           DynamoDB (scan results)
                                ↑
                        Frontend polls findings
```

## Prerequisites

- AWS CLI configured with admin credentials in your **scanner account**
- Node.js 18+ and npm
- Python 3.11+
- AWS SAM CLI (`pip install aws-sam-cli`)
- Target account must have `ReadOnlyAuditRole` deployed (see `scripts/deploy-target-role.sh`)

## Quick Start

### 1. Deploy the Target Role (in target accounts)

```bash
# In the AWS account you want to scan:
aws cloudformation deploy \
  --template-file scripts/target-role-template.yaml \
  --stack-name iam-scanner-audit-role \
  --parameter-overrides ScannerAccountId=<YOUR_SCANNER_ACCOUNT_ID> \
  --capabilities CAPABILITY_NAMED_IAM
```

### 2. Deploy the Scanner Platform

```bash
# In your scanner account:
cd infrastructure
./deploy.sh
```

### 3. Deploy the Frontend

```bash
cd frontend
./deploy-frontend.sh <S3_BUCKET_NAME> <API_GATEWAY_URL>
```

## Project Structure

```
iam-scanner/
├── README.md
├── infrastructure/
│   ├── template.yaml          # SAM/CloudFormation template
│   └── deploy.sh              # Deployment script
├── lambdas/
│   ├── orchestrator/
│   │   ├── index.py           # Orchestrator Lambda handler
│   │   └── requirements.txt
│   └── worker/
│       ├── index.py           # Worker Lambda (IAM analysis engine)
│       ├── iam_enumerator.py  # IAM data collection
│       ├── policy_analyzer.py # Permission modeling & risk analysis
│       ├── escalation.py      # Privilege escalation detection
│       └── requirements.txt
├── frontend/
│   ├── index.html             # Single-page dashboard
│   └── deploy-frontend.sh
└── scripts/
    ├── target-role-template.yaml   # CloudFormation for target accounts
    └── deploy-target-role.sh
```

## Authentication Model

**No long-term credentials are ever stored.** The scanner uses STS AssumeRole exclusively:

1. User deploys `ReadOnlyAuditRole` in their target account
2. Role trust policy allows your scanner account's Lambda execution role
3. Scanner calls `sts:AssumeRole` at scan time
4. Temporary credentials (max 1 hour) are used for enumeration
5. Credentials expire automatically

## What Gets Scanned

| Category | Details |
|----------|---------|
| **IAM Principals** | Users, Roles, Groups |
| **Policies** | Managed, inline, attached, permission boundaries |
| **Effective Permissions** | Merged, wildcard-expanded, deny-evaluated |
| **Risk Signals** | Wildcard actions/resources, admin access, unused services |
| **Escalation Paths** | 20+ known privilege escalation technique patterns |
| **Access Advisor** | Last-accessed data per service per principal |

## Risk Scoring

| Severity | Criteria |
|----------|---------|
| **Critical** | Admin equivalent, direct escalation path |
| **High** | Broad service wildcards, cross-account write access |
| **Medium** | Unused broad permissions, suspicious trust relationships |
| **Low** | Minor policy hygiene issues |

## Cost Model

All services stay within AWS Free Tier:
- Lambda: 1M free requests/month
- DynamoDB: 25 GB free storage, 25 RCU/WCU
- SQS: 1M free requests/month
- API Gateway: 1M free calls/month
- S3: 5 GB free storage

**No NAT Gateway. No VPC. No CloudTrail ingestion. No continuous monitoring.**

## Security Hardening

- Lambda execution roles follow least privilege
- All DynamoDB access encrypted at rest (AES-256)
- API Gateway with request throttling (100 RPS burst)
- CORS locked to frontend domain
- Worker Lambda has no internet access (uses AWS service endpoints)

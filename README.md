# 🔍 AWS IAM Least Privilege Scanner

**A serverless security platform that audits AWS IAM configurations, detects over-permissive access, and flags privilege escalation paths — operating strictly via cross-account AssumeRole with zero stored credentials.**

🌐 **Live Demo:** [http://iam-scanner-frontend-874900081132-prod.s3-website.ap-south-1.amazonaws.com/](http://iam-scanner-frontend-874900081132-prod.s3-website.ap-south-1.amazonaws.com/)

---

## ✨ Features

- **IAM Principal Analysis** — Scans all users, roles, and groups in a target AWS account
- **Effective Permission Modeling** — Merges managed + inline + group policies, applies deny precedence, expands wildcards
- **Risk Scoring** — Weighted severity scores per principal (CRITICAL / HIGH / MEDIUM / LOW)
- **Privilege Escalation Detection** — 20 named techniques (Lambda code injection, EC2 instance profile abuse, IAM policy overwrite, and more)
- **Access Advisor Integration** — Flags permissions unused for 90+ days
- **📥 Download JSON Report** — Export any completed scan as a full `.json` file for offline review, sharing, or further analysis
- **Real-time Dashboard** — Live polling during scans, filterable principal table, per-finding drill-down
- **Zero stored credentials** — AssumeRole-only authentication; all credentials are temporary and expire automatically

---

## 🚀 Try It Now (No Setup Required)

You can scan **your own AWS account** against the live hosted scanner — no deployment needed on your end.

### What you need
- An AWS account you want to scan
- Admin access to that account (just to deploy the one-time audit role)

### Step 1 — Deploy the audit role into your AWS account

This is a **read-only** role. It gives the scanner permission to list your IAM resources and nothing else. All write operations are explicitly denied.

Run this in the AWS account you want to scan:

```bash
aws cloudformation deploy \
  --template-file https://raw.githubusercontent.com/YOUR_USERNAME/aws-iam-scanner/main/scripts/target-role-template.yaml \
  --stack-name iam-scanner-audit-role \
  --parameter-overrides ScannerAccountId=874900081132 \
  --capabilities CAPABILITY_NAMED_IAM
```

Or download and run locally:

```bash
# Download the template
curl -O https://raw.githubusercontent.com/YOUR_USERNAME/aws-iam-scanner/main/scripts/target-role-template.yaml

# Deploy it into the account you want to scan
aws cloudformation create-stack \
  --template-url https://iam-scanner-templates-874900081132.s3.amazonaws.com/target-role-template.yaml \
  --stack-name iam-scanner-audit-role \
  --parameters ParameterKey=ScannerAccountId,ParameterValue=<YOUR_ACCOUNT_ID> \
  --capabilities CAPABILITY_NAMED_IAM
```
Replace <YOUR_ACCOUNT_ID> with your AWS account ID (run: aws sts get-caller-identity --query Account --output text)

This creates a `ReadOnlyAuditRole` with:
- `SecurityAudit` + `ReadOnlyAccess` AWS managed policies
- An **explicit Deny** on all write/mutation operations
- A trust policy scoped only to this scanner's Lambda execution role

### Step 2 — Open the dashboard and submit a scan

1. Go to [the live dashboard](http://iam-scanner-frontend-874900081132-prod.s3-website.ap-south-1.amazonaws.com/)
2. Enter your **12-digit AWS Account ID**
3. Leave Role Name as `ReadOnlyAuditRole`
4. Add an optional label (e.g. "My Production Account")
5. Click **▶ Start Scan**

Results appear in 2–5 minutes depending on account size.

### Step 3 — Download your report

Once the scan completes, click **⬇ Download JSON** in the top-right of the results panel to save a full structured report of all findings, risk scores, and escalation paths.

---

## 🔒 Security Model

**The scanner never stores credentials.** Here is exactly what happens when you submit a scan:

```
Your Account                    Scanner Account
─────────────────               ──────────────────────────────
ReadOnlyAuditRole    ←──────    Worker Lambda calls sts:AssumeRole
(trust: 874900081132)           │
                                │  Temporary credentials (max 1 hour)
                                ↓
                            IAM enumeration (read-only API calls)
                                ↓
                            Credentials expire automatically
                            Nothing is stored
```

| What the scanner CAN do | What the scanner CANNOT do |
|---|---|
| List users, roles, groups, policies | Create, update, or delete any IAM resource |
| Read policy documents | Call `iam:PassRole` |
| Call Access Advisor APIs | Assume any other roles |
| Read IAM tags | Access EC2, S3, Lambda, or any other service |

The `ReadOnlyAuditRole` has an **explicit Deny** on all write operations — this overrides everything else in AWS IAM evaluation, regardless of any other policies.

---

## 📥 Downloading Your Scan Report

Every completed scan can be exported as a structured JSON file.

**How to download:**
1. Wait for your scan status to show `COMPLETED`
2. Click the **⬇ Download JSON** button next to the status badge in the scan header
3. A file named `iam-scan-<accountId>-<scanId>.json` will download automatically

**What the JSON contains:**
```json
{
  "scanId": "uuid",
  "accountId": "123456789012",
  "status": "COMPLETED",
  "summary": {
    "totalFindings": 42,
    "criticalCount": 3,
    "highCount": 11,
    "escalationPathCount": 5,
    "overallRisk": "CRITICAL"
  },
  "principals": [
    {
      "principalName": "my-developer-role",
      "principalArn": "arn:aws:iam::123456789012:role/my-developer-role",
      "severity": "HIGH",
      "riskScore": 280,
      "findings": [...],
      "escalationPaths": [...]
    }
  ]
}
```

The JSON report is useful for:
- Sharing findings with your security team
- Tracking remediation progress over time (compare before/after scans)
- Feeding into other tooling or ticketing systems

---

## 🏗️ Architecture

```
Browser (S3 static hosting)
         │
         │  POST /scans
         ▼
  API Gateway (REST)
         │
         │  Invoke
         ▼
  Orchestrator Lambda  ──→  SQS Queue
  (writes QUEUED to DB)          │
                                 │  Trigger
                                 ▼
                          Worker Lambda
                          ├── STS AssumeRole → target account
                          ├── IAM Enumeration
                          ├── Policy normalization + risk analysis
                          ├── Escalation detection (20 techniques)
                          └── Writes findings to DynamoDB
                                 │
                                 ▼
                            DynamoDB  ←── Frontend polls every 4s
                                          Stops automatically on COMPLETED/FAILED
```

---

## 🛠️ Self-Hosting (Deploy Your Own Instance)

Want full control or to scan accounts privately? Deploy your own scanner in ~30 minutes.

### Prerequisites

- AWS CLI configured with admin credentials
- Python 3.11+
- AWS SAM CLI — `pip install aws-sam-cli`
- Node.js 18+

### 1. Clone and install dependencies

```bash
git clone https://github.com/YOUR_USERNAME/aws-iam-scanner.git
cd aws-iam-scanner

pip install -r lambdas/orchestrator/requirements.txt \
    -t lambdas/orchestrator/vendor/ --break-system-packages

pip install -r lambdas/worker/requirements.txt \
    -t lambdas/worker/vendor/ --break-system-packages
```

### 2. Deploy the scanner platform

```bash
cd infrastructure
./deploy.sh
```

This creates the full CloudFormation stack: API Gateway, two Lambda functions, SQS queue (with DLQ), DynamoDB table, S3 bucket, and all IAM roles.

At the end, outputs are printed:

```
ApiEndpoint          https://abc123.execute-api.ap-south-1.amazonaws.com/prod
FrontendBucketName   iam-scanner-frontend-<account-id>-prod
FrontendWebsiteUrl   http://iam-scanner-frontend-...s3-website....amazonaws.com
WorkerRoleArn        arn:aws:iam::<account-id>:role/iam-scanner-worker-prod
```

### 3. Deploy the audit role into target accounts

```bash
cd scripts
./deploy-target-role.sh <YOUR_SCANNER_ACCOUNT_ID>
```

Run this in every AWS account you want to scan. Use `AWS_PROFILE` to switch accounts:

```bash
export AWS_PROFILE=target-account
./deploy-target-role.sh <YOUR_SCANNER_ACCOUNT_ID>
```

### 4. Deploy the frontend

```bash
cd frontend
./deploy-frontend.sh <FRONTEND_BUCKET_NAME> <API_ENDPOINT>
```

Open the `FrontendWebsiteUrl` in your browser — you're live.

---

## 📊 What Gets Scanned

| Category | Details |
|---|---|
| IAM Principals | All users, roles, and groups |
| Policies | Managed, inline, attached, group-level |
| Effective Permissions | Merged across all sources, wildcard-expanded, deny-evaluated |
| Risk Signals | Wildcard actions/resources, admin access, unused services |
| Escalation Paths | 20 named privilege escalation techniques |
| Access Advisor | Last-accessed timestamps per service per principal |

### Risk Scoring

| Severity | Score Weight | Criteria |
|---|---|---|
| CRITICAL | 100 pts | Admin equivalent, direct escalation path, public trust policy |
| HIGH | 40 pts | Broad service wildcards, IAM write access, cross-account risk |
| MEDIUM | 15 pts | Unused broad permissions, suspicious trust relationships |
| LOW | 5 pts | Minor policy hygiene issues |

Overall account risk = CRITICAL if any principal scores ≥ 100, HIGH if ≥ 40, etc.

### Escalation Techniques Detected

| ID | Technique |
|---|---|
| ESC-001 | Create admin policy + attach to self |
| ESC-002 | Create policy version (overwrite) |
| ESC-004 | EC2 instance with admin role (via PassRole) |
| ESC-005 | Lambda function with admin role |
| ESC-006 | Update existing Lambda function code |
| ESC-007 | Add self to admin group |
| ESC-008 | Attach admin policy directly |
| ESC-009 | Put inline policy on self |
| ESC-010 | Update role trust policy |
| ESC-013 | SSM SendCommand to EC2 |
| ESC-018 | Secrets Manager credential exfiltration |
| ... | 9 more techniques |

---

## 💰 Cost

Self-hosted instances stay within AWS Free Tier indefinitely under normal use:

| Service | Free Tier | This project's usage |
|---|---|---|
| Lambda | 1M requests/month | ~2 per scan |
| DynamoDB | 25 GB storage, always free | < 1 MB per scan (30-day TTL) |
| SQS | 1M requests/month | ~3 per scan |
| API Gateway | 1M calls/month (12 months) | ~3 per scan |
| S3 | 5 GB free | 1 HTML file |
| STS AssumeRole | Always free | 1 per scan |

**No NAT Gateway. No VPC. No CloudTrail ingestion. No continuous monitoring. Expected monthly cost: $0.00**

---

## 📁 Project Structure

```
iam-scanner/
├── infrastructure/
│   ├── template.yaml              # SAM/CloudFormation — all AWS resources
│   └── deploy.sh                  # One-command deployment
├── lambdas/
│   ├── orchestrator/
│   │   ├── index.py               # API handler (submit/get/list scans)
│   │   └── requirements.txt
│   └── worker/
│       ├── index.py               # Entry point — orchestrates analysis
│       ├── iam_enumerator.py      # IAM data collection + Access Advisor
│       ├── policy_analyzer.py     # Permission modeling + risk checks
│       ├── escalation.py          # 20 escalation technique patterns
│       └── requirements.txt
├── frontend/
│   ├── index.html                 # Single-file dashboard (no build step)
│   └── deploy-frontend.sh
└── scripts/
    ├── target-role-template.yaml  # ReadOnlyAuditRole for target accounts
    └── deploy-target-role.sh
```

---

## 🤝 Contributing

Issues and PRs welcome. If you discover a new IAM privilege escalation technique not covered by the 20 current patterns, please open an issue with the required actions and an example scenario.

---

## ⚠️ Disclaimer

This tool is for **authorised security auditing only**. Only scan AWS accounts you own or have explicit written permission to audit. The `ReadOnlyAuditRole` template is designed to be safe (read-only + explicit deny on writes), but always review CloudFormation templates before deploying them into your accounts.

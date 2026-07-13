# cloud-detective

Serverless AWS cost, inventory, and posture detective. Deterministic
detectors scan the account on a daily schedule, findings get a lifecycle
(new / open / resolved) in DynamoDB, and a plain-text digest is delivered
by SNS email. No agents, no servers, read-only against scanned resources.

## Features

- **24 detectors** across cost waste (EBS, EIP, S3 hygiene, log retention,
  EC2 idle, NAT/gateway endpoints, EKS extended support & node
  utilization, orphaned ELBs, idle RDS) and security posture (MFA, old
  keys, open security groups, public buckets, encryption, CloudTrail)
- **Daily cost watch**: yesterday vs 7d/30d baselines, per-service movers
- **Daily inventory sheet**: resource counts + deltas, backup job
  outcomes, CSV/JSON to S3
- **Security posture score** with day-over-day trend
- **Weekly commitment advisor**: Savings Plans + RI recommendations
- **Multi-account**: assume-role fan-out via `terraform/member-role`
- **Dashboard** (Cognito-authenticated SPA, API Gateway + Lambda): KPI
  cards + posture score, findings/inventory/cost views, on-demand scan
  trigger, per-finding "Resolve" (opens the agent with a remediation ask)
- **Agentic chat — "Ask the detective"**: an LLM investigates the live
  account through a read-only tool-use loop (`aws_read` allowlisted to
  `describe_/list_/get_`, findings, Cost Explorer). Provider-agnostic
  OpenAI-compatible client (Google Gemini / OpenAI / Z.ai GLM); the key is
  entered in the dashboard and stored in SSM SecureString — no key in code
  or Terraform
- **Architecture diagrams**: on-demand discovery of live resources renders
  a deterministic draw.io (mxGraph) file — download `.drawio`, export PNG
  in-browser, or open in diagrams.net; optional AI architecture summary
- **Optional AI triage** (off by default): an executive summary on top of
  the deterministic digest

Design rule throughout: **rules detect and build, AI explains**. Detection
and diagram generation are deterministic, read-only, and fixture-tested;
AI is additive (chat, summaries) and never required. The finding lifecycle
(new/open/resolved) lives in DynamoDB.

> Note: chat + AI features call an external OpenAI-compatible provider,
> keeping the platform independent of Bedrock availability in the target
> account. Only the LLM call
> leaves the account; all AWS reads run in-Lambda on a read-only IAM role.

## Layout

```
src/detective/            Lambda source (stdlib + boto3 only, no deps)
  handler.py              scanner entrypoint: detectors -> reconcile -> notify
  registry.py             detector plugin registry
  models.py               Finding dataclass
  store.py                DynamoDB lifecycle (new/open/resolved)
  report.py               digest rendering (templates, no AI)
  detectors/              one module per detector
  api.py                  dashboard Lambda: SPA + read-only JSON API,
                          settings (SSM), on-demand scan, architecture jobs
  chat.py                 agentic chat worker: OpenAI-compatible tool-use loop
  architecture.py         resource discovery + deterministic draw.io builder
  webui/                  Cognito PKCE SPA (index.html + app.js)
tests/                    pure-function tests with recorded API fixtures
terraform/                all infrastructure (scanner, dashboard, chat, arch)
```

## Deploy

```bash
cd terraform
terraform init
terraform apply -var alert_email=you@example.com
# confirm the SNS subscription email, then:
aws lambda invoke --function-name cloud-detective-scanner --region us-east-1 /dev/stdout
```

## Dashboard & AI

`terraform apply` prints `dashboard_url` and a `create_dashboard_user_command`.
Create a Cognito user, sign in, then in **⚙ Settings** pick a provider
(Gemini / OpenAI / Z.ai) and paste an API key — stored encrypted in SSM,
never returned. That key powers **Ask the detective** (chat) and the
optional **Architecture** AI summary. **↻ Run scan** triggers a scan on
demand; **◈ Architecture** builds a draw.io diagram of the live account.

## Verify end-to-end

```bash
# create waste
aws ec2 allocate-address --region us-east-1
# run scan -> digest email lists the EIP as NEW
# clean up
aws ec2 release-address --allocation-id <id> --region us-east-1
# run scan again -> digest shows it RESOLVED
```

## Tests

```bash
python -m pytest tests/ -q   # PYTHONPATH=src, see pyproject.toml
```

## Destroy

```bash
cd terraform && terraform destroy -var alert_email=you@example.com
```

## Adding a detector

1. New module in `src/detective/detectors/`, decorate class with `@register`.
2. Keep detection logic a pure function (API response in, findings out).
3. Add fixture JSON + test in `tests/`.
4. Add the read-only IAM action to `terraform/iam.tf`.
5. Import the module in `detectors/__init__.py`.

# AWS, read-only

labgate can give your agent **read-only** access to your AWS accounts, without the agent machine holding any AWS key.
The agent asks the gateway (`ssh labgate@aws-gw.example.com aws prod iam list-roles`), the gateway checks the call,
runs it with the AWS CLI and returns the answer.

How it signs in: the gateway holds a private key and a certificate that lasts 24 hours. AWS IAM Roles Anywhere swaps
the certificate for a one-hour session of an **entry role**, which can do one thing: take on a read-only role in each
account. Something you trust more than the gateway (your own machine, or a Proxmox node) signs a new certificate a
few times a day, each time for a brand new key the gateway has just made. The private key never leaves the gateway,
so a stolen copy of the gateway's files is worth at most a day, and only for reads.

```mermaid
flowchart LR
  A[Agent machine<br/>no AWS key] -- "ssh: aws reads" --> G[AWS gateway<br/>key + 24 h certificate]
  G -- "certificate" --> R[IAM Roles Anywhere]
  R -- "1 h session" --> E[entry role]
  E -- "assume" --> X[read-only role<br/>in each account]
  C[Your CA, on a machine<br/>you trust more] -- "renew: CSR in,<br/>certificate out" --> G
```

**Use a gateway of its own** for AWS: a separate small guest, never the labgate that holds your device keys. They're
different trust domains, so taking over one must not give the other ([design](design.md#one-gateway-per-trust-domain)).
labgate enforces it: `install-aws.sh` refuses a `labgate.yaml` with device targets, and `aws` calls are refused (and
`check` warns) while the gateway also has a device target or another plugin's target or role.

**What the agent can read:** configuration (describe-, get- and list- calls of a fixed set of services, CloudTrail's
`lookup-events`, `s3 ls`), never a secret or your data. The plugin refuses everything else before AWS is called: other
services, other operations, a deny list of secret and data reads, and CLI options that would change the profile,
endpoint, TLS checks or read a local file. Your read-only role's policy (step 3) is the real limit; the plugin's
list is the second layer. Every call is logged on the gateway, with its options, and a refused call that could be an attack (a
refused service, option or role) is announced (with Slack set up).

## 1. Make the gateway

A small guest of its own (an unprivileged container is fine) with **512 MB of memory** (two AWS CLI calls at once don't
fit in 256 MB) and about 1 GB of disk for the CLI. x86-64 or arm64 Linux. Install labgate on it as usual
([README](../README.md#install)), with this `labgate.yaml` (no `targets:`: the AWS gateway has no devices):

```yaml
notify: none          # or your Slack settings (slack.md)
plugins:
  aws:
    trust_anchor_arn: arn:aws:rolesanywhere:us-east-1:111122223333:trust-anchor/<id>   # from step 3
    profile_arn: arn:aws:rolesanywhere:us-east-1:111122223333:profile/<id>
    role_arn: arn:aws:iam::111122223333:role/labgate-entry
    regions: [us-east-1]                  # the regions a call may name; the first is the default
    accounts:                             # a name the agent uses -> that account's read-only role
      prod: arn:aws:iam::111122223333:role/labgate-read
      dev: arn:aws:iam::444455556666:role/labgate-read
```

Then, as root, from the unpacked release:

```sh
sudo packaging/aws/install-aws.sh
```

It installs the AWS CLI v2 and IAM Roles Anywhere's `aws_signing_helper`, each pinned by version and SHA-256, the
`aws` plugin, and a timer that warns you when the certificate is about to run out (step 4). Run it again after every
labgate upgrade, to update the plugin.

Its SSH keys (`install.sh --keys`): the agent's, as on any labgate; your admin key; and an **`aws-renew`** key for
the machine that renews the certificate (step 4), which can only ask for a CSR and install a certificate:

```text
restrict,from="192.0.2.10",command="/usr/local/bin/labgate-ssh agent" ssh-ed25519 AAAA... agent
restrict,pty,from="192.0.2.20",command="/usr/local/bin/labgate-ssh admin" ssh-ed25519 AAAA... admin
restrict,from="192.0.2.30",command="/usr/local/bin/labgate-ssh aws-renew" ssh-ed25519 AAAA... renew
```

## 2. Make a CA

On the machine that will renew the certificate (not the gateway, not the agent machine): Linux with OpenSSL 3, such
as a Proxmox node. As root, from the unpacked release:

```sh
install -m 0755 packaging/aws/labgate-aws-ca.sh /usr/local/sbin/
labgate-aws-ca.sh init /root/labgate-aws-ca
```

That makes the CA's private key (`ca.key`, keep it there) and its certificate (`ca.crt`, which AWS needs next). Use
this CA for nothing else.

## 3. Set up AWS

IAM, STS and IAM Roles Anywhere cost nothing extra. This Terraform makes the trust anchor (your CA), the profile and
the entry role, in the account the gateway signs in to:

```hcl
resource "aws_rolesanywhere_trust_anchor" "labgate" {
  name    = "labgate"
  enabled = true
  source {
    source_type = "CERTIFICATE_BUNDLE"
    source_data { x509_certificate_data = file("ca.crt") }
  }
}

locals { chain = ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"] }

resource "aws_iam_role" "entry" {
  name = "labgate-entry"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect = "Allow", Principal = { Service = "rolesanywhere.amazonaws.com" }, Action = local.chain
    Condition = { StringEquals = { "aws:PrincipalTag/x509Subject/CN" = "labgate-aws" },
                  ArnEquals = { "aws:SourceArn" = aws_rolesanywhere_trust_anchor.labgate.arn } } }] })
}

resource "aws_iam_role_policy" "entry" {   # its one power: taking on the read-only role in each account
  role = aws_iam_role.entry.id
  policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect = "Allow", Action = local.chain, Resource = [   # your accounts only, never a role of that name elsewhere
      "arn:aws:iam::111122223333:role/labgate-read", "arn:aws:iam::444455556666:role/labgate-read"] }] })
}

resource "aws_rolesanywhere_profile" "labgate" {
  name             = "labgate"
  enabled          = true
  role_arns        = [aws_iam_role.entry.arn]
  duration_seconds = 3600
}
```

And in **each account** the agent may read, the read-only role: AWS's view-only and security-audit policies, with
secret and data reads denied on top (the same list the plugin refuses):

```hcl
resource "aws_iam_role" "read" {
  name = "labgate-read"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect = "Allow", Principal = { AWS = "arn:aws:iam::111122223333:role/labgate-entry" },
    Action = ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"] }] })
}

resource "aws_iam_role_policy_attachment" "read" {
  for_each   = toset(["job-function/ViewOnlyAccess", "SecurityAudit"])
  role       = aws_iam_role.read.name
  policy_arn = "arn:aws:iam::aws:policy/${each.key}"
}

resource "aws_iam_role_policy" "deny" {
  role = aws_iam_role.read.id
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Deny", Resource = "*", Action = [
      "s3:GetObject*", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:GetParametersForImport",
      "secretsmanager:GetSecretValue", "secretsmanager:BatchGetSecretValue", "ssm:GetParameter*",
      "lambda:GetFunction*", "lambda:ListFunctions", "lambda:ListVersionsByFunction",
      "ec2:GetPasswordData", "ec2:GetConsoleOutput", "ec2:GetConsoleScreenshot", "ec2:DescribeInstanceAttribute",
      "ec2:DescribeLaunchTemplateVersions", "ec2:DescribeSpotInstanceRequests",
      "ec2:DescribeSpotFleetRequests", "ec2:DescribeVpnConnections", "ecs:DescribeTaskDefinition", "codebuild:BatchGetProjects",
      "codepipeline:GetJobDetails", "apigateway:GET", "appsync:ListApiKeys", "cognito-idp:DescribeUserPoolClient",
      "cloudformation:GetTemplate", "glue:GetConnection*", "glue:GetJobs", "glue:GetDevEndpoints",
      "ecr:GetAuthorizationToken", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
      "codeartifact:GetAuthorizationToken", "acm:ExportCertificate", "logs:GetLogEvents", "logs:FilterLogEvents",
      "logs:StartQuery", "logs:GetQueryResults", "logs:StartLiveTail", "dynamodb:GetItem", "dynamodb:BatchGetItem",
      "dynamodb:Query", "dynamodb:Scan", "dynamodb:GetRecords", "sts:GetSessionToken", "sts:GetFederationToken",
      "eks:*", "account:GetContactInformation", "account:GetAlternateContact", "sts:AssumeRole*"] }] })
}
```

Put the trust anchor's, profile's and both roles' ARNs into `plugins.aws` (step 1).

## 4. Renew the certificate

On the CA's machine, give the `aws-renew` key a name in root's `~/.ssh/config` (cron runs as root):

```text
Host labgate-aws-renew
  HostName aws-gw.example.com
  User labgate
  IdentityFile ~/.ssh/labgate_aws_renew
```

Accept the gateway's host key once (`ssh labgate-aws-renew csr` asks; renew itself never does), renew once by
hand, then every 6 hours from cron (each certificate lasts 24 hours, so a missed run or two is fine):

```sh
labgate-aws-ca.sh renew /root/labgate-aws-ca labgate-aws-renew
echo '0 */6 * * * root /usr/local/sbin/labgate-aws-ca.sh renew /root/labgate-aws-ca labgate-aws-renew' \
  > /etc/cron.d/labgate-aws-renew
```

Each run has the gateway make a new key and send its CSR; the script signs only the CSR's public key, with the
subject, lifetime and extensions it sets itself, and sends the certificate back. If renewal stops working, the gateway
tells you: when the certificate has less than 6 hours left, it posts a warning every 3 hours (to Slack, or to its
journal with `notify: none`), and `check` says so too.

## Try it

```sh
ssh labgate@aws-gw.example.com check                  # "aws ok, arn:aws:sts::…:assumed-role/labgate-entry/…"
ssh labgate@aws-gw.example.com aws accounts           # the accounts, regions and services here
ssh labgate@aws-gw.example.com aws whoami prod
ssh labgate@aws-gw.example.com "aws prod iam list-roles --query 'Roles[].RoleName'"
```

`--query` (the CLI's JMESPath filter) and `--jq` (labgate's) narrow the answer on the gateway, so the agent only sees
what it asked for; an answer longer than 20,000 characters is cut unless you add `--max 0`. A refused call says why
and exits 3 (2 for a mistake in the words). Nothing is sent to AWS for a refused call, except one that ran past the
output or time limit: that call did reach AWS, and was cut (its journal line, with its options, says
`status=cut:output` or `status=cut:time`).

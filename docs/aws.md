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
list is the second layer. For a tighter fit, the [hardened option](#hardened-option-one-allowlist-file) gives both
the role and the plugin one list of reads, written by you. Every call is logged on the gateway, with its options, and a refused call that could be an attack (a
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
restrict,from="192.0.2.10",command="/usr/local/bin/labgate-ssh agent" ecdsa-sha2-nistp384 AAAA... agent
restrict,pty,from="192.0.2.20",command="/usr/local/bin/labgate-ssh admin" ecdsa-sha2-nistp384 AAAA... admin
restrict,from="192.0.2.30",command="/usr/local/bin/labgate-ssh aws-renew" ecdsa-sha2-nistp384 AAAA... renew
```

Three more settings, under `plugins.aws` too, that you can leave out:

| Setting | Default | What |
|---|---|---|
| `session_name` | `labgate` | The name AWS's own log (CloudTrail) shows for this gateway's reads in each account. Give each gateway its own if you have several. 2 to 64 letters, digits and `+=,.@_-` |
| `cli` | `/usr/local/bin/aws` | Where the AWS CLI is, if you installed your own copy somewhere else |
| `signing_helper` | `/usr/local/bin/aws_signing_helper` | The same for `aws_signing_helper` |

The gateway runs the programs `cli` and `signing_helper` name with its AWS access, so point them only at files that
only root can change.

## 2. Make a CA

On the machine that will renew the certificate (not the gateway, not the agent machine): Linux with OpenSSL 3, such
as a Proxmox node. As root, from the unpacked release:

```sh
install -m 0755 packaging/aws/labgate-aws-ca.sh /usr/local/sbin/
labgate-aws-ca.sh init /root/labgate-aws-ca
```

That makes the CA's private key (`ca.key`, keep it there) and its certificate (`ca.crt`, which AWS needs next). Use
this CA for nothing else.

The CA and the gateway's own keys are ECDSA P-384 keys. AWS says that IAM Roles Anywhere takes RSA, ECDSA and ML-DSA
keys, but [its pages](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/trust-model.html) don't say which ECDSA
curves (checked on 31 December 2026). AWS tests its own `aws_signing_helper`, which makes the sign-in, with P-384 keys.
A real sign-in with a P-384 CA worked on 1 January 2027. labgate's tests make and renew these certificates, but don't
sign in to AWS, so if AWS refuses yours, please [open an issue](https://github.com/sethkor/labgate/issues/new/choose).

**Already have a CA?** One made by labgate 0.15.2 or older uses P-256 keys. It keeps working after an upgrade, and
nothing about it changes until you [replace it](#replace-an-older-ca).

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

### Hardened option: one allowlist file

The policies above are the easy start. This option is tighter, for when you'd rather list every read yourself.

**Why.** "Read-only" in AWS means "changes nothing", not "reveals nothing". AWS's ready-made read-only policies
(ViewOnlyAccess, SecurityAudit, ReadOnlyAccess) are written by AWS and change without notice, and some of the reads
they allow hand back what's *inside* a resource: a Lambda function's settings include its environment variables,
which often hold passwords and API keys; a server's start-up script (EC2 user data) can hold keys; a CloudFormation
template can hold secrets. The deny list above catches the ones known today, one at a time, so a new read AWS adds
is allowed until someone notices. The hardened option turns that round: the role may do only what your file lists,
and everything else is denied, including anything AWS adds later.

**The file.** One JSON file, `aws-reads.json`, a list of statements: a name (`Sid`, letters and digits), a one-line
reason (`Why`, for whoever reads it next) and the reads it allows (`Action`, IAM's names). Start from the one in the
release, [`packaging/aws/aws-reads.json`](../packaging/aws/aws-reads.json):

```json
{
  "Statement": [
    {
      "Sid": "IamConfig",
      "Why": "Users, roles, groups and their policies: configuration, no secret",
      "Action": ["iam:Get*", "iam:List*"]
    },
    {
      "Sid": "BucketSettings",
      "Why": "Buckets, their settings and their object names: never an object's contents",
      "Action": ["s3:ListAllMyBuckets", "s3:ListBucket", "s3:GetBucketPolicy"]
    }
  ]
}
```

Each action must be a read (a name starting `Describe`, `Get` or `List`, or `cloudtrail:LookupEvents`), may end in
one `*` (`iam:Get*`) but never be a whole service (`s3:*`), and may not match anything on the deny list, wildcards
included: `ec2:Describe*` takes in `ec2:DescribeInstanceAttribute` (a server's start-up script), so list the
describes you want by name instead. Write names as AWS's documentation does (`iam:GetRole`, not `iam:getrole`), and
don't use the Sid `DenyEverythingNotListed`, which the Terraform below adds. The gateway checks all of this when it
loads the file.

**The role.** In each account, give the read-only role this inline policy *instead of* the two AWS policies (drop
the `aws_iam_role_policy_attachment "read"` above; keep the deny list). It allows what the file lists and denies
everything else, so nothing attached to the role later can widen it:

```hcl
locals {
  reads  = jsondecode(file("${path.module}/aws-reads.json")).Statement
  listed = flatten([for s in local.reads : s.Action])
}

data "aws_iam_policy_document" "reads" {
  dynamic "statement" {                 # one Allow per statement in the file (Why is for people, not IAM)
    for_each = local.reads
    content {
      sid       = statement.value.Sid
      actions   = statement.value.Action
      resources = ["*"]
    }
  }
  statement {                           # everything the file doesn't list, whatever else the role is given
    sid         = "DenyEverythingNotListed"
    effect      = "Deny"
    not_actions = local.listed
    resources   = ["*"]
  }
}

resource "aws_iam_role_policy" "reads" {
  name   = "labgate-reads"
  role   = aws_iam_role.read.id
  policy = data.aws_iam_policy_document.reads.json
}
```

A role's inline policies share a limit of 10,240 characters (spaces not counted); each action is written twice here
(once in its Allow, again in the Deny's `not_actions`), so the starter file and the deny list together use about half of it.

**The gateway.** Copy the same file to the gateway and name it in `labgate.yaml`:

```sh
sudo install -m 0644 -o root -g root aws-reads.json /etc/labgate/aws-reads.json
```

```yaml
plugins:
  aws:
    reads_file: /etc/labgate/aws-reads.json
    # … the rest as in step 1
```

From then on the plugin refuses, before AWS is called, any call whose IAM action the file doesn't list, on top of
everything it already refuses (the file can only narrow it: a service or operation the plugin doesn't allow stays
refused whatever the file says). `aws accounts` lists the reads, and `check` says how many there are. A file the
gateway can't use (bad JSON, a write, a wildcard over the deny list, writable by group or other) is a mistake in
`labgate.yaml`: every call is refused, naming the file and what's wrong, until it's fixed.

**Adding a read.** Add the action to a statement (or a new statement with its `Why`), `terraform apply` in each
account, and copy the file to the gateway. Until both have it, the call is refused by whichever doesn't.

**How the plugin matches a call to an action.** It takes the CLI's operation without its dashes (`iam list-roles`
needs `iam:ListRoles`; IAM ignores case, so `rds describe-db-instances` matches `rds:DescribeDBInstances`), under
IAM's name for the service where it differs from the CLI's (`s3api` and `s3control` are `s3`, `elbv2` is
`elasticloadbalancing`, `sso-admin` is `sso`, `resourcegroupstaggingapi` is `tag`, `accessanalyzer` is
`access-analyzer`). A few S3 calls are named differently in IAM, and the plugin knows them: `s3 ls` needs both
`s3:ListAllMyBuckets` and `s3:ListBucket`, `s3api list-objects-v2` needs `s3:ListBucket`, `s3api get-bucket-encryption`
needs `s3:GetEncryptionConfiguration`, and so on. Its limits: a CLI operation whose IAM action has another name that
the plugin doesn't know is refused even when the file lists the right action (it fails closed: open an issue,
or call another operation); and the plugin checks only the action, not which resource, so AWS still has the last word on
both. `aws whoami` is always allowed: `sts:GetCallerIdentity` needs no permission.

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

### Replace an older CA

A CA made by labgate 0.15.2 or older uses P-256 keys. The US standards body, NIST, says on
[its page](https://csrc.nist.gov/projects/crypto-transitions) (read on 31 December 2026) that curves smaller than 384
bits, "including P-256 and Ed25519", are deprecated now, and disallowed after 31 December 2027. That's newer, and sooner,
than its 2024 draft (IR 8547), which many pages still quote. P-384 is deprecated a year later. So there's no rush, and the
gateway keeps its AWS access throughout if you go in this order:

1. Upgrade labgate on the gateway, and run its `install-aws.sh` again. On the CA's machine, install the new release's
   `labgate-aws-ca.sh` (step 2).
2. Make a second CA in a new folder, beside the old one:

   ```sh
   labgate-aws-ca.sh init /root/labgate-aws-ca-p384
   ```

3. Have AWS trust both. A trust anchor
   [takes two certificates at a time](https://aws.amazon.com/blogs/security/planning-for-your-iam-roles-anywhere-deployment/):
   put the text of both `ca.crt` files, one after the other, in one file, give that file to the trust anchor
   (`x509_certificate_data` in step 3's Terraform), and apply it. The trust anchor stays the same one, so
   `labgate.yaml` doesn't change.
4. Renew once with the new CA, then check from the agent's machine that AWS still answers:

   ```sh
   labgate-aws-ca.sh renew /root/labgate-aws-ca-p384 labgate-aws-renew
   ssh labgate@aws-gw.example.com aws whoami
   ```

   If AWS refuses it, renew with the old folder again: you're back where you were.
5. Put the new folder's name in `/etc/cron.d/labgate-aws-renew`.
6. A day later, when the last certificate from the old CA has run out, take the old CA's certificate out of the trust
   anchor and delete its folder.

## Try it

```sh
ssh labgate@aws-gw.example.com check                  # "aws ok, arn:aws:sts::…:assumed-role/labgate-entry/…"
ssh labgate@aws-gw.example.com aws accounts           # the accounts, regions and services here (and reads, if listed)
ssh labgate@aws-gw.example.com aws whoami prod
ssh labgate@aws-gw.example.com "aws prod iam list-roles --query 'Roles[].RoleName'"
```

`--query` (the CLI's JMESPath filter) and `--jq` (labgate's) narrow the answer on the gateway, so the agent only sees
what it asked for; an answer longer than 20,000 characters is cut unless you add `--max 0`. A refused call says why
and exits 3 (2 for a mistake in the words). Nothing is sent to AWS for a refused call, except one that ran past the
output or time limit: that call did reach AWS, and was cut (its journal line, with its options, says
`status=cut:output` or `status=cut:time`).

`s3 ls` answers in plain text, so it takes no `--query`, `--output json` or `--max-items`: the call is refused rather
than sent without them. For JSON, use `s3api list-buckets` or `s3api list-objects-v2`.

### Long lists

One call returns at most 1,000 items of an operation's main list (`s3 ls` has no such limit). When there are more, the
answer has a `NextToken`: give it back with `--starting-token` to get the next ones. If you use `--query` or `--jq`,
keep `NextToken` in it, or nothing tells you there was more; and add `--max 0`, so the answer isn't cut before it.

**A token only carries on the main list.** Some answers hold more than one, and when the AWS CLI carries on from a
token it can leave entries out of the others, with no error. In `s3api list-object-versions` the ones you lose are
`DeleteMarkers`, so deleted files go unseen. For that operation, use S3's own paging instead: add `--max-keys` (1 to
1000) and no `--max-items`.

```sh
ssh labgate@aws-gw.example.com "aws prod s3api list-object-versions --bucket my-bucket --max-keys 1000 --max 0"
```

While the answer says `"IsTruncated": true`, there is more: make the same call again with `--key-marker` and
`--version-id-marker` set to the answer's `NextKeyMarker` and `NextVersionIdMarker`. If you use `--query` or `--jq`,
keep those three fields in it. Each call is one request to S3, and versions and delete markers count together towards
`--max-keys`.

The gateway refuses a few file names as a `--key-marker`, because of its rules for every word: one that starts with
`-`, is just `help`, or contains `http://`, `https://`, `file://`, `fileb://` or `@=`. If a list stops at one, list the
rest in parts with `--prefix`.

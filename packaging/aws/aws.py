"""aws: read-only AWS through the AWS CLI, for a labgate instance of its own (docs/aws.md).

A plugin shipped with labgate: packaging/aws/install-aws.sh installs it at /etc/labgate/lib/plugins/aws.py (root,
0644), with the AWS CLI v2 and IAM Roles Anywhere's aws_signing_helper, pinned. It adds:

- target aws (opt-in: name it in the instance's targets file): `aws accounts`, `aws whoami [<account>]` and
  `aws <account> <service> <operation> [--option value]…`, one AWS CLI read in one account. With their settings, also
  `aws state <env> <root>` (a listed Terraform root's state) and `aws trail-find <account> <since> <until> […]` (a
  CloudTrail trail's files, searched here). The caller role only; admin may run check and help.
- role aws-renew (prefix aws-cert): `csr` makes a new private key on the gateway and prints its certificate signing
  request (P-256, for a CA from 0.15.2 or older; `csr p384`: P-384, for a newer one); `install` takes the signed
  certificate on stdin and switches to the new pair. The key never leaves the gateway.
  packaging/aws/labgate-aws-ca.sh runs both from wherever the CA's key is.
- an action for the actions timer (labgate-actions.timer, which install-aws.sh installs): `aws cert-check` posts a
  warning while the certificate has less than WARN_HOURS left, so a renewal that keeps failing is noticed.

Policy in code, identifiers in config. Here, and reviewed with every release: the services and operations a call may
name, the deny list, the argument rules, the refused flags and the limits. A labgate.yaml edit can't widen any of
them, but for the reads this file offers and leaves off: a service in OPTIONAL_SERVICES (extra_services), and
CodeBuild's and CloudWatch Logs' (SCOPED), each only in the accounts and for the projects or log groups it's given,
and the state and trail verbs, each only for the buckets it's given. In
labgate.yaml (plugins.aws): the account map (name -> read-only role ARN), the regions, the three Roles Anywhere ARNs or
a credential_process of your own, the CLI's and helper's paths, those optional reads, and optionally reads_file, an
allowlist of IAM actions that narrows the calls further (the hardened option, docs/aws.md). Every check runs before a
credential is touched or anything is sent.

An AWS gateway is its own trust domain: aws calls are refused on a gateway that also has device targets (a
labgate.yaml target with a url), another plugin's target or another plugin's role, so AWS sessions and device keys
never share a guest. unused_here names the ones a file shared between gateways brings along and this one doesn't enable.
Standard library and labgate's own modules only; the AWS CLI and openssl run as programs.
"""
import calendar
import contextlib
import datetime
import fcntl
import fnmatch
import gzip
import json
import os
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

from labgate import config, gateway, http, policy, secrets, sshkeys
from labgate.plugins import Role
from labgate.targets import Target

PLUGIN_API = 1
NAME = "aws"

# The services and operations a call may name, in the CLI's names: configuration reads only (describe-*, get-*,
# list-*, cloudtrail lookup-events and s3 ls), nothing that returns a secret or data. A service's pattern list is what
# it allows; the deny list below is refused whatever this says. Not here, so refused: every other service and every
# CLI customization (configure, sso, login, s3 cp/sync/mv/rm/presign, ecr get-login-password, cloudformation
# package/deploy, …). Your read-only role's own policy is the real limit (docs/aws.md); this list is the second layer.
SERVICES = {
    "account": ("get-account-information", "list-regions", "get-region-opt-status"),
    "accessanalyzer": ("get-*", "list-*"),
    "backup": ("describe-*", "list-*", "get-backup-plan", "get-backup-vault-access-policy"),
    "cloudformation": ("describe-*", "list-*"),
    "cloudtrail": ("lookup-events", "describe-trails", "get-trail-status", "get-event-selectors"),
    "cloudwatch": ("describe-alarms", "describe-alarm-history", "list-metrics", "get-metric-statistics"),
    "ec2": ("describe-*",),
    "ecs": ("describe-clusters", "describe-services", "list-*"),
    "elbv2": ("describe-*",),
    "iam": ("get-*", "list-*"),
    "identitystore": ("describe-*", "list-*"),
    "kms": ("describe-key", "get-key-policy", "get-key-rotation-status", "list-keys", "list-aliases",
            "list-resource-tags", "list-key-policies", "list-grants"),
    "organizations": ("describe-*", "list-*"),
    "rds": ("describe-db-instances", "describe-db-clusters", "describe-db-snapshots", "describe-db-subnet-groups"),
    "resourcegroupstaggingapi": ("get-resources",),
    "rolesanywhere": ("get-*", "list-*"),
    "route53": ("get-*", "list-*"),
    "s3": ("ls",),
    "s3api": ("list-buckets", "list-objects", "list-objects-v2", "list-object-versions", "get-bucket-location",
              "get-bucket-policy", "get-bucket-policy-status", "get-bucket-versioning", "get-public-access-block",
              "get-bucket-encryption", "get-bucket-lifecycle-configuration", "get-bucket-ownership-controls",
              "get-bucket-tagging", "get-bucket-logging", "get-object-lock-configuration", "get-bucket-acl"),
    "s3control": ("get-public-access-block",),
    "sso-admin": ("describe-*", "list-*", "get-inline-policy-for-permission-set"),
    "sts": ("get-caller-identity",),
}
OPERATION = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+){0,12}")
OPERATION_PREFIXES = ("describe-", "get-", "list-")
OPERATION_OTHERS = {("cloudtrail", "lookup-events"), ("s3", "ls")}
# Off unless plugins.aws.extra_services names it. Service Quotas: quotas' values, defaults and increase requests
OPTIONAL_SERVICES = {"service-quotas": ("get-*", "list-*")}

# The deny list, a second layer: reads that return a secret or data, in IAM's names, the same list as docs/aws.md's
# sample policy denies. Turned into the CLI's operation names (deny_operations) and refused whatever SERVICES says, so
# an operation added there by mistake still can't reach one of these.
DENY_IAM = (
    "s3:GetObject*",
    "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:GetParametersForImport",
    "secretsmanager:GetSecretValue", "secretsmanager:BatchGetSecretValue", "ssm:GetParameter*",
    "lambda:GetFunction*", "lambda:ListFunctions", "lambda:ListVersionsByFunction",
    "ec2:GetPasswordData", "ec2:GetConsoleOutput", "ec2:GetConsoleScreenshot", "ec2:DescribeInstanceAttribute",
    "ec2:DescribeLaunchTemplateVersions", "ec2:DescribeSpotInstanceRequests", "ec2:DescribeSpotFleetRequests",
    "ec2:DescribeVpnConnections",
    "ecs:DescribeTaskDefinition", "codebuild:BatchGetProjects", "codebuild:BatchGetBuilds",
    "codepipeline:GetJobDetails",
    "apigateway:GET", "appsync:ListApiKeys", "cognito-idp:DescribeUserPoolClient",
    "cloudformation:GetTemplate", "glue:GetConnection*", "glue:GetJobs", "glue:GetDevEndpoints",
    "ecr:GetAuthorizationToken", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
    "codeartifact:GetAuthorizationToken", "acm:ExportCertificate",
    "logs:GetLogEvents", "logs:FilterLogEvents", "logs:StartQuery", "logs:GetQueryResults", "logs:StartLiveTail",
    "dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:Scan", "dynamodb:GetRecords",
    "sts:GetSessionToken", "sts:GetFederationToken", "eks:*",
    "account:GetContactInformation", "account:GetAlternateContact",
    "sts:AssumeRole*",
)
IAM_TO_CLI = {"s3": ("s3api", "s3"), "dynamodb": ("dynamodb", "dynamodbstreams"), "sso": ("sso-admin",),
              "tag": ("resourcegroupstaggingapi",), "access-analyzer": ("accessanalyzer",),
              "servicequotas": ("service-quotas",)}


def deny_operations():
    """{(CLI service, operation pattern)} from DENY_IAM: GetObject* -> get-object*; apigateway:GET (its every read)
    -> get-*."""
    out = set()
    for a in DENY_IAM:
        svc, name = a.split(":", 1)
        op = "get-*" if name == "GET" else "*" if name == "*" else re.sub(r"(?<!^)(?=[A-Z])", "-", name).lower()
        for cli in IAM_TO_CLI.get(svc, (svc,)):
            out.add((cli, op))
    return out


DENY_OPERATIONS = deny_operations()
# A CLI name the conversion catches that isn't the IAM action it looks like: s3api get-object-lock-configuration is
# s3:GetBucketObjectLockConfiguration (a bucket's configuration), not s3:GetObject*.
DENY_NOT = {("s3api", "get-object-lock-configuration")}

# Off unless plugins.aws.codebuild or plugins.aws.logs gives {account: [names]}: reads that return data (a build's
# environment variables, a log's lines), so each is held to that account and those names, exact or ending in one *.
# {service: {operation: the option that must name what it reads, or None: it only lists names}}. These exact
# operations alone, whatever the deny list says of them; every other one of the service stays refused.
SCOPED = {
    "codebuild": {"batch-get-projects": "--names", "batch-get-builds": "--ids", "list-projects": None,
                  "list-builds-for-project": "--project-name"},
    "logs": {"describe-log-streams": "--log-group-name", "get-log-events": "--log-group-name",
             "filter-log-events": "--log-group-name"},
}
SCOPED_LISTS = ("--names", "--ids")   # these take several values, and the call then takes no other option
SCOPED_NAME = {"codebuild": re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{1,254}"),   # a project's name
               "logs": re.compile(r"[A-Za-z0-9_./#][A-Za-z0-9_./#-]{1,511}")}   # a log group's
# The least that a start of names (the setting's <start>*) may say: 4 characters, and for AWS's own log groups
# (/aws/<service>/<name>), some of the name after the service.
SCOPED_START = {"codebuild": re.compile(r".{4,}"),
                "logs": re.compile(r"(?!/aws(/|$)).{4,}|/aws/[^/]+/.+")}
SCOPED_WHAT = {"codebuild": "projects", "logs": "log groups"}
BUILD = re.compile(r"[A-Za-z0-9-]{1,64}")   # a build's id is <project>:<this>
# The deny-listed actions those reads, state and trail-find need. A reads_file may list these, by their exact names,
# and must before a call goes. The setting still says where: listed without it, they open nothing.
OPENED_IAM = ("codebuild:BatchGetProjects", "codebuild:BatchGetBuilds", "logs:GetLogEvents", "logs:FilterLogEvents",
              "s3:GetObject")   # state's and trail-find's files
OTHER_NAMES = ("--log-group-identifier",)   # names a log group by its ARN, another account's too: never taken

# The hardened option (docs/aws.md, "Hardened option"): plugins.aws.reads_file names one allowlist file, which also
# renders the read-only role's own policy, so the two can't drift. With it, a call is also refused unless the file
# lists the IAM action(s) it needs: on top of every check above, never instead of one (it can only narrow them). The
# file, checked when labgate.yaml loads (a bad one refuses every call): a JSON object {"Statement": [{"Sid": …, "Why":
# …, "Action": [IAM actions]}, …]}. Each action a read (Describe*, Get*, List*, cloudtrail:LookupEvents), at most one
# trailing *, never a whole service (s3:*), and none that matches DENY_IAM, globs included (ec2:Describe* matches
# ec2:DescribeInstanceAttribute, so it's refused: list the describes you want instead), but for OPENED_IAM's.
READS_ACTION = re.compile(r"([a-z][a-z0-9-]{1,39}):((?:Describe|Get|List)[A-Za-z0-9]{0,120}\*?|LookupEvents)")
READS_SID = re.compile(r"[A-Za-z0-9]{1,64}")
READS_STATEMENTS = 100         # statements at most
READS_ACTIONS = 500            # actions at most, in all
WHY_MAX = 300                  # characters of a statement's Why
READS_DENY_SID = "DenyEverythingNotListed"   # the Sid of docs/aws.md's Deny NotAction statement, so not the file's
# A call's IAM action: the CLI's service under its IAM name (these differ; any other is the same), and its operation
# without the dashes (list-roles -> ListRoles; IAM's names ignore case, so DescribeDbInstances is DescribeDBInstances).
# Where the CLI's name isn't the action's, the action(s) it needs, all of which the file must list: CLI_TO_IAM. A CLI
# operation this misses needs an action the file doesn't list, so it's refused (fail closed), never let through.
CLI_TO_IAM_SERVICE = {"s3api": "s3", "s3control": "s3", "elbv2": "elasticloadbalancing", "sso-admin": "sso",
                      "resourcegroupstaggingapi": "tag", "accessanalyzer": "access-analyzer",
                      "service-quotas": "servicequotas"}
CLI_TO_IAM = {
    ("s3", "ls"): ("s3:ListAllMyBuckets", "s3:ListBucket"),   # buckets, or one bucket's keys
    ("s3api", "list-buckets"): ("s3:ListAllMyBuckets",),
    ("s3api", "list-objects"): ("s3:ListBucket",),
    ("s3api", "list-objects-v2"): ("s3:ListBucket",),
    ("s3api", "list-object-versions"): ("s3:ListBucketVersions",),
    ("s3api", "get-bucket-encryption"): ("s3:GetEncryptionConfiguration",),
    ("s3api", "get-bucket-lifecycle-configuration"): ("s3:GetLifecycleConfiguration",),
    ("s3api", "get-public-access-block"): ("s3:GetBucketPublicAccessBlock",),
    ("s3api", "get-object-lock-configuration"): ("s3:GetBucketObjectLockConfiguration",),
    ("s3control", "get-public-access-block"): ("s3:GetAccountPublicAccessBlock",),
}

# The CLI's own options a caller may never give: another profile, endpoint or CA, no TLS check, debug output (it
# prints the request's signed headers), input from a file or a skeleton, an output file, colour, the prompt, an
# unsigned request; and logs' --unmask (what a log group's data protection hides). Also refused: any abbreviation of
# one of these or of CONTROLLED (argparse may take one), any word that's a single - and a letter (no CLI option is),
# and every word holding REFUSED_TEXT.
REFUSED_FLAGS = ("--profile", "--endpoint-url", "--no-verify-ssl", "--ca-bundle", "--debug", "--cli-input-json",
                 "--cli-input-yaml", "--generate-cli-skeleton", "--outfile", "--color", "--cli-auto-prompt",
                 "--no-sign-request", "--unmask")
# The options the gateway sets itself, checked: --region one of plugins.aws.regions, --output json or text,
# --max-items at most MAX_ITEMS, --query passed as it is (JMESPath reads no file).
CONTROLLED = ("--region", "--output", "--max-items", "--query")
OUTPUTS = ("json", "text")
# Anywhere in any word, any case, an --opt=value's value included: a file or URL the CLI would read in (file://,
# fileb://, http(s):// for a parameter's value) and shorthand's file loading (Key@=file://…).
REFUSED_TEXT = ("file://", "fileb://", "http://", "https://", "@=")
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")

# Limits, per call
OUT_MAX = 1024 * 1024          # bytes of the CLI's stdout, then the call is cut, exit 3
ERR_MAX = 8 * 1024             # bytes of its stderr kept
TIMEOUT = 60                   # s, then its process group is killed, exit 3
MAX_CALLS = 2                  # at once on the gateway (flocked slots in the state directory), else wait
BUSY_WAIT = 30                 # s waited for a slot, then refused aws-busy
ARGS_MAX = 4096                # bytes of the call's words
MAX_ITEMS = 1000               # --max-items added unless a smaller one is given (s3 ls and one_page's call take none)
JSON_PARAMS_MAX = 64           # keys in a JSON object of the operation's options (help --json's parameters)

ACCOUNT = re.compile(r"[a-z][a-z0-9-]{0,39}")
CERT_CHECK = "cert-check"      # the actions timer's command (aws cert-check)
STATE, TRAIL_FIND = "state", "trail-find"   # verbs only with their settings: until then an account may be named one
VERBS = ("accounts", "whoami", CERT_CHECK)   # no account may be named one
PARTITION = r"arn:aws(?:-[a-z]+)*"
ROLE_ARN = re.compile(PARTITION + r":iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,128}")
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
REGION = re.compile(r"[a-z]{2}(?:-[a-z]+)+-[0-9]{1,2}")
ANCHOR_ARN = re.compile(PARTITION + r":rolesanywhere:[a-z]{2}(?:-[a-z]+)+-[0-9]{1,2}:[0-9]{12}:trust-anchor/" + _UUID)
PROFILE_ARN = re.compile(PARTITION + r":rolesanywhere:[a-z]{2}(?:-[a-z]+)+-[0-9]{1,2}:[0-9]{12}:profile/" + _UUID)
SESSION = re.compile(r"[A-Za-z0-9+=,.@_-]{2,64}")
SAFE_PATH = re.compile(r"/[A-Za-z0-9_./-]{1,200}")   # a path that goes into the CLI's config file as it is
WORD = re.compile(r"[A-Za-z0-9_./:=@+-]{1,200}")   # a word of credential_process: no space, quote or shell syntax
WORDS_MAX = 16                 # words of credential_process
INSTALLED = re.compile(r"(?:role )?[a-z][a-z0-9_-]{0,31}")   # unused_here: a target's name, or "role <name>"
ARNS = ("trust_anchor_arn", "profile_arn", "role_arn")   # the plugin's own sign-in; credential_process replaces it
GATEWAY_PROFILE = "gateway"   # the CLI profile with credential_process; each account's is acct-<name>

# The gateway's key pair (aws-cert): under the state directory, the gateway user's own. pki/current is a link to the
# pair in use (pair-<time>-<random>/key.pem and cert.pem); pki/pending the key aws-cert csr made, until install.
SUBJECT = "labgate-aws"        # the CSR's subject; the signer sets the certificate's own (labgate-aws-ca.sh)
CSR_TIMEOUT = 30
CERT_MAX = 16 * 1024           # bytes of a certificate on stdin
WARN_HOURS = 6                 # check warns, and the actions timer posts, when the certificate has less than this left
CERT_CHECK_EVERY = 3 * 3600    # s between the actions timer's certificate checks (a post each time it's short)
NOT_BEFORE_SKEW = 300          # s a new certificate's notBefore may be ahead of the gateway's clock
OPENSSL = "/usr/bin/openssl"
# What csr makes: the words after it, the key's curve and the CSR's hash. A bare csr stays P-256: a CA script from
# 0.15.2 or earlier sends that and signs nothing else. A newer one asks for its own CA's kind (labgate-aws-ca.sh)
CSR_KINDS = {(): ("P-256", "sha256"), ("p384",): ("P-384", "sha384")}


# state: a listed Terraform root's state, from its S3 backend's bucket. It can hold secrets (docs/aws.md)
BUCKET = re.compile(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]")
ROOT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}(?:/[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}){0,5}")
STATE_KEY = "{root}/terraform.tfstate"
STATE_OUT_MAX = 8 * 1024 * 1024
STATE_TIMEOUT = 120

# trail-find: a CloudTrail trail's log files, searched on the gateway, only matching records returned, each cut to
# TRAIL_FIELDS. Never a whole file, never sourceIPAddress, userAgent or the rest of requestParameters.
# The folder the trail's accounts are in: AWSLogs/, or an organization trail's AWSLogs/<org id>/, after the trail's own
# S3 key prefix if it has one
TRAIL_PREFIX = re.compile(r"(?:[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}/){0,5}AWSLogs/(?:o-[a-z0-9]{10,32}/)?")
ACCOUNT_ID = re.compile(r"[0-9]{12}")
TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}(?::[0-9]{2})?Z")
# A log file's name: <account>_CloudTrail_<region>_<YYYYMMDDTHHmmZ, when it was written>_<random>.json.gz
TRAIL_FILE = re.compile(r"([0-9]{12})_CloudTrail_([a-z0-9-]{1,32})_([0-9]{8}T[0-9]{4}Z)_[A-Za-z0-9]{1,64}\.json\.gz")
TRAIL_FILTERS = {   # the only filters: exact matches, each value checked; never an expression from the caller
    "--event-name": re.compile(r"[A-Za-z][A-Za-z0-9]{0,127}"),
    "--event-source": re.compile(r"[a-z0-9][a-z0-9.-]{0,100}\.amazonaws\.com"),
    "--event-category": re.compile(r"Management|Data|NetworkActivity"),   # Insights files are in another folder
    "--bucket": BUCKET,
    "--region": REGION,   # the trail's Region folder, one of plugins.aws.regions; the first by default (IAM and the
                          # other global services log in us-east-1's)
}
TRAIL_FIELDS = ("eventTime", "eventSource", "eventName", "eventCategory", "awsRegion", "recipientAccountId",
                "errorCode")   # + userIdentity.arn, resources' ARNs, and an S3 data event's bucketName and key
TRAIL_WINDOW_MAX = 24 * 3600   # s between since and until
TRAIL_LATE = 20 * 60           # s after until that a file may still be written holding its events
TRAIL_MAX_FILES = 300          # log files a call reads
TRAIL_MAX_BYTES = 16 * 1024 * 1024   # their gzip bytes in all (they're in the CLI's home meanwhile)
TRAIL_FILE_MAX = 16 * 1024 * 1024    # one file unzipped, else it's skipped and counted (parsed, several times that in
                                     # memory; the gateway has 512 MB and 2 slots)
TRAIL_LIST_MAX = 2000          # keys listed for one day's part of the window, else refused
TRAIL_MAX_RECORDS = 100        # matching records returned; past it, counted and truncated: true
TRAIL_TIMEOUT = 120            # s for each CLI run (a day's listing or download; 3 days at most, so 6 runs)
TRAIL_VALUE_MAX = 512          # characters of each returned string
TRAIL_STALE = 1800             # s: a .trail.* directory this old is a killed call's (one lasts 750 s at most), removed


# --- labgate.yaml's plugins.aws: identifiers only ------------------------------------------------------------------

def _accounts(path, node, key):
    """{name: role ARN}: each account's read-only role, by the name a call gives."""
    out = {}
    for name, (knode, vnode) in config._mapping(path, node, key).items():
        if not ACCOUNT.fullmatch(name) or name in VERBS:
            raise config._err(path, knode, f"{key}: {name[:40]!r} isn't an account name (a-z, 0-9 and -, starting "
                                           f"with a letter, not {' or '.join(VERBS)})")
        arn = config._scalar(path, vnode, f"{key}.{name}")
        if not ROLE_ARN.fullmatch(arn):
            raise config._err(path, vnode, f"{key}.{name}: a role ARN (arn:aws:iam::<account id>:role/<name>)")
        out[name] = arn
    return out


def _regions(path, node, key):
    """The regions a call may name, the first the default."""
    items = node.value if isinstance(node, config.yaml.SequenceNode) else [node]
    out = []
    for n in items:
        v = config._scalar(path, n, key)
        if not REGION.fullmatch(v):
            raise config._err(path, n, f"{key}: {v[:40]!r} isn't a region name (us-east-1)")
        out.append(v)
    if not out:
        raise config._err(path, node, f"{key}: at least one region")
    return tuple(dict.fromkeys(out))


def _safe_path(path, node, key):
    v = config._scalar(path, node, key)
    if not SAFE_PATH.fullmatch(v) or ".." in v.split("/"):
        raise config._err(path, node, f"{key}: an absolute path of A-Z, a-z, 0-9 and _./- only")
    return v


def _items(path, node, key):
    """A list setting's (node, value) pairs, at least one; a single value is a list of one."""
    items = node.value if isinstance(node, config.yaml.SequenceNode) else [node]
    if not items:
        raise config._err(path, node, f"{key}: at least one value")
    return [(n, config._scalar(path, n, key)) for n in items]


def _credential_process(path, node, key):
    """The command the CLI runs for the gateway's credentials, as words: never a shell line."""
    words = tuple(v for _, v in _items(path, node, key))
    if not words[0].startswith("/") or len(words) > WORDS_MAX or not all(WORD.fullmatch(w) for w in words):
        raise config._err(path, node, f"{key}: a list of at most {WORDS_MAX} words, an absolute path first, each of "
                                      "A-Z, a-z, 0-9 and _./:=@+- only")
    return words


def _extra_services(path, node, key):
    """The OPTIONAL_SERVICES this gateway turns on."""
    out = []
    for n, v in _items(path, node, key):
        if v not in OPTIONAL_SERVICES:
            raise config._err(path, n, f"{key}: {v[:40]!r} isn't one of {', '.join(sorted(OPTIONAL_SERVICES))}")
        out.append(v)
    return tuple(dict.fromkeys(out))


def _scope(service):
    """plugins.aws.<service>'s check: {account: (names)}, each a project's or log group's name, or the start of some
    followed by one *."""
    def check(path, node, key):
        out = {}
        for account, (knode, vnode) in config._mapping(path, node, key).items():
            if not ACCOUNT.fullmatch(account):
                raise config._err(path, knode, f"{key}: {account[:40]!r} isn't an account name (one from accounts)")
            names = []
            for n, v in _items(path, vnode, f"{key}.{account}"):
                start = v.removesuffix("*")
                if not SCOPED_NAME[service].fullmatch(start) or (
                        start != v and not SCOPED_START[service].fullmatch(start)):
                    raise config._err(path, n, f"{key}.{account}: {v[:60]!r} isn't a name of {SCOPED_WHAT[service]} "
                                               "here, or the start of some and one * (4 characters or more, and after "
                                               "/aws/<service>/ something of the name)")
                names.append(v)
            out[account] = tuple(dict.fromkeys(names))
        if not out:
            raise config._err(path, node, f"{key}: at least one account")
        return out
    return check


def _fields(path, node, key, fields, others=()):
    """(values, nodes) of a mapping that has each of fields and others, and nothing else. fields: {name: (what it is,
    its regex)}, checked here, {name: value}. others: names whose values the caller checks, {name: node}."""
    e = config._mapping(path, node, key)
    config._check_keys(path, e, {*fields, *others}, key)
    missing = [k for k in (*fields, *others) if k not in e]
    if missing:
        raise config._err(path, node, f"{key}: needs {', '.join(missing)} too")
    return ({k: config._matching(rule, what)(path, e[k][1], f"{key}.{k}") for k, (what, rule) in fields.items()},
            {k: e[k][1] for k in others})


_STORE = {"account": ("an account name from accounts", ACCOUNT), "bucket": ("an S3 bucket's name", BUCKET)}


def _state(path, node, key):
    """{env: {"account", "bucket", "roots"}}: for `aws state <env> <root>`, the bucket that holds each listed root's
    state, and the account whose role may read it."""
    out = {}
    for env, (knode, vnode) in config._mapping(path, node, key).items():
        if not ACCOUNT.fullmatch(env):
            raise config._err(path, knode, f"{key}: {env[:40]!r} isn't a name (a-z, 0-9 and -, starting with a letter)")
        out[env], nodes = _fields(path, vnode, f"{key}.{env}", _STORE, ("roots",))
        roots = []
        for n, v in _items(path, nodes["roots"], f"{key}.{env}.roots"):
            if not ROOT.fullmatch(v):
                raise config._err(path, n, f"{key}.{env}.roots: {v[:60]!r} isn't a root's path (live/prod/network)")
            roots.append(v)
        out[env]["roots"] = tuple(dict.fromkeys(roots))
    if not out:
        raise config._err(path, node, f"{key}: at least one environment")
    return out


def _trail(path, node, key):
    """{"account", "bucket", "prefix"}: for `aws trail-find`, the trail's bucket, the account whose role may read its
    files, and the folder the accounts are in there (TRAIL_PREFIX)."""
    return _fields(path, node, key, {**_STORE, "prefix": (
        "the folder with the trail's accounts: AWSLogs/, or AWSLogs/<organization id>/", TRAIL_PREFIX)})[0]


def _unused_here(path, node, key):
    """What else may be installed on this gateway, by name: see others()."""
    out = []
    for n, v in _items(path, node, key):
        if not INSTALLED.fullmatch(v):
            raise config._err(path, n, f'{key}: {v[:40]!r} isn\'t a target\'s name, or "role <name>"')
        out.append(v)
    return tuple(dict.fromkeys(out))


def _glob_overlap(a, b):
    """Whether two IAM action names (lower case, each a literal or ending in one *) can match one action."""
    pa, pb = a.rstrip("*"), b.rstrip("*")
    if a.endswith("*") and b.endswith("*"):
        return pa.startswith(pb) or pb.startswith(pa)
    if a.endswith("*"):
        return b.startswith(pa)
    if b.endswith("*"):
        return a.startswith(pb)
    return a == b


def deny_match(action):
    """The DENY_IAM entry the file's action (service:Name, a trailing * or not) could match, or None. apigateway:GET
    is all of API Gateway's reads, as deny_operations reads it."""
    svc, name = action.lower().split(":", 1)
    for d in DENY_IAM:
        dsvc, dname = d.lower().split(":", 1)
        if dsvc == svc and _glob_overlap(name, "*" if dname == "get" else dname):
            return d
    return None


def parse_reads(text):
    """The allowlist file's statements, [(Sid, Why, (action, …))], in file order; ValueError saying why not."""
    def pairs(items):   # a key given twice could hide one: refused, not the last one kept
        keys = [k for k, _ in items]
        dup = next((k for k in keys if keys.count(k) > 1), None)
        if dup is not None:
            raise ValueError(f"{policy._clean(dup)[:40]} given twice")
        return dict(items)
    try:
        doc = json.loads(text, object_pairs_hook=pairs)
    except json.JSONDecodeError as e:
        raise ValueError(f"not JSON ({policy._clean(str(e))[:80]})") from None
    if not isinstance(doc, dict) or set(doc) != {"Statement"} or not isinstance(doc["Statement"], list):
        raise ValueError('a JSON object with one key, "Statement", a list of statements')
    stmts = doc["Statement"]
    if not 1 <= len(stmts) <= READS_STATEMENTS:
        raise ValueError(f"1 to {READS_STATEMENTS} statements")
    out, sids, seen = [], set(), set()
    for n, st in enumerate(stmts, 1):
        where = f"statement {n}"
        if not isinstance(st, dict) or set(st) != {"Sid", "Why", "Action"}:
            raise ValueError(f"{where}: an object with Sid, Why and Action, and nothing else")
        sid, why, actions = st["Sid"], st["Why"], st["Action"]
        if not isinstance(sid, str) or not READS_SID.fullmatch(sid):
            raise ValueError(f"{where}: Sid is 1 to 64 of A-Z, a-z and 0-9 (IAM's rule)")
        if sid in sids:
            raise ValueError(f"{where}: Sid {sid} given twice")
        if sid == READS_DENY_SID:
            raise ValueError(f"{where}: Sid {sid} is the one the docs' Terraform adds for its Deny: pick another")
        sids.add(sid)
        where = f"statement {sid}"
        if not isinstance(why, str) or not why.strip() or len(why) > WHY_MAX or CONTROL.search(why):
            raise ValueError(f"{where}: Why is one line of 1 to {WHY_MAX} characters")
        if not isinstance(actions, list) or not actions or not all(isinstance(a, str) for a in actions):
            raise ValueError(f"{where}: Action is a list of one or more IAM actions")
        for a in actions:
            m = READS_ACTION.fullmatch(a)
            if a not in OPENED_IAM and (not m or (m.group(2) == "LookupEvents" and m.group(1) != "cloudtrail")):
                raise ValueError(f"{where}: {policy._clean(a)[:60]} isn't a read this file may list (service:Name, "
                                 "Name starting Describe, Get or List, at most one trailing *, never a whole "
                                 "service; or cloudtrail:LookupEvents)")
            denied = a not in OPENED_IAM and deny_match(a)
            if denied:
                raise ValueError(f"{where}: {a} matches {denied}, on the deny list (a secret or data read): list "
                                 "the actions you want by name instead")
            if a.lower() in seen:
                raise ValueError(f"{where}: {a} is listed twice")
            seen.add(a.lower())
        out.append((sid, why, tuple(actions)))
    if len(seen) > READS_ACTIONS:
        raise ValueError(f"over {READS_ACTIONS} actions")
    return out


def _reads_file(path, node, key):
    """plugins.aws.reads_file: the allowlist file's path, read and checked now (as labgate.yaml: root's or the
    entry owner's, not writable by group or other). {"path", "actions"}."""
    v = _safe_path(path, node, key)
    try:
        stmts = parse_reads(config.read(v, gateway.OWNER))
    except config.ConfigError as e:
        raise config._err(path, node, f"{key}: {e}") from None
    except ValueError as e:
        raise config._err(path, node, f"{key}: {v}: {e}") from None
    return {"path": v, "actions": tuple(a for _, _, acts in stmts for a in acts)}


def iam_actions(service, op):
    """The IAM action(s) the CLI's <service> <op> needs, as this plugin reads them (CLI_TO_IAM's comment)."""
    if (service, op) in CLI_TO_IAM:
        return CLI_TO_IAM[(service, op)]
    return (f"{CLI_TO_IAM_SERVICE.get(service, service)}:{''.join(p.capitalize() for p in op.split('-'))}",)


def reads_problem(service, op, reads):
    """Why the allowlist file refuses <service> <op>, or None: each IAM action it needs must match one it lists
    (IAM's names ignore case; a listed trailing * matches as IAM's does)."""
    return unlisted(f"{service} {op}", iam_actions(service, op), reads)


def unlisted(what, actions, reads):
    """Why the allowlist file refuses what, which needs these IAM actions, or None."""
    allowed = [a.lower().split(":", 1) for a in reads["actions"]]
    for action in actions:
        svc, name = action.lower().split(":", 1)
        if not any(s == svc and fnmatch.fnmatchcase(name, p) for s, p in allowed):
            return f"{what} needs {action}, which {reads['path']} doesn't list"
    return None


def settings():
    """plugins.aws, read at each call (checked once the plugins have loaded, labgate.cli)."""
    s = gateway.CFG.plugins.get(NAME, {})
    return {"accounts": s.get("accounts", {}), "regions": s.get("regions", ("us-east-1",)),
            "reads_file": s.get("reads_file"),
            "trust_anchor_arn": s.get("trust_anchor_arn"), "profile_arn": s.get("profile_arn"),
            "role_arn": s.get("role_arn"), "cli": s.get("cli", "/usr/local/bin/aws"),
            "signing_helper": s.get("signing_helper", "/usr/local/bin/aws_signing_helper"),
            "session_name": s.get("session_name", "labgate"),
            "credential_process": s.get("credential_process"), "home": s.get("home"),
            "extra_services": s.get("extra_services", ()), "unused_here": s.get("unused_here", ()),
            "codebuild": s.get("codebuild", {}), "logs": s.get("logs", {}),
            "state": s.get("state", {}), "trail": s.get("trail")}


def settings_problem(s):
    """Why plugins.aws's settings don't fit together, or None. Each is checked alone when labgate.yaml loads; this is
    what needs two of them, so every aws call checks it first."""
    both = [k for k in ARNS if s[k]] if s["credential_process"] else []
    if both:
        return f"plugins.aws has both credential_process and {', '.join(both)}: keep one way to sign in"
    named = {**{k: list(s[k]) for k in SCOPED}, "state": [e["account"] for e in s["state"].values()],
             "trail": [s["trail"]["account"]] if s["trail"] else []}
    for key, accounts in named.items():
        unknown = sorted({a for a in accounts if a not in s["accounts"]})
        if unknown:
            return f"plugins.aws.{key} names {', '.join(unknown)}, which isn't in plugins.aws.accounts"
    for key, verb in (("state", STATE), ("trail", TRAIL_FIND)):
        if s[key] and verb in s["accounts"]:
            return f"plugins.aws.{key} makes {verb} a command, so no account may have that name: rename it"
    return None


def services(s):
    """{service: its operations' patterns}: what a call may name here, SERVICES and what the settings add."""
    return {**SERVICES, **{k: OPTIONAL_SERVICES[k] for k in s["extra_services"]},
            **{k: tuple(ops) for k, ops in SCOPED.items() if s[k]}}


def aws_dir(*parts):
    return os.path.join(gateway.STATE_DIR, "aws", *parts)


# --- the refusals ----------------------------------------------------------------------------------------------------

def refused(what):
    policy.refuse("aws-not-allowed", f"{gateway.PROG}: aws: {what} (refused, nothing sent)", NAME)


def usage(what):
    policy.refuse("usage", f"{gateway.PROG}: aws: {what}; {gateway.PROG} aws accounts lists the accounts", NAME)


def stray_keys(env):
    """The names of the keys here that are another target's or plugin's, or a secret source's token (it could fetch
    them), for a gateway whose unused_here says they're unused: naming one doesn't let its credential sit beside the
    AWS session. env has secrets.env's names and the secret-refs file's (secrets.load_env). No value is read."""
    if not settings()["unused_here"]:
        return []
    devices = {t.key(slot) for t in gateway.CFG.targets.values() for slot in config.TYPES[t.type]["slots"]}
    plugins = (*gateway.PLUGIN_SECRET_KEYS, *policy.PLUGINS.secret_keys)
    return sorted(k for k in env if k in devices or k in secrets.token_keys()
                  or any(k == p or (p.endswith("_") and k.startswith(p)) for p in plugins))


KEYS_FILE = None   # the SSH keys that may log in here; None: labgate's own place for them (sshkeys.keys_file)
KEYS_HOME = None   # the home of the user they log in as; None: as sshkeys.keys_file picks the user
HOME_KEYS = ("authorized_keys", "authorized_keys2")   # in ~/.ssh: sshd's own default, if it isn't told another place
KEY_COMMAND = re.compile(r'command="((?:[^"\\]|\\.)*)"', re.IGNORECASE)


def role_words():
    """(every name in the commands the gateway user's SSH keys run, a key's role among them, and None), or (None, why
    that can't be told). However the command is written: a shell's quotes are dropped first, and a name counts wherever
    it is, so a mistake here can only stop more calls."""
    try:
        path = KEYS_FILE or sshkeys.keys_file()
    except KeyError:   # this user has no name
        return None, "the gateway's user has no name"
    lines = []
    home = KEYS_HOME or os.path.expanduser("~" if os.geteuid() else f"~{sshkeys.USER}")   # root: check, from a shell
    for p in (path, *(os.path.join(home, ".ssh", n) for n in HOME_KEYS)):
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                lines += [x for x in f.read().split("\n") if not x.lstrip().startswith("#")]
        except OSError as e:
            if p == path or not isinstance(e, FileNotFoundError):   # labgate's own has to be there
                return None, f"{p} can't be read"
    return {w for x in lines for c in KEY_COMMAND.findall(x)
            for w in re.findall(r"[A-Za-z0-9_-]+", re.sub(r"[\\'\"]", "", c))}, None


def others(enabled, env):
    """What else this gateway has: labgate.yaml's device targets with a url, other plugins' targets, and other
    plugins' roles (their commands could hold their own credentials). But not what unused_here names, for a
    labgate.yaml and plugins that several gateways share: a target named there still counts while it's enabled here
    (enabled: this gateway's targets), and a role while an SSH key here has it, or while that can't be told. One it
    doesn't name always counts, and so does a key of any of them in env (stray_keys)."""
    unused, out = settings()["unused_here"], []
    for n in policy.other_targets(NAME, (RENEW_ROLE,)):
        if n not in unused or n in enabled:
            out.append(n)
        elif n.startswith("role "):
            words, why = role_words()
            if words is None:
                out.append(f"{n} ({why}, so a key may have it)")
            elif n.removeprefix("role ") in words:
                out.append(f"{n} (an SSH key here has it)")
    return out + [f"key {k}" for k in stray_keys(env)]


def mixed_ok(ts):
    """aws calls only on a gateway of their own: refused, posted, while it has any other target."""
    o = others(ts, ts.env)
    if o:
        policy.refuse("aws-mixed", f"{gateway.PROG}: aws: this gateway also has {', '.join(o[:5])}: an AWS gateway "
                                   "is its own instance, with no device targets (docs/aws.md; refused, nothing sent)",
                      NAME)


def caller_ok():
    """aws calls are the caller role's, and a run on the gateway itself; admin's key may run check and help only."""
    if gateway.restricted() and gateway.role() != gateway.CALLER_ROLE:
        policy.refuse("aws-role", f"{gateway.PROG}: aws: role {policy._clean(gateway.role('?'))[:20]} may run check "
                                  "and help here, not aws calls (refused, nothing sent)", NAME)


# --- the argument rules --------------------------------------------------------------------------------------------

def check_text(words):
    """Every word, whatever its place (after -- too: the core drops the -- itself, so a flag behind one is checked
    as any flag): no control character, no file or URL to read and no shorthand file load, in any case; the words at
    most ARGS_MAX bytes in all."""
    if sum(len(w.encode()) + 1 for w in words) > ARGS_MAX:
        refused(f"the call's words are over {ARGS_MAX} bytes")
    for w in words:
        if CONTROL.search(w):
            refused("a control character in a word")
        low = w.casefold()
        bad = next((t for t in REFUSED_TEXT if t in low), None)
        if bad:
            refused(f"{bad} in a word: no file or URL is read, and no shorthand file load")


def flag_problem(flag):
    """Why the CLI option flag (no =value) may not be given, or None. CONTROLLED ones are the gateway's (checked)."""
    if flag in REFUSED_FLAGS:
        return f"{flag} isn't allowed here"
    if flag not in CONTROLLED and any(f != flag and f.startswith(flag) for f in REFUSED_FLAGS + CONTROLLED):
        return f"{flag} looks like an abbreviation of one of {', '.join(REFUSED_FLAGS + CONTROLLED)}: spell it out"
    if not re.fullmatch(r"--[a-z0-9][a-z0-9-]{0,63}", flag):
        return f"{policy._clean(flag)[:40]} isn't an option name"
    return None


def json_words(word):
    """help --json's parameters (one JSON object word right after the operation, for a client that can't send
    flags: the MCP adapter) as the CLI's words: {"role-name": "x", "max-items": 5, "recursive": true, "names": ["a",
    "b"], "filters": [{…}]}: a string or number one value, true the flag alone, a list of strings or numbers one value
    each, an object or a list of objects its JSON as one value (the CLI takes JSON for a structure)."""
    try:
        params = json.loads(word)
    except ValueError:
        usage("the word after the operation starting { isn't a JSON object")
    if not isinstance(params, dict) or len(params) > JSON_PARAMS_MAX:
        usage(f"the operation's options must be one JSON object of at most {JSON_PARAMS_MAX} keys")
    out = []
    for k, v in params.items():
        if not isinstance(k, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", k):
            usage(f"{policy._clean(k)[:40]} isn't an option name (role-name, not --role-name or RoleName)")
        flag = "--" + k
        if v is True:
            out.append(flag)
        elif v is False or v is None:
            usage(f"{flag}: false or null: leave it out")
        elif isinstance(v, (str, int, float)):
            out += [flag, str(v)]
        elif isinstance(v, list) and v and all(isinstance(x, (str, int, float)) and not isinstance(x, bool)
                                               for x in v):
            out += [flag] + [str(x) for x in v]
        elif isinstance(v, (dict, list)):
            out += [flag, json.dumps(v, separators=(",", ":"))]
        else:
            usage(f"{flag}: a value of a type the CLI doesn't take")
    return out


def operation_problem(service, op, allowed):
    """Why <service> <op> may not be called, or None: the services here (allowed: services()), the operation rule and
    the deny list. A SCOPED service has its exact operations only, and scope_problem's rules on top."""
    if service not in allowed:
        return f"service {policy._clean(service)[:40]} isn't one of {', '.join(sorted(allowed))}"
    if not OPERATION.fullmatch(op):
        return f"{policy._clean(op)[:40]} isn't an operation name"
    if service in SCOPED:
        return None if op in SCOPED[service] else f"{service} {op} isn't one of {', '.join(SCOPED[service])}"
    if not (op.startswith(OPERATION_PREFIXES) or (service, op) in OPERATION_OTHERS):
        return f"{service} {op}: only describe-*, get-*, list-*, cloudtrail lookup-events and s3 ls"
    if (service, op) not in DENY_NOT and any(s == service and fnmatch.fnmatchcase(op, p) for s, p in DENY_OPERATIONS):
        return f"{service} {op} is on the deny list (a secret or data read)"
    if not any(fnmatch.fnmatchcase(op, p) for p in allowed[service]):
        return f"{service} {op} isn't one of {service}'s reads here ({', '.join(allowed[service])})"
    return None


def in_scope(service, value, names):
    """Whether value is a project's or log group's name that names (a setting's) allow."""
    return bool(SCOPED_NAME[service].fullmatch(value)) and any(
        value.startswith(n[:-1]) if n.endswith("*") else value == n for n in names)


def scope_problem(account, service, op, own, s):
    """Why a SCOPED call may not be sent, or None: only in the accounts its setting names, and what it reads named
    there too. An option in SCOPED_LISTS is the call's only one. Any other is given exactly once, and no option near
    it is taken: an abbreviation (the CLI may read one as the whole name) or one of OTHER_NAMES."""
    names, option = s[service].get(account), SCOPED[service][op]
    if not names:
        return f"{service} {op}: only in {', '.join(sorted(s[service]))} (plugins.aws.{service})"
    if option is None:
        return None
    flags = [w.partition("=")[0] for w in own if w.startswith("--")]
    if option in SCOPED_LISTS:
        values = [v for v in (w.partition("=")[2] if w.startswith("--") else w for w in own) if v]
        if flags != [option] or not values:
            return f"{service} {op} takes {option}, once, and no other option"
    else:
        near = next((f for f in flags if f != option and any(o.startswith(f) for o in (option, *OTHER_NAMES))), None)
        if near:
            return f"{service} {op}: {policy._clean(near)[:40]} isn't allowed here (only {option})"
        if flags.count(option) != 1:
            return f"{service} {op} takes {option}, once"
        i = next(i for i, w in enumerate(own) if w.partition("=")[0] == option)
        values = [own[i].partition("=")[2] if "=" in own[i] else "".join(own[i + 1:i + 2])]
    if option == "--ids":   # <project>:<build>
        builds = [v.rpartition(":") for v in values]
        values = [project if BUILD.fullmatch(build) else "" for project, _, build in builds]
    if not all(in_scope(service, v, names) for v in values):
        return (f"{service} {op}: {option} may only name {SCOPED_WHAT[service]} in {', '.join(names)} "
                f"(plugins.aws.{service}.{account})")
    return None


def parse_call(words, s):
    """`<account> <service> <operation> [<{json}>] [--option value]…`, the gateway's own options (--region,
    --output, --max-items, --query) anywhere, before the account too (the MCP adapter puts its flags first). Returns
    (account, service, op, the operation's own words, {controlled option: value}); refuses otherwise. Nothing here
    reads a credential or sends anything."""
    check_text(words)
    pos, own, ctl, i = [], [], {}, 0
    while i < len(words):
        w = words[i]
        if w.startswith("--"):
            flag, eq, val = w.partition("=")
            why = flag_problem(flag)
            if why:
                refused(why)
            if flag in CONTROLLED:
                if not eq:
                    if i + 1 >= len(words) or words[i + 1].startswith("--"):
                        usage(f"{flag} needs a value")
                    val, i = words[i + 1], i + 1
                if val.startswith("-"):   # none of the four takes one, and the CLI could read it as an option
                    refused(f"{flag}: a value starting with -")
                if flag in ctl:
                    usage(f"{flag} given twice")
                ctl[flag] = val
            elif len(pos) < 3:
                usage(f"{flag}: the operation's options go after <account> <service> <operation>")
            elif val.startswith("-"):   # --x=--debug: never a value an option could be read from
                refused(f"{flag}=…: a value starting with - (give it as its own word if it's a number)")
            else:   # whole: argparse takes --x=value as one option, its value never another option
                own.append(w)
        elif w.startswith("-") and not re.fullmatch(r"-[0-9][0-9.]*", w):
            refused(f"{policy._clean(w)[:40]}: no single-dash option (a negative number is fine)")
        elif len(pos) < 3:
            pos.append(w)
            if len(pos) == 3 and w == "help":
                break
            if len(pos) == 3 and i + 1 < len(words) and words[i + 1].startswith("{"):
                expanded = json_words(words[i + 1])
                check_text(expanded)
                words = words[:i + 1] + expanded + words[i + 2:]
        elif w == "help":   # the CLI's own help (a local render, a pager): not a call
            refused("help isn't a call here")
        else:
            own.append(w)
        i += 1
    if len(pos) < 3:
        usage("takes <account> <service> <operation> [--option value]…")
    account, service, op = pos
    if account not in s["accounts"]:
        usage(f"{policy._clean(account)[:40]} isn't an account here")
    why = operation_problem(service, op, services(s))
    if not why and service in SCOPED:
        why = scope_problem(account, service, op, own, s)
    if not why and s["reads_file"]:   # and a SCOPED read too: the file is the one list of every read
        why = reads_problem(service, op, s["reads_file"])
    if why:
        refused(why)
    if "--region" in ctl and ctl["--region"] not in s["regions"]:
        refused(f"region {policy._clean(ctl['--region'])[:30]} isn't one of {', '.join(s['regions'])}")
    if "--output" in ctl and ctl["--output"] not in OUTPUTS:
        refused(f"--output {policy._clean(ctl['--output'])[:20]}: only {' or '.join(OUTPUTS)}")
    if "--max-items" in ctl and (not re.fullmatch(r"[1-9][0-9]{0,5}", ctl["--max-items"])
                                 or int(ctl["--max-items"]) > MAX_ITEMS):
        refused(f"--max-items must be 1 to {MAX_ITEMS}")
    if (service, op) == ("s3", "ls") and "--max-items" in ctl:
        usage("s3 ls takes no --max-items (--page-size, or a narrower prefix)")
    if (service, op) == ("s3", "ls"):   # refused, not dropped: an answer is never less filtered than was asked for
        if "--query" in ctl:
            usage("s3 ls takes no --query: it answers in text (s3api list-buckets and list-objects-v2 take one)")
        if ctl.get("--output", "text") != "text":
            usage("s3 ls answers in text only (s3api list-buckets and list-objects-v2 answer in JSON)")
    return account, service, op, own, ctl


def one_page(service, op, own, ctl):
    """Whether this is s3api list-object-versions with S3's own page size: exactly one --max-keys, 1 to MAX_ITEMS, and
    no --max-items. It's sent with --no-paginate in place of --max-items (the CLI refuses --max-keys beside
    --max-items), so it's one request of at most MAX_ITEMS entries. The caller pages with --key-marker and
    --version-id-marker: resumed from a --starting-token, the CLI drops the delete markers of the page it resumes at.
    Anything else is False, so it keeps --max-items."""
    if (service, op) != ("s3api", "list-object-versions") or "--max-items" in ctl:
        return False
    sizes = [w.partition("=")[2] if "=" in w else "".join(own[i + 1:i + 2])
             for i, w in enumerate(own) if w.partition("=")[0] == "--max-keys"]
    return len(sizes) == 1 and bool(re.fullmatch(r"[1-9][0-9]{0,3}", sizes[0])) and int(sizes[0]) <= MAX_ITEMS


# --- running the CLI ---------------------------------------------------------------------------------------------

def parents_ok(path):
    """Whether nobody but root and the gateway's user can swap path: every folder above it is one of theirs, and not
    writable by others unless it's sticky (as /tmp is). Along the path as written and along the real one, so a link
    on the way is checked at both ends."""
    above = os.path.dirname(path)
    for p in {above, os.path.realpath(above)}:
        while True:
            try:
                st = os.stat(p)
            except OSError:
                return False
            if st.st_uid not in (0, os.geteuid()) or (st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX):
                return False
            if p == os.path.dirname(p):
                break
            p = os.path.dirname(p)
    return True


def _own_dir(path, parents=True):
    """path, a directory of the gateway user's, 0700, never a link (made if it isn't there, and with parents the
    directories above it), or None."""
    try:
        if parents:
            os.makedirs(path, 0o700, exist_ok=True)
        elif not os.path.lexists(path):
            with contextlib.suppress(FileExistsError):   # a call beside this one just made it
                os.mkdir(path, 0o700)
        st = os.lstat(path)
    except OSError:
        return None
    if not os.path.isdir(path) or os.path.islink(path) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        return None
    return path


def current_pair():
    """(cert, key) of the pair pki/current points at, resolved now, so a renewal switching current mid-call can't mix
    two pairs; None when there's none yet."""
    try:
        target = os.readlink(aws_dir("pki", "current"))
    except OSError:
        return None
    if not re.fullmatch(r"pair-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}", target):
        return None
    pair = aws_dir("pki", target)
    cert, key = os.path.join(pair, "cert.pem"), os.path.join(pair, "key.pem")
    if not (os.path.isfile(cert) and os.path.isfile(key)) or not SAFE_PATH.fullmatch(pair):
        return None
    return cert, key


def signing_command(s, pair):
    """The CLI's credential_process: plugins.aws's own, or aws_signing_helper with fixed arguments and pair."""
    if s["credential_process"]:
        return " ".join(s["credential_process"])
    cert, key = pair
    return (f"{s['signing_helper']} credential-process --certificate {cert} --private-key {key} "
            f"--trust-anchor-arn {s['trust_anchor_arn']} --profile-arn {s['profile_arn']} "
            f"--role-arn {s['role_arn']} --session-duration 3600")


def cli_config(s, pair):
    """The CLI's config file's text, from plugins.aws and the current pair alone: the gateway profile
    (signing_command) and one profile per account that assumes its role from it, every value checked at load. No
    pager, history or prompt."""
    quiet = "cli_pager =\ncli_history = disabled\ncli_auto_prompt = off\n"
    region, helper = s["regions"][0], signing_command(s, pair)
    out = [f"[profile {GATEWAY_PROFILE}]\ncredential_process = {helper}\nregion = {region}\n{quiet}"]
    for name, arn in sorted(s["accounts"].items()):
        out.append(f"[profile acct-{name}]\nrole_arn = {arn}\nsource_profile = {GATEWAY_PROFILE}\n"
                   f"role_session_name = {s['session_name']}\nduration_seconds = 3600\nregion = {region}\n{quiet}")
    return "\n".join(out)


def write_config(home, text):
    """home/config, replaced only when its text changes: a new file (mkstemp: O_EXCL, 0600) renamed over it."""
    path = os.path.join(home, "config")
    try:
        with open(path) as f:
            if f.read() == text:
                return path
    except OSError:
        pass
    fd, tmp = tempfile.mkstemp(prefix=".config.", dir=home)   # O_EXCL, 0600
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    return path


def environment(home, cfg, profile):
    """The CLI's whole environment: nothing of labgate-api's (no AWS_* but these, no proxy, no endpoint or CA)."""
    return {"PATH": "/usr/bin:/bin", "HOME": home, "LANG": "C.UTF-8", "AWS_CONFIG_FILE": cfg,
            "AWS_SHARED_CREDENTIALS_FILE": "/dev/null", "AWS_PROFILE": profile, "AWS_PAGER": "",
            "AWS_CLI_AUTO_PROMPT": "off", "AWS_EC2_METADATA_DISABLED": "true"}


def slot():
    """One of MAX_CALLS flocked slots (its descriptor, held for the call), waiting up to BUSY_WAIT; else refused."""
    os.makedirs(gateway.STATE_DIR, mode=0o700, exist_ok=True)
    deadline = time.monotonic() + BUSY_WAIT
    while True:
        for n in range(MAX_CALLS):
            fd = os.open(os.path.join(gateway.STATE_DIR, f"aws-slot-{n}"),
                         os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return fd
            except BlockingIOError:
                os.close(fd)
        if time.monotonic() > deadline:
            policy.refuse("aws-busy", f"{gateway.PROG}: aws: {MAX_CALLS} calls already running for {BUSY_WAIT} s "
                                      "(refused, nothing sent)", NAME)
        time.sleep(0.2)


def run_cli(argv, env, cwd, timeout, out_max):
    """(exit code, stdout, stderr, None or "output" or "time"): the CLI in its own process group, stdin empty, its
    stdout read up to out_max and its stderr up to ERR_MAX; past either limit or timeout the whole group is killed,
    and on the way out too, before the leader is reaped (so the group ID can't have been reused), so nothing it
    started outlives the call. But a credential_process that runs as another user (through sudo) can't be signalled
    from here: it needs a time limit of its own (docs/aws.md)."""
    p = subprocess.Popen(argv, env=env, cwd=cwd, stdin=subprocess.DEVNULL,  # noqa: S603 (checked words)
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True, close_fds=True)
    out, err, over = bytearray(), bytearray(), None
    sel = selectors.DefaultSelector()
    sel.register(p.stdout, selectors.EVENT_READ, out)
    sel.register(p.stderr, selectors.EVENT_READ, err)
    deadline = time.monotonic() + timeout
    try:
        while sel.get_map():
            left = deadline - time.monotonic()
            if left <= 0:
                over = "time"
                break
            for key, _ in sel.select(min(left, 1)):
                chunk = os.read(key.fd, 65536)
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                buf = key.data
                if buf is out and len(out) + len(chunk) > out_max:
                    over = "output"
                    break
                if buf is err:   # its tail: the CLI's error is its last lines
                    buf[:] = (buf + chunk)[-ERR_MAX:]
                else:
                    buf += chunk
            if over:
                break
        while over is None:   # its exit, without reaping it: its group's ID stays reserved for the kill below
            if os.waitid(os.P_PID, p.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG) is not None:
                break
            if time.monotonic() > deadline:
                over = "time"
                break
            time.sleep(0.05)
    finally:
        sel.close()
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(p.pid, signal.SIGKILL)
        p.wait()
        p.stdout.close()
        p.stderr.close()
    return p.returncode, bytes(out), bytes(err), over


def readable(v, limit=200):
    """Text from AWS or the CLI for one line (check's): control characters dropped, whitespace runs one space, at
    most limit characters. Spaces, quotes and = kept, unlike policy._clean (a journal field's)."""
    v = re.sub(r"\s+", " ", CONTROL.sub(" ", str(v))).strip()
    return (v[:limit] + "…") if len(v) > limit else v


def clean_text(b):
    """Text from AWS or the CLI for the caller: control characters (but newline and tab) dropped. Data, never
    instructions."""
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029]", "", b.decode("utf-8", "replace"))


def not_configured(why):
    policy.refuse("aws-not-configured", f"{gateway.PROG}: aws isn't set up on this gateway: {why} (docs/aws.md; "
                                        "refused, nothing sent)", NAME)


def ready(s):
    """(the current pair, or None with a credential_process, and the CLI's home), or refused: what every call to AWS
    needs before it's sent."""
    pair = None
    if not s["credential_process"]:
        missing = [k for k in ARNS if not s[k]]
        if missing:
            not_configured(f"no plugins.aws.{', '.join(missing)} in {gateway.CONFIG_FILE}")
        pair = current_pair()
        if pair is None:
            not_configured("no certificate yet (packaging/aws/labgate-aws-ca.sh renew)")
    path = s["home"] or aws_dir("cli-home")
    if s["home"] and not parents_ok(path):
        not_configured(f"another user could replace {path}: each folder above it must be there, be root's or the "
                       "gateway user's, and not be writable by others")
    home = _own_dir(path, parents=not s["home"])
    if home is None:
        not_configured(f"{path} can't be made, or isn't the gateway user's own and 0700")
    return pair, home


def call(verb, logged, profile, argv, text=False, retry_items=False, detail="", timeout=None, out_max=None):
    """Run the CLI once (twice with retry_items: again without the --max-items the gateway added, when the CLI says
    the operation takes none) and answer (status, out) for the core's emit: 200 and its JSON (or text), else 502 and
    {"error": its stderr, "exit": its code}. One journal line (event=call target=aws method=<verb> path=<what and
    detail> status=<exit>:<bytes>), never the output; detail is the call's checked options (logged_options). Past a
    limit: that line with status=cut:<output|time>, then refused aws-limit, exit 3."""
    timeout, out_max = timeout or TIMEOUT, out_max or OUT_MAX
    s = settings()
    pair, home = ready(s)
    lock = slot()
    try:
        cfg = write_config(home, cli_config(s, pair))
        env = environment(home, cfg, profile)
        rc, out, err, over = run_cli(argv, env, home, timeout, out_max)
        if retry_items and over is None and rc != 0 and b"Unknown options" in err and b"--max-items" in err:
            argv = [w for i, w in enumerate(argv) if w != "--max-items" and argv[i - 1:i] != ["--max-items"]]
            rc, out, err, over = run_cli(argv, env, home, timeout, out_max)
    except OSError as e:   # the CLI missing or not runnable, the home unwritable: nothing was sent
        policy.audit("call", target=NAME, method=verb, path=logged + detail, status=f"error:{type(e).__name__}")
        return 502, {"error": f"the AWS CLI couldn't run ({type(e).__name__})"}
    finally:
        os.close(lock)
    if over:   # it reached AWS: its call line first, with its options, then the refusal
        policy.audit("call", target=NAME, method=verb, path=logged + detail, status=f"cut:{over}")
        limit = (f"its output passed {out_max // (1024 * 1024)} MiB" if over == "output" else
                 f"it ran past {timeout} s")
        narrow = ("a state can't be narrowed" if verb == "STATE" else
                  "give a narrower prefix" if logged.endswith("/s3/ls") else   # which takes neither option
                  "narrow it with --query, --max-items or a prefix")
        policy.refuse("aws-limit", f"{gateway.PROG}: aws: {logged}: {limit}, so it was cut (killed; the call went "
                                   f"to AWS): {narrow}", NAME)
    policy.audit("call", target=NAME, method=verb, path=logged + detail, status=f"{rc}:{len(out)}")
    if rc != 0:
        return 502, {"error": clean_text(err).strip()[-ERR_MAX:] or f"the AWS CLI exited {rc}", "exit": rc}
    if text:
        return 200, http.PlainText(clean_text(out))
    try:
        return 200, (json.loads(out) if out.strip() else {})
    except ValueError:
        return 200, http.PlainText(clean_text(out))


# --- trail-find: a CloudTrail trail's files, searched here ---------------------------------------------------------

def trail_usage(what):
    policy.refuse("usage", f"{gateway.PROG}: aws: trail-find: {what}; it takes <account id or name> <since> <until> "
                           "[--event-name N] [--event-source S] [--event-category C] [--bucket B] [--region R], "
                           "times as 2026-01-31T23:41Z (UTC), until also now", NAME)


def _utc(word, now):
    if word == "now":
        return now
    if not TIME.fullmatch(word):
        trail_usage(f"{policy._clean(word)[:30]} isn't a UTC time (2026-01-31T23:41Z)")
    try:
        return datetime.datetime.strptime(word.rstrip("Z") + (":00" if len(word) == 17 else ""),
                                          "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.UTC)
    except ValueError:
        trail_usage(f"{policy._clean(word)[:30]} isn't a real time")


def trail_args(words, s, now):
    """(account id, since, until, Region, {filter: value}) from `trail-find`'s words, or refused. The account a
    12-digit ID or a name from accounts; the window at most TRAIL_WINDOW_MAX, until no later than now."""
    check_text(words)
    pos, opt, i = [], {}, 0
    while i < len(words):
        w = words[i]
        if w.startswith("-"):
            flag, eq, val = w.partition("=")
            if flag not in TRAIL_FILTERS:
                trail_usage(f"{policy._clean(flag)[:40]} isn't one of its options")
            if not eq:
                if i + 1 >= len(words):
                    trail_usage(f"{flag} needs a value")
                val, i = words[i + 1], i + 1
            if flag in opt:
                trail_usage(f"{flag} given twice")
            if not TRAIL_FILTERS[flag].fullmatch(val):
                trail_usage(f"{flag} {policy._clean(val)[:60]} isn't a value it takes")
            opt[flag] = val
        else:
            pos.append(w)
        i += 1
    if len(pos) != 3:
        trail_usage("it takes three words before its options")
    ids = {name: arn.split(":")[4] for name, arn in s["accounts"].items()}
    if pos[0] in ids:
        account = ids[pos[0]]
    elif ACCOUNT_ID.fullmatch(pos[0]):
        account = pos[0]
    else:
        trail_usage(f"{policy._clean(pos[0])[:40]} isn't a 12-digit account ID or an account here")
    since, until = _utc(pos[1], now), _utc(pos[2], now)   # the window as asked, then until no later than now
    if not since < min(until, now) or (until - since).total_seconds() > TRAIL_WINDOW_MAX:
        trail_usage(f"since must be before until (and before now), at most {TRAIL_WINDOW_MAX // 3600} h apart")
    until = min(until, now)
    region = opt.pop("--region", s["regions"][0])
    if region not in s["regions"]:
        trail_usage(f"region {region} isn't one of {', '.join(s['regions'])}")
    return account, since, until, region, opt


def _stamp(t):
    return t.strftime("%Y%m%dT%H%MZ")


def trail_files(run, s, t, account, region, since, until):
    """[(day folder, file name, size)]: the files under the account's Region folder written from since's minute to
    TRAIL_LATE after until, from a listing of each day's folder (start-after since on its first). Past
    TRAIL_LIST_MAX keys in a day's part of it, TRAIL_MAX_FILES files or TRAIL_MAX_BYTES: refused, nothing downloaded."""
    first, last = since.replace(second=0, microsecond=0), until + datetime.timedelta(seconds=TRAIL_LATE)
    out, day = [], first.date()
    while day <= last.date():
        folder = f"{t['prefix']}{account}/CloudTrail/{region}/{day:%Y/%m/%d}/"
        argv = [s["cli"], "s3api", "list-objects-v2", "--bucket", t["bucket"], "--prefix", folder,
                "--query", "Contents[].[Key,Size]", "--output", "json", "--max-items", str(TRAIL_LIST_MAX + 1),
                "--region", s["regions"][0]]
        names = f"{folder}{account}_CloudTrail_{region}_"   # then the time it was written, so S3 lists them in order
        if day == first.date():
            argv[-2:-2] = ["--start-after", names + _stamp(first)]
        try:
            keys = json.loads(run(argv) or b"null") or []
        except ValueError:
            keys = None
        if not isinstance(keys, list):
            raise TrailError("the listing wasn't a JSON list")
        if len(keys) > TRAIL_LIST_MAX:   # cut short: whole for this window only if it got past the window's end
            end = names + _stamp(last)
            key = keys[-1][0] if isinstance(keys[-1], list) and keys[-1] else None
            if not (isinstance(key, str) and key.startswith(names) and key[:len(end)] > end):
                trail_usage(f"over {TRAIL_LIST_MAX} files in {day:%Y-%m-%d}'s part of that window: narrow it")
        for k in keys:
            if not (isinstance(k, list) and len(k) == 2 and isinstance(k[0], str) and isinstance(k[1], int)
                    and k[0].startswith(folder)):
                continue
            m = TRAIL_FILE.fullmatch(k[0][len(folder):])
            if not m or m.group(1) != account or m.group(2) != region:
                continue
            try:
                at = datetime.datetime.strptime(m.group(3), "%Y%m%dT%H%MZ").replace(tzinfo=datetime.UTC)
            except ValueError:   # a name that isn't a real time: not a trail file, never read
                continue
            if first <= at <= last:
                out.append((folder, k[0][len(folder):], k[1]))
        day += datetime.timedelta(days=1)
    if len(out) > TRAIL_MAX_FILES or sum(f[2] for f in out) > TRAIL_MAX_BYTES:
        trail_usage(f"{len(out)} files ({sum(f[2] for f in out)} bytes) in that window, at most {TRAIL_MAX_FILES} "
                    f"and {TRAIL_MAX_BYTES // (1024 * 1024)} MiB: narrow it")
    return out


def _short(v):
    return clean_text(v.encode("utf-8", "replace"))[:TRAIL_VALUE_MAX] if isinstance(v, str) else None


def trail_record(r):
    """A record cut to TRAIL_FIELDS, userArn (userIdentity.arn), resources (their ARNs), and for an S3 data event
    bucketName and key from requestParameters: nothing else of it leaves the gateway."""
    out = {k: _short(r.get(k)) for k in TRAIL_FIELDS}
    ui = r.get("userIdentity")
    out["userArn"] = _short(ui.get("arn")) if isinstance(ui, dict) else None
    res = r.get("resources")
    out["resources"] = [_short(x["ARN"]) for x in res if isinstance(x, dict) and isinstance(x.get("ARN"), str)][:20] \
        if isinstance(res, list) else []
    rp = r.get("requestParameters")
    if r.get("eventSource") == "s3.amazonaws.com" and r.get("eventCategory") == "Data" and isinstance(rp, dict):
        out["bucketName"], out["key"] = _short(rp.get("bucketName")), _short(rp.get("key"))
    return {k: v for k, v in out.items() if v not in (None, [])}


def trail_match(r, since, until, f):
    """Whether record r is in the window and passes every filter given (exact matches)."""
    try:
        at = datetime.datetime.strptime(r.get("eventTime", ""), "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=datetime.UTC)
    except (TypeError, ValueError):
        return False
    if not since <= at <= until:
        return False
    for flag, field in (("--event-name", "eventName"), ("--event-source", "eventSource"),
                        ("--event-category", "eventCategory")):
        if flag in f and r.get(field) != f[flag]:
            return False
    if "--bucket" in f:
        b, rp = f["--bucket"], r.get("requestParameters")
        res = r.get("resources")
        arns = [x.get("ARN") for x in res if isinstance(x, dict)] if isinstance(res, list) else []
        if not ((isinstance(rp, dict) and rp.get("bucketName") == b)
                or any(isinstance(a, str) and re.match(rf"{PARTITION}:s3:::{re.escape(b)}(?:/|\Z)", a) for a in arns)):
            return False
    return True


def trail_scan(paths, since, until, f):
    """The answer's counts and records from the downloaded files, one at a time, each read to TRAIL_FILE_MAX."""
    res = {"files": len(paths), "scanned": 0, "matched": 0, "skipped": 0, "truncated": False, "records": []}
    for path in paths:
        raw = records = r = None   # the last file's, freed before this one is read: one parsed file at a time
        try:
            with gzip.open(path, "rb") as g:
                raw = g.read(TRAIL_FILE_MAX + 1)
            records = None if len(raw) > TRAIL_FILE_MAX else json.loads(raw).get("Records")
        except (OSError, EOFError, ValueError, AttributeError, RecursionError, MemoryError):
            records = None   # not readable, or more than this gateway has the memory for
        if not isinstance(records, list):
            res["skipped"] += 1
            continue
        for r in records:
            res["scanned"] += 1
            if isinstance(r, dict) and trail_match(r, since, until, f):
                res["matched"] += 1
                if len(res["records"]) < TRAIL_MAX_RECORDS:
                    res["records"].append(trail_record(r))
                else:
                    res["truncated"] = True
    res["records"].sort(key=lambda x: x.get("eventTime", ""))
    return res


class TrailError(Exception):
    pass


def trail_sweep(home, now=None):
    """Remove the .trail.* directories a killed call left in the CLI's home, older than TRAIL_STALE; a running
    call's is younger, so it stays. Fails open: one it can't remove is left for the next call."""
    now = now or time.time()
    try:
        names = [n for n in os.listdir(home) if n.startswith(".trail.")]
    except OSError:
        return
    for n in names:
        path = os.path.join(home, n)
        try:
            st = os.lstat(path)
        except OSError:
            continue
        if os.path.isdir(path) and not os.path.islink(path) and now - st.st_mtime > TRAIL_STALE:
            shutil.rmtree(path, ignore_errors=True)


def trail_find(words, s):
    """`trail-find <account> <since> <until> [filters]`: lists the trail's files for the window as the trail
    account's role (s3api list-objects-v2 under plugins.aws.trail's prefix), downloads them into a directory of the
    CLI's home (s3 cp, the files named exactly), searches them here and answers only the matching records' fields.
    Logged as a start line and a result line, and posted (grouped) before anything is read. Every check runs first."""
    now = datetime.datetime.now(datetime.UTC).replace(microsecond=0)
    account, since, until, region, f = trail_args(words, s, now)
    why = s["reads_file"] and unlisted("trail-find", ("s3:ListBucket", "s3:GetObject"), s["reads_file"])
    if why:
        refused(why)
    t = s["trail"]
    pair, home = ready(s)
    window = f"{since:%Y-%m-%dT%H:%M:%SZ}..{until:%Y-%m-%dT%H:%M:%SZ}"
    logged = f"{account}/{region}/{_stamp(since)}-{_stamp(until)}"
    logged += logged_options([w for k, v in sorted(f.items()) for w in (k, v)], {})
    shown = " ".join([account, region, window] + [f"{k} {v}" for k, v in sorted(f.items())])
    line_id = policy.audit("call", target=NAME, method="TRAIL", path=logged, status="start")
    if gateway.restricted() and policy.grouped(
            "trail", f":mag: {gateway.GW}: {policy.slack_text(policy.who())}: trail-find "
                     f"`{policy.slack_text(shown)}` ({line_id})", item=f"{policy.who()}: {shown}") == "lost":
        policy.audit("unreported", target=NAME, reason="trail")

    def run(argv):
        rc, out, err, over = run_cli(argv, env, home, TRAIL_TIMEOUT, OUT_MAX)
        if over:
            policy.audit("call", target=NAME, method="TRAIL", path=logged, status=f"cut:{over}")
            why = (f"its output passed {OUT_MAX // (1024 * 1024)} MiB" if over == "output" else
                   f"it ran past {TRAIL_TIMEOUT} s")
            policy.refuse("aws-limit", f"{gateway.PROG}: aws: trail-find {logged}: {why}, so it was cut (killed; the "
                                       "call went to AWS): narrow the window", NAME)
        if rc != 0:
            raise TrailError(clean_text(err).strip()[-ERR_MAX:] or f"the AWS CLI exited {rc}")
        return out

    lock, tmp = slot(), None
    try:
        trail_sweep(home)
        env = environment(home, write_config(home, cli_config(s, pair)), f"acct-{t['account']}")
        files = trail_files(run, s, t, account, region, since, until)
        tmp = tempfile.mkdtemp(prefix=".trail.", dir=home)
        paths = []
        for n, folder in enumerate(sorted({x[0] for x in files})):
            names = [x[1] for x in files if x[0] == folder]
            dest = os.path.join(tmp, str(n))
            includes = [w for name in names for w in ("--include", name)]
            run([s["cli"], "s3", "cp", f"s3://{t['bucket']}/{folder}", dest, "--recursive", "--exclude", "*"]
                + includes + ["--only-show-errors", "--region", s["regions"][0]])
            paths += [os.path.join(dest, name) for name in names]
        res = trail_scan(paths, since, until, f)
    except TrailError as e:
        policy.audit("call", target=NAME, method="TRAIL", path=logged, status="error:cli")
        return 502, {"error": str(e)}
    except OSError as e:   # the CLI missing, or the home unwritable or full
        policy.audit("call", target=NAME, method="TRAIL", path=logged, status=f"error:{type(e).__name__}")
        return 502, {"error": f"the AWS CLI couldn't run, or the home couldn't be written ({type(e).__name__}: "
                              f"{policy._clean(e.strerror or '')[:80]})"}
    finally:
        os.close(lock)
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    policy.audit("call", target=NAME, method="TRAIL", path=logged, status=f"0:{res['files']}:{res['matched']}")
    return 200, dict({"account": account, "region": region, "since": f"{since:%Y-%m-%dT%H:%M:%SZ}",
                      "until": f"{until:%Y-%m-%dT%H:%M:%SZ}", "filters": {k[2:]: v for k, v in f.items()},
                      # CloudTrail may not have written the files for the window's last TRAIL_LATE yet
                      "incomplete": (now - until).total_seconds() < TRAIL_LATE}, **res)


OPTION_LOG_MAX = 60   # characters of each option word in the journal line (the line's path field stops at 2000)


def logged_options(own, ctl):
    """The call's options for its journal line, after every check: the operation's own words, then --region and
    --query when given, each cut to OPTION_LOG_MAX (the audit line cleans them: spaces become _). Which role,
    bucket or prefix a call read, never what came back."""
    words = list(own) + [w for k in ("--region", "--query") if k in ctl for w in (k, ctl[k])]
    return "".join(" " + (w[:OPTION_LOG_MAX] + "…" if len(w) > OPTION_LOG_MAX else w) for w in words)


def read_state(words, s):
    """`state <env> <root>`: a listed root's state, whole, as the bucket's account's role."""
    check_text(words)
    if len(words) != 3 or words[1] not in s["state"]:
        usage(f"state takes <env> <root>, env one of {', '.join(sorted(s['state']))}")
    env, root = s["state"][words[1]], words[2]
    if root not in env["roots"]:
        usage(f"{policy._clean(root)[:60]} isn't one of {words[1]}'s roots here")
    why = s["reads_file"] and unlisted("state", ("s3:GetObject",), s["reads_file"])
    if why:
        refused(why)
    return call("STATE", f"{words[1]}/{root}", f"acct-{env['account']}",
                [s["cli"], "s3", "cp", f"s3://{env['bucket']}/{STATE_KEY.format(root=root)}", "-",
                 "--only-show-errors", "--region", s["regions"][0]], timeout=STATE_TIMEOUT, out_max=STATE_OUT_MAX)


def aws_words(args, ts):
    """Every `labgate-api aws …` call (Target words): accounts, whoami [<account>], <account> <service> <operation>
    […], and with their settings state <env> <root> and trail-find. Each word checked before a credential is
    touched."""
    caller_ok()
    mixed_ok(ts)
    words, s = list(args[1:]), settings()
    why = settings_problem(s)
    if why:
        not_configured(why)
    if not words:
        usage("takes accounts, whoami [<account>] or <account> <service> <operation> […]")
    if words[0] == "accounts":
        if len(words) != 1:
            usage("accounts takes nothing else")
        policy.audit("call", target=NAME, method="ACCOUNTS", status="0:0")   # nothing run, nothing from AWS
        out = {"accounts": sorted(s["accounts"]), "regions": list(s["regions"]),
               "services": {k: list(v) for k, v in services(s).items()}}
        scoped = {k: {a: list(names) for a, names in s[k].items()} for k in SCOPED if s[k]}
        if scoped:   # the accounts, and the projects or log groups, these services' reads are held to
            out["scoped"] = scoped
        if s["state"]:
            out["state"] = {env: list(e["roots"]) for env, e in sorted(s["state"].items())}
        if s["trail"]:   # the account whose role reads the trail's files
            out["trail"] = s["trail"]["account"]
        if s["reads_file"]:   # the hardened option: only these IAM actions, within the services above
            out["reads"] = list(s["reads_file"]["actions"])
        return 200, out
    if words[0] == "whoami":
        check_text(words)
        if len(words) > 2 or len(words) == 2 and words[1] not in s["accounts"]:
            usage("whoami takes an account here, or nothing (the gateway's own role)")
        profile = f"acct-{words[1]}" if len(words) == 2 else GATEWAY_PROFILE
        return call("WHOAMI", words[1] if len(words) == 2 else GATEWAY_PROFILE, profile,
                    [s["cli"], "sts", "get-caller-identity", "--output", "json", "--region", s["regions"][0]])
    for key, verb in (("state", STATE), ("trail", TRAIL_FIND)):
        if words[0] == verb and not s[key] and verb not in s["accounts"]:
            not_configured(f"no plugins.aws.{key} in {gateway.CONFIG_FILE}, which {verb} needs")
    if words[0] == TRAIL_FIND and s["trail"]:
        return trail_find(words[1:], s)
    if words[0] == STATE and s["state"]:
        return read_state(words, s)
    account, service, op, own, ctl = parse_call(words, s)
    argv = [s["cli"], service, op] + own + ["--region", ctl.get("--region", s["regions"][0])]
    ls, paged = (service, op) == ("s3", "ls"), one_page(service, op, own, ctl)
    if not ls:
        argv += ["--output", ctl.get("--output", "json")]
        if "--query" in ctl:
            argv += ["--query", ctl["--query"]]
        argv += ["--no-paginate"] if paged else ["--max-items", ctl.get("--max-items", str(MAX_ITEMS))]
    return call("CALL", f"{account}/{service}/{op}", f"acct-{account}", argv,
                text=ls or ctl.get("--output") == "text", retry_items=not (ls or paged) and "--max-items" not in ctl,
                detail=logged_options(own, ctl))


# --- the key pair: aws-cert csr and install (role aws-renew) -----------------------------------------------------

def openssl(*args, data=None):
    """(exit code, stdout) of openssl with fixed arguments, stdin data (bytes) or nothing."""
    try:
        p = subprocess.run([OPENSSL, *args], input=data, capture_output=True,  # noqa: S603 (fixed argv)
                           timeout=CSR_TIMEOUT, env={"PATH": "/usr/bin:/bin", "LANG": "C"}, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, f"openssl couldn't run ({type(e).__name__})".encode()
    return p.returncode, p.stdout


def cert_refused(what):
    policy.refuse("aws-cert", f"{gateway.PROG}: aws-cert: {what} (refused, nothing changed)", "aws-cert")


def cert_csr(curve, digest):
    """A new key on that curve in pki/pending (any earlier pending key replaced), and its CSR printed. The key never
    leaves the gateway; the signer takes only its public key (labgate-aws-ca.sh)."""
    pki = _own_dir(aws_dir("pki")) if _own_dir(aws_dir()) else None
    if pki is None:
        cert_refused(f"{aws_dir('pki')} can't be made, or isn't the gateway user's own and 0700")
    pending = os.path.join(pki, "pending")
    shutil.rmtree(pending, ignore_errors=True)
    os.mkdir(pending, 0o700)
    key = os.path.join(pending, "key.pem")
    old = os.umask(0o077)
    try:
        rc, _ = openssl("genpkey", "-algorithm", "EC", "-pkeyopt", f"ec_paramgen_curve:{curve}", "-pkeyopt",
                        "ec_param_enc:named_curve", "-out", key)
        if rc == 0:
            rc, csr = openssl("req", "-new", "-key", key, "-subj", f"/CN={SUBJECT}", f"-{digest}")
    finally:
        os.umask(old)
    if rc != 0:
        policy.audit("call", target="aws-cert", method="CSR", status="error:openssl")
        return 500, {"error": "openssl couldn't make the key or the CSR"}
    policy.audit("call", target="aws-cert", method="CSR", status="made")
    return 200, http.PlainText(csr.decode())


def _field(text, name):
    m = re.search(rf"^{name}=(.*)$", text, re.MULTILINE)
    return m.group(1).strip() if m else ""


def cert_install():
    """The signed certificate from stdin, for pki/pending's key: checked (one certificate, its public key the pending
    key's, valid now (notBefore at most NOT_BEFORE_SKEW ahead, for clocks a little apart), for client use), then the
    pair becomes pki/current. The previous pair is kept for a call that resolved it already; older ones are
    removed."""
    pending = aws_dir("pki", "pending")
    key = os.path.join(pending, "key.pem")
    if not os.path.isfile(key):
        cert_refused("no pending key: run csr first")
    data = sys.stdin.buffer.read(CERT_MAX + 1)
    if len(data) > CERT_MAX or data.count(b"-----BEGIN ") != 1:   # openssl x509 below: and it's a certificate
        cert_refused(f"stdin must be one PEM certificate, at most {CERT_MAX} bytes")
    rc, cert_pub = openssl("x509", "-noout", "-pubkey", data=data)
    rc2, key_pub = openssl("pkey", "-in", key, "-pubout")
    if rc or rc2 or cert_pub.strip() != key_pub.strip():
        cert_refused("the certificate isn't for the pending key")
    rc, _ = openssl("x509", "-noout", "-checkend", "0", data=data)
    if rc:
        cert_refused("the certificate has expired")
    start = cert_time(data, "startdate", "notBefore")
    if start is None or start > time.time() + NOT_BEFORE_SKEW:
        cert_refused("the certificate isn't valid yet (its notBefore is ahead of this gateway's clock)")
    # that field alone, a heading line and then its uses: a subject can hold any text
    rc, txt = openssl("x509", "-noout", "-ext", "extendedKeyUsage", data=data)
    uses = [u.strip() for line in txt.decode("utf-8", "replace").splitlines()[1:] for u in line.split(",")]
    if rc or "TLS Web Client Authentication" not in uses:
        cert_refused("the certificate isn't for client use (extendedKeyUsage clientAuth)")
    _, info = openssl("x509", "-noout", "-enddate", "-serial", "-subject", "-nameopt", "RFC2253", data=data)
    info = info.decode("utf-8", "replace")
    pair = f"pair-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{os.urandom(4).hex()}"
    fd = os.open(os.path.join(pending, "cert.pem"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    pki = aws_dir("pki")
    os.rename(pending, os.path.join(pki, pair))
    link = os.path.join(pki, f".current.{os.urandom(4).hex()}")
    try:
        previous = os.readlink(os.path.join(pki, "current"))
    except OSError:
        previous = None
    os.symlink(pair, link)
    os.replace(link, os.path.join(pki, "current"))
    for n in os.listdir(pki):   # the previous pair stays for a call that resolved it; the rest go
        if n.startswith("pair-") and n not in (pair, previous):
            shutil.rmtree(os.path.join(pki, n), ignore_errors=True)
    out = {"installed": pair, "subject": _field(info, "subject"), "serial": _field(info, "serial"),
           "not_after": _field(info, "notAfter")}
    policy.audit("call", target="aws-cert", method="INSTALL", status="installed")
    return 200, out


def cert_words(args, argv):
    """role aws-renew's one command: aws-cert csr [p384] | aws-cert install (the certificate on stdin)."""
    words = list(args[1:])
    if settings()["credential_process"]:
        cert_refused("this gateway signs in with plugins.aws.credential_process, so it takes no certificate here")
    if words[:1] == ["csr"] and tuple(words[1:]) in CSR_KINDS:
        return cert_csr(*CSR_KINDS[tuple(words[1:])])
    if words == ["install"]:
        return cert_install()
    policy.refuse(*RENEW_ONLY)


def cert_time(data, option, field):
    """A certificate's (PEM bytes) notBefore or notAfter as epoch seconds, or None when it can't be read."""
    rc, out = openssl("x509", "-noout", f"-{option}", data=data)
    when = _field(out.decode("utf-8", "replace"), field) if rc == 0 else ""
    try:
        return calendar.timegm(time.strptime(when, "%b %d %H:%M:%S %Y GMT"))
    except ValueError:
        return None


def cert_left(cert, now=None):
    """Seconds the certificate at cert has left (from now, the clock by default), or None when it can't be read."""
    try:
        with open(cert, "rb") as f:
            data = f.read(CERT_MAX + 1)
    except OSError:
        return None
    end = cert_time(data, "enddate", "notAfter")
    return None if end is None else end - (time.time() if now is None else now)


def cert_problem(left):
    """check's and the timer's warning for a certificate with left seconds (None: unreadable), or None."""
    if left is None:
        return "the certificate can't be read"
    if left < WARN_HOURS * 3600:
        return f"the certificate has {max(0, int(left // 60))} minutes left: is renewal running?"
    return None


def cert_check(word, ts):
    """aws cert-check, the actions timer's (labgate-api --actions, every CERT_CHECK_EVERY): while the certificate has
    less than WARN_HOURS left, or can't be read, post a warning to the alerts channel (the journal with notify:
    none), which is its record; the run's own audit line (--actions runs restricted, as the caller role) says only
    that the actions ran. No certificate yet is check's to say, not a post. For the timer only: a client is
    refused.
    HL_TEST_NOW (epoch seconds) stands in for the clock in tests, as for the core's certificate check; clients
    can't set it (sshd passes no environment, and this refuses them)."""
    if os.environ.get("SSH_CONNECTION"):
        usage(f"{CERT_CHECK} is the actions timer's")
    if settings()["credential_process"]:
        return 200, {"certificate": "none here: credential_process signs in"}
    pair = current_pair()
    if pair is None:
        return 200, {"certificate": "none yet"}
    problem = cert_problem(cert_left(pair[0], float(os.environ.get("HL_TEST_NOW") or time.time())))
    if problem is None:
        return 200, {"certificate": "ok"}
    sent = policy.post_or_spool(f":warning: {gateway.GW}: aws: {policy.slack_text(problem)} "
                                f"(`{gateway.hint('client_ssh')} check`; docs/aws.md, step 4)")
    return 200, {"certificate": problem, "posted": sent}


# --- check ----------------------------------------------------------------------------------------------------------

def aws_check(env):
    """check's lines: whether the gateway is AWS's alone, the certificate's time left, then the gateway's own session
    (sts get-caller-identity through Roles Anywhere or the credential_process), its ARN or why not. A call to AWS, as
    every target's check is. With a credential_process there's no certificate here to look at."""
    o = others(policy.enabled_targets(env), env)
    if o:
        return [(f"WARNING: this gateway also has {', '.join(o[:5])}: every aws call is refused until it's AWS's "
                 "alone (docs/aws.md)")]
    s, lines, left = settings(), [], None
    why = settings_problem(s)
    if why:
        return [f"WARNING: {why}: every aws call is refused until it's fixed"]
    if not s["credential_process"]:
        pair = current_pair()
        if pair is None:
            return ["WARNING: no certificate yet: run packaging/aws/labgate-aws-ca.sh renew where the CA is"]
        left = cert_left(pair[0])
        problem = cert_problem(left)
        if problem:
            lines.append(f"WARNING: {problem}")
    try:
        status, out = call("WHOAMI", GATEWAY_PROFILE, GATEWAY_PROFILE,
                           [s["cli"], "sts", "get-caller-identity", "--output", "json", "--region", s["regions"][0]])
    except SystemExit as e:
        return lines + [f"error: {policy.exit_text(e)}"]
    if status != 200 or not isinstance(out, dict):
        why = out.get("error", status) if isinstance(out, dict) else status
        return lines + [f"error: {readable(why)}"]
    hours = f", certificate {int(left // 3600)} h left" if left is not None else ""
    reads = s["reads_file"]
    listed = f", {len(reads['actions'])} reads listed in {reads['path']}" if reads else ""
    return lines + [f"ok, {policy._clean(out.get('Arn', '?'))}, {len(s['accounts'])} accounts{hours}{listed}"]


# help --json: no REST call; every verb a read (journal only), so the MCP adapter makes each one a read tool. The
# account is a name from plugins.aws (aws accounts lists them).
_ACCOUNT = {"name": "account", "type": "string", "position": 0, "required": True, "pattern": ACCOUNT.pattern,
            "description": "an account's name here (aws accounts lists them)"}


def help_verbs():
    """The verbs as this gateway's settings have them: the services a call may name, and the scoped ones' note."""
    s = settings()
    scoped = [k for k in SCOPED if s[k]]
    note = (f"; {' and '.join(scoped)} only in the accounts and for the names aws accounts lists under scoped"
            if scoped else "")
    state = [
        {"name": "state", "argv": [STATE], "effect": "read", "output": "json", "jq": True,
         "timeout_s": STATE_TIMEOUT + BUSY_WAIT,
         "description": "a Terraform root's state (aws accounts lists the roots; --max 0 for the whole of it). It can "
                        "hold secrets: narrow it with jq",
         "params": [{"name": "env", "type": "string", "position": 0, "required": True, "pattern": ACCOUNT.pattern},
                    {"name": "root", "type": "string", "position": 1, "required": True, "pattern": ROOT.pattern,
                     "description": "a root's path, e.g. live/prod/network"}]}]
    trail = [
        {"name": "trail-find", "argv": [TRAIL_FIND], "effect": "read", "output": "json", "jq": True,
         "timeout_s": 6 * TRAIL_TIMEOUT + BUSY_WAIT,   # up to 3 days' listings and downloads, and a slot
         "description": "a CloudTrail trail's records for one account and Region in a window of at most 24 h, searched "
                        f"on the gateway: at most {TRAIL_MAX_FILES} files and {TRAIL_MAX_RECORDS} records, each cut to "
                        "a fixed set of fields (IAM and the other global services: region us-east-1); posted",
         "params": [{"name": "account", "type": "string", "position": 0, "required": True,
                     "pattern": f"{ACCOUNT_ID.pattern}|{ACCOUNT.pattern}",
                     "description": "a 12-digit account ID, or an account's name here"},
                    {"name": "since", "type": "string", "position": 1, "required": True, "pattern": TIME.pattern,
                     "description": "UTC, e.g. 2026-01-31T23:41Z"},
                    {"name": "until", "type": "string", "position": 2, "required": True,
                     "pattern": f"{TIME.pattern}|now", "description": "UTC or now, at most 24 h after since"}]
                   + [{"name": k[2:].replace("-", "_"), "type": "string", "flag": k, "pattern": v.pattern}
                      for k, v in TRAIL_FILTERS.items()]}]
    return [
        {"name": "read", "argv": [], "effect": "read", "output": "json", "jq": True,
         "timeout_s": 2 * TIMEOUT + BUSY_WAIT,   # a slot, then the CLI twice at most (the --max-items retry)
         "description": "an AWS CLI read in one account: describe-*, get-*, list-* of the listed services "
                        "(aws accounts lists them), cloudtrail lookup-events, s3 ls (text only: it takes no query, "
                        f"max_items or output json){note}; journal only",
         "params": [dict(_ACCOUNT),
                    {"name": "service", "type": "string", "position": 1, "required": True,
                     "enum": sorted(services(s)), "description": "the CLI's service name"},
                    {"name": "operation", "type": "string", "position": 2, "required": True,
                     "pattern": OPERATION.pattern, "description": "the CLI's operation, e.g. list-roles"},
                    {"name": "parameters", "type": "json", "position": 3, "required": False,
                     "encoding": "json-word",
                     "description": "the operation's options as one object, e.g. {\"role-name\": \"x\"}"},
                    {"name": "query", "type": "string", "flag": "--query", "description": "a JMESPath filter"},
                    # no "default": a client leaves out a value that is one, and s3 ls must see json to refuse it
                    {"name": "output", "type": "string", "flag": "--output", "enum": list(OUTPUTS),
                     "description": "json unless given (s3 ls: always text)"},
                    {"name": "region", "type": "string", "flag": "--region", "pattern": REGION.pattern,
                     "description": "one of the gateway's regions (aws accounts lists them); the first by default"},
                    {"name": "max_items", "type": "integer", "flag": "--max-items", "minimum": 1,
                     "maximum": MAX_ITEMS, "default": MAX_ITEMS}]},
        {"name": "whoami", "argv": ["whoami"], "effect": "read", "output": "json", "jq": True,
         "description": "sts get-caller-identity in an account, or as the gateway's own role",
         "params": [dict(_ACCOUNT, required=False)]},
        {"name": "accounts", "argv": ["accounts"], "effect": "read", "output": "json", "jq": True, "params": [],
         "description": "the accounts, regions and services here; nothing sent"},
        *(state if s["state"] else []), *(trail if s["trail"] else [])]


class HelpVerbs:
    """help_verbs, read each time help --json goes through them: labgate.yaml loads after register."""
    def __iter__(self):
        return iter(help_verbs())


AWS_HELP = {"verbs": HelpVerbs(), "hidden": {CERT_CHECK: "the actions timer's: it refuses a client"}}

RENEW_ROLE = "aws-renew"
RENEW_ONLY = ("aws-renew-only",
              "the aws-renew key may only run: csr, csr p384, or install with the certificate on stdin")


def register(api):
    api.config_key("accounts", _accounts, {})
    api.config_key("regions", _regions, ("us-east-1",))
    api.config_key("trust_anchor_arn", config._matching(ANCHOR_ARN, "a Roles Anywhere trust anchor's ARN"), None)
    api.config_key("profile_arn", config._matching(PROFILE_ARN, "a Roles Anywhere profile's ARN"), None)
    api.config_key("role_arn", config._matching(ROLE_ARN, "the gateway's entry role's ARN"), None)
    api.config_key("cli", _safe_path, "/usr/local/bin/aws")
    api.config_key("signing_helper", _safe_path, "/usr/local/bin/aws_signing_helper")
    api.config_key("reads_file", _reads_file, None)   # the hardened option; None: the services list alone
    api.config_key("session_name", config._matching(SESSION, "a role session name (2 to 64 of A-Z, a-z, 0-9 and "
                                                             "+=,.@_-)"), "labgate")
    api.config_key("credential_process", _credential_process, None)   # None: the three ARNs and the plugin's own pair
    api.config_key("home", _safe_path, None)                          # None: under the state directory
    api.config_key("extra_services", _extra_services, ())
    api.config_key("codebuild", _scope("codebuild"), {})
    api.config_key("logs", _scope("logs"), {})
    api.config_key("unused_here", _unused_here, ())
    api.config_key("state", _state, {})
    api.config_key("trail", _trail, None)
    api.group_kind("trail", ":mag:")   # each trail-find
    # posted; aws-renew-role is the core's refusal of aws-cert from any other key
    api.refusals("aws-not-allowed", "aws-role", "aws-limit", "aws-mixed", "aws-cert", "aws-renew-only",
                 f"{RENEW_ROLE}-role")
    api.role(RENEW_ROLE, Role(RENEW_ONLY, prefix="aws-cert", commands={"aws-cert": cert_words},
                               reads_secrets=False, help=False))
    api.target(NAME, Target(
        base=lambda env: "aws-cli",   # no URL: the CLI picks AWS's endpoints, and no option may change them
        auth=lambda env: {},          # no secret in labgate-api: credential_process, run by the CLI
        ctx=lambda env: None,
        probe=None,
        probe_fn=aws_check,
        words=aws_words,
        commands={CERT_CHECK: cert_check},
        reads=True,
        opt_in=True,
        title="AWS (read-only, through the AWS CLI)", help=AWS_HELP))
    api.action(NAME, CERT_CHECK, CERT_CHECK_EVERY)

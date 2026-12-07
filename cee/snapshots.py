"""Load an environment's offline snapshots and fingerprint every input file.

An environment is a folder with a manifest.json and one file per snapshot. The
engine never calls a cloud API. SOURCES documents the real command that would
produce each file, so anyone can rebuild a snapshot from a live tenant and get
the same shape.
"""
from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional

from .util import parse_time, sha256_bytes

# name -> (file name, platform, command that produces it, notes)
SOURCES: Dict[str, Dict[str, str]] = {
    "entra_users": {
        "file": "entra_users.json",
        "platform": "Microsoft Entra ID",
        "command": 'az rest --method get --url "https://graph.microsoft.com/v1.0/users'
                   '?$select=id,userPrincipalName,displayName,userType,accountEnabled,createdDateTime,signInActivity"',
        "notes": "signInActivity needs Entra ID P1 and AuditLog.Read.All. "
                 "manager merged in from GET /users/{id}/manager.",
    },
    "entra_mfa_registration": {
        "file": "entra_mfa_registration.json",
        "platform": "Microsoft Entra ID",
        "command": 'az rest --method get --url '
                   '"https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails"',
        "notes": "Needs AuditLog.Read.All or Reports.Read.All.",
    },
    "entra_conditional_access": {
        "file": "entra_conditional_access.json",
        "platform": "Microsoft Entra ID",
        "command": 'az rest --method get --url '
                   '"https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies"',
        "notes": "Needs Policy.Read.All.",
    },
    "azure_role_assignments": {
        "file": "azure_role_assignments.json",
        "platform": "Azure",
        "command": "az role assignment list --all --include-inherited --output json",
        "notes": "Deleted principals show up with principalType 'Unknown' and an empty principalName.",
    },
    "azure_activity_log_diagnostics": {
        "file": "azure_activity_log_diagnostics.json",
        "platform": "Azure",
        "command": "az monitor diagnostic-settings subscription list --output json",
        "notes": "Subscription-level (Activity Log) diagnostic settings.",
    },
    "azure_storage_accounts": {
        "file": "azure_storage_accounts.json",
        "platform": "Azure",
        "command": "az storage account list --output json",
        "notes": "",
    },
    "azure_policy_states": {
        "file": "azure_policy_states.json",
        "platform": "Azure",
        "command": "az policy state list --filter \"complianceState eq 'NonCompliant'\" --output json",
        "notes": "Only non-compliant states are exported.",
    },
    "azure_defender_pricing": {
        "file": "azure_defender_pricing.json",
        "platform": "Azure",
        "command": "az security pricing list --output json",
        "notes": "Microsoft Defender for Cloud plan tiers.",
    },
    "aws_credential_report": {
        "file": "aws_credential_report.csv",
        "platform": "AWS",
        "command": "aws iam generate-credential-report && aws iam get-credential-report "
                   "--query Content --output text | base64 --decode",
        "notes": "Kept as the raw CSV AWS returns.",
    },
    "aws_password_policy": {
        "file": "aws_password_policy.json",
        "platform": "AWS",
        "command": "aws iam get-account-password-policy",
        "notes": "",
    },
    "aws_admin_policy_entities": {
        "file": "aws_admin_policy_entities.json",
        "platform": "AWS",
        "command": "aws iam list-entities-for-policy --policy-arn arn:aws:iam::aws:policy/AdministratorAccess",
        "notes": "Group Members merged in from aws iam get-group --group-name <name>.",
    },
    "aws_cloudtrail": {
        "file": "aws_cloudtrail.json",
        "platform": "AWS",
        "command": "aws cloudtrail describe-trails",
        "notes": "Status merged in per trail from aws cloudtrail get-trail-status --name <trail>.",
    },
    "aws_s3_buckets": {
        "file": "aws_s3_buckets.json",
        "platform": "AWS",
        "command": "aws s3api list-buckets",
        "notes": "Per bucket, merged in from get-bucket-encryption, get-public-access-block "
                 "and get-bucket-tagging.",
    },
    "aws_config_recorders": {
        "file": "aws_config_recorders.json",
        "platform": "AWS",
        "command": "aws configservice describe-configuration-recorders",
        "notes": "Status merged in from aws configservice describe-configuration-recorder-status.",
    },
    "aws_guardduty": {
        "file": "aws_guardduty.json",
        "platform": "AWS",
        "command": "aws guardduty list-detectors",
        "notes": "Per detector, merged in from aws guardduty get-detector --detector-id <id>.",
    },
}


@dataclass
class SnapshotFile:
    name: str
    file: str
    sha256: str
    size: int


@dataclass
class Environment:
    name: str
    collected_at: datetime
    path: Path
    data: Dict[str, Any] = field(default_factory=dict)
    files: Dict[str, SnapshotFile] = field(default_factory=dict)

    def get(self, name: str) -> Optional[Any]:
        return self.data.get(name)


def parse_snapshot(file_name: str, raw: bytes) -> Any:
    text = raw.decode("utf-8-sig")
    if file_name.endswith(".csv"):
        return list(csv.DictReader(io.StringIO(text)))
    return json.loads(text)


def load_environment(path) -> Environment:
    """Read manifest.json plus every known snapshot present in the folder.

    A missing snapshot is not an error here. The checks that need it fail with
    "no evidence", which is the honest result.
    """
    root = Path(path)
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    collected = parse_time(manifest["collected_at"])
    if collected is None:
        raise ValueError("manifest.json: collected_at is required")
    env = Environment(name=manifest.get("environment", root.name), collected_at=collected, path=root)
    for name, src in SOURCES.items():
        f = root / src["file"]
        if not f.is_file():
            continue
        raw = f.read_bytes()
        env.data[name] = parse_snapshot(src["file"], raw)
        env.files[name] = SnapshotFile(name=name, file=src["file"], sha256=sha256_bytes(raw), size=len(raw))
    return env


def environment_from_dict(data: Dict[str, Any], collected_at: datetime, name: str = "inline") -> Environment:
    """Build an Environment from in-memory snapshots (used by the unit tests)."""
    return Environment(name=name, collected_at=collected_at, path=Path("."), data=dict(data))

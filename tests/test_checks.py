"""Every check gets at least one passing and one failing fixture.

The fixtures are minimal slices of the real API shapes, so each case shows
exactly which field drives the result. test_every_check_has_cases makes it
impossible to add a check without adding its tests.
"""
import unittest
from datetime import datetime, timezone

from cee.checks import REGISTRY, MissingSnapshot
from cee.snapshots import environment_from_dict

AS_OF = datetime(2026, 11, 2, 6, 0, tzinfo=timezone.utc)
SUB = "/subscriptions/0000"
ROOT_OK = {"user": "<root_account>", "mfa_active": "true", "access_key_1_active": "false",
           "access_key_2_active": "false", "password_enabled": "not_supported"}


def ra(role, ptype, name, scope=SUB):
    return {"roleDefinitionName": role, "principalType": ptype, "principalName": name,
            "principalId": "id-" + (name or "gone"), "scope": scope, "name": "ra"}


def iam(user, **kw):
    row = {"user": user, "password_enabled": "false", "mfa_active": "false", "user_creation_time": "2024-01-01T00:00:00+00:00",
           "password_last_used": "N/A", "access_key_1_active": "false", "access_key_2_active": "false"}
    row.update(kw)
    return row


def key(n, rotated, used="N/A"):
    return {f"access_key_{n}_active": "true", f"access_key_{n}_last_rotated": rotated,
            f"access_key_{n}_last_used_date": used}


def entra_user(upn, last=None, enabled=True, utype="Member", created="2024-01-01T00:00:00Z"):
    return {"userPrincipalName": upn, "accountEnabled": enabled, "userType": utype, "createdDateTime": created,
            "signInActivity": {"lastSignInDateTime": last} if last else None}


def bucket(name, bpa=True, algo="AES256", cls=""):
    b = {"Name": name,
         "PublicAccessBlockConfiguration": {k: bpa for k in ("BlockPublicAcls", "IgnorePublicAcls",
                                                             "BlockPublicPolicy", "RestrictPublicBuckets")},
         "ServerSideEncryptionConfiguration": {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": algo}}]}
         if algo else None,
         "TagSet": [{"Key": "data-classification", "Value": cls}] if cls else []}
    return b


def trail(**kw):
    t = {"Name": "t1", "S3BucketName": "logs", "IsMultiRegionTrail": True, "IncludeGlobalServiceEvents": True,
         "LogFileValidationEnabled": True, "KmsKeyId": "arn:aws:kms:k", "Status": {"IsLogging": True}}
    t.update(kw)
    return t


def storage(name="st1", https=True, tls="TLS1_2", key_source="Microsoft.Storage", cls="", blob=True):
    return {"name": name, "enableHttpsTrafficOnly": https, "minimumTlsVersion": tls,
            "tags": {"data-classification": cls} if cls else {},
            "encryption": {"keySource": key_source, "services": {"blob": {"enabled": blob}, "file": {"enabled": True}}}}


CA_OK = {"displayName": "mfa admins", "state": "enabled",
         "conditions": {"users": {"includeRoles": ["62e90394-69f5-4237-9190-012177145e10"]},
                        "applications": {"includeApplications": ["All"]}},
         "grantControls": {"builtInControls": ["mfa"]}}
CA_REPORT_ONLY = dict(CA_OK, state="enabledForReportingButNotEnforced")
RECORDER = {"name": "default", "recordingGroup": {"allSupported": True, "includeGlobalResourceTypes": True},
            "Status": {"recording": True, "lastStatus": "SUCCESS"}}
PLANS = ["VirtualMachines", "StorageAccounts", "KeyVaults", "Arm"]

# check name -> list of (label, snapshots, params, expected overall ok)
CASES = {
    "azure_orphaned_role_assignments": [
        ("resolves", {"azure_role_assignments": [ra("Reader", "User", "a@x")]}, {}, True),
        ("deleted principal", {"azure_role_assignments": [ra("Reader", "Unknown", "")]}, {}, False),
    ],
    "entra_inactive_users": [
        ("recent", {"entra_users": {"value": [entra_user("a@x", "2026-10-01T00:00:00Z")]}}, {"max_days": 90}, True),
        ("disabled stale ignored", {"entra_users": {"value": [entra_user("a@x", "2020-01-01T00:00:00Z", enabled=False)]}},
         {}, True),
        ("stale", {"entra_users": {"value": [entra_user("a@x", "2026-07-01T00:00:00Z")]}}, {"max_days": 90}, False),
        ("never signed in, old", {"entra_users": {"value": [entra_user("a@x", created="2026-01-01T00:00:00Z")]}}, {}, False),
    ],
    "aws_unused_credentials": [
        ("used", {"aws_credential_report": [iam("u", password_enabled="true", password_last_used="2026-10-30T00:00:00+00:00")]},
         {}, True),
        ("stale password", {"aws_credential_report": [iam("u", password_enabled="true",
                                                          password_last_used="2026-06-30T00:00:00+00:00")]}, {}, False),
        ("key never used", {"aws_credential_report": [iam("u", **key(1, "2026-01-01T00:00:00+00:00"))]}, {}, False),
    ],
    "azure_subscription_owner_count": [
        ("three", {"azure_role_assignments": [ra("Owner", "User", f"adm-{i}@x") for i in range(3)]}, {"max_owners": 3}, True),
        ("rg-scope owners do not count", {"azure_role_assignments": [ra("Owner", "User", f"{i}@x", SUB + "/resourceGroups/rg")
                                                                     for i in range(5)]}, {}, True),
        ("four", {"azure_role_assignments": [ra("Owner", "User", f"adm-{i}@x") for i in range(4)]}, {"max_owners": 3}, False),
    ],
    "aws_no_direct_admin_policy": [
        ("group only", {"aws_admin_policy_entities": {"PolicyGroups": [{"GroupName": "Admins", "Members": ["a"]}],
                                                      "PolicyUsers": []}}, {}, True),
        ("direct", {"aws_admin_policy_entities": {"PolicyUsers": [{"UserName": "svc"}]}}, {}, False),
    ],
    "azure_privileged_roles_dedicated_accounts": [
        ("adm account and group", {"azure_role_assignments": [ra("Owner", "User", "adm-a@x"), ra("Owner", "Group", "g")],
                                   "entra_users": {"value": [entra_user("adm-a@x")]}}, {"admin_prefix": "adm-"}, True),
        ("daily account", {"azure_role_assignments": [ra("Contributor", "User", "a@x")],
                           "entra_users": {"value": [entra_user("a@x")]}}, {}, False),
        ("guest", {"azure_role_assignments": [ra("Owner", "User", "adm-g#EXT#@x")],
                   "entra_users": {"value": [entra_user("adm-g#EXT#@x", utype="Guest")]}}, {}, False),
    ],
    "aws_root_no_access_keys": [
        ("no keys", {"aws_credential_report": [ROOT_OK]}, {}, True),
        ("key", {"aws_credential_report": [dict(ROOT_OK, access_key_1_active="true")]}, {}, False),
        ("root row missing", {"aws_credential_report": [iam("u")]}, {}, False),
    ],
    "entra_admins_mfa_registered": [
        ("registered", {"entra_mfa_registration": {"value": [{"userPrincipalName": "adm@x", "isAdmin": True,
                                                              "isMfaRegistered": True}]}}, {}, True),
        ("not registered", {"entra_mfa_registration": {"value": [{"userPrincipalName": "adm@x", "isAdmin": True,
                                                                  "isMfaRegistered": False}]}}, {}, False),
    ],
    "entra_ca_requires_mfa_for_admins": [
        ("enforced", {"entra_conditional_access": {"value": [CA_OK]}}, {}, True),
        ("one of two enforced", {"entra_conditional_access": {"value": [CA_REPORT_ONLY, CA_OK]}}, {}, True),
        ("report-only", {"entra_conditional_access": {"value": [CA_REPORT_ONLY]}}, {}, False),
        ("no such policy", {"entra_conditional_access": {"value": []}}, {}, False),
    ],
    "aws_root_mfa": [
        ("on", {"aws_credential_report": [ROOT_OK]}, {}, True),
        ("off", {"aws_credential_report": [dict(ROOT_OK, mfa_active="false")]}, {}, False),
    ],
    "aws_password_policy_strength": [
        ("strong", {"aws_password_policy": {"PasswordPolicy": {"MinimumPasswordLength": 14,
                                                               "PasswordReusePrevention": 24}}}, {}, True),
        ("short", {"aws_password_policy": {"PasswordPolicy": {"MinimumPasswordLength": 8,
                                                              "PasswordReusePrevention": 24}}}, {}, False),
        ("none set", {"aws_password_policy": {}}, {}, False),
    ],
    "aws_access_key_rotation": [
        ("fresh", {"aws_credential_report": [iam("u", **key(1, "2026-09-01T00:00:00+00:00"))]}, {"max_days": 90}, True),
        ("old", {"aws_credential_report": [iam("u", **key(1, "2026-05-01T00:00:00+00:00"))]}, {"max_days": 90}, False),
    ],
    "aws_single_active_access_key": [
        ("one", {"aws_credential_report": [iam("u", **key(1, "2026-09-01T00:00:00+00:00"))]}, {}, True),
        ("two", {"aws_credential_report": [iam("u", **key(1, "2026-09-01T00:00:00+00:00"),
                                               **key(2, "2026-10-01T00:00:00+00:00"))]}, {}, False),
    ],
    "aws_cloudtrail_multiregion_logging": [
        ("logging", {"aws_cloudtrail": {"trailList": [trail()]}}, {}, True),
        ("stopped", {"aws_cloudtrail": {"trailList": [trail(Status={"IsLogging": False})]}}, {}, False),
        ("single region only", {"aws_cloudtrail": {"trailList": [trail(IsMultiRegionTrail=False)]}}, {}, False),
        ("no trails", {"aws_cloudtrail": {"trailList": []}}, {}, False),
    ],
    "azure_activity_log_exported": [
        ("all categories", {"azure_activity_log_diagnostics": {"value": [{"name": "d", "workspaceId": "w", "logs": [
            {"category": c, "enabled": True} for c in ("Administrative", "Security", "Policy", "Alert")]}]}}, {}, True),
        ("missing Security", {"azure_activity_log_diagnostics": {"value": [{"name": "d", "workspaceId": "w", "logs": [
            {"category": "Administrative", "enabled": True}, {"category": "Security", "enabled": False}]}]}}, {}, False),
        ("none", {"azure_activity_log_diagnostics": {"value": []}}, {}, False),
    ],
    "aws_cloudtrail_log_validation": [
        ("on", {"aws_cloudtrail": {"trailList": [trail()]}}, {}, True),
        ("off", {"aws_cloudtrail": {"trailList": [trail(LogFileValidationEnabled=False)]}}, {}, False),
    ],
    "aws_cloudtrail_kms_encryption": [
        ("kms", {"aws_cloudtrail": {"trailList": [trail()]}}, {}, True),
        ("sse-s3", {"aws_cloudtrail": {"trailList": [trail(KmsKeyId=None)]}}, {}, False),
    ],
    "aws_cloudtrail_bucket_not_public": [
        ("blocked", {"aws_cloudtrail": {"trailList": [trail()]}, "aws_s3_buckets": {"Buckets": [bucket("logs")]}}, {}, True),
        ("open", {"aws_cloudtrail": {"trailList": [trail()]},
                  "aws_s3_buckets": {"Buckets": [bucket("logs", bpa=False)]}}, {}, False),
        ("bucket not in snapshot", {"aws_cloudtrail": {"trailList": [trail()]}, "aws_s3_buckets": {"Buckets": []}}, {}, False),
    ],
    "aws_config_recording_all_resources": [
        ("recording", {"aws_config_recorders": {"ConfigurationRecorders": [RECORDER]}}, {}, True),
        ("partial", {"aws_config_recorders": {"ConfigurationRecorders": [
            dict(RECORDER, recordingGroup={"allSupported": False, "includeGlobalResourceTypes": True})]}}, {}, False),
        ("stopped", {"aws_config_recorders": {"ConfigurationRecorders": [
            dict(RECORDER, Status={"recording": False, "lastStatus": "SUCCESS"})]}}, {}, False),
    ],
    "azure_policy_baseline_compliant": [
        ("clean", {"azure_policy_states": []}, {"assignment": "asb"}, True),
        ("other assignment ignored", {"azure_policy_states": [{"policyAssignmentName": "tagging", "resourceId": "r"}]},
         {"assignment": "asb"}, True),
        ("non-compliant", {"azure_policy_states": [{"policyAssignmentName": "asb", "resourceId": "r"}]},
         {"assignment": "asb"}, False),
    ],
    "azure_storage_secure_transfer": [
        ("https tls12", {"azure_storage_accounts": [storage()]}, {}, True),
        ("tls10", {"azure_storage_accounts": [storage(tls="TLS1_0")]}, {}, False),
        ("http allowed", {"azure_storage_accounts": [storage(https=False)]}, {}, False),
    ],
    "aws_s3_block_public_access": [
        ("blocked", {"aws_s3_buckets": {"Buckets": [bucket("a"), bucket("b")]}}, {}, True),
        ("one open", {"aws_s3_buckets": {"Buckets": [bucket("a"), bucket("b", bpa=False)]}}, {}, False),
    ],
    "aws_s3_encryption_at_rest": [
        ("sse-s3 internal, kms phi", {"aws_s3_buckets": {"Buckets": [bucket("a", cls="internal"),
                                                                    bucket("b", algo="aws:kms", cls="phi")]}}, {}, True),
        ("phi on sse-s3", {"aws_s3_buckets": {"Buckets": [bucket("b", algo="AES256", cls="phi")]}}, {}, False),
        ("no encryption config", {"aws_s3_buckets": {"Buckets": [bucket("a", algo=None)]}}, {}, False),
    ],
    "azure_storage_encryption_at_rest": [
        ("cmk for phi", {"azure_storage_accounts": [storage(cls="phi", key_source="Microsoft.Keyvault"), storage("st2")]},
         {}, True),
        ("phi on platform key", {"azure_storage_accounts": [storage(cls="phi")]}, {}, False),
        ("blob encryption off", {"azure_storage_accounts": [storage(blob=False)]}, {}, False),
    ],
    "aws_guardduty_enabled": [
        ("enabled", {"aws_guardduty": {"Detectors": [{"DetectorId": "d", "Status": "ENABLED"}]}}, {}, True),
        ("disabled", {"aws_guardduty": {"Detectors": [{"DetectorId": "d", "Status": "DISABLED"}]}}, {}, False),
        ("no detector", {"aws_guardduty": {"Detectors": []}}, {}, False),
    ],
    "azure_defender_plans_enabled": [
        ("standard", {"azure_defender_pricing": {"value": [{"name": p, "pricingTier": "Standard"} for p in PLANS]}},
         {"plans": PLANS}, True),
        ("storage free", {"azure_defender_pricing": {"value": [{"name": p, "pricingTier": "Free" if p == "StorageAccounts"
                                                                else "Standard"} for p in PLANS]}}, {"plans": PLANS}, False),
    ],
}


def run(name, snaps, params):
    env = environment_from_dict(snaps, AS_OF)
    return REGISTRY[name]["fn"](env, params)


class EveryCheck(unittest.TestCase):
    def test_every_check_has_cases(self):
        self.assertEqual(set(CASES), set(REGISTRY), "add pass and fail fixtures for every check")
        for name, cases in CASES.items():
            outcomes = {expected for *_, expected in cases}
            self.assertEqual(outcomes, {True, False}, f"{name} needs a passing and a failing case")

    def test_cases(self):
        for name, cases in CASES.items():
            for label, snaps, params, expected in cases:
                with self.subTest(check=name, case=label):
                    records = run(name, snaps, params)
                    self.assertTrue(records, "a check must always return evidence")
                    self.assertEqual(all(r.ok for r in records), expected,
                                     [(r.resource, r.ok, r.detail) for r in records])

    def test_missing_snapshot_raises(self):
        for name in REGISTRY:
            with self.subTest(check=name):
                with self.assertRaises(MissingSnapshot):
                    run(name, {}, {})

    def test_records_name_their_source(self):
        for name, cases in CASES.items():
            for label, snaps, params, _ in cases:
                for r in run(name, snaps, params):
                    self.assertIn(r.source, REGISTRY[name]["snapshots"], f"{name}/{label}")


class Details(unittest.TestCase):
    def test_threshold_is_exclusive(self):
        # exactly 90 days idle is still within a 90-day limit
        snaps = {"entra_users": {"value": [entra_user("a@x", "2026-08-04T06:00:00Z")]}}
        self.assertTrue(run("entra_inactive_users", snaps, {"max_days": 90})[0].ok)

    def test_non_interactive_sign_in_counts_as_activity(self):
        u = entra_user("svc@x")
        u["signInActivity"] = {"lastSignInDateTime": "2025-01-01T00:00:00Z",
                               "lastNonInteractiveSignInDateTime": "2026-10-30T00:00:00Z"}
        self.assertTrue(run("entra_inactive_users", {"entra_users": {"value": [u]}}, {})[0].ok)

    def test_graph_seven_digit_fractions_parse(self):
        u = entra_user("a@x", "2026-10-30T10:00:00.1234567Z")
        self.assertTrue(run("entra_inactive_users", {"entra_users": {"value": [u]}}, {})[0].ok)

    def test_root_excluded_from_unused_credentials(self):
        snaps = {"aws_credential_report": [dict(ROOT_OK, password_last_used="2020-01-01T00:00:00+00:00")]}
        records = run("aws_unused_credentials", snaps, {})
        self.assertTrue(all(r.ok for r in records))


if __name__ == "__main__":
    unittest.main()

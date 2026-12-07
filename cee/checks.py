"""Automated control tests.

Each check is a small function: (environment, params) -> list of Evidence records.
One record per resource it looked at, pass or fail, so the evidence pack shows
what was examined and not only what broke. A check never decides the control
result on its own; the engine rolls records up and applies exceptions.

Time is always measured against env.collected_at (when the snapshot was taken),
never the wall clock, so re-running an old snapshot gives the same answer.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, List

from .snapshots import Environment
from .util import days_between, iso, parse_time

PRIVILEGED_AZURE_ROLES = {
    "Owner", "Contributor", "User Access Administrator", "Role Based Access Control Administrator",
}
GLOBAL_ADMIN_ROLE_ID = "62e90394-69f5-4237-9190-012177145e10"  # Entra built-in role template ID


@dataclass
class Evidence:
    resource: str
    ok: bool
    detail: str
    source: str
    observed: Dict[str, Any] = field(default_factory=dict)
    exception: str = ""  # set by the engine when a valid exception covers this record

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class MissingSnapshot(Exception):
    def __init__(self, name: str):
        super().__init__(name)
        self.name = name


CheckFn = Callable[[Environment, Dict[str, Any]], List[Evidence]]
REGISTRY: Dict[str, Dict[str, Any]] = {}


def check(name: str, snapshots: List[str]):
    def wrap(fn: CheckFn) -> CheckFn:
        REGISTRY[name] = {"fn": fn, "snapshots": snapshots, "doc": (fn.__doc__ or "").strip()}
        return fn
    return wrap


def need(env: Environment, name: str) -> Any:
    data = env.get(name)
    if data is None:
        raise MissingSnapshot(name)
    return data


def _value(data: Any) -> List[Dict[str, Any]]:
    """Graph and some az commands wrap lists in {"value": [...]}; others return a bare list."""
    if isinstance(data, dict):
        return list(data.get("value", []))
    return list(data or [])


def _none_in_scope(source: str, what: str) -> List[Evidence]:
    return [Evidence(f"<{what}>", True, f"no in-scope {what} in snapshot", source)]


def _last_activity(user: Dict[str, Any]):
    """Most recent of the three Graph sign-in timestamps (interactive, non-interactive, successful)."""
    act = user.get("signInActivity") or {}
    stamps = [parse_time(act.get(k)) for k in
              ("lastSignInDateTime", "lastNonInteractiveSignInDateTime", "lastSuccessfulSignInDateTime")]
    stamps = [s for s in stamps if s]
    return max(stamps) if stamps else None


# --------------------------------------------------------------------------- AC-2

@check("azure_orphaned_role_assignments", ["azure_role_assignments"])
def azure_orphaned_role_assignments(env, params):
    """Every Azure role assignment resolves to an existing principal (no assignments left behind by deleted identities)."""
    out = []
    for ra in _value(need(env, "azure_role_assignments")):
        orphan = ra.get("principalType") == "Unknown" or not ra.get("principalName")
        out.append(Evidence(
            resource=f"{ra.get('roleDefinitionName')} @ {ra.get('scope')} -> {ra.get('principalName') or ra.get('principalId')}",
            ok=not orphan,
            detail="principal no longer exists; remove the assignment" if orphan else "principal resolves",
            source="azure_role_assignments",
            observed={"principalId": ra.get("principalId"), "principalType": ra.get("principalType"),
                      "assignmentId": ra.get("name")},
        ))
    return out or _none_in_scope("azure_role_assignments", "role assignments")


# --------------------------------------------------------------------------- AC-2(3)

@check("entra_inactive_users", ["entra_users"])
def entra_inactive_users(env, params):
    """Enabled Entra ID users have signed in within max_days (users never signed in count from their creation date)."""
    max_days = int(params.get("max_days", 90))
    out = []
    for u in _value(need(env, "entra_users")):
        if not u.get("accountEnabled"):
            continue
        last = _last_activity(u)
        basis = last or parse_time(u.get("createdDateTime"))
        idle = days_between(basis, env.collected_at)
        ok = idle is not None and idle <= max_days
        what = "last sign-in" if last else "created, never signed in"
        out.append(Evidence(
            resource=u.get("userPrincipalName", u.get("id")), ok=ok,
            detail=f"{what} {idle} days ago (limit {max_days})",
            source="entra_users",
            observed={"lastActivity": iso(last), "createdDateTime": u.get("createdDateTime"),
                      "userType": u.get("userType"), "daysIdle": idle},
        ))
    return out or _none_in_scope("entra_users", "enabled users")


@check("aws_unused_credentials", ["aws_credential_report"])
def aws_unused_credentials(env, params):
    """IAM console passwords and active access keys have been used within max_days (never used counts from creation/rotation)."""
    max_days = int(params.get("max_days", 90))
    out = []
    for row in need(env, "aws_credential_report"):
        user = row.get("user")
        if user == "<root_account>":
            continue  # root is covered by AC-6(5) and IA-2(1)
        if row.get("password_enabled") == "true":
            last = parse_time(row.get("password_last_used"))
            basis = last or parse_time(row.get("user_creation_time"))
            idle = days_between(basis, env.collected_at)
            out.append(Evidence(
                resource=f"{user} (console password)", ok=idle is not None and idle <= max_days,
                detail=f"password {'last used' if last else 'never used, created'} {idle} days ago (limit {max_days})",
                source="aws_credential_report",
                observed={"password_last_used": row.get("password_last_used"), "daysIdle": idle},
            ))
        for k in ("1", "2"):
            if row.get(f"access_key_{k}_active") != "true":
                continue
            last = parse_time(row.get(f"access_key_{k}_last_used_date"))
            basis = last or parse_time(row.get(f"access_key_{k}_last_rotated"))
            idle = days_between(basis, env.collected_at)
            out.append(Evidence(
                resource=f"{user} (access key {k})", ok=idle is not None and idle <= max_days,
                detail=f"key {'last used' if last else 'never used, created'} {idle} days ago (limit {max_days})",
                source="aws_credential_report",
                observed={f"access_key_{k}_last_used_date": row.get(f"access_key_{k}_last_used_date"),
                          "daysIdle": idle},
            ))
    return out or _none_in_scope("aws_credential_report", "IAM credentials")


# --------------------------------------------------------------------------- AC-6

@check("azure_subscription_owner_count", ["azure_role_assignments"])
def azure_subscription_owner_count(env, params):
    """No more than max_owners direct Owner assignments at subscription scope."""
    max_owners = int(params.get("max_owners", 3))
    by_sub: Dict[str, List[str]] = {}
    for ra in _value(need(env, "azure_role_assignments")):
        scope = (ra.get("scope") or "").rstrip("/")
        if ra.get("roleDefinitionName") == "Owner" and scope.count("/") == 2 and scope.startswith("/subscriptions/"):
            by_sub.setdefault(scope, []).append(ra.get("principalName") or ra.get("principalId"))
    out = []
    for scope, owners in sorted(by_sub.items()):
        out.append(Evidence(
            resource=scope, ok=len(owners) <= max_owners,
            detail=f"{len(owners)} Owner assignment(s) (limit {max_owners})",
            source="azure_role_assignments", observed={"owners": sorted(owners)},
        ))
    return out or _none_in_scope("azure_role_assignments", "subscription Owner assignments")


@check("aws_no_direct_admin_policy", ["aws_admin_policy_entities"])
def aws_no_direct_admin_policy(env, params):
    """AdministratorAccess is never attached directly to an IAM user (groups and roles only)."""
    data = need(env, "aws_admin_policy_entities")
    out = [Evidence(
        resource=u.get("UserName"), ok=False,
        detail="AdministratorAccess attached directly to user",
        source="aws_admin_policy_entities", observed={"UserId": u.get("UserId")},
    ) for u in data.get("PolicyUsers", [])]
    for g in data.get("PolicyGroups", []):
        out.append(Evidence(
            resource=f"group/{g.get('GroupName')}", ok=True,
            detail=f"granted via group ({len(g.get('Members', []))} member(s))",
            source="aws_admin_policy_entities", observed={"Members": g.get("Members", [])},
        ))
    return out or _none_in_scope("aws_admin_policy_entities", "AdministratorAccess attachments")


# --------------------------------------------------------------------------- AC-6(5)

@check("azure_privileged_roles_dedicated_accounts", ["azure_role_assignments", "entra_users"])
def azure_privileged_roles_dedicated_accounts(env, params):
    """Privileged Azure roles at subscription scope go only to groups, service principals, or dedicated member admin accounts."""
    prefix = params.get("admin_prefix", "adm-")
    users = {u.get("userPrincipalName", "").lower(): u for u in _value(need(env, "entra_users"))}
    out = []
    for ra in _value(need(env, "azure_role_assignments")):
        scope = (ra.get("scope") or "").rstrip("/")
        if ra.get("roleDefinitionName") not in PRIVILEGED_AZURE_ROLES:
            continue
        if not (scope.startswith("/providers/Microsoft.Management/managementGroups/")
                or (scope.startswith("/subscriptions/") and scope.count("/") == 2)):
            continue
        ptype = ra.get("principalType")
        name = ra.get("principalName") or ""
        if ptype in ("Group", "ServicePrincipal"):
            ok, why = True, f"assigned to {ptype}"
        elif ptype == "User":
            u = users.get(name.lower(), {})
            if u.get("userType") == "Guest" or "#EXT#" in name:
                ok, why = False, "guest account holds a privileged role"
            elif not name.lower().startswith(prefix):
                ok, why = False, f"daily-use account holds a privileged role (expected '{prefix}' admin account)"
            else:
                ok, why = True, "dedicated admin account"
        else:
            ok, why = False, f"unexpected principal type {ptype!r}"
        out.append(Evidence(
            resource=f"{ra.get('roleDefinitionName')} -> {name or ra.get('principalId')}", ok=ok, detail=why,
            source="azure_role_assignments", observed={"scope": scope, "principalType": ptype},
        ))
    return out or _none_in_scope("azure_role_assignments", "privileged assignments")


@check("aws_root_no_access_keys", ["aws_credential_report"])
def aws_root_no_access_keys(env, params):
    """The AWS root user has no active access keys."""
    for row in need(env, "aws_credential_report"):
        if row.get("user") == "<root_account>":
            active = [k for k in ("1", "2") if row.get(f"access_key_{k}_active") == "true"]
            return [Evidence(
                resource="<root_account>", ok=not active,
                detail=f"root has active access key(s) {active}" if active else "root has no active access keys",
                source="aws_credential_report",
                observed={"access_key_1_active": row.get("access_key_1_active"),
                          "access_key_2_active": row.get("access_key_2_active")},
            )]
    return [Evidence("<root_account>", False, "root row missing from credential report", "aws_credential_report")]


# --------------------------------------------------------------------------- IA-2(1)

@check("entra_admins_mfa_registered", ["entra_mfa_registration"])
def entra_admins_mfa_registered(env, params):
    """Every Entra ID user holding an admin role has registered an MFA method."""
    out = []
    for r in _value(need(env, "entra_mfa_registration")):
        if not r.get("isAdmin"):
            continue
        ok = bool(r.get("isMfaRegistered"))
        out.append(Evidence(
            resource=r.get("userPrincipalName"), ok=ok,
            detail="MFA registered" if ok else "admin has no MFA method registered",
            source="entra_mfa_registration", observed={"methodsRegistered": r.get("methodsRegistered", [])},
        ))
    return out or _none_in_scope("entra_mfa_registration", "admin users")


@check("entra_ca_requires_mfa_for_admins", ["entra_conditional_access"])
def entra_ca_requires_mfa_for_admins(env, params):
    """An enabled Conditional Access policy requires MFA for admin roles on all cloud apps."""
    required_roles = set(params.get("role_ids", [GLOBAL_ADMIN_ROLE_ID]))
    policies = _value(need(env, "entra_conditional_access"))
    out = []
    for p in policies:
        cond = p.get("conditions") or {}
        users = cond.get("users") or {}
        apps = (cond.get("applications") or {}).get("includeApplications") or []
        grant = p.get("grantControls") or {}
        mfa = "mfa" in (grant.get("builtInControls") or []) or bool(grant.get("authenticationStrength"))
        covers = "All" in (users.get("includeUsers") or []) or required_roles <= set(users.get("includeRoles") or [])
        if not (mfa and covers):
            continue  # not an admin-MFA policy; ignore
        enforced = p.get("state") == "enabled"
        ok = enforced and "All" in apps
        out.append(Evidence(
            resource=p.get("displayName"), ok=ok,
            detail="enforced for all cloud apps" if ok else
            f"state={p.get('state')}, apps={apps} (needs state=enabled and All apps)",
            source="entra_conditional_access", observed={"state": p.get("state"), "id": p.get("id")},
        ))
    if not out:
        return [Evidence("<conditional access>", False, "no policy requires MFA for admin roles",
                         "entra_conditional_access", {"policiesEvaluated": len(policies)})]
    if any(e.ok for e in out):  # one enforced policy is enough; keep the rest as context
        for e in out:
            if not e.ok:
                e.ok, e.detail = True, e.detail + " (another policy enforces)"
    return out


@check("aws_root_mfa", ["aws_credential_report"])
def aws_root_mfa(env, params):
    """The AWS root user has MFA enabled."""
    for row in need(env, "aws_credential_report"):
        if row.get("user") == "<root_account>":
            ok = row.get("mfa_active") == "true"
            return [Evidence("<root_account>", ok, "root MFA active" if ok else "root MFA not active",
                             "aws_credential_report", {"mfa_active": row.get("mfa_active")})]
    return [Evidence("<root_account>", False, "root row missing from credential report", "aws_credential_report")]


# --------------------------------------------------------------------------- IA-5

@check("aws_password_policy_strength", ["aws_password_policy"])
def aws_password_policy_strength(env, params):
    """The IAM account password policy meets minimum length and reuse-prevention settings."""
    min_len = int(params.get("min_length", 14))
    reuse = int(params.get("reuse_prevention", 24))
    pol = (need(env, "aws_password_policy") or {}).get("PasswordPolicy")
    if not pol:
        return [Evidence("account password policy", False, "no password policy set", "aws_password_policy")]
    got_len = int(pol.get("MinimumPasswordLength", 0))
    got_reuse = int(pol.get("PasswordReusePrevention", 0))
    return [
        Evidence("MinimumPasswordLength", got_len >= min_len, f"{got_len} (required >= {min_len})",
                 "aws_password_policy", {"MinimumPasswordLength": got_len}),
        Evidence("PasswordReusePrevention", got_reuse >= reuse, f"{got_reuse} (required >= {reuse})",
                 "aws_password_policy", {"PasswordReusePrevention": got_reuse}),
    ]


@check("aws_access_key_rotation", ["aws_credential_report"])
def aws_access_key_rotation(env, params):
    """Active IAM access keys were rotated within max_days."""
    max_days = int(params.get("max_days", 90))
    out = []
    for row in need(env, "aws_credential_report"):
        for k in ("1", "2"):
            if row.get(f"access_key_{k}_active") != "true":
                continue
            age = days_between(parse_time(row.get(f"access_key_{k}_last_rotated")), env.collected_at)
            out.append(Evidence(
                resource=f"{row.get('user')} (access key {k})", ok=age is not None and age <= max_days,
                detail=f"rotated {age} days ago (limit {max_days})", source="aws_credential_report",
                observed={f"access_key_{k}_last_rotated": row.get(f"access_key_{k}_last_rotated"), "ageDays": age},
            ))
    return out or _none_in_scope("aws_credential_report", "active access keys")


@check("aws_single_active_access_key", ["aws_credential_report"])
def aws_single_active_access_key(env, params):
    """No IAM user has two active access keys at the same time."""
    out = []
    for row in need(env, "aws_credential_report"):
        active = sum(row.get(f"access_key_{k}_active") == "true" for k in ("1", "2"))
        if active == 0:
            continue
        out.append(Evidence(
            resource=row.get("user"), ok=active == 1, detail=f"{active} active access key(s)",
            source="aws_credential_report", observed={"activeKeys": active},
        ))
    return out or _none_in_scope("aws_credential_report", "users with access keys")


# --------------------------------------------------------------------------- AU-2

@check("aws_cloudtrail_multiregion_logging", ["aws_cloudtrail"])
def aws_cloudtrail_multiregion_logging(env, params):
    """At least one multi-region CloudTrail trail with global service events is actively logging."""
    trails = need(env, "aws_cloudtrail").get("trailList", [])
    out = []
    for t in trails:
        ok = bool(t.get("IsMultiRegionTrail") and t.get("IncludeGlobalServiceEvents")
                  and (t.get("Status") or {}).get("IsLogging"))
        out.append(Evidence(
            resource=t.get("Name"), ok=ok,
            detail="multi-region, global events, logging" if ok else "not a logging multi-region trail",
            source="aws_cloudtrail",
            observed={"IsMultiRegionTrail": t.get("IsMultiRegionTrail"),
                      "IncludeGlobalServiceEvents": t.get("IncludeGlobalServiceEvents"),
                      "IsLogging": (t.get("Status") or {}).get("IsLogging")},
        ))
    if not out:
        return [Evidence("<cloudtrail>", False, "no trails configured", "aws_cloudtrail")]
    if any(e.ok for e in out):
        for e in out:
            if not e.ok:
                e.ok, e.detail = True, e.detail + " (another trail covers all regions)"
    return out


@check("azure_activity_log_exported", ["azure_activity_log_diagnostics"])
def azure_activity_log_exported(env, params):
    """A subscription diagnostic setting sends the required Activity Log categories to a destination."""
    required = set(params.get("categories", ["Administrative", "Security", "Policy", "Alert"]))
    settings = _value(need(env, "azure_activity_log_diagnostics"))
    out = []
    for s in settings:
        props = s.get("properties", s)
        enabled = {l.get("category") for l in props.get("logs", []) if l.get("enabled")}
        dest = props.get("workspaceId") or props.get("storageAccountId") or props.get("eventHubAuthorizationRuleId")
        missing = sorted(required - enabled)
        ok = not missing and bool(dest)
        out.append(Evidence(
            resource=s.get("name"), ok=ok,
            detail="all required categories exported" if ok else
            (f"missing categories {missing}" if missing else "no destination"),
            source="azure_activity_log_diagnostics",
            observed={"enabledCategories": sorted(enabled), "destination": dest},
        ))
    if not out:
        return [Evidence("<subscription>", False, "no Activity Log diagnostic setting",
                         "azure_activity_log_diagnostics")]
    return out


# --------------------------------------------------------------------------- AU-9

def _trails(env):
    trails = need(env, "aws_cloudtrail").get("trailList", [])
    return trails


@check("aws_cloudtrail_log_validation", ["aws_cloudtrail"])
def aws_cloudtrail_log_validation(env, params):
    """CloudTrail log file integrity validation is enabled on every trail."""
    out = [Evidence(t.get("Name"), bool(t.get("LogFileValidationEnabled")),
                    "log file validation on" if t.get("LogFileValidationEnabled") else "log file validation off",
                    "aws_cloudtrail", {"LogFileValidationEnabled": t.get("LogFileValidationEnabled")})
           for t in _trails(env)]
    return out or [Evidence("<cloudtrail>", False, "no trails configured", "aws_cloudtrail")]


@check("aws_cloudtrail_kms_encryption", ["aws_cloudtrail"])
def aws_cloudtrail_kms_encryption(env, params):
    """CloudTrail logs are encrypted with a customer-managed KMS key."""
    out = [Evidence(t.get("Name"), bool(t.get("KmsKeyId")),
                    "SSE-KMS with customer key" if t.get("KmsKeyId") else "no KmsKeyId (SSE-S3 only)",
                    "aws_cloudtrail", {"KmsKeyId": t.get("KmsKeyId")})
           for t in _trails(env)]
    return out or [Evidence("<cloudtrail>", False, "no trails configured", "aws_cloudtrail")]


def _bpa_on(bucket: Dict[str, Any]) -> bool:
    cfg = bucket.get("PublicAccessBlockConfiguration") or {}
    return all(cfg.get(k) for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))


@check("aws_cloudtrail_bucket_not_public", ["aws_cloudtrail", "aws_s3_buckets"])
def aws_cloudtrail_bucket_not_public(env, params):
    """The S3 bucket that receives CloudTrail logs has all four Block Public Access settings on."""
    buckets = {b.get("Name"): b for b in need(env, "aws_s3_buckets").get("Buckets", [])}
    out = []
    for t in _trails(env):
        name = t.get("S3BucketName")
        b = buckets.get(name)
        if b is None:
            out.append(Evidence(name or "<unknown>", False, "trail bucket not in S3 snapshot", "aws_s3_buckets"))
            continue
        ok = _bpa_on(b)
        out.append(Evidence(name, ok, "Block Public Access fully on" if ok else "Block Public Access not fully on",
                            "aws_s3_buckets", {"PublicAccessBlockConfiguration": b.get("PublicAccessBlockConfiguration")}))
    return out or [Evidence("<cloudtrail>", False, "no trails configured", "aws_cloudtrail")]


# --------------------------------------------------------------------------- CM-2

@check("aws_config_recording_all_resources", ["aws_config_recorders"])
def aws_config_recording_all_resources(env, params):
    """AWS Config is recording all supported resource types, including global ones, and its last delivery succeeded."""
    recs = need(env, "aws_config_recorders").get("ConfigurationRecorders", [])
    out = []
    for r in recs:
        grp = r.get("recordingGroup") or {}
        st = r.get("Status") or {}
        problems = []
        if not grp.get("allSupported"):
            problems.append("allSupported=false")
        if not grp.get("includeGlobalResourceTypes"):
            problems.append("includeGlobalResourceTypes=false")
        if not st.get("recording"):
            problems.append("not recording")
        if st.get("lastStatus") not in ("SUCCESS", "PENDING"):
            problems.append(f"lastStatus={st.get('lastStatus')}")
        out.append(Evidence(r.get("name"), not problems, "; ".join(problems) or "recording all resource types",
                            "aws_config_recorders", {"recordingGroup": grp, "Status": st}))
    return out or [Evidence("<aws config>", False, "no configuration recorder", "aws_config_recorders")]


# --------------------------------------------------------------------------- CM-6

@check("azure_policy_baseline_compliant", ["azure_policy_states"])
def azure_policy_baseline_compliant(env, params):
    """No resource is non-compliant with the security-baseline policy assignment."""
    assignment = params.get("assignment", "")
    states = [s for s in _value(need(env, "azure_policy_states"))
              if not assignment or s.get("policyAssignmentName") == assignment]
    out = [Evidence(
        resource=s.get("resourceId"), ok=False,
        detail=f"non-compliant with {s.get('policyDefinitionReferenceId') or s.get('policyDefinitionName')}",
        source="azure_policy_states",
        observed={"policyAssignmentName": s.get("policyAssignmentName"), "timestamp": s.get("timestamp")},
    ) for s in states]
    return out or [Evidence(f"assignment {assignment or '*'}", True, "0 non-compliant resources",
                            "azure_policy_states")]


@check("azure_storage_secure_transfer", ["azure_storage_accounts"])
def azure_storage_secure_transfer(env, params):
    """Storage accounts require HTTPS and a minimum TLS version of 1.2."""
    out = []
    for a in _value(need(env, "azure_storage_accounts")):
        problems = []
        if not a.get("enableHttpsTrafficOnly"):
            problems.append("HTTP allowed")
        if a.get("minimumTlsVersion") not in ("TLS1_2", "TLS1_3"):
            problems.append(f"minimumTlsVersion={a.get('minimumTlsVersion')}")
        out.append(Evidence(a.get("name"), not problems, "; ".join(problems) or "HTTPS only, TLS >= 1.2",
                            "azure_storage_accounts",
                            {"enableHttpsTrafficOnly": a.get("enableHttpsTrafficOnly"),
                             "minimumTlsVersion": a.get("minimumTlsVersion")}))
    return out or _none_in_scope("azure_storage_accounts", "storage accounts")


@check("aws_s3_block_public_access", ["aws_s3_buckets"])
def aws_s3_block_public_access(env, params):
    """Every S3 bucket has all four Block Public Access settings on."""
    out = []
    for b in need(env, "aws_s3_buckets").get("Buckets", []):
        ok = _bpa_on(b)
        out.append(Evidence(b.get("Name"), ok, "Block Public Access fully on" if ok else "Block Public Access not fully on",
                            "aws_s3_buckets", {"PublicAccessBlockConfiguration": b.get("PublicAccessBlockConfiguration")}))
    return out or _none_in_scope("aws_s3_buckets", "buckets")


# --------------------------------------------------------------------------- SC-28

def _tag(tags: Any, key: str) -> str:
    if isinstance(tags, dict):
        return str(tags.get(key, ""))
    for t in tags or []:  # AWS TagSet: [{"Key":..,"Value":..}]
        if t.get("Key") == key:
            return str(t.get("Value", ""))
    return ""


@check("aws_s3_encryption_at_rest", ["aws_s3_buckets"])
def aws_s3_encryption_at_rest(env, params):
    """Every bucket has default encryption; buckets tagged with a sensitive classification use SSE-KMS."""
    tag_key = params.get("tag_key", "data-classification")
    sensitive = set(params.get("kms_required_for", ["phi"]))
    out = []
    for b in need(env, "aws_s3_buckets").get("Buckets", []):
        rules = ((b.get("ServerSideEncryptionConfiguration") or {}).get("Rules") or [])
        algos = [((r.get("ApplyServerSideEncryptionByDefault") or {}).get("SSEAlgorithm")) for r in rules]
        cls = _tag(b.get("TagSet"), tag_key)
        if not algos:
            ok, why = False, "no default encryption configuration"
        elif cls in sensitive and not any(a in ("aws:kms", "aws:kms:dsse") for a in algos):
            ok, why = False, f"classified '{cls}' but uses {algos} instead of SSE-KMS"
        else:
            ok, why = True, f"{', '.join(a or '?' for a in algos)}" + (f" (classified '{cls}')" if cls else "")
        out.append(Evidence(b.get("Name"), ok, why, "aws_s3_buckets", {"SSEAlgorithm": algos, tag_key: cls}))
    return out or _none_in_scope("aws_s3_buckets", "buckets")


@check("azure_storage_encryption_at_rest", ["azure_storage_accounts"])
def azure_storage_encryption_at_rest(env, params):
    """Storage encryption is on for blob and file; accounts tagged with a sensitive classification use a customer-managed key."""
    tag_key = params.get("tag_key", "data-classification")
    sensitive = set(params.get("cmk_required_for", ["phi"]))
    out = []
    for a in _value(need(env, "azure_storage_accounts")):
        enc = a.get("encryption") or {}
        svc = enc.get("services") or {}
        off = [s for s in ("blob", "file") if not (svc.get(s) or {}).get("enabled")]
        cls = _tag(a.get("tags"), tag_key)
        if off:
            ok, why = False, f"encryption off for {off}"
        elif cls in sensitive and enc.get("keySource") != "Microsoft.Keyvault":
            ok, why = False, f"classified '{cls}' but keySource={enc.get('keySource')}"
        else:
            ok, why = True, f"keySource={enc.get('keySource')}" + (f" (classified '{cls}')" if cls else "")
        out.append(Evidence(a.get("name"), ok, why, "azure_storage_accounts",
                            {"keySource": enc.get("keySource"), tag_key: cls}))
    return out or _none_in_scope("azure_storage_accounts", "storage accounts")


# --------------------------------------------------------------------------- SI-4

@check("aws_guardduty_enabled", ["aws_guardduty"])
def aws_guardduty_enabled(env, params):
    """A GuardDuty detector exists and is ENABLED."""
    dets = need(env, "aws_guardduty").get("Detectors", [])
    out = [Evidence(d.get("DetectorId"), d.get("Status") == "ENABLED", f"Status={d.get('Status')}",
                    "aws_guardduty", {"Status": d.get("Status"), "FindingPublishingFrequency":
                                      d.get("FindingPublishingFrequency")}) for d in dets]
    return out or [Evidence("<guardduty>", False, "no detector in this region", "aws_guardduty")]


@check("azure_defender_plans_enabled", ["azure_defender_pricing"])
def azure_defender_plans_enabled(env, params):
    """The required Microsoft Defender for Cloud plans are on the Standard tier."""
    required = params.get("plans", ["VirtualMachines", "StorageAccounts", "KeyVaults", "Arm"])
    tiers = {p.get("name"): (p.get("properties", p)).get("pricingTier")
             for p in _value(need(env, "azure_defender_pricing"))}
    return [Evidence(plan, tiers.get(plan) == "Standard", f"pricingTier={tiers.get(plan)}",
                     "azure_defender_pricing", {"pricingTier": tiers.get(plan)}) for plan in required]

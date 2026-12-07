"""Access review worksheet.

Joins identities across Entra ID, Azure RBAC and AWS IAM into one list a
reviewer can work through: who has access, whether it is privileged, when it
was last used, and what looks wrong. The engine fills in the facts and leaves
owner, decision and justification for a human. review-check then validates the
completed sheet so the sign-off itself becomes evidence (AC-2 manual test).
"""
from __future__ import annotations

import csv
import io
from typing import Dict, List, Tuple

from .checks import PRIVILEGED_AZURE_ROLES, _last_activity, _value
from .snapshots import Environment
from .util import days_between, iso, parse_time

COLUMNS = ["account", "platform", "account_type", "privileged", "privilege_source", "last_activity",
           "days_inactive", "flags", "suggested_action", "owner", "decision", "justification",
           "reviewer", "review_date"]
DECISIONS = {"keep", "revoke", "modify"}


def build_rows(env: Environment, stale_days: int = 90, privileged_idle_days: int = 30) -> List[Dict[str, str]]:
    rows: List[Dict[str, str]] = []

    # ---- Entra ID users + their Azure RBAC / directory-role privileges
    priv: Dict[str, List[str]] = {}
    for ra in _value(env.get("azure_role_assignments") or []):
        if ra.get("roleDefinitionName") in PRIVILEGED_AZURE_ROLES and ra.get("principalType") == "User":
            priv.setdefault((ra.get("principalName") or "").lower(), []).append(
                f"Azure {ra['roleDefinitionName']} @ {ra.get('scope')}")
    no_mfa = set()
    for r in _value(env.get("entra_mfa_registration") or []):
        if not r.get("isMfaRegistered"):
            no_mfa.add((r.get("userPrincipalName") or "").lower())
        if r.get("isAdmin"):
            priv.setdefault((r.get("userPrincipalName") or "").lower(), []).append("Entra directory admin role")

    for u in _value(env.get("entra_users") or []):
        if not u.get("accountEnabled"):
            continue
        upn = u.get("userPrincipalName", "")
        last = _last_activity(u)
        idle = days_between(last or parse_time(u.get("createdDateTime")), env.collected_at)
        roles = priv.get(upn.lower(), [])
        rows.append(_row(upn, "entra", (u.get("userType") or "").lower(), roles, last, idle, last is None,
                         stale_days, privileged_idle_days,
                         owner=((u.get("manager") or {}).get("userPrincipalName", "")),
                         mfa=upn.lower() not in no_mfa))

    # ---- AWS IAM users from the credential report
    admin = env.get("aws_admin_policy_entities") or {}
    aws_priv: Dict[str, List[str]] = {}
    for p in admin.get("PolicyUsers", []):
        aws_priv.setdefault(p.get("UserName"), []).append("AdministratorAccess (direct)")
    for g in admin.get("PolicyGroups", []):
        for m in g.get("Members", []):
            aws_priv.setdefault(m, []).append(f"AdministratorAccess via group {g.get('GroupName')}")

    for row in env.get("aws_credential_report") or []:
        user = row.get("user")
        stamps = [parse_time(row.get("password_last_used"))] + [
            parse_time(row.get(f"access_key_{k}_last_used_date")) for k in ("1", "2")]
        stamps = [s for s in stamps if s]
        last = max(stamps) if stamps else None
        idle = days_between(last or parse_time(row.get("user_creation_time")), env.collected_at)
        if user == "<root_account>":
            r = _row(user, "aws", "root", ["AWS root user"], last, idle, last is None,
                     stale_days, privileged_idle_days, owner="")
            r["flags"], r["suggested_action"] = "", "confirm root is unused, MFA on, no keys (break-glass only)"
            rows.append(r)
            continue
        console = row.get("password_enabled") == "true"
        rows.append(_row(user, "aws", "iam-user", aws_priv.get(user, []), last, idle, last is None,
                         stale_days, privileged_idle_days, owner="",
                         mfa=not console or row.get("mfa_active") == "true"))

    rows.sort(key=lambda r: (r["flags"] == "", r["privileged"] != "yes", r["platform"], r["account"]))
    return rows


def _row(account, platform, account_type, roles, last, idle, never, stale_days, priv_days, owner,
         mfa=True) -> Dict[str, str]:
    flags = []
    if idle is not None and idle > stale_days:
        flags.append(f"STALE>{stale_days}d")
    if roles and idle is not None and idle > priv_days:
        flags.append(f"PRIVILEGED_IDLE>{priv_days}d")
    if never:
        flags.append("NEVER_USED")
    if roles and account_type == "guest":
        flags.append("GUEST_PRIVILEGED")
    if roles and not mfa:
        flags.append("PRIVILEGED_NO_MFA")
    if any(f.startswith("STALE") for f in flags):
        action = "disable or remove"
    elif "PRIVILEGED_NO_MFA" in flags:
        action = "block sign-in until MFA is registered"
    elif "GUEST_PRIVILEGED" in flags or any(f.startswith("PRIVILEGED_IDLE") for f in flags):
        action = "remove privileged role or justify"
    elif flags:
        action = "confirm the account is still needed"
    else:
        action = "confirm"
    return {"account": account, "platform": platform, "account_type": account_type,
            "privileged": "yes" if roles else "no", "privilege_source": "; ".join(roles),
            "last_activity": iso(last) or "never", "days_inactive": "" if idle is None else str(idle),
            "flags": " ".join(flags), "suggested_action": action, "owner": owner,
            "decision": "", "justification": "", "reviewer": "", "review_date": ""}


def to_csv(rows: List[Dict[str, str]]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=COLUMNS, lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue()


def check_completed(text: str) -> Tuple[bool, List[str]]:
    """Validate a worksheet a reviewer has filled in."""
    problems = []
    rows = list(csv.DictReader(io.StringIO(text)))
    if not rows:
        return False, ["worksheet is empty"]
    missing_cols = [c for c in COLUMNS if c not in rows[0]]
    if missing_cols:
        return False, [f"missing columns {missing_cols}"]
    for n, r in enumerate(rows, start=2):  # line 1 is the header
        who = f"line {n} ({r['account']})"
        decision = r["decision"].strip().lower()
        if decision not in DECISIONS:
            problems.append(f"{who}: decision must be one of {sorted(DECISIONS)}")
        if not r["owner"].strip():
            problems.append(f"{who}: owner is empty")
        if r["flags"].strip() and decision == "keep" and not r["justification"].strip():
            problems.append(f"{who}: flagged account kept without justification")
        if not r["reviewer"].strip() or not parse_time_safe(r["review_date"]):
            problems.append(f"{who}: reviewer and review_date (YYYY-MM-DD) required")
    return not problems, problems


def parse_time_safe(value: str) -> bool:
    try:
        return parse_time(value) is not None
    except ValueError:
        return False

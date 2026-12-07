# Control evidence summary: contoso-prod (synthetic)

- Run: `20261207T062042Z-ae0b38e5`
- Snapshot as of: 2026-12-01T06:00:00Z  |  generated: 2026-12-07T06:20:42Z
- Framework: NIST SP 800-53 Rev 5 (catalog 2026.12)
- Controls: 3 pass, 8 fail, 1 manual, 0 risk accepted
- Tests: 14 pass, 12 fail, 2 manual, 0 risk accepted
- Run log head: `541f4094ce4faa70d2407be05e7dbab18773f55edfdf68e47b657973bd69fafb`

| Control | Title | Result | Failing records | HIPAA | CIS |
|---|---|---|---|---|---|
| AC-2 | Account Management | FAIL | 1 | 164.308(a)(4)(ii)(C) Access establishment and modification | 1 ref(s) |
| AC-2(3) | Account Management \| Disable Accounts | FAIL | 2 | 164.308(a)(3)(ii)(C) Termination procedures | 1 ref(s) |
| AC-6 | Least Privilege | FAIL | 2 | 164.308(a)(4)(ii)(B) Access authorization; 164.312(a)(1) Access control | 1 ref(s) |
| AC-6(5) | Least Privilege \| Privileged Accounts | FAIL | 2 | 164.308(a)(4)(ii)(B) Access authorization | 1 ref(s) |
| IA-2(1) | Identification and Authentication \| Multi-factor Authentication to Privileged Accounts | FAIL | 2 | 164.312(d) Person or entity authentication | 2 ref(s) |
| IA-5 | Authenticator Management | FAIL | 2 | 164.308(a)(5)(ii)(D) Password management | 4 ref(s) |
| AU-2 | Event Logging | PASS | 0 | 164.312(b) Audit controls | 3 ref(s) |
| AU-9 | Protection of Audit Information | FAIL | 1 | 164.312(b) Audit controls | 2 ref(s) |
| CM-2 | Baseline Configuration | MANUAL | 0 | - | 1 ref(s) |
| CM-6 | Configuration Settings | PASS | 0 | - | 3 ref(s) |
| SC-28 | Protection of Information at Rest | PASS | 0 | 164.312(a)(2)(iv) Encryption and decryption (addressable) | 1 ref(s) |
| SI-4 | System Monitoring | FAIL | 1 | 164.308(a)(1)(ii)(D) Information system activity review | 3 ref(s) |

## Findings

### AC-2.azure-orphaned-assignments (FAIL)
No Azure role assignments point at deleted principals

- `Contributor @ /subscriptions/9f2c4e1a-5b7d-4c3e-8a10-2d6f0e4b7c11/resourceGroups/rg-claims-prod -> 0d9c8b7a-6f5e-4d3c-9b2a-1f0e9d8c7b6a`: principal no longer exists; remove the assignment

### AC-2(3).entra-inactive-users (FAIL)
Enabled Entra ID users have signed in within 90 days

- `carol.diaz@contoso.example`: last sign-in 102 days ago (limit 90)

### AC-2(3).aws-unused-credentials (FAIL)
IAM passwords and access keys used within 90 days

- `carla.temp (console password)`: password last used 92 days ago (limit 90)

### AC-6.azure-owner-count (FAIL)
At most 3 direct Owners per subscription

- `/subscriptions/9f2c4e1a-5b7d-4c3e-8a10-2d6f0e4b7c11`: 4 Owner assignment(s) (limit 3)

### AC-6.aws-no-direct-admin (FAIL)
AdministratorAccess never attached directly to an IAM user

- `svc-legacy-etl`: AdministratorAccess attached directly to user
- exception EXC-001 not applied: expired (expired 2026-11-30)

### AC-6(5).azure-dedicated-admin-accounts (FAIL)
Subscription-level privileged roles held only by groups, service principals or adm- accounts

- `Owner -> bob.okafor@contoso.example`: daily-use account holds a privileged role (expected 'adm-' admin account)
- `Owner -> auditor_fabrikam.example#EXT#@contosoexample.onmicrosoft.com`: guest account holds a privileged role

### IA-2(1).entra-admins-mfa-registered (FAIL)
Every Entra ID admin has an MFA method registered

- `adm-frank.liu@contoso.example`: admin has no MFA method registered

### IA-2(1).entra-ca-mfa-admins (FAIL)
Conditional Access enforces MFA for admin roles

- `CA001 Require MFA for admin roles`: state=enabledForReportingButNotEnforced, apps=['All'] (needs state=enabled and All apps)

### IA-5.aws-access-key-rotation (FAIL)
Active access keys rotated within 90 days

- `bob.dev (access key 1)`: rotated 102 days ago (limit 90)
- exception EXC-002 not applied: invalid (missing justification, approved_by)

### IA-5.aws-single-active-key (FAIL)
No IAM user has two active access keys

- `svc-reporting`: 2 active access key(s)

### AU-9.aws-cloudtrail-log-validation (FAIL)
CloudTrail log file validation is on

- `org-trail`: log file validation off

### SI-4.azure-defender-plans (FAIL)
Defender for Cloud plans on Standard for servers, storage, Key Vault and ARM

- `StorageAccounts`: pricingTier=Free

## Manual evidence required

- **AC-2.access-review-signoff**: Attach the completed access_review.csv from this run with a decision and justification on every flagged row, the reviewer's name and the review date. Validate it with: python -m cee review-check <worksheet>.
- **CM-2.baseline-approved**: Attach the approved baseline document (for example the IaC repository tag and the change ticket that approved it) with the approver and approval date.

## Input snapshots

| Snapshot | File | SHA-256 |
|---|---|---|
| entra_users | entra_users.json | `376be3ab18c7ae1af1ab37e97793b20c115151b6b1430c8e2702a63b9cb9dd40` |
| entra_mfa_registration | entra_mfa_registration.json | `21e54c0f4e2e21efb64c1270519c9646070dec3a9972f2bf557723283501e5f2` |
| entra_conditional_access | entra_conditional_access.json | `8c080f1c20fc3797f3dfa9ed2b86676edfc8e2b82d4e7a725a21dc8db44ebe3f` |
| azure_role_assignments | azure_role_assignments.json | `8c2ba88e2119a932afab5ddcd1bb39f60914fc3d9979ff955f7a0d7f0a0418b8` |
| azure_activity_log_diagnostics | azure_activity_log_diagnostics.json | `c9e187d5df99ab3a472fc5b0e12794e98b74671b357e68005e5ff18964450694` |
| azure_storage_accounts | azure_storage_accounts.json | `9f9964d3f9fda5c288584e2b007dd442adcbf8f3370959ce9d0d368987656c08` |
| azure_policy_states | azure_policy_states.json | `37517e5f3dc66819f61f5a7bb8ace1921282415f10551d2defa5c3eb0985b570` |
| azure_defender_pricing | azure_defender_pricing.json | `e1169ca5e734cffea1ed96484b3d8e31b4efd8f687478eca4f45f3594bbd83c2` |
| aws_credential_report | aws_credential_report.csv | `c592d7563fb71f384caa60cb3dee395a9fd1fabe490a36822ba9206ddce8c8ef` |
| aws_password_policy | aws_password_policy.json | `fb4323b1504a02e8b171f5e715f23d3071baaee686612e212cf6ad11b0c114b7` |
| aws_admin_policy_entities | aws_admin_policy_entities.json | `0dd37afb0aea35fa1fcf03199ae496e7dc9778d89654ffcf44ef01d78a1a7797` |
| aws_cloudtrail | aws_cloudtrail.json | `8c2c7e3b90ca5bce8df84c959a9b9543e245886275b069dffd3d5abfbb6b6c81` |
| aws_s3_buckets | aws_s3_buckets.json | `96a1faad7b3e41813fcdd05aa9e629759f160b48171bdb007742cbb8c25a33f1` |
| aws_config_recorders | aws_config_recorders.json | `e5f6cd0a3fc391e27535c6491090b796c87ea18f418f289b78e0d5235e087b97` |
| aws_guardduty | aws_guardduty.json | `fcae74cbd0317a55deca174195afb8dfa2a3ae622a65200cec09392d447054d0` |

## Exceptions register

| ID | Test | Resource | Owner | Expires | Status |
|---|---|---|---|---|---|
| EXC-001 | AC-6.aws-no-direct-admin | svc-legacy-etl | j.ramos@contoso.example (Data Platform lead) | 2026-11-30 | expired: expired 2026-11-30 |
| EXC-002 | IA-5.aws-access-key-rotation | bob.dev (access key 1) | bob.okafor@contoso.example | 2027-01-31 | invalid: missing justification, approved_by |

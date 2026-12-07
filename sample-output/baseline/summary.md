# Control evidence summary: contoso-prod (synthetic)

- Run: `20261207T062041Z-50d35f0e`
- Snapshot as of: 2026-11-02T06:00:00Z  |  generated: 2026-12-07T06:20:41Z
- Framework: NIST SP 800-53 Rev 5 (catalog 2026.12)
- Controls: 8 pass, 1 fail, 2 manual, 1 risk accepted
- Tests: 24 pass, 1 fail, 2 manual, 1 risk accepted
- Run log head: `1c5d9a969870de6226d5bf1d9370f7eebe1044d125ef8d8da68ae116a5cb4214`

| Control | Title | Result | Failing records | HIPAA | CIS |
|---|---|---|---|---|---|
| AC-2 | Account Management | MANUAL | 0 | 164.308(a)(4)(ii)(C) Access establishment and modification | 1 ref(s) |
| AC-2(3) | Account Management \| Disable Accounts | PASS | 0 | 164.308(a)(3)(ii)(C) Termination procedures | 1 ref(s) |
| AC-6 | Least Privilege | RISK ACCEPTED | 0 | 164.308(a)(4)(ii)(B) Access authorization; 164.312(a)(1) Access control | 1 ref(s) |
| AC-6(5) | Least Privilege \| Privileged Accounts | PASS | 0 | 164.308(a)(4)(ii)(B) Access authorization | 1 ref(s) |
| IA-2(1) | Identification and Authentication \| Multi-factor Authentication to Privileged Accounts | PASS | 0 | 164.312(d) Person or entity authentication | 2 ref(s) |
| IA-5 | Authenticator Management | PASS | 0 | 164.308(a)(5)(ii)(D) Password management | 4 ref(s) |
| AU-2 | Event Logging | PASS | 0 | 164.312(b) Audit controls | 3 ref(s) |
| AU-9 | Protection of Audit Information | PASS | 0 | 164.312(b) Audit controls | 2 ref(s) |
| CM-2 | Baseline Configuration | MANUAL | 0 | - | 1 ref(s) |
| CM-6 | Configuration Settings | FAIL | 2 | - | 3 ref(s) |
| SC-28 | Protection of Information at Rest | PASS | 0 | 164.312(a)(2)(iv) Encryption and decryption (addressable) | 1 ref(s) |
| SI-4 | System Monitoring | PASS | 0 | 164.308(a)(1)(ii)(D) Information system activity review | 3 ref(s) |

## Findings

### AC-6.aws-no-direct-admin (RISK ACCEPTED)
AdministratorAccess never attached directly to an IAM user

- `svc-legacy-etl`: AdministratorAccess attached directly to user (exception EXC-001)

### CM-6.azure-policy-baseline (FAIL)
No resources non-compliant with the security-baseline policy assignment

- `/subscriptions/9f2c4e1a-5b7d-4c3e-8a10-2d6f0e4b7c11/resourceGroups/rg-claims-prod/providers/Microsoft.Compute/virtualMachines/vm-claims-batch01`: non-compliant with diskEncryptionShouldBeAppliedOnVirtualMachines
- `/subscriptions/9f2c4e1a-5b7d-4c3e-8a10-2d6f0e4b7c11/resourceGroups/rg-sandbox/providers/Microsoft.KeyVault/vaults/kv-sandbox-dev`: non-compliant with keyVaultsShouldHavePurgeProtectionEnabled

## Manual evidence required

- **AC-2.access-review-signoff**: Attach the completed access_review.csv from this run with a decision and justification on every flagged row, the reviewer's name and the review date. Validate it with: python -m cee review-check <worksheet>.
- **CM-2.baseline-approved**: Attach the approved baseline document (for example the IaC repository tag and the change ticket that approved it) with the approver and approval date.

## Input snapshots

| Snapshot | File | SHA-256 |
|---|---|---|
| entra_users | entra_users.json | `8e1cba6d1f8b1e43cf83c5b9c39993746fedc9ab79a23a32d1385f34d32579d4` |
| entra_mfa_registration | entra_mfa_registration.json | `127f15bd2b911f58d75f90bc11fd40749ff7cc38a8f6deff46612bb05a661975` |
| entra_conditional_access | entra_conditional_access.json | `67c0761bf4343faa3c37939483fa491fc80b2f2f9964072444d2b653ea612e0c` |
| azure_role_assignments | azure_role_assignments.json | `ac2055f36dd9ae2edff23a4f82a4fde739d71ba1bf86302751e7550731887b16` |
| azure_activity_log_diagnostics | azure_activity_log_diagnostics.json | `c9e187d5df99ab3a472fc5b0e12794e98b74671b357e68005e5ff18964450694` |
| azure_storage_accounts | azure_storage_accounts.json | `9f9964d3f9fda5c288584e2b007dd442adcbf8f3370959ce9d0d368987656c08` |
| azure_policy_states | azure_policy_states.json | `1d88345cf133bab81b9aff776b8fbb9009cc76d52931f30ba3f7f38124353a54` |
| azure_defender_pricing | azure_defender_pricing.json | `ed86cd628127f0b6e319366dc7f36fed6121203a92d46bf359c610af5ef73aa4` |
| aws_credential_report | aws_credential_report.csv | `a25ab8bda0a6468111f8d0a8930a233a154cd3048faab1c96baef586bb3c346c` |
| aws_password_policy | aws_password_policy.json | `fb4323b1504a02e8b171f5e715f23d3071baaee686612e212cf6ad11b0c114b7` |
| aws_admin_policy_entities | aws_admin_policy_entities.json | `0dd37afb0aea35fa1fcf03199ae496e7dc9778d89654ffcf44ef01d78a1a7797` |
| aws_cloudtrail | aws_cloudtrail.json | `2120fde934b6fdba3a283c2a74c41a465506e394d5f0c0f11e0e88e9caaa1011` |
| aws_s3_buckets | aws_s3_buckets.json | `96a1faad7b3e41813fcdd05aa9e629759f160b48171bdb007742cbb8c25a33f1` |
| aws_config_recorders | aws_config_recorders.json | `c689cbc5406a4bd6d5adc7f4db353250c6ce6feccd3da2a0675c0248aa708646` |
| aws_guardduty | aws_guardduty.json | `fcae74cbd0317a55deca174195afb8dfa2a3ae622a65200cec09392d447054d0` |

## Exceptions register

| ID | Test | Resource | Owner | Expires | Status |
|---|---|---|---|---|---|
| EXC-001 | AC-6.aws-no-direct-admin | svc-legacy-etl | j.ramos@contoso.example (Data Platform lead) | 2026-11-30 | active: valid until 2026-11-30 |
| EXC-002 | IA-5.aws-access-key-rotation | bob.dev (access key 1) | bob.okafor@contoso.example | 2027-01-31 | invalid: missing justification, approved_by |

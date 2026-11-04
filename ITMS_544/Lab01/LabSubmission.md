# Lab01 — Section 17 Submission Checklist (Graduate)

**Course:** ITMS 544 — Cloud Security  
**Project:** Nimbus Identity Lifecycle Management and Security Controls  
**Repository path:** `ITMS_544/Lab01/LabSubmission.md`  
**Lab account:** `774262123668` | **Primary region:** `us-east-2`  

This report follows the 24 questions in Section 17 of `Lab01_Instruction_Manual.pdf`. The explanations distinguish actual observations from design intentions and recommendations. All timestamps below are in UTC. External sources are referenced by number and listed at the end.

## Part A — Run the Tests Locally

### Q1. Tests as security controls (explore)

I would run unit tests, integration tests, policy checks, and secret scanning automatically on every pull request, before merging into the main branch. A second CI gate should run the same checks before deployment, and a failed security test should stop the release. In this lab, 256 unit tests and 13 integration tests passed locally; tests such as those in `test_free_tier_guard.py` and `test_policies.py` check that port 22 is not opened and that the onboarding role cannot attach arbitrary policies.

These tests cannot reliably find unknown application vulnerabilities or prove that a real AWS account has no configuration drift after deployment. Mock-based integration tests also cannot fully reproduce AWS propagation delays, CloudTrail delivery, or concurrent production traffic. IAM Access Analyzer validates IAM policy grammar and security practices, while CloudFormation Guard provides general policy-as-code rules for infrastructure configurations. Such tools are useful alongside functional tests rather than replacing them. A secret scanner, including the credential checks in the lab's repository script, addresses a different risk: accidentally committing keys or credentials. All three types of checks should be part of CI. [1], [2]

## Part B — IAM Groups and Policies

### Q2. Why `BoolIfExists` rather than `Bool`?

The `Nimbus-RequireMFA` policy uses a **Deny** statement with `BoolIfExists` on `aws:MultiFactorAuthPresent`. The deny applies when the key is `false` **or absent**, so requests made with credentials that do not provide an MFA context cannot bypass the MFA gate simply because AWS omitted that condition key. With an ordinary `Bool` comparison to `false`, a missing key would not match the deny condition and other Allow policies might then authorize the request. The `NotAction` exceptions still permit self-service password changes and MFA setup. This behavior is especially relevant for requests signed using long-term IAM access keys, which may lack `aws:MultiFactorAuthPresent` in the request context. [3]

### Q3. Why an explicit Deny in `TechTeam-DevScoped`?

IAM denies a request implicitly when no policy grants it, but an explicit Deny also overrides a later Allow from another group or a policy attached directly to the user. For example, the TechTeam policy denies billing-related operations and dangerous privilege-escalation actions such as `iam:AttachUserPolicy` and `iam:PassRole`, even if somebody later adds a more permissive policy. This is defense in depth against accidental permission changes; it does not prevent an administrator who is allowed to change the policy itself from removing the Deny. The simulator also showed `implicitDeny` where the service role had no matching Allow, which is distinct from an explicit Deny.

### Q4. Group membership as an escalation path (explore)

If an attacker compromised the onboarding service, they could abuse its permission to add a new user to any group under the `/nimbus/` path. Of the three lab groups, `SecurityTeam` is a valuable target because it allows IAM and audit visibility and limited policy-authoring operations under the Nimbus policy path; the attacker could investigate security configuration and potentially misuse those permitted policy changes. The lab's MFA restriction and explicit denies would still apply, so group membership alone does not automatically confer unlimited administration.

A **permissions boundary** limits the maximum effective permissions of users even if they join a stronger group, but must be reliably applied to every new user. A **Condition** restricting `iam:AddUserToGroup` to an approved group ARN or a validated persona-to-group mapping constrains the onboarding service at the action where the risk occurs. An **SCP** can impose an account-wide ceiling but requires AWS Organizations and is less convenient for a small, application-specific group decision. I would combine a restrictive onboarding condition with a mandatory boundary; the condition addresses the immediate flaw while the boundary provides a second limit if another permission path appears. [4], [5]

## Part C — Buckets, Secrets and Data Protection

### Q5. Three worse places for the administrator password

First, a hard-coded password in the application source or Docker image could be copied by anyone who can read the repository or image. Second, a password passed in command-line arguments or written into bootstrap output could leak through shell history, terminal recordings, or process inspection. Third, a plaintext `.env` file committed to Git could persist in Git history even after somebody deletes it. The lab instead stored the web login secret in AWS Secrets Manager and restricted access through IAM roles. Secrets Manager does not make access risk-free, but it makes access control and rotation more manageable than these alternatives.

### Q6. TLS-only bucket policy versus Block Public Access

**Block Public Access** prevents ACLs and policies from unintentionally exposing S3 data to the public. It does not, by itself, prohibit an authenticated user from making an HTTP request without TLS. The bucket resource policy adds an explicit Deny when `aws:SecureTransport` is false and also restricts obsolete TLS versions. In the lab, an HTTP `ListObjectsV2` request returned `AccessDenied` with an explicit resource-policy deny, while the normal HTTPS request succeeded and listed an audit object. Therefore, the two controls protect against different threats: public exposure versus insecure transport.

### Q7. Customer-managed KMS keys (explore)

The data bucket used SSE-S3 (`AES256`), and Secrets Manager used its default AWS-managed KMS key to keep the lab small. A customer-managed KMS key would add control over the key policy, grants, auditing, rotation, and cross-account use; these features can help separate key usage from key administration and restrict which identities may decrypt protected secrets. It does **not** automatically prevent an authorized application from leaking plaintext after decryption.

I would give a small key-administration role permissions to manage key policy and lifecycle, but not `kms:Decrypt`; a separate application role would have only the required `kms:Decrypt` and/or `kms:GenerateDataKey` operations, preferably constrained by `kms:ViaService` and encryption context. The disadvantages are KMS key and API request charges, extra operational work, and availability failures if the key is disabled, scheduled for deletion, or its policy excludes the service. For this lab, the default keys avoid those additional failure modes and costs. [6], [7]

## Part D — One IAM Role per Microservice

### Q8. The three IAM policy simulations

All three tests used the **principal** `arn:aws:iam::774262123668:role/nimbus/nimbus-onboarding-svc`. They changed the action, target resource, or request context to test the service role's permissions.

| Test | Action | Resource | Request context | Actual decision | Deciding policy behavior |
|---|---|---|---|---|---|
| 1 | `iam:AttachUserPolicy` | `arn:aws:iam::774262123668:user/nimbus/alice` | `iam:PolicyARN=arn:aws:iam::aws:policy/AdministratorAccess` | `implicitDeny` | `AttachOnlyTheMFAGuardPolicy` does not match because this is not the authorized policy ARN. |
| 2 | `iam:AttachUserPolicy` | `arn:aws:iam::774262123668:user/nimbus/alice` | `iam:PolicyARN=arn:aws:iam::774262123668:policy/nimbus/Nimbus-RequireMFA` | `allowed` | `AttachOnlyTheMFAGuardPolicy` matches the permitted resource and the `ArnEquals` condition. |
| 3 | `iam:CreateLoginProfile` | `arn:aws:iam::774262123668:user/lab-user` | No extra context entry | `implicitDeny` | `CreateAndTagNimbusUsersOnly` allows this action only for `user/nimbus/*`, not for `user/lab-user`. |

The first and third decisions are **implicit** denies: the simulations did not find a matching Allow, rather than encountering an explicit Deny. The `alice` ARN was only a simulated target and did not require an existing user.

### Q9. Four containers on one EC2 instance (explore)

The application uses four microservices with separate IAM service roles, but all containers run on the same EC2 host. IMDSv2 provides the host's instance-role credentials, and an HTTP metadata response hop limit of 2 allows the container networking path to reach those credentials. Because the instance role can assume the Nimbus service roles, a compromised container that can reach instance metadata may obtain the host credentials and call `sts:AssumeRole` for another service. Thus, separate service roles alone do not create strong isolation if the instance-role credentials remain accessible to every container.

Running **one EC2 instance per service** gives clearer host isolation but multiplies instance cost and administration. **ECS task roles** provide task-scoped credentials and better separation on shared capacity, though task security and infrastructure configuration still matter. **Kubernetes pod identity**, such as EKS Pod Identity or IRSA, provides identity per workload and flexible scheduling, but increases cluster complexity and may cost more. For a larger production system, I would prefer task- or pod-level credentials while preventing workloads from using the underlying node's metadata credentials. [8]

## Part E — Logging and Alerts

### Q10. Two event categories and why alert

The lab configured an EventBridge rule called `lab01-risky-iam` for sensitive IAM operations and another called `lab01-signin-without-mfa` for console sign-ins without MFA. Both route matches through an SNS topic so an operator can react instead of waiting to discover the event during a later audit. This matters because creating an access key can establish persistence, while signing in without MFA can indicate a weaker or unexpected authentication path. CloudTrail remains important for later investigation even when the notification fails. During our G6 drill, the `CreateAccessKey` operation was found in CloudTrail but the expected SNS email was **not confirmed**.

### Q11. Detection blind spots (explore)

The two rules do not cover every suspicious IAM action. For example, **creating a console login profile** for an existing user could enable password-based access, and **using stolen credentials from an unusual location** may not involve an IAM management action covered by the current rule. A possible EventBridge pattern for the first case is:

```json
{
  "source": ["aws.iam"],
  "detail-type": ["AWS API Call via CloudTrail"],
  "detail": {
    "eventSource": ["iam.amazonaws.com"],
    "eventName": ["CreateLoginProfile"]
  }
}
```

This expands coverage but could generate alerts during legitimate onboarding, creating alert fatigue. I would add context such as approved actors, change windows, and risk severity before notifying people. A service such as Amazon GuardDuty uses anomalous behavior and activity patterns to detect more complex or unusual IAM usage rather than relying only on a short static event list; it is an additional service and was not enabled in this lab. [9], [10]

## Part F — Launch the Hardened Server

### Q12. Why no SSH or key pair, and how to debug

The server deliberately opens only HTTPS port 8443 to the approved client IP, and no SSH key pair is provisioned. This removes an exposed remote shell and reduces the opportunity for password guessing or stolen SSH keys. Debugging is instead done with EC2 console output, CloudWatch `/lab01/app` logs, the Nimbus dashboard, and AWS CLI inspection of instance and network state. We verified that external probes to TCP ports 22 and 8080 failed; this is evidence of the restricted network configuration, not evidence that the host has no software listening internally.

### Q13. What egress filtering limits and misses

The security group permits outbound traffic only on TCP ports 80 and 443, making direct connections to arbitrary destination ports harder if a web container is compromised. For example, this can stop a malware process from reaching an attacker-controlled listener on an unapproved port. However, an attacker may still send information over HTTPS on port 443, use already-authorized AWS APIs, or attack another service that is reachable through allowed paths. Egress filtering is therefore a containment layer rather than a replacement for least-privilege IAM, application security, or monitoring.

### Q14. Certificate fingerprint and trust (explore)

Nimbus used a **self-signed TLS certificate**, so the browser could not establish trust through a normal public certificate authority. Comparing the SHA-256 certificate fingerprint shown by the server with an independently obtained fingerprint from EC2 console output helps defend against a man-in-the-middle presenting a different certificate. This is a form of trust on first use supported by an independent verification channel. Most ordinary users skip it because checking a long fingerprint is inconvenient and the browser warning is easy to dismiss.

A public CA-issued certificate provides a certificate chain trusted by common browsers and avoids manual comparison when the hostname is valid. AWS Certificate Manager can manage certificates for a compatible service such as an Application Load Balancer, simplifying certificate deployment and renewal, although the load balancer adds cost and architecture. **HSTS** instructs browsers to prefer HTTPS after a trusted HTTPS connection, while **Certificate Transparency** makes many publicly trusted certificate issuances auditable. Neither makes an unverified self-signed certificate inherently trustworthy. [11]

## Part H — Security Experiments

### Q15. Six G4 network checks

Our G4 results distinguish what was actually observed:

| Check | Actual observation | What it supports |
|---|---|---|
| HTTPS request | `GET /login` on port 8443 returned HTTP `200`. | HTTPS service was reachable. |
| Plain HTTP request | HTTP to port 8443 failed with curl exit code `52`. | The TLS-only listener did not process the plaintext request. |
| Security headers | HSTS, CSP, `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, and `no-store` were present. | Browser-side hardening and HTTPS preference. |
| Unapproved ports | TCP ports 22 and 8080 were inaccessible from the test client. | Reduced externally reachable attack surface. |
| Password guessing | Six wrong-password attempts returned `200 200 200 200 200 200`; no `429` was observed. | **Does not prove effective lockout in this run.** Per-worker in-memory counters are a possible explanation, not a confirmed diagnosis. |
| AWS network configuration | Only inbound 8443 from `52.124.37.145/32`, outbound 80/443, and S3 Gateway endpoint `available`. | Security-group restriction and private S3 route configuration. |

In addition, CloudWatch `/lab01/flow` contained `REJECT OK` records, demonstrating that rejected network flows were logged. Those specific records were not correlated to our source IP and probe times, so they are not proof that they came from our port checks. The encryption-in-transit evidence is the successful HTTPS connection, the failure of plaintext HTTP, and the configured TLS listener. The port checks and security group show the smaller attack surface. Protection against password guessing was intended but **not demonstrated** by the six-request test.

### Q16. MFA condition key and different authorization results

The deciding key is **`aws:MultiFactorAuthPresent`** in the `Nimbus-RequireMFA` policy. The `BoolIfExists` Deny is active when MFA is absent or the context key is missing; once the request contains `true`, that Deny condition no longer matches and other identity policies can authorize the action. For `jennifer`, our simulator returned `explicitDeny` with `ContextKeyValues=false` and `allowed` with `ContextKeyValues=true` for the same `ce:GetCostAndUsage` request. We also enrolled a virtual MFA device for `james`: the Nimbus dashboard changed his health from `MFA PENDING` to `OK`, with the count of active users lacking MFA falling from 9 to 8. [3]

### Q17. Who created Mallory and why there is no S3 audit entry

CloudTrail in **`us-east-1`** showed a `CreateUser` event at **2026-11-04 01:25:17 UTC**, made by **`lab-user`**, for `arn:aws:iam::774262123668:user/nimbus/mallory`. The user was created directly with AWS CLI rather than through the Nimbus onboarding API. The Nimbus dashboard consequently marked it `UNTRACKED`, and `08-investigate.sh mallory` returned `no audit entries for mallory` for the application-side S3 audit trail. CloudTrail records the AWS API call, whereas the S3 audit object is written only when Nimbus processes an onboarding or offboarding operation. After collecting evidence, we deleted Mallory and verified `NoSuchEntity`. Global IAM CloudTrail events are recorded in `us-east-1`, which explains why the initial query against the lab region did not display the event. [12]

### Q18. Migrating to IAM Identity Center (explore)

With AWS IAM Identity Center and an external identity provider, staff could use federated sign-in and temporary AWS credentials instead of individual long-term IAM users and console passwords. Nimbus would no longer need to create a login profile, issue a temporary IAM password, or manage virtual MFA devices for every IAM user if the identity provider enforced MFA. The onboarding and offboarding workflow would instead manage identity-provider groups, Identity Center assignments, and application access.

The central ideas would remain: least-privilege permission sets, fast removal of access, detection of unexpected access changes, and independent audit logs. The equivalent of the DenyAll kill switch would be revoking assignments or disabling access at the identity source, with attention to already-issued sessions. New risks include compromise or outage of the external provider, incorrect group synchronization, overly broad permission sets, and delays in revoking sessions. This would reduce IAM-user administration, but it would not remove the need to secure the identity provider and verify access continuously. [13]

### Q19. Why secret rotation can work without restarting

Secrets Manager keeps a newly rotated token under `AWSCURRENT` and the former token under `AWSPREVIOUS`. Nimbus is designed to accept either version during the transition, so a microservice using a cached old token can continue communicating while it refreshes its secret. Our `07-rotate-token.sh` run confirmed the stage changes, and the dashboard remained usable after rotation without a restart. We did **not** observe an `internal_token_refreshed` log event, so we cannot claim to have measured the actual cache-refresh path.

If the services accepted only the current token immediately, an instance still holding the previous token could start receiving authentication failures until it fetched the new value. Keeping a short overlap makes the operation safer, but it should not continue indefinitely after every service has updated.

### Q20. Incident prevention versus mitigation

In G6, we simulated a stolen privileged identity creating an extra access key for `james` at about **2026-11-04 01:38:30 UTC**. CloudTrail recorded `lab-user` performing `CreateAccessKey` at **01:39:08 UTC** for the newly created key. **Restricting who can call `iam:CreateAccessKey` on other users**, for example with narrowly scoped IAM permissions or an applicable organizational guardrail, could have prevented the action. Requiring MFA for a user's own normal activity does not by itself prevent a separate administrator from creating a key for that user.

Nimbus's drift detection and alerts are detection mechanisms, while offboarding and the explicit `Nimbus-DenyAll` are containment: they limit the harm after the key exists. We offboarded James, removed his console access, deactivated and later deleted the test key, and created `james2` to recover operations. A useful additional low-cost control would be an IAM permission rule that forbids access-key creation for ordinary users except a tightly controlled emergency process, with a periodic credential report to detect exceptions. The expected SNS alert email was not confirmed, so no notification latency is reported.

### Q21. Mapping the drill to MITRE ATT&CK and NIST controls (explore)

The simulated attacker added an AWS access key to an existing identity, which maps to **MITRE ATT&CK T1098.001 — Account Manipulation: Additional Cloud Credentials**, a persistence technique. CloudTrail investigation was the detection/analysis step; Nimbus offboarding with `Nimbus-DenyAll` was containment; deleting the new key was eradication; and creating `james2` was recovery. This is a controlled simulation, not evidence of a real attacker.

Three useful NIST SP 800-53 mappings are **AC-2 (Account Management)** for automated onboarding, offboarding, and drift checks; **IA-2 (Identification and Authentication)** for the MFA gate; and **AU-2/AU-12 (Event Logging and Audit Record Generation)** for CloudTrail and application logs. A notable gap is stronger **AU-9 (Protection of Audit Information)**: the lab keeps logs in the same account and its cleanup procedure can delete them, unlike a protected organizational archive. Other gaps include the unconfirmed password lockout and email delivery. [14], [15]

## Part I — From 10 to 100 People

### Q22. Scaling limits and changes

The design should still operate for a 100-person company without editing the scripts for each employee, but not every part of it scales equally. The following table identifies the first likely pressure point in each area and an improvement.

| Concern | First likely limit or risk | What I would change |
|---|---|---|
| **Permissions** | Manual review of group membership and the account's user/group quotas; the design has only three role-oriented groups today. | Keep reusable role groups, review effective permissions and boundaries, and move human access toward Identity Center permission sets. |
| **Registry** | Reading every S3 object during refresh becomes inefficient as records approach many thousands. | Keep one-object-per-employee initially; then use an indexed database such as DynamoDB for selective queries and status lookups. |
| **Dashboard** | About five IAM calls per user can make full refresh slow or hit API throttling above roughly 1,000 users. | Increase cache efficiency and rely on the IAM credential report or scheduled inventory rather than repeated per-user IAM requests. |
| **Service identity** | Four services share one instance role and metadata path; compromise of one container can expose other service permissions. | Use ECS task roles or Kubernetes workload identity with node-metadata access restricted. |
| **Sign-in** | A shared administrator password and per-user IAM accounts become difficult to govern and audit. | Introduce federated SSO through IAM Identity Center, individual administrator identities, and centrally enforced MFA. |
| **Logging** | Higher event volume, limited retention, and a single-account log archive complicate investigations. | Send logs to a protected central account, define retention and alerts, and use a SIEM if the volume justifies it. |

The lab's unit test that creates 120 users supports basic pagination behavior, not a guarantee of production-scale performance.

### Q23. Three organization-level SCP guardrails (explore)

At company scale, I would apply SCPs to the **member accounts** containing production workloads. The examples below are **proposed policies**, not policies deployed in this lab; they should be tested in a sandbox OU and combined with narrowly controlled administration and break-glass procedures. Each is an explicit-deny policy fragment that could be incorporated into the organization's SCP baseline.

**A. Protect CloudTrail from stopping or deletion.**

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "ProtectCloudTrail",
    "Effect": "Deny",
    "Action": ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:UpdateTrail"],
    "Resource": "*"
  }]
}
```

This blocks common ways of stopping a trail, but it does not prevent every indirect attack on evidence, such as deleting S3 objects unless additional S3 protections exist.

**B. Protect the Nimbus kill-switch policy from deletion or changes.**

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "ProtectNimbusDenyAll",
    "Effect": "Deny",
    "Action": ["iam:DeletePolicy", "iam:CreatePolicyVersion", "iam:DeletePolicyVersion", "iam:SetDefaultPolicyVersion"],
    "Resource": "arn:aws:iam::*:policy/nimbus/Nimbus-DenyAll"
  }]
}
```

This stops those policy-management operations on the protected managed policy. Additional controls would be needed to prevent detaching it from offboarded identities or deleting those users; protecting the policy object alone does not preserve its attachment.

**C. Protect S3 Block Public Access at the account level.**

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "DenyAccountPublicAccessBlockChanges",
    "Effect": "Deny",
    "Action": "s3:PutAccountPublicAccessBlock",
    "Resource": "*"
  }]
}
```

This denies changing the account-level setting, assuming the organization first establishes Block Public Access. It should be supplemented by restrictions on bucket-level changes and continuous configuration checks. An SCP sets a permission ceiling; it grants no permissions itself and does **not** apply to IAM principals in an AWS Organizations **management account**. It also does not replace resource policies, logging, or protection from compromise of the organization's own management controls. [5]

## Part J — Clean Up

### Q24. Can CloudTrail logs be trusted? (explore)

CloudTrail log-file integrity validation produces signed **digest files** that reference delivered log files and their hashes. These can reveal whether a referenced log or digest was changed or deleted after delivery. To validate our lab trail, the documented command would be similar to:

```bash
aws cloudtrail validate-logs \
  --region us-east-2 \
  --trail-arn arn:aws:cloudtrail:us-east-2:774262123668:trail/lab01-trail \
  --start-time 2026-11-04T00:00:00Z \
  --verbose
```

This is an **illustrative command**, not a validation result that we executed. Validation requires readable digest and log files still stored at their original S3 locations, and only files referenced by digests are checked. It is not proof that an event was logged in the first place.

In this single-account lab, an attacker with sufficient administrative authority could stop logging, remove or alter the destination, or delete trail and bucket objects. Even if missing or modified objects become detectable, forensic availability can be lost. In production I would deliver logs to a **separate log archive account**, use restricted cross-account write permissions, apply **S3 Object Lock** with an appropriate retention mode, and consider **MFA Delete** where operationally suitable. Object Lock protects retained object versions against deletion or overwrite under the selected retention rules; MFA Delete adds a second factor for certain versioning-related and permanent-delete operations. These controls reduce tampering risk but require access governance and reliable retention procedures. [16], [17]

**Cleanup execution status:** The 06-usage-report.sh script was executed before cleanup to document the AWS resources used by the lab. The 99-cleanup.sh script successfully terminated the EC2 instance and removed the IAM users, groups, policies, roles, Secrets Manager secrets, CloudTrail trail, EventBridge rules, SNS topic, network resources, and application log groups. The data bucket was deleted successfully. However, the log bucket lab01-logs-774262123668 remained because late log files were still being delivered. The subsequent 00-preflight-freetier.sh execution returned PREFLIGHT PASSED, confirming that no running EC2 instances, additional CloudTrail trails, or remaining secrets were detected. A subsequent `HeadBucket` check for `lab01-logs-774262123668` returned HTTP 404 (Not Found), confirming that the remaining log bucket had also been removed. Therefore, all identified Nimbus lab resources were successfully cleaned up.

## Incident drill evidence summary

| Stage | Recorded evidence |
|---|---|
| Preparation | CloudTrail, EventBridge rules, SNS subscription setup, IAM guard policies and `08-investigate.sh` configured. |
| Detection | G6 test creation initiated at `2026-11-04T01:38:30Z`; a `CreateAccessKey` event appeared in CloudTrail at `2026-11-04T01:39:08Z`. Expected email alert not confirmed. |
| Analysis | `08-investigate.sh james` displayed prior console and app activity; direct `us-east-1` CloudTrail lookup identified `lab-user` and the test access-key ID. Source IP was not extracted. |
| Containment | Nimbus offboarded `james`; dashboard showed `offboarded`, `CLOSED`, console `off`, and zero active keys. |
| Eradication | Deleted the created access key and confirmed `list-access-keys` returned `[]`. |
| Recovery | Onboarded `james2` as a developer; the dashboard showed `james2` active and `MFA PENDING`, while `james` remained closed. |
| Post-incident | CloudWatch `/lab01/flow` returned five `REJECT OK` flow-log entries, without a confirmed match to our earlier port-probe traffic. |

## References

Sources below support the *explore* questions and applicable technical explanations. The lab manual and the local test results are the primary source for observations.

1. AWS IAM, **Validate policies with IAM Access Analyzer**. https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-validation.html
2. AWS CloudFormation, **Validate templates with CloudFormation Guard**. https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cloudformation-guard.html
3. AWS IAM, **IAM JSON policy Condition operators** (`...IfExists`) and **AWS global condition context keys**. https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html ; https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html
4. AWS IAM, **Permissions boundaries for IAM entities**. https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html
5. AWS Organizations, **Service control policies (SCPs)**. https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html
6. AWS Secrets Manager, **Change the encryption key for a secret**. https://docs.aws.amazon.com/secretsmanager/latest/userguide/manage_update-encryption-key.html
7. AWS Secrets Manager, **Secret encryption and decryption**. https://docs.aws.amazon.com/secretsmanager/latest/userguide/security-encryption.html
8. Amazon EKS, **Identity and Access Management best practices**. https://docs.aws.amazon.com/eks/latest/best-practices/identity-and-access-management.html
9. Amazon EventBridge, **AWS Identity and Access Management events**. https://docs.aws.amazon.com/eventbridge/latest/ref/events-ref-iam.html
10. Amazon GuardDuty, **IAM finding types**. https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html
11. AWS Certificate Manager, **AWS Certificate Manager concepts**. https://docs.aws.amazon.com/acm/latest/userguide/acm-concepts.html
12. AWS CloudTrail, **CloudTrail concepts — global service events**. https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-concepts.html
13. AWS IAM, **Identity providers and federation into AWS**. https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers.html
14. MITRE ATT&CK, **T1098.001 — Account Manipulation: Additional Cloud Credentials**. https://attack.mitre.org/techniques/T1098/001/
15. NIST, **SP 800-53 Rev. 5 — Security and Privacy Controls for Information Systems and Organizations**. https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final
16. AWS CloudTrail, **Validating CloudTrail log file integrity with the AWS CLI**. https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-cli.html
17. Amazon S3, **Configuring S3 Object Lock**. https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-configure.html

# Lab 02 Submission — ITMS 544 Cloud Security

Marco A. Siles | Graduate submission | November 30, 2026

## Q1. State is a secret

The Cognito administrator password, the internal service token, and the private key of the lab certificate authority are three secrets stored in Terraform state. Terraform records values produced by resources so it can track what exists, pass values to dependent resources, and compare later runs with the saved state. Marking an output as sensitive hides it from normal terminal output, but it does not remove the value from state.

The backend bucket uses SSE-S3 encryption, versioning, all four S3 Block Public Access settings, bucket-owner-enforced object ownership, and a bucket policy that denies requests over insecure transport. The lifecycle rule expires old state versions after 30 days. The S3 lock file enabled by `use_lockfile` prevents concurrent Terraform operations from writing conflicting changes to the same state. It is a concurrency control, separate from encryption and access control. [1, 2]

## Q2. What makes a subnet private?

In `network.tf`, `aws_route_table_association.this` selects the public or private route table based on `each.value.public`. The definitions of `public_a` and `private_a` set that flag to true and false, respectively. The `aws_route.public_internet` block sends `0.0.0.0/0` to `aws_internet_gateway.igw.id`. The `aws_route.private_via_nat` block sends the same default destination to `module.nat.primary_network_interface_id`. That route lets private instances initiate outbound connections through the NAT instance.

Replacing the private default route with an internet gateway route would make the subnet public by routing design. The private services I checked had no public IPv4 addresses, so the route alone would not make them reachable from the internet or give them direct IPv4 internet access. They would lose their existing NAT path for general outbound IPv4 traffic, while more specific routes could still work. Public reachability would also depend on addressing and firewall rules.

The lab uses a small NAT instance for a short deployment and controls forwarding on that instance. It incurs instance and public IPv4 costs and requires maintenance, patching, and capacity planning. A managed NAT gateway avoids managing the instance and scales automatically, but adds gateway hourly and data processing charges. Interface endpoints keep traffic for supported AWS services on private paths and allow endpoint-level access controls. They introduce per-endpoint and per-AZ costs plus data processing charges, and they only cover services with suitable endpoints. The lab also uses a separate S3 gateway endpoint. [1, 3]

## Q3. Two firewalls

The public network ACL evaluates rules in number order and stops at the first match. Rule 100 allows my address to reach TCP 8443. Rule 105 denies other sources on that port before later rules are evaluated. This still matters because 8443 falls inside the broad TCP port range allowed by rule 120. Without rule 105, a request that missed rule 100 could match rule 120 at the ACL layer.

A network ACL is stateless, so it needs explicit rules for return traffic, including ephemeral ports where applicable. A security group is stateful and automatically allows return traffic for a connection that it allowed. An ACL can explicitly deny a source CIDR for a whole subnet. A security group can reference another security group as the source, which the lab uses to limit access to private services to the web service. [1, 3]

## Q4. One server, one role

Separate roles keep the permissions of one service from automatically becoming available to another. For example, a compromise of the web service would not automatically give it the onboarding service's ability to create IAM users. In `svc-onboarding.json.tftpl`, the `iam:AttachUserPolicy` allow statement targets `user/nimbus/*` and uses `ArnEquals` on `iam:PolicyARN` to allow only the account's `policy/nimbus/Nimbus-RequireMFA` policy. A careless policy that also allowed unrestricted group assignment could let a new user inherit a privileged group's permissions.

My IAM simulations showed `implicitDeny` for attaching `AdministratorAccess` to James, `allowed` for attaching `Nimbus-RequireMFA` to James, and `implicitDeny` for creating a console login profile for `lab-user`. These results are decisions for the simulated requests. [1]

## Q5. Layers between services

| Layer | What it blocks | What it cannot establish on its own |
| --- | --- | --- |
| Network rules | Direct access to a private service from a source outside the allowed network path or security group. | Whether a request from the allowed web server comes from an authorized administrator. |
| Mutual TLS | A connection from a client that cannot present a certificate trusted by the service. | Whether a caller using a valid service certificate also has a valid administrator session. |
| Internal token | A request from a TLS-authenticated client that lacks an accepted shared token. | Whether a caller presenting a copied token represents an administrator. |
| Administrator JWT | API access without a valid access token issued to the expected client and carrying the required administrator group. | Whether the current holder is the original user if a valid bearer token is stolen and still accepted. |

The certificates last 72 hours to limit how long a stolen service certificate and key can be reused before expiry. This fits a short lab. In production, short lifetimes would need a reliable automated renewal process. [1]

## Q6. Where should secrets live? (Explore)

| Option | Rotation and cost | Auditing and access control |
| --- | --- | --- |
| SSM Parameter Store SecureString | Standard parameters under standard throughput have no additional Parameter Store charge. The lab handles rotation in its own script and keeps current and previous versions available under separate names. Advanced usage or higher throughput can add charges. | IAM can scope access by parameter ARN, KMS controls encryption and decryption as applicable, and CloudTrail records API activity. |
| AWS Secrets Manager | Supports scheduled rotation, through managed integrations or Lambda depending on the secret. There are charges for stored secrets and API requests, with possible additional charges for supporting services. | IAM and resource policies control secret access, KMS protects stored values, and CloudTrail records Secrets Manager API activity. |
| HashiCorp Vault | The AWS secrets engine can issue short-lived credentials and revoke them when leases expire. Self-hosting requires infrastructure and maintenance, while managed or commercial deployments can add service or licensing costs. | Vault policies control access by path and capability. Configured audit devices record requests and responses and protect sensitive fields by default. |

Storing a Terraform-generated value in an external secret store does not erase the copies held by Terraform resources and their state. One way to avoid those copies is to create and rotate the secret outside Terraform and have the application retrieve it at runtime. Terraform can manage reference names and permissions without reading the value. Another is to use an ephemeral secret input or resource together with a provider write-only argument, where supported, so the value is not persisted in the plan or state. Neither approach removes secrets from state versions already saved. In my lab, both SSM token parameters moved to version 2 and the Dashboard still loaded afterward. I verified availability after rotation. [1, 4–8]

## Q7. Anatomy of a JWT

A signed JWT has a header, a payload, and a signature. The header contains signing metadata such as the algorithm and key ID. The payload contains claims. The signature protects integrity and authenticity. No segment of the signed access token is encrypted by the JWT format used here. The header and payload are Base64URL-encoded.

The lab's `verify_jwt` checks that Cognito is configured and that the token has three segments. It obtains the signing key from the pool's JWKS and verifies the signature with RS256. It enforces the expected issuer, requires `exp`, `iat`, `iss`, and `sub`, and rejects expired tokens. It also checks `token_use == "access"`, matches the `client_id` to the web app client, and requires the administrator group when configured. The signature check prevents acceptance of claims altered after issuance. The token-use check prevents treating an ID token as API authorization. During the lab, I experienced difficulties with the login process, although I eventually accessed the application using MFA. I did not record a separate decoded H3 token. After reviewing the source code, I improved authentication error logging and modified the private services to reject requests when Cognito is not configured. These modifications are described in the Code Defects and Corrections section. [1, 9]

## Q8. The limits of a bearer token (Explore)

A service that verifies a JWT locally typically sees a valid signature and expiration, without consulting Cognito for each request. A revoked or copied token can therefore still pass this lab's local checks until it expires. The lab's 30-minute access-token lifetime bounds that window for a single issued token. Disabling the account and revoking refresh access also matters because it limits issuance of new access tokens. Faster enforcement requires a separate mechanism such as application-side session revocation or a deny list.

With `USER_PASSWORD_AUTH`, the Nimbus web application receives the password and sends it to Cognito. With Cognito managed login and authorization code flow with PKCE, the browser authenticates with Cognito, and the application exchanges a short-lived authorization code. The PKCE verifier binds that exchange to the original login attempt. In production, I would use managed login with authorization code and PKCE so the application handles fewer credentials and an intercepted code is less useful. I would keep the normal state, exact redirect URI, and token validation checks. [1, 10, 11]

## Q9. Plan, apply and drift

The initial plan proposed 163 resource additions. After the deployment completed across several attempts, `terraform state list | wc -l` returned 169 entries, including data sources. The cleanup plan separately showed 163 managed resources to destroy. In a plan, `+` means create, `~` means update in place, and `-/+` means destroy and then create a replacement.

The packaged application's checksum changes when the app code changes. That checksum is passed into the affected service instances' bootstrap configuration. The lab configures the instances to be replaced when that user data changes, so a new instance boots directly with the new artifact instead of modifying the existing server in place.

In G7, I changed the existing HTTPS ingress rule manually to `192.0.2.1/32`, a documentation address, to demonstrate drift without broadening public access. Terraform refreshed the rule from AWS, compared its current CIDR with configuration, and proposed one in-place update with zero additions or deletions. I applied the plan and verified the configured source CIDR was restored. CloudTrail recorded `ModifySecurityGroupRules`. An extra rule added manually would have a different ID and no Terraform resource address in this configuration. Because these rules are managed individually, this plan would not automatically adopt or delete that extra rule. [1]

## Q10. Prove it, then reflect (Explore)

| Check | Observed result and interpretation |
| --- | --- |
| Dashboard request without a client certificate | Curl printed `HTTP 000` and `certificate required`. The TLS layer rejected the connection before an HTTP response. |
| Client certificate, no internal token | The service returned HTTP 401. The TLS connection worked and the application rejected the request missing the internal token. |
| Client certificate and internal token, no admin JWT | The service returned HTTP 401. The request still failed the application's administrator authentication requirement. |
| IAM from the web instance | `ListUsers` returned `AccessDenied` because the web role had no identity policy allowing the action. |
| S3 from the web instance | `ListAllMyBuckets` returned `AccessDenied`. AWS identified the VPC endpoint policy as the blocking layer. |
| Instance metadata without an IMDSv2 token | The metadata service returned HTTP 401. |

IMDSv2 requires a session token before metadata can be read. The token request uses HTTP PUT, and configuring the PUT response hop limit to 1 limits how far that response can travel through network hops. These controls reduce exposure through some misconfigured proxies, forwarding paths, and SSRF scenarios. They do not stop a process on the instance that is able to request and use its own token.

Session Manager session API activity can be audited through CloudTrail, including who starts and terminates a session. Interactive shell input and output can also be sent to CloudWatch Logs or S3 if session logging is configured. CloudTrail does not automatically record commands from an ordinary SSH session. Session Manager also cannot capture shell content when it is merely tunneling SSH or port forwarding. I verified that I could open the lab's SSM session and run the checks above. I did not verify session-content logging. [1, 12, 13]

## Additional lab observations

- H1 returned HTTP 200 over HTTPS. Plain HTTP to port 8443 received no HTTP response. Ports 22, 5001, and 8080 were unreachable in my checks, and I found corresponding TCP `REJECT` records in the web instance's VPC Flow Logs. Six failed login submissions returned HTTP 200 instead of the expected HTTP 429. Subsequent source code inspection identified independent failure counters across Gunicorn workers and incorrect counter reset logic. I modified both implementations to address these issues, although the corrections have not been tested in a new AWS deployment.
- In I2, the Dashboard showed 9 active employees and 1 offboarded employee. James had console access disabled, no group membership, zero active keys, and the `Nimbus-DenyAll` policy. CloudTrail recorded the offboarding operations. The new-key alert was not verified for this run.
- After cleanup, I verified that all five EC2 instances were terminated and the listed EBS volumes were gone. The lab buckets, users under `/nimbus/`, and the network resources flagged for follow-up were absent in direct checks. I removed the temporary IAM permissions created for the lab.

## Code Defects and Corrections

Following the instructor's announcement on November 24, 2026, I reviewed the supplied Lab 02 source code to identify implementation defects and potential security improvements. I modified four files to address the following issues.

### 1. Incorrect IAM MFA policy

**File:** `terraform/policies/Nimbus-RequireMFA.json.tftpl`

The original policy contained three typographical errors across four locations.

| Original code | Corrected code |
| --- | --- |
| `iam:EnableMFADe vice` | `iam:EnableMFADevice` |
| `s ts:GetSessionToken` | `sts:GetSessionToken` |
| `$$ {aws:username}` | `$${aws:username}` |

I corrected all occurrences of these errors. The changes preserve the intended IAM permissions and ensure that the policy uses valid action names and the correct IAM policy variable syntax.

### 2. Incorrect reset of failed login attempts

**File:** `app/services/web/app.py`

The original `_failed()` function did not reset the failed-attempt counter when the configured time window expired. Instead, it updated the timestamp while continuing to increment the previous counter.

I modified the function to reset both the counter and its initial timestamp when the lockout window expires.

This prevents previous failed attempts from incorrectly contributing to a new lockout period.

### 3. Insufficient login error logging

**File:** `app/services/web/app.py`

During the lab, I experienced difficulties when attempting to log into the Nimbus web application. The original implementation displayed a generic "Invalid credentials" message without recording the underlying authentication error in the corresponding login handler.

I modified the exception handler to record an additional `login_auth_error` event containing diagnostic information.

The generic message displayed to the user remains unchanged. This improves troubleshooting without directly exposing internal authentication errors through the web interface. In a production environment, diagnostic messages should also be sanitized before logging.

### 4. Insufficient MFA error logging

**File:** `app/services/web/app.py`

The original MFA exception handler had a similar limitation. Authentication failures were recorded without the underlying error details.

I added an `mfa_auth_error` event to improve the visibility of MFA-related failures while preserving the original authentication flow.

These additional logging events help distinguish initial login errors from MFA verification errors.

### 5. Inconsistent login rate limiting across Gunicorn workers

**File:** `terraform/templates/service.sh.tftpl`

During H1, six failed login attempts returned HTTP 200 instead of the expected HTTP 429.

The original Gunicorn configuration used two workers and two threads:

`--workers 2 --threads 2`

The failed-attempt counter is stored in a local Python dictionary. Therefore, separate worker processes maintain independent counters, which may explain the unexpected result.

I changed the configuration to:

`--workers 1 --threads 1`

This provides a single process and thread for the lab's in-memory counter.

This is a simplified solution suitable for the lab environment. Because the deployment template is shared, it also reduces concurrency for the other services using that template. In a production environment, a shared rate-limiting mechanism would be more appropriate.

### 6. JWT validation does not fail closed

**File:** `app/common/nimbus.py`

The original implementation skipped administrator JWT validation when `cognito_auth.enabled()` returned false.

I modified the authentication wrapper to reject requests with HTTP 401 when Cognito is not configured. I also added a `cognito_not_configured` security event.

This change follows the fail-closed security principle and ensures that missing authentication configuration does not result in bypassing JWT validation.

Other security layers, including mutual TLS and the internal service token, remain unchanged.

### Summary of modified files

| File | Modification |
| --- | --- |
| `terraform/policies/Nimbus-RequireMFA.json.tftpl` | Corrected IAM policy syntax and action names. |
| `app/services/web/app.py` | Fixed the failed-attempt counter and improved login and MFA logging. |
| `terraform/templates/service.sh.tftpl` | Modified Gunicorn worker and thread configuration. |
| `app/common/nimbus.py` | Enforced fail-closed JWT authentication. |

### Validation and limitations

The original lab deployment, security checks, and resource cleanup were completed before this additional source code review.

The modified files were reviewed for consistency with the intended corrections. However, I did not perform a new AWS deployment after applying these changes.

Therefore, I cannot confirm that the modifications resolve the original login issue or that all automated tests pass. Some existing tests may require adjustments because JWT validation is now mandatory.

The changes aim to correct specific implementation defects and improve security without redesigning the original Nimbus architecture.

## References

1. Vikas Sanil, [Lab 02 Instruction Manual and supplied source code, Week 13](https://iit.instructure.com/courses/26046/modules/93035).
2. HashiCorp, [Terraform S3 backend and state locking](https://developer.hashicorp.com/terraform/language/backend/s3).
3. AWS, [Amazon VPC User Guide](https://docs.aws.amazon.com/vpc/latest/userguide/what-is-amazon-vpc.html).
4. AWS, [Systems Manager Parameter Store](https://docs.aws.amazon.com/systems-manager/latest/userguide/systems-manager-parameter-store.html).
5. AWS, [Secrets Manager rotation](https://docs.aws.amazon.com/secretsmanager/latest/userguide/rotating-secrets.html) and [pricing](https://aws.amazon.com/secrets-manager/pricing/).
6. HashiCorp, [Vault AWS secrets engine](https://developer.hashicorp.com/vault/docs/secrets/aws).
7. HashiCorp, [Vault audit devices](https://developer.hashicorp.com/vault/docs/audit).
8. HashiCorp, [Manage sensitive data in Terraform](https://developer.hashicorp.com/terraform/language/manage-sensitive-data).
9. AWS, [Verifying JSON web tokens from Cognito](https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-tokens-verifying-a-jwt.html).
10. AWS, [Cognito token revocation](https://docs.aws.amazon.com/cognito/latest/developerguide/token-revocation.html).
11. AWS, [Cognito authorization endpoint and PKCE](https://docs.aws.amazon.com/cognito/latest/developerguide/authorization-endpoint.html).
12. AWS, [EC2 instance metadata options](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html).
13. AWS, [Systems Manager Session Manager](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html).


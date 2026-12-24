# Cloud and Identity Offense Playbooks

CTF cloud and identity playbooks (AWS, GCP, Azure, Kubernetes, ingress-nginx
CVE-2025-1974, MinIO CVE-2023-28432/28434). Use them only on authorized
challenge infrastructure or lab accounts. The usual chain is: obtain a
credential (leak/SSRF/metadata) → enumerate permissions → find a
privilege-escalation edge → access secret/flag storage or a workload identity.

## Cloud Offense: Credential Discovery and Setup

- Common leaks: `.env`, CI logs/artifacts, Terraform state, JS bundles, S3
  objects, CloudFormation outputs, Docker image layers, and metadata services.
- AWS CLI profile files (`~/.aws/credentials`), environment variables
  (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`), ECS
  task metadata, EC2 IMDSv1 (`169.254.169.254/latest/meta-data/iam/...`).
- GCP: service-account JSON keys, `gcloud auth`, metadata server
  (`metadata.google.internal/computeMetadata/v1/` with `Metadata-Flavor: Google`).
- Azure: `az login` cache, managed identity endpoint
  (`169.254.169.254/metadata/identity/oauth2/token?resource=...` with
  `Metadata: true`), environment variables, service principal secrets.
- Verify identity first: `aws sts get-caller-identity`, `gcloud auth list`,
  `az account show`; record account/tenant and permissions before actions.

## Cloud Offense: AWS Enumeration

- Identity: `aws sts get-caller-identity`; policies via
  `aws iam list-attached-user-policies`, `list-user-policies`,
  `list-groups-for-user`, `get-policy-version`.
- Resource sweep: `aws s3 ls`, `aws ec2 describe-instances`,
  `aws lambda list-functions`, `aws secretsmanager list-secrets`,
  `aws ssm describe-parameters`, `aws rds describe-db-instances`.
- Permission discovery: `enumerate-iam`, Pacu, Scout Suite, or `aws iam
  simulate-principal-policy` when allowed; check `GetAccountAuthorizationDetails`.
- Look for secrets in Lambda env vars, EC2 user data, SSM parameters, Secrets
  Manager, ECS task definitions, and S3 bucket contents.
- Check S3 ACLs/policies and public access settings; test list/read on buckets
  found in configs or predictable naming.

## Cloud Offense: AWS Privilege Escalation Edges

- `iam:CreatePolicyVersion` + `iam:SetDefaultPolicyVersion` → attach admin
  policy version to a role/user you control.
- `iam:AttachUserPolicy` / `AttachRolePolicy` / `PutUserPolicy` /
  `PutRolePolicy` → attach `AdministratorAccess` if permitted.
- `iam:PassRole` + `ec2:RunInstances` / `lambda:CreateFunction` +
  `lambda:InvokeFunction` / `ecs:RegisterTaskDefinition` → execute as a more
  privileged role.
- `iam:CreateAccessKey` / `UpdateLoginProfile` on another user → credential
  takeover; `iam:CreateUser` + policy attach.
- `sts:AssumeRole` on a role with a broad trust policy; chain across accounts
  or to the organization management role.
- `lambda:UpdateFunctionCode` on an existing privileged function; `ssm:SendCommand`
  / `ssm:StartSession` on instances with instance profiles.
- `secretsmanager:GetSecretValue` / `ssm:GetParameter` directly for flag/secret.
- Enumerate allowed actions with `aws iam list-policies` + policy simulation
  or Pacu modules; verify with the actual privileged call.

## Cloud Offense: AWS Storage and Logs

- S3: `aws s3 ls s3://bucket --no-sign-request` for public buckets; check
  object ACLs, bucket policy, presigned URLs, versioning, and replication.
- MinIO cluster storage: distributed deployments from
  `RELEASE.2019-12-17T23-16-33Z` through before
  `RELEASE.2023-03-20T20-16-18Z` are affected by **CVE-2023-28432**; the
  bootstrap peer `VerifyHandler` returns system config including `MinioEnv`
  (environment variables such as `MINIO_SECRET_KEY` / `MINIO_ROOT_PASSWORD`)
  to an unauthenticated peer request. **CVE-2023-28434** (same pre-patch range)
  lets credentials with `arn:aws:s3:::*` and Console API enabled bypass
  metadata-bucket name checks in `PostPolicyBucket` and write to any bucket.
  Fixed in `RELEASE.2023-03-20T20-16-18Z`; check MinIO version banners and
  test only the challenge cluster.
- Look for backups, Terraform state, CloudTrail logs, database dumps, and
  build artifacts; download objects with `aws s3 cp` and inspect locally.
- Metadata/SSRF reachability: IMDSv2 requires `X-aws-ec2-metadata-token: ...`;
  check whether a proxy allows the PUT token request and header forwarding.
- CloudTrail: inspect the caller identity, recent API calls, and any
  `GetObject`/`AssumeRole` activity for the next pivot.
- ECR: list repositories/images, pull layers, and inspect environment
  variables/secrets baked into images.

## Cloud Offense: GCP Attacks

- Identity: `gcloud auth list`, `gcloud config list`,
  `gcloud projects list`; `gcloud iam service-accounts list`.
- IAM: `gcloud projects get-iam-policy PROJECT --format=json`; look for
  `roles/owner`, `roles/editor`, `iam.serviceAccountTokenCreator`,
  `iam.serviceAccountUser`, and `resourcemanager.projectIamAdmin`.
- Privesc: `iam.serviceAccounts.actAs` + Compute/Lambda-like deployment,
  `iam.serviceAccountTokenCreator` to mint tokens,
  `iam.serviceAccountKeys.create` for persistent keys, and
  `setIamPolicy` on a project/folder.
- Storage: `gsutil ls gs://bucket`, `gsutil -m cp -r gs://bucket .`; check
  bucket IAM and signed URLs.
- Metadata and token flow: `gcloud auth print-access-token`,
  `gcloud auth print-identity-token`; use service-account impersonation when
  `actAs` is granted.
- Secrets: Secret Manager `gcloud secrets versions access latest --secret=...`,
  Cloud Functions/Cloud Run env vars, and GCE instance metadata/startup scripts.

## Cloud Offense: Azure, Entra ID, and Microsoft 365

- Identity enumeration: `az account show`, `az ad signed-in-user show`,
  Graph `GET /me`, `/users`, `/groups`, `/applications`, `/servicePrincipals`.
- Tokens and tenants: decode JWT claims (`oid`, `tid`, `appid`, `scp`, `roles`);
  use tenant ID for Entra endpoints and check guest/access paths.
- Privileged roles: Global Admin, Privileged Role Admin, Application Admin,
  Cloud Application Admin, User Access Admin, Exchange/SharePoint admin.
- Privesc patterns: add credentials to an app/SP, assign app roles or
  directory roles (`RoleManagement.ReadWrite.Directory`), consent grants,
  Azure RBAC role assignments (`Owner`/`User Access Administrator`), and
  managed identity token theft from a VM/Function.
- Azure storage: check public blob containers, SAS tokens in URLs/config,
  storage account keys from Key Vault or CI logs.
- M365: check Unified Audit Log, mailbox rules/forwarding, OAuth app consent,
  Teams/SharePoint sites, and OneDrive files for secrets.
- Useful tooling in authorized labs: ROADtools (`roadrecon`), AADInternals,
  GraphRunner, `az cli`, `Microsoft Graph PowerShell`.

## Cloud Offense: Kubernetes and Containers

- From a pod: read `/var/run/secrets/kubernetes.io/serviceaccount/token`,
  `namespace`, and CA cert; query the API with
  `curl -k -H "Authorization: Bearer $TOKEN" https://kubernetes.default.svc/api`.
- RBAC: `kubectl auth can-i --list`, `kubectl get roles,rolebindings -A -o yaml`,
  `get clusterroles/clusterrolebindings`; look for wildcard verbs/resources,
  `create pods`, `get secrets`, `impersonate`, `bind`, `escalate`.
- Secret access: `kubectl get secrets -A -o yaml`, service-account tokens,
  configmaps with credentials, and mounted secret volumes.
- Pod escape: privileged containers, `hostPID`/`hostNetwork`/`hostPath`
  mounts, `CAP_SYS_ADMIN`, mounted `docker.sock`/`containerd.sock`, and
  `/proc/1/root` host access; check for `runc`/kernel escape CVEs only when
  version evidence supports it.
- ingress-nginx admission controller RCE (CVE-2025-1974, IngressNightmare):
  affected ingress-nginx versions through 1.11.4 and 1.12.0; a crafted
  AdmissionReview/Ingress annotation can inject nginx configuration and load an
  attacker-controlled shared object through a `/proc/<pid>/fd/<fd>` path,
  yielding controller code execution and access to cluster-wide Secrets via the
  default service account. Related chain CVEs: CVE-2025-1097, CVE-2025-1098,
  CVE-2025-24514. Check the Kubernetes/ingress-nginx advisory for fixed versions
  and verify pod-network reachability before testing.
- Kubelet: unauthenticated `10250` endpoints (`/pods`, `/run`, `/exec/`),
  `10255` read-only, certificates; etcd `2379` with client certs or no auth.
- Docker API `2375`: list containers/images, mount host root in a new
  container (`-v /:/host`) to read flags/secrets.
- Enumerate images in registries, check Helm secrets (base64-encoded releases),
  and exposed dashboard/Argo/Jenkins with cluster-admin tokens.

## Cloud Offense: Active Directory and Enterprise Identity

- Initial foothold: leaked credentials, Kerberos pre-auth, NTLM relay,
  LLMNR/mDNS poisoning, phishing, or an exposed service; enumerate domains
  and trusts with `nltest`, `bloodhound-python`, or SharpHound.
- BloodHound paths: Kerberoastable accounts (`GetUserSPNs.py`), AS-REP
  roastable (`GetNPUsers.py -no-pass`), unconstrained/constrained delegation,
  ACL edges (`GenericAll`, `WriteDACL`, `ForceChangePassword`), and
  `DCSync` rights.
- ADCS: enumerate with `Certipy find`; ESC1 (enrollable template with
  client-auth EKU + requester-supplied SAN) → request cert as admin; ESC8
  relay to HTTP enrollment; manage CA rights → forge/issue certs.
- Privilege escalation: `secretsdump.py`/`ntdsutil` DCSync, golden/silver
  tickets, SID history, `noPac`/`Zerologon` only on vulnerable versions in
  scope, and GPP/cpassword/LAPS reads.
- Cloud identity bridge: Entra Connect/AD FS configs, hybrid users,
  service-account keys, and SaaS SSO tokens (Okta/Google Workspace) stored in
  browsers or shared drives.
- Evidence: show the actual role/secret/flag obtained and the minimum chain
  of commands.

## Cloud Offense: Validation and Containment Notes

- Log every API call and identity used; prefer read-only enumeration before
  privileged mutations, and avoid destructive actions (disable logging,
  delete resources) unless the challenge explicitly requires them.
- Use unique temporary resources/names so cleanup is unambiguous; restore
  policies/roles you modify after verification in labs.
- For challenge flags, search secrets/config/storage/logs systematically and
  correlate the identity with the flag's scope.
- Report the full chain: credential source → permissions → escalation edge →
  resource accessed, with exact commands and evidence.

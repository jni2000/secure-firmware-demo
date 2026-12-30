# Secure firmware release integration starter

This is a reference scaffold, not a configured production deployment. The hosted dashboard is a browser-local simulation. All demo URLs, findings, signing receipts and release IDs are synthetic. The supplied SODIACS scan/download contracts are implemented in the separate client. PRiSM and SODIACS product-version publishing contracts and credentials are still not provided. Never interpret demo signatures as cryptographic signatures or upload demo evidence to production.

## Flow
1. GitHub push on an authorized protected branch calls the Jenkins job.
2. Jenkins verifies repository, branch and SHA and dispatches the scan GitHub workflow.
3. GitHub Actions checks out that SHA, submits a scan request, polls with a deadline, fetches the report over HTTPS, validates its bindings and uploads an artifact.
4. Jenkins downloads and archives the report, enforces a severity policy, and pauses for a named authenticated reviewer. Integrate your organization's approved notification channel with the manual input stage.
5. Jenkins rechecks the branch head and dispatches the release GitHub workflow using the exact scanned SHA, correlation ID and scan run ID.
6. The protected GitHub environment supplies a second authorization boundary. The adapter validates report and commit, then must implement PRiSM signing and cryptographic verification before SODIACS publication. It deliberately fails closed at this point.

## Deploy
- Set up GitHub branch protection, code owners for .github/workflows and ci, and restrict which repositories/branches Jenkins may operate on. Keep orchestrator Jenkinsfile in a separately controlled trusted repo or job definition.
- Create a Jenkins Pipeline job named secure-firmware-release with a trusted agent containing gh and jq. Set ALLOWED_REPOSITORY and ALLOWED_BRANCH in the job environment; configure the release-reviewers security group. Store a least-privilege GitHub dispatch credential as github-release-dispatch-token (Secret text). Use a repository-scoped fine-grained PAT with Contents read and Actions read/write, or a suitably scoped GitHub App installation token with refresh handled outside this template. MFA stays enabled; never store your GitHub login password or authenticator seed. The job polls the Actions run API rather than gh run watch to avoid that command's fine-grained PAT limitation.
- Configure GitHub repository variable JENKINS_URL and secrets JENKINS_USER/JENKINS_API_TOKEN. Use a reachable HTTPS Jenkins controller and scoped service account.
- Set scan and controlled-release GitHub environments with required reviewers for the latter and restricted branches. Store SODIACS_SCAN_BASE / SODIACS_SCAN_TOKEN, PRISM_BASE / PRISM_TOKEN and SODIACS_PUBLISH_BASE / SODIACS_PUBLISH_TOKEN there. Pin the GitHub action references to reviewed immutable SHAs.
- Use the SODIACS scan adapter below after verifying archive compatibility and completing staging tests; implement PRiSM and publishing using their official specifications. If the report is a presigned URL on a separate host, implement an explicit download-origin allowlist and avoid forwarding API tokens there. Add idempotency, integrity checking, rate handling, artifact retention, and redacted event emission appropriate to the APIs.
- Build actual firmware from pinned commit before signing. Implement real signature validation (certificate chain, trusted roots, digest, algorithm/policy, timestamp, revocation as appropriate) and then publish using a verified manifest. Do not publish on a signature or approval mismatch.
- Connect the web dashboard to a trusted backend receiving signed GitHub webhooks, Jenkins job events and validated API events via SSE/WebSocket. Never expose vendor tokens or Jenkins credentials to the browser. Persist events/evidence by repository, branch, commit and run ID, using authenticated user approval and immutable audit logs.
- Real terminal: run an authenticated SSH gateway on your trusted network. Require authorization per destination, enforce host-key verification and session recording where appropriate. The browser should receive an authorized WebSocket terminal session; do not allow arbitrary IP access or store SSH keys in the dashboard.

The demo's high-severity and API-failure scenarios deliberately stop before signing. Actual thresholds and policy are organizational decisions.

## SODIACS WebAPI contract update

Implemented from the supplied SODIACS Software Vendor API Specification and
SODIACS Customer API Specifications. These clients are **not yet connected to the
running demo job or dashboard**. The demo's JSON mode remains simulation and
its terminal, notification and Jenkins setup are unchanged.

### Vendor scan trial

Use a staging tenant with an approved test repository and source that may be
uploaded externally. Tenant base: `https://YOUR_VENDOR.sodiacs-staging.com/WebAPI`
(production: `https://YOUR_VENDOR.sodiacs.com/WebAPI`). The vendor API key must
belong to that tenant and have package, upload, scan and report permissions. It
is passed as exactly one X-API-KEY header (not a Bearer token).

Copy the two workflows to the software repository's .github/workflows and the
three Python files in this kit's ci/ into its ci/ directory if activating the
future live template. Protect reviewed workflow/adapter changes. In the GitHub
scan environment, set:

- Variable SODIACS_SCAN_BASE: tenant WebAPI base.
- Secret SODIACS_SCAN_TOKEN: vendor API key (legacy variable name; value is an API key).
- Variable SODIACS_ENABLE_UPLOAD: yes, **only after** confirming authorization
  and that SODIACS accepts ZIP snapshots of the repository. Without opt-in no
  upload is made.

For a manual staging test on the Ubuntu developer host, from the intended
software checkout, ensure you have copied the reviewed ci/ adapter files to a
trusted directory (or use the absolute path of this integration/ci folder).
Use a fresh checkout with no evidence/ directory. Set the key file privately
(mode 0600; do not put it in the source tree or print it).

```sh
export SODIACS_SCAN_BASE=https://YOUR_VENDOR.sodiacs-staging.com/WebAPI
export SODIACS_SCAN_KEY_FILE="$HOME/.config/sodiacs/vendor-key"
export REPOSITORY=YOUR_OWNER/YOUR_SOFTWARE_REPO
export BRANCH=main
export COMMIT="$(git rev-parse HEAD)"
export SODIACS_ENABLE_UPLOAD=yes
python3 /absolute/path/to/scure-firmware-demo/integration/ci/vendor_adapter.py scan
```

The adapter checks HEAD matches COMMIT, creates a private SoftwarePackage named
with the repository and SHA, uploads a ZIP from `git archive`, validates its
size and SHA-256 (including 32 MiB part sizes and completion with Content-Length:
0), starts an ExtendedSoftwareScan (vulns + SBOM, YARA disabled), polls through
the documented statuses, reads summary, checks the scan snapshot exactly matches
the uploaded archive, and downloads vulnerability JSON/PDF, SBOM JSON and VEX
JSON. Evidence includes vendor responses, source checksum and a local
scan-report.json evidence index. Scan summary critical/high policy stays intact;
nonzero results are archived before the Jenkins release gate fails. The client
does not automatically delete packages, retry ambiguous write requests or
resume an upload, or claim that a private package is published. A failed
transfer may leave a private package; retain/reconcile it per site policy.

Assumptions to confirm with SODIACS: ZIP source archives are accepted for this
scan, snapshot file metadata uses fileName/fileSizeBytes/checksum (as the package
file contract specifies), and listed result combinations are available in the
tenant. Git archive may omit submodule contents, Git LFS objects or paths with
export-ignore. If software has these, agree on the exact scan artifact before
using it. The adapter uses serial raw part uploads and a 20 minute polling
deadline by default; premature/unknown states, errors, mismatches and unavailable
requested artifacts stop the scan. Scan files are capped at 512 MiB each.

### Manual customer downloads

Use the customer SSH account, a separate Downloader API key, and the same
tenant base. The key represents that user and its entitlements. A private
uploaded scan package is not a published ProductVersion.

```sh
export SODIACS_CUSTOMER_BASE=https://YOUR_VENDOR.sodiacs-staging.com/WebAPI
export SODIACS_CUSTOMER_KEY_FILE="$HOME/.config/sodiacs/customer-key"
CLIENT=/absolute/path/to/scure-firmware-demo/integration/ci/sodiacs_customer.py
python3 "$CLIENT" products
python3 "$CLIENT" release-types PRODUCT_ID
python3 "$CLIENT" versions PRODUCT_ID --release-type Release
python3 "$CLIENT" files PRODUCT_VERSION_ID
```

Choose a specific approved product version ID and file ID (do not assume the
newest version is the approved one). Once the customer has read and accepted
the applicable license and export-control agreements, and independently
confirmed the CDN hostname with SODIACS:

```sh
python3 "$CLIENT" --cdn-host APPROVED_CDN_HOST download PRODUCT_VERSION_ID FILE_ID \
  --output-dir . --accept-license-export
```

Only an explicit customer invocation downloads bytes. The content call follows
one HTTPS CDN redirect to an exact allowlisted host without forwarding the
vendor API key; signed URLs are not logged. The file is installed only after
the declared byte size and SHA-256 match. This checks transport integrity,
not a PRiSM signature. HTTP 401/403/404 fail; no workaround for entitlements or
export-control restrictions. No automatic Git pull, archive extraction or build.
A customer may instead continue manual Git retrieval as originally planned.
Customer download size limit is 20 GiB in this demo utility.

### Remaining live work

The supplied vendor document ends at BulkRequest and has no Product or
ProductVersion write/publication endpoints. The customer document only provides
GET/read APIs. **Need the separate publishing API contract** (create/update
product version, associate package/files including scan reports and signatures,
publish, confirm status, and map the returned productVersionId). Also need
PRiSM code/report signing and signature-verification APIs, and the confirmed CDN
hostname(s). No real signing, publishing or publication notification is performed.
The live template deliberately errors in its release phase. The existing
Jenkins job uses demo markers; real GitHub event ingestion and dashboard API
event/evidence rendering still need integration. The existing local-only
Jenkins endpoint is not reachable from GitHub-hosted runners; a properly secured
network path or trusted self-hosted runner must be configured before activating
push-to-Jenkins. Do not expose the local terminal gateway or disable security
controls to enable this.

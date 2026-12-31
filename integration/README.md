# Secure firmware release integration starter

This is a reference scaffold, not a configured production deployment. The hosted dashboard is a browser-local simulation. All demo URLs, findings, signing receipts and release IDs are synthetic. The supplied SODIACS scan/download contracts are implemented in the separate client. PRiSM signature-over-hash is implemented from the supplied excerpt, with PKCS#12/PFX mutual TLS support; exact YAML fields, staging connectivity and signature verification still to confirm. The SODIACS product-version publishing contract is still missing. Never interpret demo signatures as cryptographic signatures or upload demo evidence to production.

## Flow
1. GitHub push on an authorized protected branch calls the Jenkins job.
2. Jenkins verifies repository, branch and SHA and dispatches the scan GitHub workflow.
3. GitHub Actions checks out that SHA, submits a scan request, polls with a deadline, fetches the report over HTTPS, validates its bindings and uploads an artifact.
4. Jenkins downloads and archives the report, enforces a severity policy, and pauses for a named authenticated reviewer. Integrate your organization's approved notification channel with the manual input stage.
5. Jenkins rechecks the branch head and dispatches the signing GitHub workflow using the exact scanned SHA, correlation ID, scan run ID and reviewed scan-index SHA-256.
6. The protected GitHub environment supplies a second authorization boundary. The adapter validates the approved scan index and all evidence, signs the SODIACS-reported software SHA-256 and optional report hashes via PRiSM, and archives unverified signature responses. Publication is deliberately blocked.

## Deploy
- Set up GitHub branch protection, code owners for .github/workflows and ci, and restrict which repositories/branches Jenkins may operate on. Keep orchestrator Jenkinsfile in a separately controlled trusted repo or job definition.
- Create a Jenkins Pipeline job named secure-firmware-release with a trusted agent containing gh and jq. Set ALLOWED_REPOSITORY and ALLOWED_BRANCH in the job environment; configure the release-reviewers security group. Store a least-privilege GitHub dispatch credential as github-release-dispatch-token (Secret text). Use a repository-scoped fine-grained PAT with Contents read and Actions read/write, or a suitably scoped GitHub App installation token with refresh handled outside this template. MFA stays enabled; never store your GitHub login password or authenticator seed. The job polls the Actions run API rather than gh run watch to avoid that command's fine-grained PAT limitation.
- Configure GitHub repository variable JENKINS_URL and secrets JENKINS_USER/JENKINS_API_TOKEN. Use a reachable HTTPS Jenkins controller and scoped service account.
- Set scan and controlled-release GitHub environments with required reviewers for the latter and restricted branches. Configure SODIACS scan and PRiSM client-certificate signing credentials as described below. Pin the GitHub action references to reviewed immutable SHAs.
- Use the SODIACS scan adapter below after verifying archive compatibility and completing staging tests; validate the PRiSM signing client against the vendor YAML and staging service; implement publishing using its official specification. If the report is a presigned URL on a separate host, implement an explicit download-origin allowlist and avoid forwarding API tokens there. Add idempotency, integrity checking, rate handling, artifact retention, and redacted event emission appropriate to the APIs.
- For this source-distribution demo, sign the exact uploaded and scanned software archive, not an unscanned later customer image. If distributing a built binary, scan that exact binary before signing. Implement real signature validation (certificate chain, trusted roots, digest, algorithm/policy, timestamp, revocation as appropriate) and then publish using a verified manifest. Do not publish on a signature or approval mismatch.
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
Python files in this kit's ci/ into its ci/ directory if activating the
future live template. Protect reviewed workflow/adapter changes. In the GitHub
scan environment, set:

- Variable SODIACS_SCAN_BASE: tenant WebAPI base.
- Secret SODIACS_VENDOR_API_KEY: shared vendor scan/publish API key. The legacy SODIACS_SCAN_TOKEN secret remains a scan-only fallback during upgrades.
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
export SODIACS_VENDOR_API_KEY_FILE="$HOME/.config/sodiacs/vendor-key"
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
export SODIACS_CUSTOMER_API_KEY_FILE="$HOME/.config/sodiacs/customer-key"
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
the PRiSM YAML definition, verified certificate transport and configuration-specific signature verification procedure, and the confirmed CDN
hostname(s). The signing call is implemented, but has not been tested against a live PRiSM deployment. Publication and publication notification remain blocked. The existing
Jenkins job uses demo markers; real GitHub event ingestion and dashboard API
event/evidence rendering still need integration. The existing local-only
Jenkins endpoint is not reachable from GitHub-hosted runners; a properly secured
network path or trusted self-hosted runner must be configured before activating
push-to-Jenkins. Do not expose the local terminal gateway or disable security
controls to enable this.


## PRiSM signature-over-hash update

The API excerpt specifies POST /v1/signatureoverhash, JSON fields ConfigPath,
HashAlgo (sha256), Hash (hexadecimal), the three basic identity parameters and a
successful Signature value. The exact JSON names for the three basic identity
parameters must be taken from the referenced vendor YAML. The example does NOT
guess them. Confirm that the other four wire field names match the YAML too.

### Signing flow and evidence integrity

1. Re-run the scan using this patch: the new index records the upload receipt
   and SHA-256/size of each SODIACS receipt. Older scan indexes cannot be signed.
2. Review the scan evidence and zero-high/critical policy. Jenkins calculates
   and displays the scan index SHA-256 in the approval input.
3. The protected GitHub signing job receives that exact index digest, checks
   repository, branch and commit, validates all five receipts and all four
   downloaded report hashes. It compares the server-reported software SHA-256
   from the completed scan snapshot with the upload receipt and original archive
   digest. It does not sign Git's 40-character commit SHA.
4. One request for the software hash, plus one each for the vulnerability JSON,
   vulnerability PDF, SBOM JSON and VEX JSON if SIGN_REPORT=true (default).
   SIGN_REPORT=false still checks the integrity of every report but signs only
   the software. This is detached hash signing; it does not modify the PDFs or
   embed a signature in the source archive.
5. Each hex response is decoded to a binary .sig file. A .signing.json receipt
   captures artifact, SHA-256, config, signature bytes digest and UNVERIFIED
   status. signatures.json is written only when every requested call succeeds.
   Status SIGNED_UNVERIFIED refers to received responses, not verified signatures.
   No retry of an ambiguous signing request is made; inspect PRiSM logs before
   repeating. Partial signatures are saved but do not represent a successful set.
6. Jenkins archives signing evidence then deliberately stops at the publication
   gate. No published release or customer notification is claimed.

### Local staging configuration

PRiSM uses mutual TLS with a password-protected PKCS#12 (.p12/.pfx) client
certificate/private-key bundle and separately supplied root and intermediate
(sub-CA) certificates. The original bundle is consumed directly; no manual
PEM extraction is needed. On the Ubuntu signing host install the dependency:

```sh
sudo apt-get update
sudo apt-get install python3-cryptography
```

Use /usr/bin/python3 with this system package. Choose either:
- The existing private runtime/config.json (run
  python3 migrate_prism_config.py runtime/config.json in the demo checkout).
  Edit its prism object and put the credentials under runtime/secrets/.
- A private standalone copy of integration/prism.config.example.json outside
  the software checkout, with file mode 0600.

Set auth_mode to pkcs12, client_pkcs12_file to the bundle, and
client_pkcs12_password_file to a private file containing only its password
(one line). Set root_ca_file to your trusted root CA file; sub_ca_files is a
list of paths to intermediate CA certificates (PEM or DER, including PEM
bundles). Relative paths resolve against the selected JSON directory.
Use mode 0600 or 0400 for the config, PFX and password file, and restrict the
directory to your account. The client can assemble the client certificate
chain from included and separately supplied intermediate certificates.
An empty sub_ca_files list is acceptable if the bundle includes any needed
client intermediates and the server presents its own complete chain.
The server's hostname and chain must validate against the configured root(s);
intermediates are not independent trust anchors. No TLS verification bypass
or redirect following is provided. Temporary PEM key material is encrypted
with a generated password and removed immediately after loading into TLS.

Replace the three placeholder identity key names with the exact vendor YAML
names and insert their values. The client user ID must match the enrolled
certificate common name. Enter the actual API base URL (before
/v1/signatureoverhash), and separate authorized ConfigPaths for software and
report signatures (they may be identical if permitted). A migrated legacy
runtime URL is retained verbatim; remove a trailing /v1 if necessary.
Keep client_certificate_file and client_private_key_file empty in PKCS#12 mode.
Existing standalone PEM configs and environment variables continue to work
with auth_mode=pem (default for legacy environment-based configurations).
Never put the PFX password in JSON, Git, or logs. The client accepts hex
signature responses as before and does not infer the signing algorithm.

After a **new successful scan, real human approval and review of the exact
scan index**, from the same authorized staging source checkout:

```sh
export PRISM_CONFIG_FILE="$HOME/scure-firmware-demo/runtime/config.json"
export REPOSITORY=YOUR_OWNER/YOUR_SOFTWARE_REPO
export BRANCH=main
export COMMIT="$(git rev-parse HEAD)"
# Use the scan-index digest that was recorded at review, not an unreviewed file.
export SCAN_REPORT_SHA256=APPROVED_64_HEX_DIGEST
export REVIEWER=AUTHORIZED_REVIEWER
export SIGN_REPORT=true
export PRISM_ENABLE_SIGNING=yes
/usr/bin/python3 /absolute/path/to/scure-firmware-demo/integration/ci/vendor_adapter.py sign
```

This is a manual authorized staging trial, not independent reviewer
authentication (REVIEWER is an audit label). For actual release operations keep
the signing identity and credentials on a trusted runner behind protected
workflow code and required reviewers; do not expose an arbitrary signing oracle.
Use a test signing configuration/key, and never share private keys, real
credentials or passwords. The Docker dashboard and demo Jenkins job remain
a simulation; setting up the signing credentials does not cause live signing.

### GitHub signing environment configuration

In the protected controlled-release environment, configure these variables:
PRISM_AUTH_MODE=pkcs12, PRISM_BASE, PRISM_SOFTWARE_CONFIG_PATH,
PRISM_REPORT_CONFIG_PATH, PRISM_SIGNATURE_ENCODING=hex,
PRISM_ENABLE_SIGNING=yes (only when authorized).
Add environment secrets:

- PRISM_IDENTITY_JSON: object with the three exact YAML identity field names.
- PRISM_CLIENT_PKCS12_B64: base64 encoding of the .p12/.pfx bundle.
- PRISM_PKCS12_PASSWORD: the actual bundle password.
- PRISM_ROOT_CA_B64: base64 encoding of the root CA file.
- PRISM_SUB_CA_B64: base64 encoding of a sub-CA file (DER or one combined
  PEM containing multiple intermediates). Optional if the bundle contains
  the client intermediates and the service sends its server chain.

Generate single-line base64 using `base64 -w0 FILE` on Ubuntu, and enter it
privately in the protected environment secrets. Base64 is not encryption.
The workflow decodes the files in a private temporary directory, writes the
password to a private file, uses the system Python with cryptography, and
removes the temporary credentials on exit. Do not commit the files or values.
Existing PEM-only deployments can keep PRISM_AUTH_MODE=pem (default) and
PRISM_CLIENT_CERT_PEM, PRISM_CLIENT_KEY_PEM, optionally PRISM_CA_PEM and
PRISM_CLIENT_KEY_PASSWORD. Restrict branch, credential scope, runner trust
and approvers; audit and pin workflow dependencies independently before
deployment. Do not enable secrets on untrusted code or pull requests.
The live workflow uses phase=sign, not the old phase=release. The obsolete
local release command fails closed.

### Still needed

- Exact PRiSM YAML/OpenAPI definition (especially the basic parameter names),
  confirmed mTLS enrollment and demo endpoint/configs.
- PRiSM configuration-specific verification contract: PKCS#1 vs PKCS#7,
  algorithm/padding/prehashed semantics, trusted public key/certificate chain,
  detached content rules and required trust policy. Receipt format alone does
  not cryptographically verify signatures.
- SODIACS product-version writes, attaching software/reports/signatures,
  publishing, confirmation and the customer release ID/CDN host.
- Live dashboard wiring (current fixed demo still uses synthetic markers).


## Shared vendor key and separate downloader key

The root config.example.json (and migrated runtime/config.json) now uses:

```json
"sodiacs": {
  "scan_api_base_url": "https://your-vendor.sodiacs-staging.com/WebAPI",
  "publish_api_base_url": "https://your-vendor.sodiacs-staging.com/WebAPI",
  "customer_api_base_url": "https://your-vendor.sodiacs-staging.com/WebAPI",
  "api_key_header": "X-API-KEY",
  "vendor_api_key_file": "secrets/sodiacs_vendor_api_key",
  "customer_api_key_file": "secrets/sodiacs_customer_api_key"
}
```

Replace the tenant URLs. Use the production host only when authorized. Each
referenced file contains exactly one API key (a trailing newline is fine), not
a header or JSON object, and must be a private regular file (0600 or 0400).
The vendor key is selected for both scan and future publication. Customer
operations select only the customer key. X-API-KEY is fixed and cannot be
overridden, and is not forwarded to the CDN on the signed download redirect.

For existing installations run, from the demo root:

```sh
python3 migrate_sodiacs_config.py runtime/config.json
nano runtime/config.json
```

The migration backs up the prior JSON and retains scan/publish URLs and all
other sections; customer URL initially copies the scan URL. It does not copy,
read, overwrite or delete old secret files. Create the new key files or
explicitly point to the correct previously stored keys under secrets/. Never
point both key references to the same file. When terminals use separate Ubuntu
accounts, keep the downloader key exclusively with the customer account and
vendor key exclusively with the developer/authorized runner; separate files
alone do not isolate two sessions running under the same OS user.

For local manual integration clients, select the private runtime JSON
explicitly. It must be mode 0600/0400:

```sh
export SODIACS_CONFIG_FILE="/absolute/path/to/scure-firmware-demo/runtime/config.json"
# Developer: also supply REPOSITORY, BRANCH, COMMIT, SODIACS_ENABLE_UPLOAD as above.
# Customer: use sodiacs_customer.py products or other explicit commands as above.
```

In JSON mode each client reads only its selected role's key; the other key
file need not exist on that role's machine. If the customer is a different OS
account or host, give it a separate private config with the same SODIACS schema
and separate secrets directory. It can contain just the SODIACS object (or a
top-level {"sodiacs": ...} wrapping object); do not copy the vendor key into it.
The JSON takes precedence over environment credentials; unset
SODIACS_CONFIG_FILE to use the separate role-specific environment settings
from earlier examples. Do not combine --base with JSON mode.

For GitHub Actions, configure SODIACS_VENDOR_API_KEY under the protected scan
environment. The eventual publication workflow will use that same vendor API
key. Never make the vendor credential available to customer jobs. The
SODIACS_CUSTOMER_API_KEY setting/file is for the manual customer utility.
The simulation dashboard and terminal gateway do not mount these secrets.
Publication API calls and live dashboard event wiring are still pending.

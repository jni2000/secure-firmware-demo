# Secure firmware release integration starter

This is a reference scaffold, not a configured production deployment. The hosted dashboard is a browser-local simulation. All demo URLs, findings, signing receipts and release IDs are synthetic. The real SODIACS and PRiSM API specifications and credentials were not provided. Never interpret demo signatures as cryptographic signatures or upload demo evidence to production.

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
- Replace the illustrative HTTP paths, payloads and response schemas in ci/vendor_adapter.py using the real vendor specifications. If the report is a presigned URL on a separate host, implement an explicit download-origin allowlist and avoid forwarding API tokens there. Add idempotency, integrity checking, rate handling, artifact retention, and redacted event emission appropriate to the APIs.
- Build actual firmware from pinned commit before signing. Implement real signature validation (certificate chain, trusted roots, digest, algorithm/policy, timestamp, revocation as appropriate) and then publish using a verified manifest. Do not publish on a signature or approval mismatch.
- Connect the web dashboard to a trusted backend receiving signed GitHub webhooks, Jenkins job events and validated API events via SSE/WebSocket. Never expose vendor tokens or Jenkins credentials to the browser. Persist events/evidence by repository, branch, commit and run ID, using authenticated user approval and immutable audit logs.
- Real terminal: run an authenticated SSH gateway on your trusted network. Require authorization per destination, enforce host-key verification and session recording where appropriate. The browser should receive an authorized WebSocket terminal session; do not allow arbitrary IP access or store SSH keys in the dashboard.

The demo's high-severity and API-failure scenarios deliberately stop before signing. Actual thresholds and policy are organizational decisions.

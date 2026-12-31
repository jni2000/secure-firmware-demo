# Live push-triggered demo: jni2000/stm32-mw-mcuboot (main)

This is a local, separately named Jenkins pipeline for real SODIACS upload,
scan, poll and report retrieval, followed by the existing PRiSM signing adapter
after actual Jenkins approval. It does not replace the manual simulation job.
GitHub repository and demo repository are different. Keep the trusted integration
code in the local demo checkout; do not copy the vendor credentials or clients
into the public software repository. Never run firmware code with signing credentials.

## Why the outbound listener?

GitHub's hosted Actions runner cannot contact the Ubuntu machine's loopback
Jenkins endpoint. Because the software repository is public, do not register
a general-purpose self-hosted Actions runner on this machine. The push workflow
records an authenticated GitHub workflow run, without vendor or Jenkins secrets.
The local listener discovers completed successful runs through the GitHub API
and submits a parameterized build to local Jenkins. Jenkins independently verifies
the run ID, repository, branch, workflow, event and exact commit SHA,
fetches the pushed commit, and runs trusted demo code. Reports/signatures stay
in local Jenkins artifacts, not public Actions artifacts. The scan uses a Git
archive of the committed tree, not a build of the firmware; committed gitlinks
do not include submodule contents. The repository has a .gitmodules file. If
submodules must be distributed or scanned, define and test a new pinned dependency
archive format before enabling it; do not assume this source ZIP covers them.

## 1. Configure the existing local demo checkout

Apply the incremental live-trigger patch after the SODIACS key and PRiSM PKCS#12
patches (for signing). Run all commands as the usual Ubuntu user, from your
local demo checkout (the local folder may be called scure-firmware-demo or
secure-firmware-demo).

    chmod 600 runtime/config.json
    python3 integration/live/prepare.py --configure

This updates only github.account, repository, branch and user:
jni2000 / stm32-mw-mcuboot / main / jni2000. Other runtime settings are preserved.
The original is saved in runtime/config.json.pre-live-push (private). The
configuration remains in mode simulation for the original dashboard endpoints;
the live job is separate. Ensure jenkins.enabled is true and
jenkins.browser_url is the actual loopback Jenkins URL, e.g.
http://127.0.0.1:8080. The existing jenkins.api_url may be http://jenkins:8080
for the Docker dashboard. The listener uses browser_url on the host.
Ensure jenkins.approver is the exact Jenkins reviewer username (not GitHub user ID
unless it is also the Jenkins account). No approval is automated.

Use a fine-grained GitHub PAT with access to jni2000/stm32-mw-mcuboot and Actions:
Read, Contents: Read (metadata read is implicit). Store the token in the file
github.api_token_file references, normally runtime/secrets/github_api_token:

    umask 077
    nano runtime/secrets/github_api_token
    chmod 600 runtime/secrets/github_api_token

The listener needs the existing Jenkins API token at jenkins.api_token_file.
Generate a token in Jenkins for the configured user if you have not already.
The user needs Overall/Read and Job/Read + Job/Build on the live job; the
reviewer needs permission to act on the input (protect Jenkins, artifacts and
trusted job configuration from other users). Jenkins API-token authentication
does not require a CSRF crumb. No GitHub password or authenticator code is used.

Make sure the SODIACS vendor API key and tenant scan URL are configured, the
API accepts source ZIP upload, and your organization authorizes the upload.
For signing, apply the previous PKCS#12 patch and set all the PRiSM fields,
including actual vendor identity names, server root CA, client bundle password,
and ConfigPaths. Then explicitly opt into the live calls:

    python3 integration/live/prepare.py --stage --enable-upload --enable-signing

For a scan-only test, omit --enable-signing; the job retains scan evidence and
stops before approval/signing. No PRiSM credential is staged in that case.
The staging script copies only the required GitHub read token, SODIACS vendor
key, and (if enabled) PKCS#12 credentials/CA certificates into the private
runtime/live-credentials folder. No customer key, SSH key, or Jenkins API
token is copied. The staging folder is ignored by Git through /runtime/.
After credentials/config change, stop all live builds, stop Jenkins, delete
ONLY runtime/live-credentials, rerun --stage with desired opt-ins, then recreate
the Jenkins container. Do not remove runtime/secrets or the Jenkins volume.
The original config/credentials remain untouched; remove stale staged copies.
Never grant untrusted Jenkins jobs access to the staged folder or controller.

## 2. Start the Docker services with the live overlay

    docker compose -f compose.yaml -f compose.live.yaml up -d --build

This uses the existing Jenkins volume, adds Python 3 and python3-cryptography
to the Jenkins Docker image, and mounts trusted local integration code and staged
credentials read-only. No inbound external ports are opened. Use these two
Compose files together for future start/rebuild commands to preserve live mounts.
Check the run user and credential readability (no content displayed):

    docker compose -f compose.yaml -f compose.live.yaml exec -T jenkins id
    docker compose -f compose.yaml -f compose.live.yaml exec -T jenkins test -r /opt/firmware-live/config/config.json

By default Jenkins in the official image uses UID 1000. If the second command
fails because the Ubuntu UID differs, stop Jenkins, change ownership of only
runtime/live-credentials to the observed Jenkins UID/GID (keep 0700 directories,
0600 files) and restart. Don't relax the permissions or grant access to other
local accounts. For a host-installed Jenkins use a trusted agent, install git,
python3, python3-cryptography and provision equivalent read-only paths and
private credentials for its service user; the overlay targets the Docker setup.

## 3. Install the separate Jenkins job

Open http://127.0.0.1:8080. New Item → secure-firmware-live-release → Pipeline.
In Pipeline → Definition select Pipeline script. Paste the entire contents of
jenkins/Jenkinsfile.live, keep Groovy sandbox enabled, Save. The existing
secure-firmware-manual-demo job is unchanged and can still be used for simulation.
This is a demo with a trusted local Jenkins controller/executor. Do not use
the public source repo as the Jenkinsfile SCM or execute its scripts in the
credential-bearing job. Restrict job configuration and build/artifact access.

## 4. Initialize and start the listener BEFORE pushing the workflow

From the demo checkout:

    python3 integration/live/listen.py --init
    python3 integration/live/listen.py

Keep the second command running in a dedicated shell initially.
It polls every 60 seconds; use --interval 30 for a faster demo. Initialization
sets a UTC start point and skips earlier GitHub runs. State is persisted in
runtime/live-listener.json and protected with a process lock. A run ID is
queued at most once (including GitHub reruns); an uncertain POST is recorded
for manual reconciliation rather than silently retrying. Inspect Jenkins
queue/history if you see needs-reconciliation/submitting. Do not delete the
state to force repeats. The API query is bounded to 1000 runs since init;
this is for a low-volume demo, not an indefinitely retained production queue.
The listener can be restarted without repeating already-recorded runs. If
using a long-running service, preserve its private state and restart on token
rotation. A first 404 before installing the workflow is expected.

## 5. Add the sole workflow file to the SOFTWARE repository

In a separate developer checkout of jni2000/stm32-mw-mcuboot on main:

    mkdir -p .github/workflows
    cp /absolute/path/to/secure-firmware-demo/integration/live/secure-firmware-push.yml .github/workflows/secure-firmware-push.yml
    git add .github/workflows/secure-firmware-push.yml
    git commit -m "Trigger local secure firmware release on main pushes"
    git push origin main

Replace the path with your actual demo checkout. A push made while you are
on main triggers one signal for the pushed tip (multiple commits in one push
have one head SHA). Do NOT install the older push-to-jenkins.yml or
secure-release.yml in this public repo for this mode; they represent the
previous hosted-signing design. The new workflow has no repository secrets.
Keep Actions enabled and main protected/trusted. In Actions you should see
"Secure firmware push signal". No external Jenkins access is required.

## 6. Verify end-to-end

- The listener prints the verified GitHub run ID, SHA and Jenkins queue ID.
- Jenkins starts secure-firmware-live-release; verifies the run, fetches the
  exact SHA over HTTPS, uses git archive (not untracked edits or .git metadata),
  creates/uploads a SODIACS package, checks its checksum, starts the scan,
  polls to completion, downloads vulnerability JSON/PDF, SBOM and VEX, and
  archives these with an evidence index, upload and scan receipts.
- Review actual reports in the Jenkins build Artifacts (and the dashboard's
  Live push-triggered release panel). The policy still requires zero critical
  and high findings; otherwise the job stops with artifacts saved.
- With signing enabled, the authorized Jenkins reviewer approves the exact
  reviewed scan-index SHA-256. A newer main head before signing stops the job.
  The client calls PRiSM signature-over-hash for the SODIACS software checksum
  and report hashes when release.sign_scan_report is true; saves responses.
- The existing publication gate deliberately fails with PUBLICATION_BLOCKED
  because independent signature verification and the SODIACS write/publish
  contract are not yet implemented. No actual publication, release notification,
  or customer Git/build activity is inferred.
- The dashboard remains at http://127.0.0.1:8088. Its new separate live panel
  polls the latest started live Jenkins build, shows a fixed set of stage
  statuses and redacted API method/path/status events, and links to Actions,
  Jenkins, and archived reports. It does not display the raw API log or secret
  data. Queue and older build history are available in Jenkins itself. The
  original demo controls and customer indicator remain separately marked
  simulation; live customer status remains not published. Both SSH terminals
  remain manual.

No live endpoints were called as part of delivering the patch; use authorized
staging tenants first. This design keeps upload/scan/signing in local Jenkins,
not on a GitHub-hosted worker. The GitHub Action is the push signal; the local
listener is the ingress bridge. This is intentional for a localhost Jenkins and
public firmware repository.

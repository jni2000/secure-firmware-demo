# Live push-triggered demo: configurable GitHub repository and branch

**For upgrading or switching repositories, see [README-repository-switching.md](../../README-repository-switching.md).** That guide supersedes earlier fixed-target setup instructions.

This is a local, separately named Jenkins pipeline for real SODIACS upload,
scan, poll and report retrieval, followed by the existing PRiSM signing adapter
after actual Jenkins approval. It does not replace the manual simulation job.
GitHub repository and demo repository are different. Keep the trusted integration
code in the local demo checkout; do not copy the vendor credentials or clients
into the public software repository. Never run firmware code with signing credentials.

## Why the outbound listener?

GitHub's hosted Actions runner cannot contact the Ubuntu machine's loopback
Jenkins endpoint. Whether the software repository is public or private, do not register
a general-purpose self-hosted Actions runner on this machine. The push workflow
records an authenticated GitHub workflow run, without vendor or Jenkins secrets.
The local listener discovers completed successful runs through the GitHub API
and submits a parameterized build to local Jenkins. Jenkins independently verifies
the run ID, repository, branch, workflow, event and exact commit SHA,
fetches the pushed commit, and runs trusted demo code. Reports/signatures stay
in local Jenkins artifacts, not public Actions artifacts. The scan uses a Git
archive of the committed tree, not a build of the firmware; committed gitlinks
do not include submodule contents. If the selected repository has submodules and they must be distributed or scanned, define and test a new pinned dependency
archive format before enabling it; do not assume this source ZIP covers them.

## 1. Configure the existing local demo checkout

Apply the incremental live-trigger patch after the SODIACS key and PRiSM PKCS#12
patches (for signing). Run all commands as the usual Ubuntu user, from your
local demo checkout (the local folder may be called scure-firmware-demo or
secure-firmware-demo).

    chmod 600 runtime/config.json
    python3 integration/live/prepare.py --configure

Set github.account, repository, branch, user and api_token_file in
runtime/config.json to the desired target before running this command.
--configure validates the selection without changing it. The original
configuration remains in mode simulation for the original dashboard endpoints;
the live job is separate. Ensure jenkins.enabled is true and
jenkins.browser_url is the actual loopback Jenkins URL, e.g.
http://127.0.0.1:8080. The existing jenkins.api_url may be http://jenkins:8080
for the Docker dashboard. The listener uses browser_url on the host and the fixed internal
http://jenkins:8080 api_url in Compose.
Ensure jenkins.approver is the exact Jenkins reviewer username (not GitHub user ID
unless it is also the Jenkins account). No approval is automated.

Use a fine-grained GitHub PAT with access to the configured repository and Actions:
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
After signing/vendor credentials change, stop the listener and all live builds, stop Jenkins, delete
ONLY runtime/live-credentials, rerun --stage with desired opt-ins, then recreate
the Jenkins container. Do not remove runtime/secrets or the Jenkins volume.
The original config/credentials remain untouched; remove stale staged copies.
Never grant untrusted Jenkins jobs access to the staged folder or controller.

## 2. Start the four Docker services with the live overlay

Stop any standalone listener (Ctrl+C in its terminal) before migrating.
Prepare the listener as the same Ubuntu user that originally ran it:

    python3 integration/live/prepare_listener.py

On a BRAND-NEW installation with no previous listener state, use
`prepare_listener.py --init` instead, once before the first firmware push.
Never use --init to migrate an initialized listener.

The script also creates the private runtime/listener-status directory,
mounted writable into the listener and read-only into the dashboard. It
contains only a bounded, sanitized status snapshot (not the deduplication
ledger, credentials or Docker socket).

The script takes the original process lock before atomically moving
`runtime/live-listener.json` into `runtime/listener-state/live-listener.json`.
It preserves all existing queued, submitting and needs-reconciliation records
and the original start time. It stages a minimal private configuration and
only the GitHub read token and Jenkins API token in runtime/listener-credentials.
Neither runtime/config.json nor the full runtime/secrets directory is mounted.
The service uses the same host UID/GID as the state/credential owner; check the
reported UID/GID and set the existing LOCAL_UID and LOCAL_GID entries in .env
accordingly (do not overwrite other .env settings).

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

## 4. Operate the containerized listener BEFORE pushing the workflow

The Compose `listener` service starts automatically with the live overlay.
It runs unprivileged, with a read-only image and credential mount, a single
writable state directory, no Docker socket and no published network port.
It reaches GitHub outbound over HTTPS and Jenkins over the Compose network.
It performs a read-only check that the live Jenkins job is buildable before
polling GitHub, and waits if Jenkins is restarting or its job is unavailable.
A failed or uncertain enqueue is still recorded for manual reconciliation
rather than silently retried. GitHub run IDs remain deduplicated across
container rebuilds and restarts.

    docker compose -f compose.yaml -f compose.live.yaml logs -f listener
    docker compose -f compose.yaml -f compose.live.yaml stop listener
    docker compose -f compose.yaml -f compose.live.yaml start listener

To add the listener to an already-running three-service deployment:

    LOCAL_UID=$(id -u) LOCAL_GID=$(id -g) docker compose -f compose.yaml -f compose.live.yaml up -d --build --no-deps listener

Set LISTENER_INTERVAL_SECONDS=30 in .env for a 30-second poll interval (allowed
15–3600 seconds; default 60), and recreate the listener to apply the change.

For token rotation or same-target config changes, stop the listener container, update the
original runtime/config.json or referenced token files, run
`python3 integration/live/prepare_listener.py` again (without --init), then
recreate only the listener to attach the new staged directory:

    docker compose -f compose.yaml -f compose.live.yaml up -d --no-deps --force-recreate listener

For a repository or branch switch, follow the root repository-switching guide, including stopping/draining Jenkins, restaging both credential directories, and using --switch-target. Preserve runtime/listener-state and its private permissions. Do not remove it
or use --init to force repeats. Saved ambiguous submissions must be reconciled
against Jenkins history/queue before manual retry. The API query remains
bounded to 1000 runs since init; this is a low-volume demo, not a production
queue. If using the standalone listener temporarily, stop the container first;
the updated host CLI automatically uses the migrated state and same process
lock. Never run an old listener script against a different copy of the state.

### Live dashboard

The dashboard defaults to Live. Its GitHub & listener panel shows readiness,
poll interval, last successful poll, previously recorded/skipped run counts
and recent listener events. The live Jenkins and API windows show allowlisted
stage markers, HTTP methods/routes/statuses and archived report links from the
latest real build, with a link to the full Jenkins console. The dashboard
does not receive raw Jenkins logs or vendor credentials. A stale heartbeat
is identified as such, not shown as connected. Scan-only stops are identified
explicitly; the real customer notification stays pending/blocked because
verification and publication are not implemented. Simulation is a separate
view behind the mode switch. Switching views does not start or stop any job
or listener, or reload either SSH terminal.

To upgrade an existing four-service installation to the new dashboard,
stop listener, apply the patch, rerun prepare_listener.py without --init to
create the status mount while preserving the original run IDs, then rebuild
and recreate only dashboard and listener:

    docker compose -f compose.yaml -f compose.live.yaml stop listener
    python3 integration/live/prepare_listener.py
    LOCAL_UID=$(id -u) LOCAL_GID=$(id -g) docker compose -f compose.yaml -f compose.live.yaml up -d --build --force-recreate --no-deps dashboard listener

No Jenkins job definition, PRiSM staging or terminal configuration change is
required. The input config mode remains simulation for the protected
synthetic POST endpoint; Live is a read-only dashboard view. Both fixed job
names are accepted in jenkins.job, but the synthetic start button can never
trigger the live job.

## 5. Add the sole workflow file to the SOFTWARE repository

In a separate developer checkout of the configured software repository on the configured branch:

    mkdir -p .github/workflows
    cp /absolute/path/to/secure-firmware-demo/integration/live/secure-firmware-push.yml .github/workflows/secure-firmware-push.yml
    git add .github/workflows/secure-firmware-push.yml
    git commit -m "Trigger local secure firmware release on pushes"
    git push origin HEAD

Replace the path with your actual demo checkout. A push made while you are
on the configured branch triggers one signal for the pushed tip (multiple commits in one push
have one head SHA). Do NOT install the older push-to-jenkins.yml or
secure-release.yml in this public repo for this mode; they represent the
previous hosted-signing design. The new workflow has no repository secrets.
Keep Actions enabled and the selected branch protected/trusted. The portable workflow can emit signals on any branch; the listener accepts only the configured branch. In Actions you should see
"Secure firmware push signal". No external Jenkins access is required.

## 6. Verify end-to-end

- The listener prints the verified GitHub run ID, SHA and Jenkins queue ID.
- Jenkins starts secure-firmware-live-release; verifies the run, fetches the
  exact SHA over authenticated HTTPS (including private repositories), uses git archive (not untracked edits or .git metadata),
  creates/uploads a SODIACS package, checks its checksum, starts the scan,
  polls to completion, downloads vulnerability JSON/PDF, SBOM and VEX, and
  archives these with an evidence index, upload and scan receipts.
- Review actual reports in the Jenkins build Artifacts (and the dashboard's
  Live push-triggered release panel). The policy still requires zero critical
  and high findings; otherwise the job stops with artifacts saved.
- With signing enabled, the authorized Jenkins reviewer approves the exact
  reviewed scan-index SHA-256. A newer configured branch head before signing stops the job.
  The client calls PRiSM signature-over-hash for the SODIACS software checksum
  and report hashes when release.sign_scan_report is true; saves responses.
- The existing publication gate deliberately fails with PUBLICATION_BLOCKED
  because independent signature verification and the SODIACS write/publish
  contract are not yet implemented. No actual publication, release notification,
  or customer Git/build activity is inferred.
- The dashboard remains at http://127.0.0.1:8088. Its new separate live panel
  polls the latest started live Jenkins build only if it matches the selected repository and branch, shows a fixed set of stage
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

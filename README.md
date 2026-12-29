# Secure Firmware Release Control — Ubuntu + Jenkins
Version 2.0.0-ubuntu

Deploy the dashboard and a real local Jenkins controller together on one Ubuntu development machine. The original browser-only demo remains available; an additional **Local Jenkins controller** panel triggers the fixed Jenkins demo job and streams its actual console output and stage status through a narrow server-side API.

**Important:** This is a development/demo environment. The Jenkins job actually runs in Jenkins, including its manual input gate. GitHub push, SODIACS scanning/publishing, PRiSM signing, and the embedded SSH terminal remain synthetic. No real firmware is scanned, signed, accessed through SSH, or published. The real-vendor starter in `integration/` is intentionally incomplete and fails closed before signing/publishing.

## Architecture

```text
Ubuntu machine
  Browser
    localhost:8088  -> dashboard container / Python service
                          -> authenticated Jenkins REST API
    localhost:8080  -> Jenkins controller (approval in Jenkins)
                          -> secure-firmware-demo Pipeline job
                          -> simulated scan / sign / publish stages
  runtime/config.json      -> read-only configuration
  runtime/jenkins-secrets/  -> read-only Jenkins API token mount
  runtime/secrets/          -> host-only future vendor/GitHub/SSH material
  Docker named volume      -> persistent Jenkins jobs, history, credentials
```

Separate containers keep the two services independently upgradeable and isolate the Jenkins data volume. No Docker daemon socket, privileged containers or SSH keys are mounted. Both published ports are loopback-only by default. This package does not alter Jenkins's setup wizard, authentication, CSRF protection or script security.

## 1. What you need

- An Ubuntu machine with Docker Engine and Docker Compose v2 for container deployment. Follow your organization's approved installation procedure.
- A modern browser.
- Internet access or an approved registry mirror for the first image pull/build and Jenkins plugins. The Jenkins job itself needs no external API access.
- For the native dashboard option, Python 3.9+ (no pip packages).
- Available local ports 8080 (Jenkins) and 8088 (dashboard). You can change the host ports if needed.

## 2. Prepare JSON configuration

Extract the ZIP and open a terminal in the `secure-firmware-ubuntu` directory.

```sh
./setup.sh
nano runtime/config.json
```

If the ZIP extractor did not preserve execute permissions:

```sh
sh setup.sh
```

The setup script copies `config.example.json` into `runtime/config.json`, creates private directories and an empty Jenkins API token file, and sets UID/GID in `.env` so the dashboard can read only the intended mounted files as your non-root Ubuntu user. It does not overwrite an existing config/token.

### Configuration reference

| JSON section | Fields | Effect in this release |
|---|---|---|
| github | account, repository, branch, user, ssh_key_file, api_token_file, known_hosts_file | Repository and branch drive both demos; user shown in configuration; secrets reserved for live integration |
| prism | api_base_url, client_id, client_secret_file, api_token_file | Example endpoint appears in simulated API trace; secret references reserved |
| sodiacs | scan_api_base_url, publish_api_base_url, client_id, client_secret_file, scan_token_file, publish_token_file | Example scan/publish endpoints appear in simulated API trace; secret references reserved |
| development | host_label, ip, ssh_port, ssh_user, ssh_key_file, known_hosts_file | Display and simulated terminal configuration only |
| jenkins | enabled, api_url, browser_url, job, user, api_token_file, approver | Real local Jenkins connection; only the fixed `secure-firmware-demo` job is allowed |
| release | reviewer_label, sign_scan_report | Reviewer display label and optional scan report signing in simulation |
| dashboard | allowed_hosts, allowed_origins | Local Host and Origin allowlists for the dashboard API |

The supplied example is valid JSON. Keep `mode` set to `simulation`. Any other mode is rejected because live vendor contracts are not implemented. URL fields must not contain embedded credentials, queries or fragments.

For example, edit the GitHub/account and development fields to your actual values:

```json
{
  "github": {
    "account": "your-company",
    "repository": "firmware-project",
    "branch": "main",
    "user": "your-github-user",
    "ssh_key_file": "secrets/github_ssh_key",
    "api_token_file": "secrets/github_api_token",
    "known_hosts_file": "secrets/github_known_hosts"
  },
  "development": {
    "host_label": "ubuntu-dev",
    "ip": "192.168.1.100",
    "ssh_port": 22,
    "ssh_user": "developer",
    "ssh_key_file": "secrets/development_ssh_key",
    "known_hosts_file": "secrets/development_known_hosts"
  }
}
```

This excerpt is not the complete configuration file. Edit the existing sections in the full `runtime/config.json` instead of replacing it with this excerpt. For the same Ubuntu machine, the development IP can be that machine's LAN IP or loopback for display purposes. The embedded terminal does not initiate a real SSH session.

### Credential handling

**Never put actual tokens, passwords, private keys, or client secrets directly into JSON, Git, a Dockerfile, a Docker image, or browser storage.** Use the file references in the configuration. Create the referenced files with your secure editor or approved secret manager; keep them private (`chmod 600` or `400`). Do not put secrets in terminal commands that could enter shell history.

The only credential read by the dashboard is the Jenkins API token under `runtime/jenkins-secrets/`. That directory is mounted read-only. GitHub, PRiSM, SODIACS and development SSH credential references are deliberately reserved; their `runtime/secrets/` directory is **not mounted** into either container. In Docker, the dashboard's credential status will show those files as unavailable/not mounted even if they exist on the Ubuntu host. This is intentional isolation, not a missing dependency. For real deployment, import only the needed credentials to the appropriate trusted Jenkins or GitHub credential store; do not share all secrets with the web server. Never disable SSH host-key checking.

Keep the generated `runtime/` directory and `.env` out of source control and backups that aren't approved for secret material. The ZIP contains no actual keys or tokens.

## 3. Choose a Jenkins deployment

### A — Recommended: Jenkins included in Docker Compose

Leave the JSON Jenkins section at:

```json
{
  "enabled": true,
  "api_url": "http://jenkins:8080",
  "browser_url": "http://127.0.0.1:8080",
  "job": "secure-firmware-demo",
  "user": "demo-operator",
  "api_token_file": "jenkins-secrets/api_token",
  "approver": "demo-operator"
}
```

The actual Jenkins username/approver must match real Jenkins users (see step 4).

Start both services:

```sh
docker compose up --build -d
docker compose ps
```

- Dashboard: http://127.0.0.1:8088
- Jenkins: http://127.0.0.1:8080

On first start Jenkins may take several minutes to initialize. Open Jenkins and complete its normal setup wizard. The initial unlock password is in the persistent Jenkins home. Retrieve it only on your trusted local terminal:

```sh
docker compose exec jenkins cat /var/jenkins_home/secrets/initialAdminPassword
```

Follow Jenkins's official setup process, install trusted required plugins if prompted, and create an administrative account. The custom image uses `jenkins/jenkins:lts-jdk21` with Pipeline, Git and credential-binding plugins. A startup initialization script attempts to create `secure-firmware-demo` exactly once and leaves existing jobs untouched. If the job is not visible, follow the manual creation steps below; do not disable any Jenkins security checks.

### B — Existing Jenkins installed on the Ubuntu host

If you already installed Jenkins directly on Ubuntu, change `jenkins.api_url` and `jenkins.browser_url` to `http://127.0.0.1:8080` (or your own local Jenkins URL). Do **not** start the bundled Jenkins service.

Use the host-Jenkins-only Compose file, Linux host networking and a loopback-only dashboard listener:

```sh
docker compose -f compose.host-jenkins.yaml up --build -d
```

Or run the dashboard natively without Docker:

```sh
python3 serve.py --config runtime/config.json
```

For an existing Jenkins controller, install the Pipeline plugin through its approved plugin management procedure. Create the demo job manually:

1. Sign in to Jenkins with a user authorized to create a Pipeline.
2. New Item → name `secure-firmware-demo` → Pipeline.
3. In Pipeline definition select Pipeline script, copy the content of `jenkins/Jenkinsfile.demo`, and save.
4. If the first build does not yet show parameters, start one simulated build using the default values and approve or abort it in Jenkins. The Pipeline will register its parameters for subsequent builds. If your Jenkins policy requires review of script approvals, review them; do not disable the sandbox.

The native Python process runs as your Ubuntu user, so it should be run in a trusted single-user environment. Prefer the Docker option if you want the stronger credential mount separation.

## 4. Configure authenticated local Jenkins access

The dashboard does not embed the Jenkins password or try to bypass login.

1. In Jenkins, create/use a dedicated user permitted to read and build only the demo job. For a quick local demo, use your own Jenkins test user; for a shared environment use narrowly scoped accounts and job permissions.
2. In that user's Jenkins profile Security/Configure section, generate an API token. API tokens work with Jenkins' normal CSRF protections; do not turn them off.
3. Set `jenkins.user` in `runtime/config.json` to the exact username. Set `jenkins.approver` to the Jenkins account or authorized group that will approve the manual input gate (the approver may be a separate person from the trigger account).
4. Save only the token itself (one line, no quotes) to the referenced file using a secure editor:

```sh
nano runtime/jenkins-secrets/api_token
chmod 600 runtime/jenkins-secrets/api_token
```

5. After any configuration change, recreate the dashboard container so it sees the current JSON file (important after editors atomically replace files):

```sh
docker compose up -d --force-recreate dashboard
```

For the host-Jenkins-only variant use `docker compose -f compose.host-jenkins.yaml up -d --force-recreate dashboard`; for native Python, stop/restart the server.

6. Reload the dashboard. Click **Configuration status** to see redacted metadata and file presence. Click **Check connection** in the Local Jenkins panel. If successful, the status is Connected.

Jenkins official references:
- Docker installation: https://www.jenkins.io/doc/book/installing/docker/
- Remote Access API: https://www.jenkins.io/doc/book/using/remote-access-api/
- CSRF Protection: https://www.jenkins.io/doc/book/security/csrf-protection/
- Groovy Hook Scripts: https://www.jenkins.io/doc/book/managing/groovy-hook-scripts/

## 5. Demonstrate the pipeline

### Actual Jenkins controller, simulated release operations

On the dashboard, locate **Local Jenkins controller** and choose a scenario:

- Normal release: actual Jenkins stage execution, simulated vendor interactions, actual Jenkins approval.
- High severity: Jenkins fails at scan policy, before the approval/signing/publish stages.
- API failure: Jenkins simulates a failed service call and retry, then stops.

Click **Start Jenkins demo**. Watch the actual queue item, build number, stage markers and Jenkins console log. When the build reaches the real human input gate, click **Open current build** and sign in to Jenkins as an authorized reviewer; approve or abort the input there. The dashboard continues polling the local Jenkins controller until the build finishes.

The Jenkins job does not perform a real GitHub push, call any vendor, create a genuine signature, or upload firmware. Jenkins build history and job config persist in the Jenkins named volume. The dashboard's monitoring map is in server memory; it is lost if the dashboard server restarts. In that case inspect the job in Jenkins. Only one in-flight build is tracked by the bridge, and the job also disables concurrent builds.

### Existing browser-only simulation

Use **Run demo pipeline** and the original panels for interactive source edits, simulated git commands, rich API request/response traces, report downloads, approval in the dashboard, and synthetic evidence/signature/publish receipts. The JSON file seeds repository, branch, development machine, vendor endpoint labels and signing policy on initial load. This original mock workflow runs independently of the actual Jenkins demo job; approval and artifacts do not transfer between these runs.

Browser settings are not written back to the host JSON. Changes to simulated settings are session-only; to set durable defaults and the real Jenkins demo parameters edit `runtime/config.json` and restart/recreate the dashboard. The local Jenkins scenario is chosen in its own panel.

## 6. Ports, remote access, and stopping

Default bindings are localhost only because the demo is intended for one user. If you are administering Ubuntu from another workstation, keep both services bound to loopback and use an authorized SSH tunnel:

```sh
ssh -N -L 8088:127.0.0.1:8088 -L 8080:127.0.0.1:8080 user@your-ubuntu-host
```

Then open the same localhost URLs on your workstation. For changing dashboard port, update the Compose host port and the exact allowed origins in the JSON. For changing the Jenkins published host port, update the Compose host port and `jenkins.browser_url`; keep `jenkins.api_url` using the container's internal port when both are deployed via Compose.

Use trusted HTTPS and an authenticated reverse proxy if exposing the dashboard to others. This demo does not implement its own user login or multi-user authorization. Host and Origin checks are additional local request guards, not user authentication. The Python server and container must not be exposed directly to an untrusted network. Browser Web Crypto requires a secure context (localhost or trusted HTTPS).

```sh
docker compose logs -f dashboard jenkins
docker compose down
```

The Jenkins volume persists after `down`. Do not use volume-removal flags unless intentionally deleting all Jenkins data and you have a verified backup.

## 7. Real vendor integration — next phase

See `integration/README.md`, `integration/Jenkinsfile`, `integration/.github/workflows/`, and `integration/ci/vendor_adapter.py`. They are separate examples for a real protected GitHub-to-Jenkins release process. The mock Jenkins job is not the live-release job; do not put production credentials into the mock job. Replace illustrative REST contracts with verified API documents, implement real builds and artifact validation, signed report bindings, authenticated approvals and real PRiSM cryptographic signature verification. Enable publication only once all gates have been tested.

The actual vendor-specific credentials, signing metadata and request/response schemas have not been supplied. Reserve paths in JSON for them; when integrating, put credentials into the appropriate secure Jenkins/GitHub stores (and vendor client configuration with least privilege), not into the dashboard's browser. Use separate SODIACS scan and publish tokens when supported.

A real web terminal needs a server-side SSH gateway that authorizes the user and allowed machine, verifies host keys, limits access to authorized accounts and streams an authenticated session. The supplied development IP and SSH settings are not connected to a terminal gateway. No real arbitrary shell is exposed.

## 8. Test or troubleshoot

```sh
python3 tests/smoke_test.py
python3 tests/test_bridge.py
node tests/test-demo.cjs
```

The Python smoke test checks serving assets. The bridge tests use a fake local Jenkins HTTP server to verify credentials are not returned and validate queue/build/status parsing, same-origin request checks and credential file permission checks. The Node test checks the browser simulation logic using a DOM stub.

If Jenkins setup or token access fails, check `docker compose logs jenkins`, confirm the fixed job and API permissions, and use Check connection. If an active build is not reflected after a server restart, open Jenkins and inspect the job directly; do not blindly retry. A failed POST may have queued a build if Jenkins did not return its expected queue response. Verify the controller before retrying.

Runtime verification in the generation environment: the Python server, simulated workflow logic, and bridge tests passed. Docker and a full Jenkins runtime build were unavailable in that environment; first container startup, plugin installation and the real Jenkins UI/input flow must be validated on your Ubuntu machine.

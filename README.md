# Secure Firmware Release Control — manual Git terminal patch
Version 2.1.0-manual-git (patch against secure-firmware-ubuntu.zip / v2.0)

This edition intentionally replaces the old browser-only source editor, simulated Git commands, and synthetic package/build automation. It is for a demonstration using **your own software repository** and manual Git actions in two real remote shells.

- Developer manually edits software and executes Git commit/push in the developer SSH session.
- After verifying the push yourself, enter the actual full commit SHA in the dashboard and explicitly start the real local Jenkins demo job.
- Jenkins simulates the SODIACS scan, waits for actual Jenkins approval, simulates PRiSM signing and publication, and records a SHA-bound customer notification marker.
- A simple notification indicator immediately above the customer terminal turns green only when the monitored Jenkins run reports SUCCESS, completed publish and notification stages, and a matching commit marker. **No email is sent.**
- Customer manually clones or pulls/fetches from the real GitHub repository in the separate SSH session, verifies/checks out the indicated commit and manually runs the software project's own build commands. The dashboard does not run Git, download, edit, compile or build anything on either host.
- The customer can confirm the actual retrieved commit and attest that the manual build completed. These are operator-reported statuses, not independently verified Git or image build results.

**Important limits:** The vendor contract adapter is still not implemented for real PRiSM signing and SODIACS publication. Publication and notification in this demo are explicitly synthetic. Actual GitHub Actions monitoring/push event ingestion is not wired to the fixed demo job; start it manually using the reported SHA after your push. The separate `integration/` templates from v2 are retained as the future live pipeline scaffold; that adapter deliberately fails closed pending real APIs. Nothing provisions, modifies or pushes your own software repository automatically.

## Apply the patch

If you extracted the v2 package into your local `scure-firmware-demo` Git repository, open a terminal in that repository's root (where `compose.yaml`, `config.example.json`, and `web/` exist). Commit or stash your local changes before applying. Download the patch outside the repo:

```sh
cd ~/scure-firmware-demo
git status
git apply --check /path/to/secure-firmware-manual-git.patch
git apply /path/to/secure-firmware-manual-git.patch
git status
```

Do not apply over the later customer-v3 ZIP: this patch was generated and checked against the exact v2 `secure-firmware-ubuntu.zip`. If the check fails, do not force apply; inspect the differences and preserve your current code.

### Existing v2 configuration and Jenkins volume

If you already created `runtime/config.json`, migrate it before recreating services:

```sh
python3 migrate_manual_config.py runtime/config.json
sh setup.sh
nano runtime/config.json
```

If you are starting fresh, just run `sh setup.sh` and edit the JSON. The migration preserves other settings and creates a private `config.json.pre-manual` backup. It switches the fixed Jenkins job name and changes the old development key/known-host references to the isolated terminal directory. It deliberately does not copy keys or other secret files automatically. Preserve the existing Compose project name, `.env`, `runtime/` and Jenkins named volume on upgrades. Back them up before changes; never run volume removal just to upgrade.

## Topology on Ubuntu

The deployment has three services in the same Compose project:

| Service | Host port | Purpose |
|---|---|---|
| dashboard | 127.0.0.1:8088 | Release tracking, notification, two terminal iframes |
| jenkins | 127.0.0.1:8080 | Persistent Jenkins demo controller |
| terminal-gateway | 127.0.0.1:8090 | Host-networked Ubuntu/Linux gateway with real OpenSSH PTYs |

The gateway container uses Linux host networking specifically to connect to your same-machine SSH service via 127.0.0.1. It binds **IPv4 loopback only**, never the LAN. The dashboard and Jenkins ports are also loopback-only. The gateway does not have a Docker socket or mount of the host filesystem. It mounts only JSON and `runtime/terminal-secrets/`, not GitHub, vendor or Jenkins credentials. Terminal sessions must be explicitly unlocked with a local token and use fixed configured SSH hosts and identities, strict host-key verification, no local shell interpolation, and no SSH agent forwarding. One active session per role, with a one-hour session limit; disconnect closes the local SSH client. Software/user jobs independently launched on the host may continue per their own process/session behavior.

This is an authorized single-user lab architecture, **not a secure multi-user production terminal product**. The two terminal roles use the same local gateway unlock token in this demo, so the operator can use both; use distinct OS accounts and separate credential scopes. Any person with the unlock token and browser access may use the configured SSH accounts; do not expose these services to an untrusted network. For remote administration, use an authenticated SSH tunnel.

## Configure the two real SSH sessions

On your Ubuntu machine ensure OpenSSH server is installed and running, and both intended login accounts are authorized on the machine (or on the two configured hosts). If handling package installation/sshd setup, follow your site's approved Ubuntu procedure. Use non-root accounts with only required filesystem and Git permissions. You may use the same physical host and distinct users/worktrees initially, or the same authorized account with two separate clone directories. These are SSH login users, which need not equal your GitHub username.

In `runtime/config.json` set:

```json
"development": {
  "host_label": "ubuntu-dev",
  "ip": "127.0.0.1",
  "ssh_port": 22,
  "ssh_user": "developer",
  "ssh_key_file": "terminal-secrets/developer_key",
  "known_hosts_file": "terminal-secrets/developer_known_hosts"
},
"customer": {
  "host_label": "ubuntu-customer",
  "ip": "127.0.0.1",
  "ssh_port": 22,
  "ssh_user": "customer",
  "ssh_key_file": "terminal-secrets/customer_key",
  "known_hosts_file": "terminal-secrets/customer_known_hosts"
},
"terminal_gateway": {
  "enabled": true,
  "browser_url": "http://127.0.0.1:8090",
  "access_token_file": "terminal-secrets/access_token"
}
```

This excerpt has no enclosing object; edit those sections within the supplied full JSON. If running the gateway natively, the same host configuration applies. Both GitHub account and repository fields should identify **your actual software repository**, not necessarily the `scure-firmware-demo` dashboard code repository. Set the branch and GitHub user as appropriate.

Supply the two dedicated SSH login private keys at the configured paths, using keys and public-key enrollment authorized by the host account owner. Verify and install each host's actual SSH public host key in its corresponding known_hosts file (standard OpenSSH known_hosts format; use bracketed host:port for nonstandard ports). Verify a new host key through an independent trusted channel; do not disable checking or blindly trust network scans. The gateway uses BatchMode and no password/passphrase prompt; use dedicated login keys compatible with your organization's unattended key policy, not your personal GitHub key and not a key whose passphrase was stripped. Key permissions must be 0600 or 0400, with no symlinks. If your policy requires an agent or certificate with other authentication, this implementation needs that approved adaptation.

```sh
chmod 600 runtime/terminal-secrets/developer_key runtime/terminal-secrets/developer_known_hosts
chmod 600 runtime/terminal-secrets/customer_key runtime/terminal-secrets/customer_known_hosts
```

Test the two exact SSH login profiles from Ubuntu before starting the gateway, using the verified known_hosts files:

```sh
ssh -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$PWD/runtime/terminal-secrets/developer_known_hosts" -i "$PWD/runtime/terminal-secrets/developer_key" developer@127.0.0.1
```

Use the analogous customer paths/account. Exit the test sessions. The SSH remote login account must have its own authorized GitHub access (configured on the Ubuntu host, not forwarded from the gateway). Configure GitHub authentication separately for the developer who can push and the customer who should only have appropriate read access. The gateway SSH keys provide host login, not GitHub authentication.

`setup.sh` creates a random private gateway access token (mode 0600). Retrieve it locally only when entering the unlock field:

```sh
cat runtime/terminal-secrets/access_token
```

Do not commit, paste into chat, share, or embed that secret in configuration or URLs. In the browser, enter the token into the separate terminal unlock forms. Tokens are not saved in browser storage or logged; they authorize opening the fixed SSH profile. Keep the browser machine and host trusted.

## Start / rebuild

Docker Engine and Compose v2 on Ubuntu/Linux are needed. First build downloads pinned xterm.js and addon package versions, aiohttp and distribution SSH client packages. Review dependencies according to your organization's policy.

```sh
docker compose up --build -d
docker compose ps
```

Open http://127.0.0.1:8088 (dashboard). Open Jenkins at http://127.0.0.1:8080 and terminal gateway at http://127.0.0.1:8090/terminal/developer or /terminal/customer if you prefer standalone terminals. The xterm.js assets are served locally by the gateway, not a CDN.

If you already installed Jenkins directly on Ubuntu, edit both Jenkins URLs in config to http://127.0.0.1:8080 and instead run:

```sh
docker compose -f compose.host-jenkins.yaml up --build -d
```

If editing JSON or keys, close active sessions and recreate affected services with the appropriate Compose file. A configuration bind mounted as a single file may not see atomic editor replacements until container recreation.

## Jenkins setup

The image keeps usual Jenkins authentication, setup wizard, CSRF and script security. The new init hook creates a distinct `secure-firmware-manual-demo` job without replacing your original `secure-firmware-demo` job. If necessary, open Jenkins, make a new Pipeline item with exactly the new job name, and paste `jenkins/Jenkinsfile.demo`. Run once using a valid SHA if parameters need to register. No real software gets scanned/signed/published by this job.

When setting up a new controller, retrieve its initial unlock password only in your local trusted terminal:

```sh
docker compose exec jenkins cat /var/jenkins_home/secrets/initialAdminPassword
```

Complete normal setup. Create a narrowly scoped Jenkins user authorized to read/build the fixed demo job, generate its API token, set `jenkins.user` / `jenkins.approver` in JSON and store the token as `runtime/jenkins-secrets/api_token` (mode 0600). The API uses token authentication; do not disable CSRF. Recreate the dashboard and check connection.

## Demonstration walkthrough

1. In **Developer terminal**, unlock and connect SSH. Confirm a real remote shell prompt. Work on your actual software project. Make your changes, then manually execute the appropriate Git commands, for example:
   ```sh
   git status
   git add .
   git commit -m "Update firmware"
   git push origin main
   git rev-parse HEAD
   ```
   Use your configured branch instead of main if different. Do not run these commands in the dashboard code repository by accident.
2. Enter the full 40-character SHA in **GitHub push confirmation**, then click **Start Jenkins scan demo**. Review the GitHub repository in its own tab if desired. The SHA is asserted by the operator, not independently verified by the dashboard.
3. The actual Jenkins controller runs synthetic scan/poll/sign/publish steps. Review the approval gate in Jenkins with the configured approver. The dashboard polls real job output, including synthetic API trace markers. Failure or rejected approval does not produce a ready notification.
4. After a successful monitored demo run, the green **Approved demo release available for customer** indicator appears immediately above the customer terminal with the reported release SHA. No email, customer download, build or SSH command is triggered by the indicator.
5. Unlock the **Software customer terminal** separately. In a separate authorized customer workspace, manually clone if needed or fetch/pull your real project. Use the release SHA rather than assuming the current branch tip matches:
   ```sh
   git fetch origin
   git checkout --detach APPROVED_COMMIT_SHA
   git rev-parse HEAD
   ```
   Replace APPROVED_COMMIT_SHA with the full indicated commit. For a fresh clone, use the actual GitHub repository URL from the dashboard. Run your software's real image-build instructions manually (no assumed Makefile or Docker commands are supplied).
6. Confirm the retrieved commit in the dashboard. It must match the reported release SHA. After your own build succeeds, click **Confirm manual build completed** and optionally enter a path or result. The dashboard does not read any local build files; these are operator-reported status indicators.

The browser remembers tracking in session storage; Jenkins itself retains history in its named volume. A dashboard restart loses the bridge's in-memory queue/build tracking, so check Jenkins before restarting a build. The notification is revalidated against the monitored run on reload. Both SSH sessions and Git operations are independent of Jenkins's demo job.

## Security and operating limits

- Dashboard and terminals are intentionally loopback-only; do not publish the ports on a LAN without an appropriately reviewed authenticated HTTPS design. The terminal unlock is shared for this single-user demonstration, not role access control.
- To use remotely from your trusted workstation, tunnel all three loopback ports: `ssh -N -L 8088:127.0.0.1:8088 -L 8080:127.0.0.1:8080 -L 8090:127.0.0.1:8090 user@your-ubuntu-host`.
- Actual production release integration still needs verified GitHub webhook/Actions evidence, authenticated SODIACS/PRiSM calls, signature verification and immutable publication evidence. In production the customer indicator must derive from the verified actual publication receipt, not the synthetic demo markers.
- The real terminal allows manual shell commands on your authorized host. Use least privilege, don't include sensitive text in screenshots/logs, and close sessions after use.
- No credentials are included in the Git patch. Do not commit `runtime/` or `.env`.

Stop services with `docker compose down` (or the host Jenkins Compose file). Preserve Jenkins volumes.

## Tested and not tested

```sh
python3 tests/smoke_test.py
python3 tests/test_bridge.py
# After installing terminal/requirements.txt in a suitable Python environment:
python3 tests/test_terminal_gateway.py
node --check web/manual.js
node --check terminal/web/terminal.js
```

Unit and loopback tests exercise dashboard HTTP, commit-bound notification rules, denied origin/token requests, fixed profile/verified-host options and real PTY input/output with a test process. Full Docker image builds, SSH authentication against your Ubuntu accounts, actual Jenkins controller runtime and browser visual/xterm rendering are not tested in the generation environment. Validate with your real host keys, users, repo and build toolchain.

References: https://xtermjs.org/docs/guides/download/ ; https://man.openbsd.org/ssh_config.5 ; https://www.jenkins.io/doc/book/using/remote-access-api/

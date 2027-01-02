# Secure firmware demo — configure or switch GitHub repositories

This guide is for the local Ubuntu deployment with the four Compose services
(dashboard, Jenkins, terminal gateway and listener). It assumes the previous
live pipeline and dashboard patches, including the evidence popup and compact
listener panel, are installed. The target software repository is distinct from
the trusted `secure-firmware-demo` repository.

**New optional dashboard repository switching:** If you have installed
`secure-firmware-dashboard-repositories.patch`, see
[README-dashboard-repositories.md](README-dashboard-repositories.md). The manual
switching instructions below apply only when the profile activation overlay is
not in use. Do not run the manual target-switch procedure while using the
profile overlay.

## What changes with this upgrade

Edit the existing `github` section in **runtime/config.json**. There are no
new required JSON fields, and no hard-coded software repository in the live
pipeline. The same Jenkins job and the same dashboard work with any authorized
GitHub.com repository and one selected branch at a time, public or private.
The listener scopes its workflow/run query to that repository and branch.
Jenkins independently verifies the run and fetches the exact pushed SHA.
The dashboard shows the configured repo, correct Actions links and only live
builds/evidence matching the current repository and branch.

The original `jni2000/stm32-mw-mcuboot` / `main` settings in
`config.example.json` still work. You do not need to edit that example file
or reinstall the original GitHub workflow just to keep using the original
target. There is no automatic Git push, customer download or customer build.
The GitHub workflow is a signal; the local Jenkins job handles the external
API calls. PRiSM signing still requires explicit opt-in, credentials, policy
checks and human approval. Real publication remains deliberately blocked
pending the existing independent signature-verification and publication
integration; no customer readiness is inferred.

## 1. One-time upgrade in the demo repository

Before applying a patch or changing targets, stop the listener and any
standalone `integration/live/listen.py` process. Check the Jenkins queue and
live job in the Jenkins portal. Let active builds finish, or explicitly
reconcile/cancel them if appropriate. Do not switch a target during upload,
scan, review or signing. An aborted operation may have already reached a
vendor; inspect Jenkins and SODIACS before retrying. Do not delete Jenkins
history or the listener ledger.

Run from your **demo** checkout:

```bash
cd ~/workspace/secure-firmware-demo
docker compose -f compose.yaml -f compose.live.yaml stop listener

git apply --check ~/Downloads/secure-firmware-configurable-repositories.patch
git apply ~/Downloads/secure-firmware-configurable-repositories.patch

# Code only, not anything in runtime/ (which contains secrets).
chmod a+r serve.py local_config.py jenkins_api.py
chmod a+r web/index.html web/manual.js
chmod a+rX integration/live integration/ci
chmod a+r integration/live/*.py integration/live/secure-firmware-push.yml
chmod a+r jenkins/Jenkinsfile.live
```

**One-time Jenkins job update.** The local job is still
`secure-firmware-live-release`. In http://127.0.0.1:8080, open this job →
Configure → Pipeline → Pipeline script. Replace the script with the patched
`jenkins/Jenkinsfile.live` and save with the existing Groovy sandbox enabled.
The two target parameters no longer default to the old source repo.
Do not configure Pipeline script from SCM pointing to the software repo:
the pipeline and its credentials must remain trusted local demo code.
No new Jenkins job, Jenkins token, webhook or Jenkins public URL is required.
If Jenkins is stopped, start Jenkins alone to edit the job, leaving the
listener stopped, and confirm the queue is empty again.

This is the only Jenkins job-definition change needed; subsequent repository
switches do not require a new Jenkins script or editing the job parameters
manually.

## 2. Choose a repository and branch

Open your **existing** runtime/config.json. Change only the GitHub fields
needed for the new software repo. For example:

```json
{
  "github": {
    "account": "example-org",
    "repository": "other-firmware",
    "branch": "release/v2.1",
    "user": "my-github-login",
    "ssh_key_file": "secrets/github_ssh_key",
    "api_token_file": "secrets/github_example_org_read_token",
    "known_hosts_file": "secrets/github_known_hosts"
  }
}
```

The snippet is only the `github` section, not a replacement for the entire
runtime configuration.

- `account`: repository owner or organization, not necessarily your login.
- `repository`: repository name only, with no GitHub URL, owner or `.git` suffix.
- `branch`: exact branch name, case sensitive (e.g. `main`, `develop`,
  `release/v2.1`). Supported names use letters, digits, slash, dash,
  underscore and dot, subject to Git ref validation. Branches must exist.
- `user`: your GitHub login/metadata; it need not be the owner.
- `api_token_file`: private relative path under `runtime/secrets/`.
  Select a read token authorized for this particular repo.
- `ssh_key_file` and `known_hosts_file`: existing settings for manual
  development access; the live Jenkins checkout now uses HTTPS and the
  GitHub read token. Terminal SSH authentication is unchanged.

Keep the existing `mode: "simulation"` JSON setting as it was: the live
controller is a separate job/view. Keep your validated Jenkins, SODIACS,
PRiSM, developer and customer settings. Review whether the new repository
is authorized for upload to the configured SODIACS tenant and, if enabled,
whether the configured PRiSM signing paths authorize this software.

Validate the selected target without modifying the config:

```bash
chmod 600 runtime/config.json
python3 integration/live/prepare.py --configure
```

This command now validates and prints the configured target; it **never**
overwrites your repository selection. Protect the runtime directory and secret
files and do not commit either to Git.

## 3. GitHub account and token (outside the demo package)

For a new repository, ensure your GitHub account can read it and can install
or update its GitHub Actions workflow. On GitHub, create or extend a
fine-grained personal access token for the repository owner and select the
specific repository. Set repository permissions **Actions: Read** and
**Contents: Read** (Metadata: Read is implicit). Give the token an expiration
appropriate for the demo. If an organization requires approval or SSO,
complete that organization's authorization; never use your account password
or an authenticator code as the API token.

Save the token in the file referenced by `github.api_token_file`. For the
example above:

```bash
umask 077
mkdir -p runtime/secrets
chmod 700 runtime/secrets
nano runtime/secrets/github_example_org_read_token
chmod 600 runtime/secrets/github_example_org_read_token
```

Paste only the token into the editor. Do not paste the token into a command,
Git remote URL, configuration JSON, Jenkins console or GitHub Actions secret.
Public repositories also require the GitHub API read token for the local
listener. Private repositories use the same token for authenticated HTTPS Git
fetch and the pre-signing branch-head check. The token is never persisted in
the clone remote or sent to the vendor APIs. The manual developer/customer
Git identities remain separate (for example your existing GitHub SSH key). If
you use a developer PAT to modify workflow files over HTTPS, grant the
necessary workflow-write permission to that **separate developer credential**,
not the read-only listener token.

GitHub Actions must be enabled for the target repository. No additional
runner, webhook, public Jenkins URL or repository secret is necessary.
The generic workflow is a small push signal and executes no checked-out code.

## 4. Re-stage local credentials and switch the listener

First confirm Jenkins has no active or queued live builds. Record the user
that runs Jenkins before stopping it, if your Ubuntu user ID differs:

```bash
docker compose -f compose.yaml -f compose.live.yaml exec -T jenkins id
docker compose -f compose.yaml -f compose.live.yaml stop listener jenkins
```

Your master config and secrets stay in place. Jenkins and the listener use
their own staged private credential directories, so editing the master JSON
alone is not sufficient.

**Scan-only mode** (appropriate until the PRiSM signing credentials are
available). Check that the master files in `runtime/secrets/` are present
and readable by the staging user. Remove ONLY the old generated Jenkins
credential directory after both services are stopped, then restage:

```bash
# Only generated credential copies. Do NOT remove runtime/secrets,
# runtime/listener-state, runtime/jenkins-secrets or the Jenkins volume.
sudo rm -rf -- runtime/live-credentials
python3 integration/live/prepare.py --stage --enable-upload
```

For an authorized signing-enabled setup with working PRiSM PKCS#12
credentials, use the following *instead* of the scan-only stage command:

```bash
python3 integration/live/prepare.py --stage --enable-upload --enable-signing
```

Do not enable signing merely to switch repositories. The staging command
requires the generated `runtime/live-credentials` directory to be absent;
it does not remove it for you. If you changed repo or branch, prepare the
listener as the same Ubuntu user who owns the persistent state:

```bash
python3 integration/live/prepare_listener.py --switch-target
```

If only upgrading the patch, keeping the same repository/branch, or rotating
credentials for that same target, use:

```bash
python3 integration/live/prepare_listener.py
```

For a genuinely new installation with no previous listener ledger, use
`python3 integration/live/prepare_listener.py --init` once instead.
Never use `--init` or delete state to force repeat uploads.

The upgrade labels the old unlabelled ledger as the original
`jni2000/stm32-mw-mcuboot` / `main` target (the old code only accepted it).
On a target change, it retains the previous target's ledger, including
queued and uncertain submissions, and sets the new active target's
start time to the switch time. Switching back preserves those old run IDs
but starts listening for new pushes again. The switch deliberately does
not ingest the backlog from an inactive repository/branch. Do not retry
an uncertain submission without inspecting Jenkins queue and history.
Archived Jenkins builds are not deleted; recovery checks the exact repo,
branch and SHA, not the commit alone.

If Jenkins runs as a different UID/GID than your usual Ubuntu account,
set ownership of **only** the generated `runtime/live-credentials` tree to
the Jenkins UID/GID observed above (often 1000:1000). For example, if
Jenkins really is UID and GID 1000:

```bash
sudo chown -R 1000:1000 runtime/live-credentials
```

Keep private directories at 0700 and files at 0600/0400. Do not relax
permissions to get around a container UID mismatch. The listener's state
and staged credentials should remain owned by your normal host account.

## 5. Rebuild and restart the four services

Run against the existing Compose project (not a fresh volume):

```bash
LOCAL_UID=$(id -u) LOCAL_GID=$(id -g) \
docker compose -f compose.yaml -f compose.live.yaml \
  up -d --build --force-recreate

docker compose -f compose.yaml -f compose.live.yaml ps
docker compose -f compose.yaml -f compose.live.yaml logs --tail 30 listener
docker compose -f compose.yaml -f compose.live.yaml exec -T jenkins \
  test -r /opt/firmware-live/config/config.json
```

Use the same UID/GID in your existing .env for later Compose commands.
Recreating services attaches the newly staged directories and the edited
master config. Existing Jenkins data is retained. SSH terminal sessions may
disconnect during this one-time restart; reconnect using their normal web
terminal controls.

The listener should say `Listening for successful example-org/other-firmware
release/v2.1 push runs since ...`. Do not make a test push until the listener
has started and Jenkins's live job is buildable. Open the dashboard at
http://127.0.0.1:8088 and hard refresh (Ctrl+Shift+R). Before the first run of
the new target, "Waiting for push" or an unavailable Jenkins build is normal:
the previous target's build and reports are not relabelled as a new target.

## 6. One-time workflow installation in the NEW software repository

This step is **outside the demo package**. Execute it in the developer's
separate checkout of the target GitHub repository. Use your own SSH key or
credential helper for the manual Git operations. Change the example values
to the actual target and make sure the Git remote is the intended software
repository. If the existing generic workflow is already present on the
selected branch, you can skip copying it.

Example with the developer's existing GitHub SSH setup:

```bash
DEMO="$HOME/workspace/secure-firmware-demo"
OWNER=example-org
REPO=other-firmware
BRANCH=release/v2.1

# If not already cloned; otherwise cd into your existing checkout.
git clone "git@github.com:$OWNER/$REPO.git"
cd "$REPO"
git remote -v
git switch "$BRANCH"

mkdir -p .github/workflows
cp "$DEMO/integration/live/secure-firmware-push.yml" \
   .github/workflows/secure-firmware-push.yml
git add .github/workflows/secure-firmware-push.yml
git diff --cached
git commit -m "Enable local secure software release signal"
git push origin "$BRANCH"
```

If the target branch does not exist, first create it from your intended base
according to your repository's normal branch policy. If protection rules
require a pull request, install the workflow via an approved PR instead; the
push/merge to the configured target branch is what the listener consumes.
Do not add the older hosted-signing workflows to this mode. Do not copy
Jenkins scripts or any runtime configuration or secrets to the software repo.

The workflow file is intentionally portable, with no repo/user/branch
hard-code. It can emit a harmless signal on any branch push (not tags or
deletion); the **local listener only accepts the configured branch**.
If desired, restrict the Actions workflow's `on.push.branches` in that
software repository to the exact target branch, but update the filter if
you later change branches. The workflow's filename must remain
`.github/workflows/secure-firmware-push.yml`.

The first successful push **after** listener preparation can trigger an
actual source upload to SODIACS. Confirm authorization before pushing.
If the portable workflow is already present and you want to test without
editing source, you can make a deliberate new test commit (including an
empty commit if appropriate) and push it to the selected branch. Development,
commit/push, customer download and build remain manual.

## 7. Verify the new run

- GitHub Actions should show **Secure firmware push signal**, with a
  successful run associated with the selected branch and pushed SHA.
- The listener logs the run ID and Jenkins queue number. Jenkins
  `secure-firmware-live-release` receives REPOSITORY, BRANCH, COMMIT_SHA and
  GITHUB_RUN_ID automatically, so no normal manual entry is required.
- In the dashboard, GitHub links, repo label, listener events, Jenkins
  console, API events and archived evidence will correspond to the new target.
- Jenkins validates that exact GitHub run, checks out the commit over HTTPS,
  and archives/uploads the committed source ZIP. The scan, reports, policy
  and signing steps retain the same security checks as before.

Useful troubleshooting:

```bash
docker compose -f compose.yaml -f compose.live.yaml logs --tail 80 listener
curl --noproxy '*' -sS http://127.0.0.1:8088/api/config | python3 -m json.tool
curl --noproxy '*' -sS http://127.0.0.1:8088/api/listener/status | python3 -m json.tool
curl --noproxy '*' -sS http://127.0.0.1:8088/api/jenkins/live-status | python3 -m json.tool
```

A GitHub 404/403 may mean the workflow path is missing, Actions is disabled,
the token has not been authorized for this repo/organization, or the repo/branch
does not exist. Jenkins preflight rejects any parameters that do not match
the staged target, even if the commit SHA is shared with a different repository.
"Target mismatch" means listener state/status does not match the dashboard
config; stop the listener and restage with the documented procedure. A 409
live-status response before a matching build exists is expected. The prior
build remains accessible in the Jenkins portal.

For a failed run, use the existing recovery procedure in
`integration/live/SCAN-RECOVERY.md`: the exact same target must be configured,
with the original repo, branch, commit SHA and Actions run ID. Never reuse
another repository's receipts or bypass the approval/policy gates.

## Switching again or reverting

For a new repo/branch, repeat sections 2–6: stop the listener first and
drain Jenkins, edit the original config, authorize the PAT, restage Jenkins
and listener with `--switch-target`, recreate services, then install the
portable workflow on the new target if not already installed. You do not need
another code patch or new Jenkins job. To return to the original repo, restore
its config values using the same steps. Old Jenkins builds and the dedup
history remain available; generate a fresh push when ready.

Scope: one active GitHub.com repository/branch per local deployment, not
concurrent multi-repository orchestration or GitHub Enterprise Server.
The scan archive is the committed Git tree, subject to Git export-ignore;
submodule contents, Git LFS objects (as opposed to their committed pointers),
untracked changes and built binaries are not automatically included.
Keep the dashboard local and protect access to Jenkins, especially when
using proprietary/private source or archived vulnerability reports. The live
build does not execute the checked-out software.

# Dashboard repository history and live activation

This incremental update applies **after** `secure-firmware-configurable-repositories.patch`.
It preserves the four services and your original repository
`jni2000/stm32-mw-mcuboot` / `main` (assuming you have not since switched).

## Two separate capabilities, one shared control bar

| Control | What it does |
| --- | --- |
| **View repository / build** | Review the selected repository/branch and its latest retained release or an exact Jenkins build. Shows its pipeline stages, API events, result and archived evidence. Does not change what the listener monitors, trigger an upload, or issue an approval. |
| **Activate selected repository** | Request that the local listener monitor a different **pre-provisioned** repository/branch for future successful pushes. Explicit confirmation required; the listener must verify access and Jenkins must be idle. |

Both the executive and details presentations use the same controls and selected
build, so the selection remains synchronized when you click **Show details**
or **Executive view**. Switching presentations does not restart either terminal.
The active repository label remains visible during historical review.
**Follow active** returns to live monitoring. In history mode, listener activity
is not replayed as live, and historical publication does not create a new
customer notification. Selecting a build that is no longer retained will not
substitute another build's evidence.

History comes from the existing Jenkins live job. It is available only as
long as Jenkins retains those builds and artifacts (the supplied live job
retains up to 20 builds). Older repositories can be viewed without provisioning
their credentials. This is not a permanent archive or a backup service.

## 1. Install the patch

Run on your local Ubuntu machine, from the **demo** repository, not the
software repository. Stop the existing listener and any independently run
listener. Wait for the Jenkins live job and queue to finish before proceeding.
Do not interrupt an upload, scan or approval. Keep the existing Jenkins volume,
listener state, original configuration, and secrets.

```bash
cd ~/workspace/secure-firmware-demo
docker compose -f compose.yaml -f compose.live.yaml stop listener

# Record the Jenkins UID/GID while Jenkins is still running.
docker compose -f compose.yaml -f compose.live.yaml exec -T jenkins id
# After checking the Jenkins portal and queue are idle:
docker compose -f compose.yaml -f compose.live.yaml stop jenkins

git apply --check ~/Downloads/secure-firmware-dashboard-repositories.patch
git apply ~/Downloads/secure-firmware-dashboard-repositories.patch

# Only source files, not secret files or runtime directories.
chmod a+r serve.py jenkins_api.py compose.repositories.yaml
chmod a+r web/index.html web/live-dashboard.css web/manual.js
chmod a+r web/executive.js web/evidence-viewer.js
chmod a+rx integration/live
chmod a+r integration/live/*.py
```

If the check fails, stop and verify that the preceding configurable-repository
patch was installed. Do not force the new patch over unrelated versions.
No new Jenkins job, Jenkinsfile change, or GitHub workflow change is required
for the original repository if the preceding patch is already installed and
its Jenkins pipeline script was saved.

### History-only installation (optional)

If you just want to browse repositories without dashboard activation, you
can keep your existing two Compose files and rebuild the four services:

```bash
LOCAL_UID=$(id -u) LOCAL_GID=$(id -g) \
docker compose -f compose.yaml -f compose.live.yaml up -d --build --force-recreate
```

The activation button remains disabled. The original manual configuration
switching procedure in `README-repository-switching.md` remains applicable.
Skip this startup if you want both capabilities; continue to section 2.

## 2. Provision the current repository and additional repository profiles

These one-time provisioning operations must be run as your usual Ubuntu account
while **both listener and Jenkins are stopped**, and no standalone listener is
running. The helper locks the existing listener ledger, refuses to overwrite a
profile by default, and stages only the credentials needed by each service.
Do not use sudo to run the staging Python helper.

The existing configuration file, `runtime/config.json`, must describe the
currently configured listener target the first time you provision a profile.
The existing listener ledger must exist. If you have never initialized the
listener, prepare it following the previous repository guide. Do not
reinitialize an existing listener state or delete it.

For your current situation, where PRiSM credentials are not yet available:

```bash
python3 integration/live/prepare_profiles.py \
  --config runtime/config.json --enable-upload
```

This authorizes upload and scan only. The script prints a profile ID (the last
component of the Jenkins credential directory it prints). The first profile is
the initial live target; adding another does not activate it.

To add a second target, create a copy of your master configuration **within
the same runtime directory**, so that existing relative credentials paths
keep working:

```bash
cp -n runtime/config.json runtime/repo-example.json
chmod 600 runtime/repo-example.json
nano runtime/repo-example.json
```

Edit its existing `github` fields, for example:

```json
"github": {
  "account": "jni2000",
  "repository": "your-other-software-repo",
  "branch": "main",
  "user": "jni2000",
  "api_token_file": "secrets/github_other_read_token"
}
```

This is an excerpt: keep other existing fields. Use the repository owner,
repository name, exact branch and correct GitHub user. Store the authorized
GitHub read token in the referenced private file, not in the JSON. A fine-grained
GitHub token should be authorized for the target repository and have Actions
read and Contents read access; use your usual manually authenticated SSH
Git push in the developer terminal. A token authorized for both repositories
may be reused by referencing the original token file. For vendor-specific
credentials, modify the SODIACS/PRiSM file references and configuration in the
new JSON as appropriate. Never commit runtime files, keys, or certificates.
Keep token and key files at mode 0600 or 0400.

```bash
python3 integration/live/prepare_profiles.py \
  --config runtime/repo-example.json --enable-upload
```

You may provision more repository/branch pairs with separate configuration
files (up to 64). The same repository on a different branch is a different
profile. The profile catalog holds repository/branch and signing-enabled
metadata, not credentials. The dashboard cannot read the private profile
directories; the listener receives its own GitHub read token, Jenkins
receives its own required credentials. Neither receives the Docker socket.

### Jenkins ownership

If Jenkins's UID/GID differs from the host account, change ownership of
**only each generated Jenkins profile directory** to the observed Jenkins
UID/GID. For example, if Jenkins runs as UID and GID 1000, substitute the
actual profile ID that the script printed:

```bash
PROFILE_ID=actual_profile_id_from_script
sudo chown -R 1000:1000 "runtime/repositories/jenkins/$PROFILE_ID"
```

Repeat for each profile. Leave the parent, catalog, selection, listener
profiles and mailbox owned by your regular host account. Keep the private
profile directories at 0700 and credential files at 0600/0400. Do not use
`chmod -R 644` or `chmod -R 777` on runtime files.

The two pre-existing staged directories `runtime/live-credentials` and
`runtime/listener-credentials` must remain available because the original
Compose overlay still mounts them. In profile mode, Jenkins uses the
selected profile for live pipeline credentials; the listener uses the
selected profile for GitHub, and its existing staged local Jenkins token
for Jenkins authentication.

## 3. Rebuild and start (with activation)

For activation use the new third Compose file as well as the two existing
ones. It does **not** create a fifth service.

```bash
LOCAL_UID=$(id -u) LOCAL_GID=$(id -g) \
docker compose -f compose.yaml -f compose.live.yaml -f compose.repositories.yaml \
  up -d --build --force-recreate

docker compose -f compose.yaml -f compose.live.yaml -f compose.repositories.yaml ps
docker compose -f compose.yaml -f compose.live.yaml -f compose.repositories.yaml \
  logs --tail 50 listener
```

Retain any existing `.env` settings, including the terminal click-unlock
option if enabled, and use the same UID/GID values for future Compose commands.
Do not use `down -v`. Recreating the four services may disconnect the
terminals once; reconnect them as before. Then visit
http://127.0.0.1:8088 and hard refresh (Ctrl+Shift+R).

Optional verification, substituting each printed profile ID:

```bash
docker compose -f compose.yaml -f compose.live.yaml -f compose.repositories.yaml \
  exec -T jenkins test -r "/repo-profiles/$PROFILE_ID/config.json"
curl --noproxy '*' -sS http://127.0.0.1:8088/api/repositories | python3 -m json.tool
```

The dashboard will show the original current repository as active and the
extra staged repositories as available even before their first Jenkins build.
Use the same three Compose files for future start, stop, rebuild, and log
commands when using activation.

## 4. One-time GitHub setup for each new software repository

Install the existing generic push workflow in the **software** repository
if it does not already have it. Do this manually in the developer terminal
or your normal shell, from that software repository's checkout:

```bash
mkdir -p .github/workflows
cp ~/workspace/secure-firmware-demo/integration/live/secure-firmware-push.yml \
  .github/workflows/secure-firmware-push.yml
git add .github/workflows/secure-firmware-push.yml
git commit -m "Enable secure software pipeline"
git push origin main
```

For a different target branch substitute the exact branch in `git push`.
Confirm GitHub Actions is enabled and the workflow succeeds. No workflow needs
to be installed for a history-only repository. See the previous repository
guide for token and branch setup.

## 5. Demonstrate the two capabilities

1. Run the original repository as normal, performing your Git changes and
   push manually. Wait for the scan to finish.
2. Select a repository in the common dashboard bar. The badge changes to
   **Historical review · read-only**. Pick a build number, inspect the
   pipeline, and open archived evidence in the existing overlay.
3. Switch between executive and details. The selected repository and exact
   build remain selected. The **Active repository** label has not changed.
4. Select the new pre-provisioned target and click **Activate selected
   repository**. Confirm the target, branch and signing mode. Wait for
   the listener's completion message. If Jenkins has any queued or running
   work, the switch is refused; wait and retry explicitly.
5. After confirmation, the view follows the newly active target. Make a
   **new** successful Git push to its configured branch. The listener
   starts at activation time, not at the old backlog. It verifies branch
   and Actions access before switching, and keeps prior run deduplication
   records. A new successful Actions run triggers the existing Jenkins
   pipeline and SODIACS scan as before.
6. Select the original repo again to view its retained builds/evidence.
   Activate it explicitly if you want future pushes there to trigger
   releases again. No container restart or new GitHub workflow is required
   to activate an already staged profile.

Only one live target is monitored at any time. Activation is not a
multirepository scheduler, does not cancel jobs, and does not automatically
change Git working directories in either terminal. A concurrently submitted
manual Jenkins build is still subject to preflight target checks; a build
that has already passed preflight pins its own profile. Do not manually
submit jobs while requesting activation. All software development, Git push,
customer download/pull and customer build remain manual.

The original master JSON remains unchanged. The active live target is
persisted in the listener ledger and displayed via profile selection
metadata. Simulation still uses the master configuration.
The prior scan/review/signing/publication gates are unchanged:
scan-only profiles retain actual evidence and stop before signing; PRiSM
signing needs its existing approvals and working P12 credentials;
publication is not simulated as successful when it remains blocked.

## 6. Add or rotate profiles later

Before adding more profiles, rotating keys or enabling signing, stop the
listener using the three Compose files, drain the Jenkins queue and stop
Jenkins, just as in section 1. Do not edit mounted generated credential
directories while the pipeline is running.

Update the appropriate profile source JSON and secret files under runtime.
If the Jenkins profile directory was chowned to another UID/GID earlier,
restore ownership to the staging host user for that single directory:

```bash
sudo chown -R "$(id -u):$(id -g)" "runtime/repositories/jenkins/$PROFILE_ID"
```

Rotate the same target's profile with the original source config (example):

```bash
python3 integration/live/prepare_profiles.py \
  --config runtime/repo-example.json --enable-upload --replace
```

When you have the working PRiSM credentials and are ready to opt in,
add `--enable-signing` to that command. This explicit operation replaces
the profile's staged credentials, not its Jenkins artifacts or listener
history. Reapply the earlier Jenkins directory ownership if necessary.
Restart the services with the same three Compose files. For a new target omit
`--replace`, and follow sections 2–4.

Do not run the old `prepare_listener.py --switch-target` while using the
profile overlay. If you intentionally decide to stop using the overlay,
stop Jenkins and the listener and follow the previous manual guide to align
the master config, old staged credentials, and persistent listener ledger
before launching with just two Compose files.

## Security and validation

Keep the dashboard bound to localhost. The activation API assumes a trusted
local dashboard user, like the previous terminal click-unlock feature;
it checks browser origin and is not intended as a remote multi-user admin
interface. Do not expose the dashboard publicly. Back up the Jenkins volume
and listener state independently if you need durable historical retention.

The patch was checked against the preceding configurable-repository version.
Offline Python and browser-JavaScript regression tests cover repository
isolation, history review, exact evidence, activation checks, state retention,
credential rotation and synchronized views. This is not an end-to-end test
against your Ubuntu machine, GitHub, Jenkins or vendor services.

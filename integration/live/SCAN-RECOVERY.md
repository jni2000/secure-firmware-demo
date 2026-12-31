# Recover a previously submitted SODIACS scan

`Submitted` is a nonterminal scan status. Polling also recognizes Pending,
Preparing, InProgress, Finalizing, Completed, Canceled and Failed. Unknown
states still stop the pipeline; their short enum value is logged when safe.

Before retrying a failed scan, stop the local GitHub listener and preserve the
failed Jenkins build and its artifacts. With the default local Jenkins
artifact storage, run a read-only precheck from the demo directory:

```bash
docker compose -f compose.yaml -f compose.live.yaml exec -T \
  -e JOB_NAME=secure-firmware-live-release \
  -e COMMIT_SHA=ee6e32a7dcfc379ffdbdefdd4a3202eeddff00ac \
  jenkins python3 /opt/firmware-live/bin/run_stage.py recovery-status
```

For the scan under investigation, expect package=884346 and scan=417738.
If the command fails or prints different IDs, do not retry yet. Confirm the
original failed build retained package.json, upload-file.json and
scan-submission.json in its archived source/evidence directory.

In Jenkins, choose Build with Parameters on secure-firmware-live-release.
Enter the same repository, branch, SHA and GitHub run ID as the failed build.
No parameter or stored pipeline definition change is needed. Once it verifies
the push and checks out the exact revision, the scan stage searches earlier
builds of this same job for the matching archived receipts. It restores only
the original three receipts and re-creates the source ZIP locally to compare
its SHA-256 and size to the original upload. If they match, it polls and
downloads from the existing package/scan IDs without creating a package,
uploading a file or submitting a new scan. The original report integrity
checks, approval and signing opt-in remain unchanged. Publication remains
blocked pending independent signature verification and the publication
contract.

Use only the default local artifact store in the controller's Jenkins home.
Recovery intentionally refuses to proceed if the receipts are missing for an
earlier invocation of the same commit, inconsistent, or if completed scan
evidence already exists with an ambiguous approval/signing history. The one
exception is a completed scan whose earlier Jenkins console proves it stopped
at `Signing not opted in; scan evidence retained`, before approval or PRiSM
signing, and has no signing artifacts. Explicitly enable signing before retrying
that build; recovery retrieves the same scan again with GET requests and
requires fresh human approval. An earlier build that failed before a scan was
created may also need manual reconciliation before retrying. Do not delete
builds or receipts to bypass this guard. A genuinely new commit with no prior
matching receipts follows the normal upload path.

The mounted Python scripts are updated in place; no Jenkins rebuild is needed.
Optionally rebuild only the dashboard to include Preparing and Finalizing in
its live API panel:

```bash
docker compose -f compose.yaml -f compose.live.yaml up -d --build --no-deps dashboard
```

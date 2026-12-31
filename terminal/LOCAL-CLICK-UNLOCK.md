# Optional single-user local terminal click unlock

This opt-in feature is for the existing trusted Ubuntu demo host only. It avoids
typing the same gateway token in each terminal after a page reload. It does not
read the SSH password or bypass the SSH server's authentication or host-key check.

## Enable it

Apply the patch in your local demo checkout. Add this line once to the existing
project-root `.env` file (preserve any LOCAL_UID/LOCAL_GID values):

    TERMINAL_LOCAL_CLICK_UNLOCK=1

Alternatively, prefix the Compose command below with
`TERMINAL_LOCAL_CLICK_UNLOCK=1` for the current container deployment.

Close active terminal sessions before recreating the gateway:

    export LOCAL_UID="$(id -u)"
    export LOCAL_GID="$(id -g)"
    docker compose -f compose.yaml -f compose.live.yaml up -d --build --force-recreate --no-deps terminal-gateway

Only the gateway is rebuilt/recreated; Jenkins and the dashboard are unaffected.
If you have not yet applied the live pipeline overlay, omit `-f compose.live.yaml`.
For the host-Jenkins variant, use `-f compose.host-jenkins.yaml` instead of those
two Compose files. If earlier permission fixes were not applied, ensure
terminal/gateway.py, local_config.py, and terminal/web/ static assets are readable
by the non-root runtime UID. Do not loosen token file permissions.

Refresh the dashboard. Both terminals have a **Connect locally** button beside
the existing manual **Connect SSH** form. Click the local button to start the
configured SSH client. Enter the Ubuntu account password if prompted.

The gateway reads and validates the existing private file configured by
terminal_gateway.access_token_file (normally runtime/terminal-secrets/access_token).
There is no new credential file, and no token or token derivative is returned
to the browser. The capability endpoint only returns a boolean flag. No token
is stored in browser storage. The token remains mandatory for manual unlock;
missing, invalid or insecurely permissioned token files fail closed in both modes.

## Trust boundary

The setting is off by default. When enabled, local network access to the
gateway is intentionally sufficient to launch one of its configured SSH clients
without independently presenting the unlock secret. That is a weaker boundary:
other local applications/users able to access the loopback gateway can initiate
an SSH session, particularly important for key-auth profiles. Use only on a
trusted single-user host. The gateway still enforces its fixed IPv4 loopback
listener, exact Host and Origin checks, fixed profiles, session limits and SSH
host-key/authentication configuration. Local click requests are additionally
restricted to actual 127.0.0.1 TCP peers, loopback dashboard origins, and no
Forwarded/X-Forwarded-* headers. These checks cannot detect every SSH tunnel
or transparent proxy, so do NOT forward or proxy the gateway when enabled.

To turn it off, set TERMINAL_LOCAL_CLICK_UNLOCK=0 in .env (or remove the variable)
and recreate the terminal-gateway service. The manual token form remains
available. There is no change to GitHub Actions, Jenkins, SODIACS or PRiSM.

See tests/test_terminal_gateway.py and tests/test-terminal-click.cjs.
The tests use fake token values and local test PTYs, not the user's real SSH
sessions or token.

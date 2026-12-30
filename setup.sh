#!/bin/sh
set -eu
cd "$(dirname "$0")"
if [ "$(id -u)" -eq 0 ]; then
  echo "Run setup.sh as your ordinary Ubuntu user, not root." >&2
  exit 1
fi
umask 077
mkdir -p runtime/secrets runtime/jenkins-secrets runtime/terminal-secrets
chmod 700 runtime runtime/secrets runtime/jenkins-secrets runtime/terminal-secrets
if [ ! -e runtime/config.json ]; then
  cp config.example.json runtime/config.json
fi
chmod 600 runtime/config.json
if [ ! -e runtime/jenkins-secrets/api_token ]; then
  touch runtime/jenkins-secrets/api_token
fi
chmod 600 runtime/jenkins-secrets/api_token
if [ ! -e runtime/terminal-secrets/access_token ]; then
  python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > runtime/terminal-secrets/access_token
fi
chmod 600 runtime/terminal-secrets/access_token
if [ ! -e .env ]; then
  printf 'LOCAL_UID=%s\nLOCAL_GID=%s\n' "$(id -u)" "$(id -g)" > .env
  chmod 600 .env
fi
printf 'Configuration ready: %s/runtime/config.json\n' "$(pwd)"
printf 'Edit it and add only the dashboard Jenkins API token under runtime/jenkins-secrets (other future credentials stay in runtime/secrets). Configure SSH users and verified known_hosts in runtime/terminal-secrets. Password mode prompts in the terminal; key mode requires a private key. Then run docker compose up --build -d.\n'

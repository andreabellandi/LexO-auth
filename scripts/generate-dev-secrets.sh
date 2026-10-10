#!/bin/sh
set -eu
umask 077
task_secrets_dir=${1:-./secrets}
if [ -e "$task_secrets_dir" ]; then
  echo 'Destination already exists; choose a new directory to avoid overwriting keys.' >&2
  exit 1
fi
mkdir -p "$task_secrets_dir"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$task_secrets_dir/jwt_private.pem"
openssl rand -base64 32 > "$task_secrets_dir/service_key"
openssl rand -base64 32 > "$task_secrets_dir/state_key"
openssl rand -base64 48 > "$task_secrets_dir/db_password"
echo 'Development secrets generated. Never add this directory to Git.'
echo 'For containers, provision these files through a secret store readable by UID 10001.'

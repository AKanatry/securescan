#!/bin/sh
# Applies database migrations (with retries while the database comes up), then starts the server.
set -eu

if [ -z "${SECURESCAN_SECRET_KEY:-}" ]; then
  echo "SECURESCAN_SECRET_KEY must be set (at least 32 characters)." >&2
  exit 64
fi

attempt=0
until alembic upgrade head; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 20 ]; then
    echo "database migrations failed after $attempt attempts" >&2
    exit 1
  fi
  echo "waiting for the database ($attempt/20)..." >&2
  sleep 2
done

exec "$@"

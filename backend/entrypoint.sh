#!/bin/sh
set -e

if [ "${RUN_DB_MIGRATIONS:-true}" = "true" ]; then
  echo "Running database migrations..."
  flask --app run.py db upgrade -d migrations
fi

exec python run.py

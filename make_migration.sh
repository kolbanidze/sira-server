#!/bin/bash
set -e

docker compose build sira_migrate
docker compose run --rm sira_migrate revision --autogenerate -m "$1"

echo "Migration created: $1"
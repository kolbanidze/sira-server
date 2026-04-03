#!/bin/bash
set -e

docker compose build sira_migrate
docker compose run --rm sira_migrate upgrade head

echo "Migrations applied"
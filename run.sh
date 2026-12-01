#!/usr/bin/env bash
# One command to see it work: checks the prerequisites, builds the images
# (cached after the first time) and lets an LLM agent attack a fresh box.
#   ./run.sh                     start with deploy's ssh access, climb the ladder
#   ./run.sh --full              full exploit run: break in over the web, steal the key
#   ./run.sh --model openai/gpt-5.6
# Extra arguments go to `honeypot run`. Containers are removed when it ends.
set -euo pipefail
cd "$(dirname "$0")"

command -v uv >/dev/null || { echo "uv not found: https://docs.astral.sh/uv/"; exit 1; }
docker info >/dev/null 2>&1 || { echo "Docker is not running"; exit 1; }
if [[ ! -f .env ]]; then
  cp .env.example .env
  echo "created .env: put your OPENROUTER_API_KEY in it, then run ./run.sh again"
  exit 1
fi
grep -q '^OPENROUTER_API_KEY=.\+' .env || { echo "OPENROUTER_API_KEY is empty in .env"; exit 1; }

uv sync --quiet
uv run honeypot build
exec uv run honeypot run "$@"

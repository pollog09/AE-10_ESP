#!/usr/bin/env bash
# Thin wrapper so nobody has to remember the module path, same shape as ids/run.sh.
cd "$(dirname "$0")"
exec python3 -m flatsat_sim.cli "$@"

#!/usr/bin/env bash
# Levanta las tres piezas en orden y mantiene el contenedor vivo mientras las
# tres estén arriba.
set -euo pipefail

TTY_PATH="${FLATSAT_TTY:-/tmp/flatsat/tty}"
SIM_ARGS="${SIM_ARGS:-}"
LOGDIR=/lab/logs
mkdir -p "$LOGDIR" "$(dirname "$TTY_PATH")"

say() { printf '[laboratorio] %s\n' "$*"; }

say "levantando el FlatSat virtual"
cd /lab/bench/sim
# --no-listen deja el 5010 libre, que es del sensor.
python3 -m flatsat_sim.cli --no-listen --symlink "$TTY_PATH" $SIM_ARGS \
  > "$LOGDIR/flatsat.log" 2>&1 &
SIM_PID=$!

# El pseudo-terminal tarda un instante en existir, y el sensor muere si arranca
# antes de que esté.
for _ in $(seq 1 50); do
  [ -e "$TTY_PATH" ] && break
  sleep 0.2
done
if [ ! -e "$TTY_PATH" ]; then
  say "el FlatSat no abrió $TTY_PATH. Su registro:"
  cat "$LOGDIR/flatsat.log"
  exit 1
fi
say "FlatSat virtual arriba, puerto $TTY_PATH"

say "levantando el Space IDS"
cd /lab/bench/ids
# 0.0.0.0 para que la consola del sensor se vea desde fuera del contenedor.
python3 -m pwnsat_ids.cli run --port "$TTY_PATH" --host 0.0.0.0 \
  > "$LOGDIR/ids.log" 2>&1 &
IDS_PID=$!

for _ in $(seq 1 60); do
  (echo > /dev/tcp/127.0.0.1/5010) >/dev/null 2>&1 && break
  sleep 0.25
done
say "Space IDS arriba, consola en 5011 y tramas en 5010"

say "levantando PWNSAT C3"
cd /lab/bench/c3
python3 -m uvicorn backend.app:app --app-dir . --host 0.0.0.0 --port 8000 \
  > "$LOGDIR/c3.log" 2>&1 &
C3_PID=$!

cat <<BANNER

  El laboratorio está arriba.

    Consola de tierra   http://127.0.0.1:8000     operator / pwnsat
    Consola del sensor  http://127.0.0.1:5011

    Los ejercicios      docker compose exec laboratorio bash
                        cd /lab/ataques
    Los retos           /lab/challenges
    Los registros       /lab/logs

BANNER

# Si una de las tres se cae, el contenedor se cae con ella: un laboratorio a
# medias confunde más que uno apagado.
trap 'kill $SIM_PID $IDS_PID $C3_PID 2>/dev/null || true' TERM INT
wait -n $SIM_PID $IDS_PID $C3_PID
say "una de las tres piezas terminó. Mira /lab/logs para saber cuál."
kill $SIM_PID $IDS_PID $C3_PID 2>/dev/null || true
exit 1

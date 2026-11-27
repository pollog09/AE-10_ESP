# Laboratorio de AE-10 — el laboratorio entero en un contenedor.
#
#   FlatSat virtual  --pty-->  [ Space IDS ]  -->  PWNSAT C3
#
# Los tres van juntos a propósito: el sensor abre el puerto serie en
# exclusiva, y un pseudo-terminal vive en el /dev/pts del contenedor que lo
# creó. Separarlos en tres contenedores pediría que el sensor aceptara una
# fuente TCP, que hoy no acepta.
FROM python:3.12-slim-bookworm

# tini para que Ctrl-C y docker stop lleguen a los tres procesos, y procps
# para que el alumno pueda mirar qué está corriendo dentro.
RUN apt-get update \
 && apt-get install -y --no-install-recommends tini procps curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /lab

# Las dependencias primero, para que una edición del código no reconstruya
# la capa de pip.
COPY bench/c3/requirements.txt /tmp/c3-requirements.txt
RUN pip install --no-cache-dir -r /tmp/c3-requirements.txt \
 && pip install --no-cache-dir pyserial

COPY bench/ /lab/bench/
COPY ataques/ /lab/ataques/
COPY challenges/ /lab/challenges/
COPY start.sh /lab/start.sh
RUN chmod +x /lab/start.sh /lab/bench/sim/run.sh /lab/bench/ids/run.sh

# El sensor sirve su consola web en 5011 y el flujo de tramas en 5010.
# La consola de tierra sirve en 8000.
EXPOSE 5011 8000

ENV PYTHONUNBUFFERED=1 \
    FLATSAT_TTY=/tmp/flatsat/tty \
    PWNSAT_C3_IDS_ENDPOINT=127.0.0.1:5010

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["/lab/start.sh"]

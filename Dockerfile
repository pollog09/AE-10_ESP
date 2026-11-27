# El laboratorio entero en un contenedor:
#
#   FlatSat virtual  --pty-->  [ Space IDS ]  -->  PWNSAT C3
#
# Van juntos porque el sensor abre el puerto serie en exclusiva y un
# pseudo-terminal vive en el /dev/pts del contenedor que lo creó.
FROM python:3.12-slim-bookworm

# tini reparte las señales a los tres procesos; procps deja mirar cuáles corren.
RUN apt-get update \
 && apt-get install -y --no-install-recommends tini procps curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /lab

COPY bench/c3/requirements.txt /tmp/c3-requirements.txt
RUN pip install --no-cache-dir -r /tmp/c3-requirements.txt \
 && pip install --no-cache-dir pyserial

COPY bench/ /lab/bench/
COPY ataques/ /lab/ataques/
COPY challenges/ /lab/challenges/
COPY start.sh /lab/start.sh
RUN chmod +x /lab/start.sh /lab/bench/sim/run.sh /lab/bench/ids/run.sh

EXPOSE 5011 8000

ENV PYTHONUNBUFFERED=1 \
    FLATSAT_TTY=/tmp/flatsat/tty \
    PWNSAT_C3_IDS_ENDPOINT=127.0.0.1:5010

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["/lab/start.sh"]

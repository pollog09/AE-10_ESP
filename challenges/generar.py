#!/usr/bin/env python3
"""Genera los archivos de reto del laboratorio desde el satélite en marcha.

Los retos son capturas reales del FlatSat virtual, no archivos escritos a mano:
se graban escuchando su bajada, así que lo que el estudiante decodifica es
exactamente lo que la nave emite.

    python3 challenges/generar.py            # con el laboratorio arriba
    python3 challenges/generar.py --paquetes 40

Se corre desde dentro del contenedor, con el laboratorio levantado.
"""
import argparse
import pathlib
import sys
import time

AQUI = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(AQUI.parent / "ataques"))

from lib.flatsat import FlatSat  # noqa: E402


def capturar(destino: pathlib.Path, objetivo: int, espera: float) -> None:
    paquetes = []
    with FlatSat(verbose=False) as fsat:
        limite = time.time() + espera
        while len(paquetes) < objetivo and time.time() < limite:
            paquetes.extend(fsat.listen(2.0))
    if not paquetes:
        sys.exit("no llegó ninguna trama. ¿Está el laboratorio arriba?")
    paquetes = paquetes[:objetivo]
    destino.write_bytes(b"".join(p.raw for p in paquetes))

    apids = sorted({p.apid for p in paquetes})
    print(f"{destino.name}: {len(paquetes)} paquetes, {destino.stat().st_size} octetos, "
          f"{len(apids)} aplicaciones distintas")
    for a in apids:
        n = sum(1 for p in paquetes if p.apid == a)
        print(f"    0x{a:03X}  {n:>3} paquetes")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--paquetes", type=int, default=28,
                    help="cuántos paquetes guardar (por omisión 28)")
    ap.add_argument("--espera", type=float, default=60.0,
                    help="segundos máximos escuchando")
    ap.add_argument("--salida", default=str(AQUI / "03_tramas_ccsds.bin"))
    a = ap.parse_args()
    capturar(pathlib.Path(a.salida), a.paquetes, a.espera)


if __name__ == "__main__":
    main()

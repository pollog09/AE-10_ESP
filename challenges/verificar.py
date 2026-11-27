#!/usr/bin/env python3
"""Comprueba que un archivo de reto está entero.

Recorre el archivo paquete a paquete usando la longitud que cada uno declara.
Si al final no sobra ningún octeto, el archivo está bien formado.

    python3 challenges/verificar.py
"""
import argparse
import pathlib
import struct
import sys

AQUI = pathlib.Path(__file__).resolve().parent
CABECERA = 6


def recorrer(ruta: pathlib.Path) -> int:
    datos = ruta.read_bytes()
    off, total, apids = 0, 0, {}
    while off < len(datos):
        if len(datos) - off < CABECERA:
            print(f"✗ {ruta.name}: sobran {len(datos) - off} octetos sueltos al final")
            return 1
        ident, _seq, largo = struct.unpack(">HHH", datos[off:off + CABECERA])
        apid = ident & 0x7FF
        fin = off + CABECERA + largo + 1
        if fin > len(datos):
            print(f"✗ {ruta.name}: el paquete en el octeto {off} declara más de lo que hay")
            return 1
        apids[apid] = apids.get(apid, 0) + 1
        off, total = fin, total + 1
    print(f"✓ {ruta.name}: {total} paquetes, {len(datos)} octetos, "
          f"{len(apids)} aplicaciones, cero octetos sobrantes")
    for a in sorted(apids):
        print(f"    0x{a:03X}  {apids[a]:>3} paquetes")
    return 0


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("archivo", nargs="?", default=str(AQUI / "03_tramas_ccsds.bin"))
    a = ap.parse_args()
    ruta = pathlib.Path(a.archivo)
    if not ruta.exists():
        sys.exit(f"no existe {ruta}. Genéralo con challenges/generar.py")
    sys.exit(recorrer(ruta))


if __name__ == "__main__":
    main()

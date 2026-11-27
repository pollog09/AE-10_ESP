# AE-10 · Laboratorio

El laboratorio del bootcamp **Fundamentos de Ciberseguridad Aeroespacial** de
[Starsec](https://starsec.io): un satélite, su consola de tierra y un sensor en
medio, corriendo en contenedores sobre tu propia máquina.

```
FlatSat virtual  ──►  Space IDS  ──►  PWNSAT C3
   el satélite        el sensor       la consola de tierra
```

**Nada de esto transmite por radio.** No hay radio en el laboratorio, no hace
falta ningún equipo y el enlace entre el satélite y la consola es un
pseudo-terminal dentro del contenedor. Nada sale de tu máquina.

---

## Antes de empezar

Esto arranca donde termina la **guía de preparación del entorno** que recibiste
por correo: la máquina virtual con Ubuntu y Docker andando. Si todavía no la
hiciste, hazla primero. Ahí está qué equipo hace falta, cómo crear la máquina
virtual, cómo instalar Docker y cómo comprobar que quedó bien.

Todo lo que sigue se corre **dentro de esa máquina virtual**.

---

## 1. Bajar el laboratorio

```bash
sudo apt-get install -y git
git clone https://github.com/starsec1/AE-10_ESP.git
cd AE-10_ESP
```

---

## 2. Levantarlo

```bash
docker compose up --build
```

La primera vez tarda unos minutos: construye la imagen y baja las dependencias
de Python. Las veces siguientes arranca en segundos.

Cuando esté arriba vas a ver esto en la terminal:

```
[laboratorio] levantando el FlatSat virtual
[laboratorio] FlatSat virtual arriba, puerto /tmp/flatsat/tty
[laboratorio] levantando el Space IDS
[laboratorio] Space IDS arriba, consola en 5011 y tramas en 5010
[laboratorio] levantando PWNSAT C3

  El laboratorio está arriba.
```

**Déjalo corriendo en esa terminal** y abre otra para trabajar. Si prefieres que
corra en segundo plano, usa `docker compose up -d --build`.

---

## 3. Comprobar que funciona

Abre las dos consolas en el navegador de la máquina virtual:

| | |
|---|---|
| **Consola de tierra** | <http://127.0.0.1:8000> |
| **Consola del sensor** | <http://127.0.0.1:5011> |

La consola de tierra pide usuario. Las credenciales de demostración son
`operator` / `pwnsat`, y se cambian con las variables `PWNSAT_C3_USERNAME` y
`PWNSAT_C3_PASSWORD`.

**Qué tienes que ver para darlo por bueno:** la consola de tierra muestra la
telemetría del satélite moviéndose, y la consola del sensor está en silencio.
Ese silencio con tráfico limpio es la línea base del curso.

---

## 4. Usarlo durante la clase

Los ejercicios se corren desde dentro del contenedor:

```bash
docker compose exec laboratorio bash
cd /lab/ataques
```

Los archivos de reto que algunos ejercicios necesitan están en
`/lab/challenges`, y se vuelven a generar desde el satélite en marcha:

```bash
python3 /lab/challenges/generar.py
python3 /lab/challenges/verificar.py
```

**La clase dice cuál se corre y cuándo**, y el cuaderno del laboratorio trae el
paso a paso de cada uno. Este repositorio es el laboratorio, no el material del curso.

Los registros de las tres piezas quedan en `/lab/logs/` dentro del contenedor:

```bash
docker compose exec laboratorio tail -f /lab/logs/ids.log
```

---

## 5. Apagar, reiniciar y limpiar

```bash
docker compose down                       # apagar
docker compose up -d                      # volver a levantar
docker compose restart laboratorio              # reiniciar el laboratorio desde cero
docker compose down --rmi local --volumes # borrarlo todo, imagen incluida
```

El satélite arranca siempre en el mismo estado, así que **reiniciar el
contenedor es la forma de dejar el laboratorio limpio** entre un ejercicio y otro.

Algunos ejercicios piden que el satélite arranque de otra manera. Se hace con
`SIM_ARGS` al levantarlo:

```bash
SIM_ARGS="--gs-mode" docker compose up -d --force-recreate
```

---

## 6. Si algo no funciona

| Qué ves | Qué pasa |
|---|---|
| El navegador no abre 8000 ni 5011 | El contenedor no está arriba. `docker compose ps` lo dice |
| El contenedor arranca y se cae solo | Mira cuál de las tres piezas falló: `docker compose logs` y después `docker compose exec laboratorio cat /lab/logs/flatsat.log` |
| La consola de tierra carga pero no hay telemetría | El sensor se cayó y la consola se quedó sin datos. Es el comportamiento esperado de un sensor en línea: `docker compose restart laboratorio` |
| La construcción falla bajando paquetes de Python | Sin red o con un proxy de por medio. Vuelve a correr `docker compose build` |
| El laboratorio va muy lento o se traba | La máquina virtual tiene poca memoria. Con menos de 4 GB las tres piezas se pelean |

Si el problema es de Docker o de la máquina virtual y no del laboratorio, está en la
guía de preparación del entorno.

Si nada de eso lo resuelve, abre un *issue* con la salida de:

```bash
docker compose ps
docker compose logs --tail 50
```

---

## 7. Qué hay dentro

| Carpeta | Qué es |
|---|---|
| `bench/sim/` | **FlatSat virtual.** El satélite: su software de vuelo, su telemetría y las órdenes que acepta |
| `bench/ids/` | **Space IDS.** El sensor que se queda en medio, clasifica cada trama en los dos sentidos y la reenvía sin tocarla. Mira; no bloquea |
| `bench/c3/` | **PWNSAT C3.** La consola de tierra, lo que un operador tendría delante durante un pase |
| `ataques/` | Los guiones de los ejercicios |
| `challenges/` | Los archivos de reto, y lo que los genera y los comprueba |
| `Dockerfile`, `start.sh`, `docker-compose.yml` | El empaquetado |

**Las tres piezas van en un solo contenedor** porque el sensor abre el puerto
serie en exclusiva, y con un satélite virtual ese puerto es un pseudo-terminal
que vive dentro del contenedor que lo creó. Sigue siendo el mismo laboratorio lógico,
con el sensor exactamente en medio.

### Sobre las llaves y las contraseñas de este repositorio

Las credenciales de la consola (`operator` / `pwnsat`) y las llaves que usa el
enlace son **constantes de laboratorio, deliberadamente débiles**, y forman
parte del ejercicio. No protegen nada y no se parecen a lo que protege una
misión real. No las reutilices en ningún lado.

---

Material educativo. Úsalo solo contra sistemas que te pertenezcan o para los que
tengas autorización explícita.

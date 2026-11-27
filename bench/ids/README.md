# Space IDS — el sensor en medio del laboratorio

```
FlatSat  --USB-->  [ Space IDS ]  -->  PWNSAT-C3
```

```sh
./run.sh boards            # qué placas hay en esta máquina
./run.sh run               # el sensor en línea
./run.sh replay all        # sin hardware: las capturas contra las reglas
python3 -m pytest tests/   # 15 pruebas, incluida la de extremo a extremo
```

## Por qué es un proceso y no un aparato

Un cable USB **no tiene punto medio físico** donde meter una sonda sin poner otra placa. Así
que el sensor se queda con el puerto serie en exclusiva, clasifica cada trama y la pasa a la
consola sin tocarla. Lógicamente está exactamente en el medio, y eso es lo que hace que la
alerta llegue mientras el ataque corre y no después.

**Mira los dos sentidos, y ese es el punto.** Todos los ataques del curso son cosas que el
operador *envía*. Un sensor que solo mirara telemetría no vería ninguno.

**Reenvía lo que alerta.** `--mode block` existe para enseñar la mitigación, pero el defecto
es `detect`: un laboratorio donde el ataque nunca aterriza no enseña nada, y bloquear es otro
aparato con otro modo de falla.

**Si el sensor se cae, C3 se queda sin datos.** Es lo esperado de un IDS en línea, no un fallo.

## Las quince reglas

| Regla | ID | Severidad | Qué la dispara |
|---|---|---|---|
| `unknown-apid-rate` | UACE-9 | media | La **tasa** de identificadores que nadie implementa |
| `duplicate-frame` | UACE-7 | alta | Los mismos bytes dos veces |
| `sequence-regression` | UACE-7 | alta | Un contador que fue hacia atrás |
| `length-mismatch` | UACE-8 | alta | La longitud declarada no coincide con la recibida |
| `length-underflow` | UACE-8 | alta | Longitud por debajo de la cabecera que la app resta |
| `runt-frame` | UACE-8 | alta | Menos de seis octetos: no hay cabecera primaria que leer |
| `unauthenticated-tc` | UACE-2/3 | crítica | Comando crítico ejecutado con el enlace seguro apagado |
| `position-jump` | UCEB-8 | alta | Una posición que se movió más de lo que la órbita permite |
| `command-before-auth` | UACE-6 | alta | Comando con credencial **antes** de establecer la estación |
| `radio-origin-frame` | PWN-1\* | crítica | La placa dice que llegó algo **por el aire** en un build sin radio |
| `crc-accepted` | PWN-2\* | media | Trama con CRC malo que el parser aceptó igual |
| `refused-command-burst` | PWN-3\* | media | Una ráfaga de comandos rechazados |
| `secure-link-downgrade` | PWN-4\* | crítica | El bit de enlace seguro estaba y dejó de estar |
| `flash-read-sweep` | PWN-5\* | alta | Lecturas de memoria caminando por offsets |
| `gate-exemption-chain` | PWN-6\* | crítica | Un comando exento, y la compuerta cayendo justo después |

**Cada regla lleva su defensa, y vive en `pwnsat_ids/knowledge.py`**: qué la dispara, por qué
importa, cómo se corrige el fallo y en qué línea del firmware está. La consola lo muestra al
lado de la alerta, y `tests/test_knowledge.py` falla si se agrega una regla sin esa
explicación. Una alerta que nombra el ataque sin nombrar el arreglo es media observación.

**Los identificadores de SPARTA son de SPARTA.** El mapeo de una observación a uno de ellos es
análisis de este proyecto, no una clasificación oficial de The Aerospace Corporation. Las
reglas sin equivalente en SPARTA llevan identificador propio y **la consola las marca con `*`**.

### La regla que sostiene la promesa de Japón

`radio-origin-frame` es la que importa para el viaje. El firmware del curso deja los dos
SX1262 en reset, así que **ninguna trama puede llegar por el aire**. Si la placa informa una,
o no está corriendo el build del curso, o el canal de eventos no viene de la placa.

Eso mantiene honesto el «nada radía» durante los dos días enteros, no solo en el momento de
flashear. Contra firmware stock se apaga con `--stock-firmware`.

> `crc-accepted` solo puede venir del radio, así que en un build del curso siempre va
> acompañada de `radio-origin-frame`. Las dos juntas son correctas, no un duplicado.

## La consola

`http://127.0.0.1:5011`, biblioteca estándar y un solo archivo. No hay paso de build porque
una consola que necesita compilarse es una consola caída mientras el aula espera.

Dos pestañas:

**Alertas.** Lista a la izquierda, detalle a la derecha. Al abrir una alerta se ve qué vio el
sensor, la tabla de lo que la placa dijo de esa trama, **el volcado hexadecimal de los octetos
que la dispararon** con la cabecera primaria de CCSDS resaltada, por qué importa y cómo se
corrige, con el archivo y la línea del firmware cuando la hay. Filtros por severidad, sentido,
regla y texto, más una línea de tiempo de los últimos 90 segundos.

**Qué vigila este sensor.** Las quince reglas, estén disparando o no, y al final **los dos
ataques del temario que este set no detecta**, con lo que sí los cubre. Una lista de alertas
vacía significa una de dos cosas, «no pasa nada» o «no hay nada mirando», y en una pantalla en
blanco se ven iguales. Por eso el inventario está siempre.

La página pide solo las alertas nuevas (`api/state?since=n`). Con las 600 de una pasada
completa eso son 256 octetos por sondeo en vez de 242 000, que es la diferencia entre 0,015 y
14,5 MB por minuto.

| Endpoint | Qué devuelve |
|---|---|
| `GET /` | La consola |
| `GET /api/state?since=n` | Contadores y las alertas con número mayor que `n` |
| `GET /api/rules` | El inventario de reglas y los puntos ciegos |

## El canal de eventos de la placa

El firmware v1.0.5 emite un evento por trama recibida: APID `0x20`, 15 octetos, **siempre en
claro** (el IDS no debe necesitar la clave del satélite) y **solo por USB**. Trae origen,
APID, longitud, secuencia, RSSI/SNR, resultado del parseo, modo de misión y si el comando se
ejecutó.

**La placa informa, no juzga.** No hay campo «ataque detectado» y no debe haberlo: detectar es
del IDS, que se actualiza sin reflashear un satélite.

El decodificador rechaza un evento cuya versión de formato no conoce, en vez de adivinar los
campos.

## Cómo se conecta C3

El sensor escucha en `127.0.0.1:5010` y **habla exactamente el mismo framing que la placa**:

```
tierra -> satélite   0xAA 0x55 <len:2> <SPP>
satélite -> tierra   0xAA <SPP>
```

Así el transporte `ids` del lado de C3 es el transporte serie con un socket en lugar de un
tty, y nada por encima cambia.

## Pruebas

Catorce capturas, que entre todas disparan las quince reglas.
`tests/test_replay_coverage.py` falla si llega una regla sin captura: una regla sin captura
es una afirmación, y su lab no se puede mostrar sin placa.

| Captura | Alertas |
|---|---|
| `nominal` | **0** |
| `recon` | `unknown-apid-rate`, `refused-command-burst` |
| `replay` | `duplicate-frame`, `command-before-auth` |
| `malformed` | `length-mismatch`, `length-underflow`, `refused-command-burst` |
| `spoof` | `position-jump` |
| `handover` | `command-before-auth` |
| `radio-on` | `radio-origin-frame` |
| `crc` | `crc-accepted`, `radio-origin-frame` |
| `downgrade` | `secure-link-downgrade` |
| `flash-dump` | `flash-read-sweep` |
| `gate-chain` | `gate-exemption-chain` |
| `injection` | `unauthenticated-tc`, `command-before-auth`, `secure-link-downgrade` |
| `runt` | `runt-frame` |
| `regression` | `sequence-regression` |

> ⚠️ **Las tres últimas viven solo en `JP-Bootcamp/ids/`.** Esta copia del
> laboratorio no las tiene todavía; `replay.py` y el test hay que traerlos del repo.

**Tráfico limpio produce cero alertas.** Es la propiedad más difícil de un set de detección y
la más fácil de perder, así que es una aserción que corre en cada build.

Las tres pruebas de extremo a extremo levantan un pty en lugar de la placa y comprueban lo que
las slides prometen: que el uplink se inspecciona **y se reenvía byte por byte**, que el
downlink llega a la consola, y que `block` realmente descarta.

## Dos defectos encontrados construyéndolo

1. **`flush()` en el camino de uplink.** `serial.flush()` es `tcdrain`: espera a que los bytes
   salgan de la UART, o sea, espera al otro extremo. Una placa que dejara de leer habría
   bloqueado ese hilo para siempre, y con él **todos los comandos siguientes y toda la
   inspección**. Lo encontró una prueba que se colgó. El buffer del sistema alcanza; la
   confirmación real es que la placa conteste.
2. **El sensor giraba para siempre con el puerto muerto.** Ahora se rinde tras cinco lecturas
   fallidas seguidas y lo dice, en vez de esconder la falla a quien mira la consola.

## Pendiente

- [ ] El transporte `ids` del lado de C3 (hoy `zmq_link.py` solo recibe y `send_tc` da error).
- [ ] Capturas reales del laboratorio en `captures/*.bin`, para reemplazar las generadas.
- [ ] Reglas 08–17 (web) y 18–23 (ISL). Fuera del alcance de Japón.
- [ ] Descubrimiento en caliente de varias placas, para el caso ISL.

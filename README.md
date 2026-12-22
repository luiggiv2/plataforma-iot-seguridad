# Plataforma de seguridad para redes IoT domésticas

Plataforma de detección de tráfico malicioso y vulnerabilidades en redes IoT domésticas. Extrae flujos de red de una captura, los clasifica con aprendizaje automático en dos niveles, genera alertas y recomienda qué hacer con cada dispositivo. Un panel web muestra los resultados.

**Autores:** Luiggi Valencia y Camilo Avilán · **Licencia:** [MIT](LICENSE) · **Novedades:** [CAMBIOS.md](CAMBIOS.md)

Este repositorio incluye el código completo (plataforma, extractor y entrenamiento), los modelos ya entrenados (v4-c, corrida `final_v4c_20261130`) y las instrucciones para reproducir el trabajo.

> **Prototipo para usar dentro de casa (versión 2.0.0).** Se entra con contraseña y, desde otros equipos de la casa, solo con conexión cifrada (HTTPS). No debe abrirse a internet: ver [`backend/SEGURIDAD.md`](backend/SEGURIDAD.md).

**Índice:** [Contenido](#contenido) · [Cómo funciona](#cómo-funciona) · [Instalación](#instalación) · [Ejecución](#ejecución) · [Enviar tráfico](#enviar-tráfico) · [Cómo reproducir el trabajo](#cómo-reproducir-el-trabajo) · [Limitaciones](#limitaciones-conocidas) · [Gotham Testbed](#laboratorio-simulado-gotham-testbed)

## Contenido

| Carpeta | Qué es |
|---|---|
| `backend/` | API REST (FastAPI + SQLAlchemy): detección de dos niveles, alertas, notificaciones, recomendaciones, vulnerabilidades (NVD) e inventario de dispositivos. Incluye las pruebas automáticas y `SEGURIDAD.md`. |
| `frontend/` | Panel web (HTML + JavaScript + Bootstrap). |
| `huellas/` | SHA-256 de los modelos y de los datos de entrenamiento. |
| `Datasets_IoT/extractor_v4/` | Extractor de flujos (contrato `cicflow_base_v3`), de PCAP o de captura en vivo. Es el mismo que generó los datos de entrenamiento. |
| `Datasets_IoT/training_v4/` | Etiquetado, partición, muestreo y entrenamiento de los modelos. Tiene su propio [README](Datasets_IoT/training_v4/README.md). |
| `Datasets_IoT/output_v4/runs/final_v4c_20261130/` | Los 10 artefactos que carga la plataforma (27 MB): modelos, calibradores, medianas de imputación, umbrales, clases, contrato y configuración operativa. |
| `gotham_integration/` | `enviar_flujos_v4.py`, que envía flujos a la plataforma, y `gotham_capture.sh`, que captura con tcpdump. |
| `reconocimiento/` | `escuchar.py`, que reconoce los aparatos por lo que anuncian en la red, y `simular.py`, que lo prueba sin aparatos. |
| `comparativa/` | Umbrales de la plataforma frente a Suricata, Snort, Zeek y Wazuh, con los programas para repetir la medida. |
| `base_de_datos/` | Esquema de PostgreSQL (11 tablas, sin datos). |

No se incluyen secretos, capturas de red ni conjuntos de datos.

## Cómo funciona

```
captura (tcpdump) -> extractor v4 -> emisor (lotes por dispositivo cada 30 s)
  -> POST /api/traffic/analyze-batch
       contrato: 68 columnas del extractor + 8 derivadas = 76 características
       nivel 1: malicioso si Random Forest o LightGBM dan P >= 0,5 (regla OR)
       nivel 2: familia de ataque (7) o "Ataque desconocido" si la confianza es baja
       alerta: >= 50 % de flujos maliciosos en el lote y 15 s desde la última del dispositivo
       recomendación: aislar si >= 50 % del lote es malicioso; si no, monitorear
  -> panel web y notificaciones (correo y Telegram, opcionales)
```

**La plataforma recomienda, pero no actúa.** No bloquea ni aísla dispositivos: decide una persona.

El recomendador es una regla y no el DQN por una razón documentada. En la validación cruzada por captura (19 capturas reales, 801 lotes), la regla obtuvo +2,15 bajo la matriz de costos y el DQN v3, −2,38. El DQN v3 no cumplió el criterio de paso.

## Requisitos

- Python 3.12
- PostgreSQL 15 o posterior
- `tcpdump`, solo para capturar tráfico en vivo
- Unos 600 MB de disco para el entorno virtual

## Instalación

### Con Docker (la más sencilla)

Solo necesita Docker. Incluye la base de datos y no hay que escribir ninguna contraseña de configuración:

```bash
git clone https://github.com/luiggiv2/plataforma-iot-seguridad.git
cd plataforma-iot-seguridad
./instalar.sh
```

Al terminar muestra las direcciones para abrirla en ese equipo y en el móvil, y un código de 8 números para elegir la contraseña la primera vez. El mismo comando sirve para actualizarla o si cambia la IP del equipo; los datos se conservan.

- Contraseña olvidada: `docker compose exec plataforma python cuenta.py restablecer`.
- Clave de captura: `docker compose exec plataforma python cuenta.py clave-captura` y después `export IOT_CLAVE_CAPTURA=$(docker compose exec -T plataforma cat /datos/.clave_sensor)`. Los programas que escuchan la red se ejecutan fuera de Docker.
- Si el móvil no conecta en un Mac: Ajustes del Sistema → Red → Firewall → Opciones, y permitir Docker. Una VPN activa en el equipo o en el móvil también puede impedirlo.
- **`docker compose down -v` borra todos los datos.** Para pararla: `docker compose stop`.

### Sin Docker

```bash
git clone https://github.com/luiggiv2/plataforma-iot-seguridad.git
cd plataforma-iot-seguridad/backend
python3.12 -m venv .venv && source .venv/bin/activate
pip install -r requirements.lock.txt        # versiones exactas con las que se probó

createdb iot_security                        # o con usuario propio: createuser iot_user -P
install -m 600 .env.example .env             # solo tú puedes leerlo; editar DATABASE_URL
```

Las tablas se crean y se actualizan al arrancar (migraciones de Alembic en `backend/migrations`). Una base creada con la versión anterior se actualiza sola y conserva sus datos. Para prepararla a mano, hay dos opciones:

```bash
python -c "from app.database import init_db; init_db()"
psql -d iot_security -f ../base_de_datos/esquema_iot_security.sql
```

`ML_MODELS_BASE_PATH` puede quedar vacío: el backend usa `../Datasets_IoT/output_v4/runs/final_v4c_20261130`.

## Ejecución

```bash
cd backend && source .venv/bin/activate
python run_server.py          # solo en este equipo
python run_server.py --casa   # también desde el móvil, con HTTPS
```

- Documentación interactiva de la API: <http://127.0.0.1:8000/docs>
- Estado: `curl http://127.0.0.1:8000/api/ready`. Si todo está bien responde `"status": "ready"`, con la base de datos, los modelos y el recomendador disponibles.
- Panel web: <http://127.0.0.1:8000>. Lo sirve el propio backend. La primera vez pide elegir la contraseña del hogar, desde otro equipo hace falta además el código que aparece en la ventana del servidor.

Al arrancar, el backend comprueba el SHA-256 de los 10 artefactos antes de cargarlos. Si alguno no coincide con `backend/app/ml/artifacts_manifest.json` o con la configuración operativa, no carga ninguno. Las huellas están en [`huellas/`](huellas/README.md).

### Desde el móvil

Con `--casa` (o con Docker), «Cuenta» → «Abrir desde el móvil» muestra un código QR y los pasos. El resto de la casa entra solo por HTTPS, en el puerto 8443; la conexión sin cifrar, en el 8000, sigue limitada al propio equipo.

El certificado lo crea la propia instalación. Para que el móvil no avise, se instala una vez el de la casa, que solo vale para direcciones privadas y nombres `.local`. **No abras estos puertos a internet en el router.**

### Acceso

| Quién | Qué puede hacer |
|---|---|
| Cuenta del hogar | Todo. No hay nombres de usuario: se entra con la contraseña |
| «Solo ver» (opcional, se activa en «Cuenta») | Consultar, sin cambiar nada |
| Programa de captura | Enviar tráfico y aparatos detectados con su clave, y nada más |

En «Cuenta» también está el historial: qué se ha cambiado, quién ha entrado y desde qué equipo.

Si se olvida la contraseña: `python cuenta.py restablecer`, en `backend/`.

### Alertas

- **Una alerta por ataque.** Si el mismo aparato repite el mismo tipo de ataque, se suma a la alerta abierta, que indica cuántas veces ha pasado y cuándo fue la última. A la quinta pasa a crítica. Tras 24 horas sin repetirse, el siguiente abre una alerta nueva.
- **«¿Qué fue?»** En cada detección se puede responder «Fue un ataque», «Falsa alarma» o «No lo sé», y cambiar de respuesta. Una falsa alarma se cierra y deja de contar en el riesgo. El mismo aviso del mismo aparato deja de molestar 1 hora; si se confirma, 8 horas, y desde la tercera vez, 24. Solo se anota. Si llega algo más del doble de intenso, u otro tipo de ataque, avisa en el acto (`FALSE_ALARM_QUIET_HOURS` pone el máximo; 0 para avisar siempre). [Cómo se eligió](backend/SEGURIDAD.md#silencio-tras-una-falsa-alarma).
- Las respuestas se guardan. Todavía no cambian el detector.

Para probarlo sin aparatos, con el servidor en marcha: `python simular_ataque.py`, en `reconocimiento/`. No envía nada a la red.

Los umbrales y su comparación con Suricata, Snort, Zeek y Wazuh están en [`comparativa/`](comparativa/README.md).

### Cuánto se guardan los datos

| Datos | Plazo | Ajuste en `.env` |
|---|---|---|
| Tráfico analizado | 90 días | `RETENTION_TRAFFIC_DAYS` |
| Alertas cerradas e historial | 1 año | `RETENTION_HISTORY_DAYS` |
| Alertas abiertas y aparatos | Hasta que se cierran o se borran | — |

El borrado es automático (a los 2 minutos de arrancar y cada 24 horas) y **no se puede deshacer**. Con 0 no se borra nada. También se aplica a los datos que ya hubiera al actualizar desde una versión anterior.

## Reconocer los aparatos

Los aparatos se anuncian al conectarse (ARP, DHCP, mDNS y SSDP). `escuchar.py` lee esos mensajes, sin enviar nada a la red, y la plataforma propone qué es cada uno. En «Dispositivos» se confirma, se corrige o se marca como desconocido.

```bash
# una sola vez, en backend/
python cuenta.py clave-captura

# en reconocimiento/, con el entorno de backend activado
sudo tcpdump -i en0 -U -w - 'arp or port 67 or port 68 or port 5353 or port 1900' | python escuchar.py
python escuchar.py --pcap captura.pcapng      # o desde una captura guardada
```

Cuando se conocen la marca y el modelo, se buscan sus fallas publicadas en NVD, a donde solo se envían esos dos datos. Una falla es «comprobada» si el aparato anuncia una versión de software afectada; si no, es «posible», y todas las posibles van en una sola alerta.

**Probarlo sin aparatos.** `simular.py` fabrica los mensajes de cuatro aparatos inventados y los pasa por el mismo lector. Quedan marcados como «Simulado»; las fallas que se les asocian son reales.

```bash
python simular.py            # aparecen uno a uno en «Dispositivos»
python simular.py --borrar   # los quita
```

**Nivel de riesgo** (`backend/app/services/riesgo.py`). Cuentan las fallas comprobadas y los ataques sin resolver; las posibles se muestran como pendientes, sin sumar. Una falla pesa más si se puede atacar desde internet, si es probable que se ataque ([EPSS](https://www.first.org/epss/)) y, sobre todo, si ya hay ataques reales ([catálogo KEV de CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)). Manda lo más grave: muchos avisos leves no suman un «crítico». Los pesos son un criterio de prudencia, no una probabilidad medida. Esta fórmula sustituye en la v2 a la de la tesis; el detector y el recomendador no cambian.

Límites: el fabricante sale de la lista pública de direcciones MAC del IEEE (`backend/app/data/`); el tipo y el modelo, solo si el aparato los anuncia y hay una regla para él. Los móviles cambian de dirección y pueden aparecer repetidos. Los aciertos con aparatos reales no se han medido todavía.

## Enviar tráfico

1. Tener el dispositivo en el panel, con su IP: con el [reconocimiento automático](#reconocer-los-aparatos) o con «Añadir a mano», en «Dispositivos».
2. Crear la clave del programa de captura, una sola vez: `python cuenta.py clave-captura`, en `backend/`. En el mismo equipo, el emisor la lee solo.
3. Enviar flujos de una de estas formas:

```bash
cd gotham_integration
# a) archivo ya extraído por el extractor v4
python enviar_flujos_v4.py --flujos captura.parquet --auto-dispositivos
# b) un PCAP (se extrae con el extractor v4; necesita dpkt, incluido en requirements)
python enviar_flujos_v4.py --pcap captura.pcapng --mapa 192.168.1.20=1
# c) en vivo
sudo tcpdump -i en0 -U -w - \
  | (cd ../Datasets_IoT && python -m extractor_v4 live --stdin --jsonl -o /tmp/vivo) \
  | python enviar_flujos_v4.py --vivo --auto-dispositivos
```

La API solo acepta la salida del extractor v4 (`feature_schema_version: "cicflow_base_v3"`). Si recibe columnas de CICFlowMeter o del conversor antiguo, responde 422 y explica por qué: su semántica es distinta.

## Cómo reproducir el trabajo

Hay tres niveles. Los dos primeros se hacen solo con este repositorio; el tercero necesita además los conjuntos de datos públicos.

### Nivel 1. Comprobar los modelos y el código

Comprobar que los modelos descargados son los originales, por su SHA-256:

```bash
shasum -a 256 -c huellas/modelos.sha256   # macOS; en Linux, sha256sum -c
```

Con el entorno de [Instalación](#instalación), sin PostgreSQL ni servidor (basta con que exista `.env`; sirven los valores del ejemplo):

```bash
cd backend
cp -n .env.example .env
pip install -r requirements-dev.txt
pytest tests --ignore=tests/manual_tests.py --ignore=tests/test_integration.py
```

Una de las pruebas (`test_unit_predictor_v4.py`) comprueba que la plataforma toma las mismas decisiones que la ruta de entrenamiento sobre 1.063 flujos de referencia. Más detalles en [`backend/tests/README.md`](backend/tests/README.md).

### Nivel 2. Analizar una captura propia o pública

1. Instalar y arrancar la plataforma.
2. Extraer los flujos de un PCAP:

   ```bash
   cd Datasets_IoT
   python -m extractor_v4 extract -i captura.pcap -o salida/
   ```

3. Enviarlos con `gotham_integration/enviar_flujos_v4.py` ([Enviar tráfico](#enviar-tráfico)) y ver el resultado en el panel.

La extracción debe hacerse con los parámetros por defecto. Los modelos se entrenaron con ellos, y cambiarlos altera las características.

### Nivel 3. Repetir el entrenamiento

El código está en `Datasets_IoT/training_v4/`, y los comandos, paso a paso, en su [README](Datasets_IoT/training_v4/README.md). Aquí se resume el proceso.

**1. Descargar los conjuntos públicos**, de sus páginas oficiales y respetando sus condiciones de uso. En [`huellas/`](huellas/README.md) está el SHA-256 de cada archivo de entrenamiento, para confirmar que son los mismos.

| Conjunto | Uso | Formato de partida |
|---|---|---|
| [CICIoT2023](https://doi.org/10.3390/s23135941) | Entrenamiento | PCAP |
| [IoT-23](https://doi.org/10.5281/zenodo.4743746) | Entrenamiento | PCAP y `conn.log.labeled` |
| [CIC-UNSW-NB15](https://doi.org/10.1109/PST62714.2024.10788064) | Entrenamiento | CSV de CICFlowMeter |
| Edge-IIoTset y CIC-ToN-IoT | Solo validación externa, nunca entrenamiento | |

**2. Extraer los flujos** de cada PCAP con `extractor_v4`.

**3. Corregir las etiquetas.**
- *IoT-23:* cruzar cada flujo con el `conn.log.labeled` de Zeek por 5-tupla y tiempo.
- *CICIoT2023:* un flujo es ataque si lo origina una de las 7 MAC atacantes del laboratorio que documenta el conjunto.
- Los flujos que quedan sin etiqueta se excluyen (0,7 % en CICIoT2023 y 3,9 % en IoT-23).

**4. Preparar las características.** Son 76: las 68 del extractor que figuran en `contract.json` y 8 derivadas, cuyas fórmulas están en `backend/app/services/feature_contract_v4.py`. No se usan direcciones IP ni puertos.

**5. Partir por grupos, 70/15/15.** Cada grupo va entero a una sola partición (semilla 20261129), para que no haya flujos de una misma captura a ambos lados.

| Conjunto | Un grupo es |
|---|---|
| CICIoT2023 | un PCAP y una ventana de 5 minutos |
| IoT-23 | una captura |
| CIC-UNSW-NB15 | una sesión y una ventana de 15 minutos |

**6. Muestrear.** Se agrupan los vectores idénticos, con su conteo como peso (`log1p`, tope 100), y se muestrean por cuotas: semilla 42, mitad benignos y desbalance máximo de 4 a 1. Resultado: 925.767 vectores de entrenamiento y 232.365 de validación. La prueba no se muestrea: 5.095.647 vectores, que representan 79,3 M flujos.

**7. Entrenar** (semilla 42; Python 3.13, scikit-learn 1.7.2 y LightGBM 4.6.0).

| Modelo | Parámetros principales |
|---|---|
| Nivel 1, LightGBM | `num_leaves=127`, `learning_rate=0.05`, `min_data_in_leaf=100`, `feature_fraction=0.8`, `bagging_fraction=0.8`, `lambda_l2=1`, máximo 2.000 iteraciones |
| Nivel 1, Random Forest | 200 árboles, `max_samples=200000`, `min_samples_leaf=5`, `max_features="sqrt"`, `max_depth=30` |
| Nivel 1, Isolation Forest (solo informa) | 200 árboles, `max_samples=4096`, FPR objetivo 5 % |
| Nivel 2, LightGBM de 7 familias | `num_leaves=63`, `learning_rate=0.05`, `min_data_in_leaf=50`, el resto como en el nivel 1, máximo 1.500 iteraciones |

El número de iteraciones de LightGBM se elige con validación cruzada por grupos (3 particiones) dentro del entrenamiento. El nivel 2 se calibra con regresión isotónica por clase.

**8. Fijar la configuración y evaluar una sola vez.** Umbrales y regla de decisión se eligen en validación, antes de abrir la prueba.

| Conjunto | F1-macro, nivel 1 | FPR | FNR |
|---|---|---|---|
| CIC-UNSW-NB15 (prueba) | 0,842 | 0,028 | 0,001 |
| CICIoT2023 (prueba) | 0,564 | 0,001 | 0,072 |
| IoT-23 (prueba) | 0,906 | 0,029 | 0,015 |
| **Media de la prueba** | **0,771** | **0,020** | **0,029** |
| Edge-IIoTset (externa) | 0,113 | 0,990 | 0,291 |
| CIC-ToN-IoT (externa) | 0,412 | 0,564 | 0,443 |

El nivel 2 obtiene un F1-macro medio de 0,532 en la prueba.

## Verificación hecha (11-12-2026)

| Prueba | Resultado |
|---|---|
| Batería completa, con un entorno limpio instalado con `requirements.lock.txt` | 427 aprobadas, 3 omitidas (las 3 de GothAM, que necesitan los datos extraídos, no incluidos aquí) |
| Equivalencia con la ruta de entrenamiento (`tests/test_unit_predictor_v4.py`, 1.063 flujos reales del extractor v4) | Decisiones idénticas: regla OR, familia, rechazo e Isolation Forest. Probabilidades iguales hasta 1e-12. |
| Integración con servidor real y PostgreSQL (`tests/test_integration.py`) | 21 aprobadas, 1 omitida |
| Reproducción de 4 capturas de GothAM con el emisor (276.709 flujos, 531 lotes) | 531 lotes con HTTP 200. Latencia de la API por lote: mediana 25 ms, p95 0,64 s, máximo 0,96 s (lotes de 10.000 flujos). Unos 136 ms por cada 1.000 flujos. |
| Latencia estimada de captura a alerta, por simulación sobre las 16 capturas de GothAM con las reglas de cierre del extractor, el volcado de 5 s, la ventana de 30 s y el tiempo de API medido | Hubo alerta en 7 de las 9 capturas de ataque, con mediana de 30 s (hasta 60 s según la fase de la ventana). Los flujos que cierran por inactividad (UDP, escaneos, C&C) suman 120 s. No hubo alerta en la fuerza bruta MQTT (Metasploit) ni en la inundación UDP de Mirai: el detector marcó el 0,06 % y el 0,5 % de sus flujos, y ningún lote pasó del 9 %. En 4,65 h de tráfico benigno del laboratorio hubo 1 alerta falsa. |

### Repetición con la rama v2 (22-12-2026)

La tabla anterior corresponde a la versión de la tesis. En la v2 se actualizaron las dependencias (no las de los modelos) y se repitió:

| Prueba | Resultado |
|---|---|
| Backend sin servidor | 594 aprobadas, 3 omitidas; la equivalencia de los modelos se mantiene |
| Integración con servidor real y PostgreSQL | 21 aprobadas, 1 omitida |
| Extractor y entrenamiento | 37 aprobadas y 10 omitidas; 100 aprobadas |
| Panel | 6 aprobadas; recorrido de todas las páginas en Chrome sin errores ni peticiones a internet |
| Reconocimiento con `simular.py`, servidor real, NVD y Chrome | Los 4 aparatos identificados, con sus fallas asociadas en 35-70 s (según la respuesta de NVD) |
| HTTPS (`--casa`) desde la dirección de red del equipo, con vista de móvil en Chrome | Correcto; sin cifrar no se puede entrar por la red. También se abrió y se usó desde el navegador de un móvil real |
| Instalación con Docker en Mac (`instalar.sh`), reinstalación y reinicio | Correcta desde el propio equipo; se conservan los datos |
| Emisor en vivo con la API detenida a mitad del envío | 240 de 240 flujos registrados, sin duplicados |

No se repitieron las reproducciones de GothAM ni las medidas de latencia.

Las pruebas se ejecutan así:

```bash
cd backend && pytest tests --ignore=tests/manual_tests.py --ignore=tests/test_integration.py
# integración, con el servidor en marcha:
IOT_TEST_BASE_URL=http://127.0.0.1:8000 IOT_TEST_PASSWORD='contraseña del panel' pytest tests/test_integration.py
```

## Limitaciones conocidas

- El detector se evaluó en el test de los conjuntos públicos: FPR 1,95 % y FNR 2,9 %. En redes no vistas generaliza mal: FPR de 0,99 en Edge-IIoTset y de 0,56 en CIC-ToN-IoT.
- **Solo dentro de casa.** Por defecto escucha en `127.0.0.1`; con `--casa`, también en la red de casa por HTTPS. No tiene segundo factor ni una revisión de seguridad externa. `backend/SEGURIDAD.md` documenta las amenazas (A1–A13) y lo que falta antes de abrirla fuera.
- **No se ejecutan acciones sobre la red.** La plataforma solo recomienda, con la regla del umbral. Las rutas `/api/devices/{id}/block|unblock`, que solo marcaban el inventario, responden 403 (`DEVICE_BLOCK_ENDPOINTS_ENABLED=false`). El bloqueo con aprobación humana queda como trabajo futuro.
- **Vulnerabilidades.** La correlación con CVE indica si la aplicabilidad está comprobada (fabricante, modelo y versión de software dentro del rango afectado) o es solo una posible coincidencia. En el segundo caso el panel dice "Posible vulnerabilidad" y "Dispositivos posiblemente afectados". No se comprueba el hardware. El puntaje CVSS se presenta como gravedad general de la falla, no como riesgo en el hogar.

## Laboratorio simulado: Gotham Testbed

Las capturas del laboratorio simulado, que aquí se llaman «GothAM», se generaron tomando como base **[Gotham Testbed](https://github.com/xsaga/gotham-iot-testbed)**, de Sáez-de-Cámara et al. (2024). Es un banco de pruebas que emula dispositivos IoT con Docker y GNS3 y trae sus propios escenarios de ataque.

No se usó tal cual. En algunos casos se actualizaron o modificaron sus contenedores y scripts para que funcionaran en nuestro entorno. En otros se crearon scripts para ejecutar ataques nuevos o diferentes, como la inyección de comandos y la inyección de scripts. Por eso las capturas no equivalen a las que produce el proyecto original.

- **Uso:** para evaluar la plataforma y los modelos de detección con tráfico que no habían visto; estos modelos no se entrenaron con esas capturas. También se usaron para comparar el recomendador por regla con el DQN, que no forma parte de la plataforma.
- **Qué no se incluye:** ni el código de Gotham Testbed, ni los scripts de ataque adaptados o nuevos, ni las capturas. Solo hay una muestra de flujos, sin direcciones IP ni puertos, en el archivo de referencia de las pruebas. Para montar el laboratorio, partir del repositorio original.
- **Qué es propio de este repositorio:** los dos scripts de `gotham_integration/`, que capturan tráfico y lo envían a la plataforma. No forman parte de Gotham Testbed.

## Licencia

El código y los modelos se publican con la [licencia MIT](LICENSE). Los conjuntos de datos no se incluyen y conservan las condiciones de sus autores. Lo mismo vale para Gotham Testbed, que es un proyecto independiente.

## Datos y referencias

- Neto, E. C. P., Dadkhah, S., Ferreira, R., Zohourian, A., Lu, R., & Ghorbani, A. A. (2023). CICIoT2023: A Real-Time Dataset and Benchmark for Large-Scale Attacks in IoT Environment. *Sensors*, *23*(13), 5941. https://doi.org/10.3390/s23135941
- Garcia, S., Parmisano, A., & Erquiaga, M. J. (2020). *IoT-23: A labeled dataset with malicious and benign IoT network traffic* [Dataset]. Zenodo. https://doi.org/10.5281/zenodo.4743746
- Mohammadian, H., Lashkari, A. H., & Ghorbani, A. A. (2024). *Poisoning and Evasion: Deep Learning-Based NIDS under Adversarial Attacks* (CIC-UNSW-NB15). https://doi.org/10.1109/PST62714.2024.10788064
- Sáez-de-Cámara, X., Flores, J. L., Arellano, C., Urbieta, A., & Zurutuza, U. (2024). Gotham Testbed: A Reproducible IoT Testbed for Security Experiments and Dataset Generation. *IEEE Transactions on Dependable and Secure Computing*, *21*(1), 186–203. https://doi.org/10.1109/TDSC.2023.3247166. Código: https://github.com/xsaga/gotham-iot-testbed

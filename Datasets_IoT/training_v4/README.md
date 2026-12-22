# Etiquetado y entrenamiento de los modelos v4-c

Código con el que se etiquetaron los datos y se entrenó la corrida `final_v4c_20261130`. Todos los comandos se ejecutan desde `Datasets_IoT/`.

## Entorno

Es distinto del entorno del backend (Python 3.13):

```bash
cd Datasets_IoT
python3.13 -m venv .venv && source .venv/bin/activate
pip install -r requirements_v4.txt
python -m pytest training_v4/tests      # usa datos sintéticos, no necesita descargas
```

Repetir todo exige descargar los PCAP completos y cientos de GB de disco. Los flujos ya procesados ocupan unos 10 GB en Parquet.

## Dónde va cada cosa

| Ruta (desde `Datasets_IoT/`) | Contenido |
|---|---|
| `data/iot23_crudo/` | IoT-23 tal como se descarga, con sus `conn.log.labeled` |
| `data/Entrenamiento/CICUNSW-NB15/` | El CSV de CIC-UNSW-NB15 |
| `cache_v4/extract_v3/CICIoT2023/<clase>/` | Salida del extractor, una carpeta por clase de ataque; la benigna es `Benign_Final` |
| `cache_v4/extract_v3/IoT-23/<captura>/` | Salida del extractor, una carpeta por captura |
| `cache_v4/` y `output_v4/` | Datos intermedios y resultados. Git los ignora, salvo los modelos publicados. |

`data/` puede estar en otro disco: se indica con la variable `IOT_DATA_ROOT`. En ese caso, los `conn.log.labeled` se señalan con `--raw-root`.

## Pasos

**1. Extraer los flujos** de cada PCAP de CICIoT2023 e IoT-23, siempre con los parámetros por defecto:

```bash
python -m extractor_v4 extract -i <pcap> -o cache_v4/extract_v3/<conjunto>/<carpeta>/ --format parquet
```

**2. Etiquetar IoT-23** con los `conn.log.labeled`:

```bash
python -m training_v4.relabel_iot23 parse
python -m training_v4.iot23_v3 rows
python -m training_v4.relabel_iot23 relabel \
    --rows-dir cache_v4/rows_v3/IoT-23 --mapping cache_v4/connlog/mapping_v3.json \
    --out-dir cache_v4/relabel_iot23_v3 --ts-resolution 0.000001 --tolerance 1.0 \
    --rules R1 R2 H1
```

**3. Etiquetar CICIoT2023** por la MAC de los atacantes:

```bash
python -m training_v4.label_ciciot2023 label
```

**4. Preparar CIC-UNSW-NB15.** `strict=False` permite tener solo este CSV:

```bash
python -c "from training_v4 import cache, guard; cache.build_all(guard.CACHE_ROOT, strict=False)"
```

**5. Unir y partir por grupos.** La asignación de grupos se fijó aquí, con la semilla 20261129:

```bash
python -m training_v4.run_pipeline cache-v4b --cache-root cache_v4/v4b --memory-limit 6GB
python -m training_v4.run_pipeline uniq  --cache-root cache_v4/v4b --contract cicflow_v4b --memory-limit 6GB
python -m training_v4.run_pipeline split --cache-root cache_v4/v4b --split-id split_v4b_20261129 --split-seed 20261129
```

**6. Aplicar la enmienda de etiquetas de IoT-23** y rehacer lo que cambia, con la misma asignación de grupos. El orden importa: partir después de la enmienda puede dar otra asignación.

```bash
python -m training_v4.relabel_amend
python -m training_v4.run_pipeline cache-v4b --cache-root cache_v4/v4b
python -m training_v4.run_pipeline uniq  --cache-root cache_v4/v4b --contract cicflow_v4b
python -m training_v4.run_pipeline split --cache-root cache_v4/v4b --split-id split_v4c_20261130 --pin-split split_v4b_20261129
```

El informe de esta partición anota la semilla 20261115, que es el valor por defecto del programa. No se usa: la asignación se copia de la anterior.

**7. Muestrear y entrenar.** Conviene usar otro `--run-id`: con el original se sobrescribirían los modelos que carga la plataforma.

```bash
python -m training_v4.run_pipeline sample --config training_v4/config_v4c.json --run-id mi_corrida
python -m training_v4.run_pipeline train  --config training_v4/config_v4c.json --run-id mi_corrida
python -m training_v4.report mi_corrida
python -m training_v4.combine --run-id mi_corrida
```

El entrenamiento original tardó unos 15 minutos, con un pico de 2,8 GiB de memoria.

## Evaluación final

`evaluacion_final.py` abre la partición de prueba una sola vez y calcula las métricas publicadas. Está fijado a la corrida `final_v4c_20261130` y a su configuración operativa, así que no sirve sin cambios para otra corrida. Se publica para que se pueda revisar el método.

## Otros módulos

- **Validación externa:** `label_edge_iiotset.py`, `label_gotham.py`, `externa.py` y `externa_toniot.py`. Las capturas propias (laboratorio simulado GothAM, basado en [Gotham Testbed](https://github.com/xsaga/gotham-iot-testbed), y dos hogares) no se publican. Tampoco el etiquetado de los hogares, porque contiene direcciones de equipos reales.
- **Análisis:** `loco_iot23.py` (validación dejando una captura fuera), `probe.py` y `scale.py`.
- **Configuraciones:** la final es `config_v4c.json`. Las demás son versiones anteriores y ablaciones.

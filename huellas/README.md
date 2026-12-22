# Huellas SHA-256

Sirven para comprobar que un archivo es exactamente el que se usó en este trabajo. No son una firma digital: no demuestran quién lo publicó.

| Lista | Qué contiene |
|---|---|
| [`modelos.sha256`](modelos.sha256) | Los 10 archivos de los modelos incluidos en este repositorio |
| [`ciciot2023.sha256`](ciciot2023.sha256) | Los 107 PCAP de CICIoT2023 |
| [`iot23.sha256`](iot23.sha256) | Los 29 PCAP de IoT-23 (23 capturas) |
| [`cic-unsw-nb15.sha256`](cic-unsw-nb15.sha256) | El CSV de CIC-UNSW-NB15 |

Los conjuntos de datos no se distribuyen aquí: se descargan de sus páginas oficiales. Sus huellas se calcularon sobre las copias usadas en el entrenamiento, no las publican sus autores. Si una no coincide, puede que la descarga esté incompleta o que el conjunto se haya actualizado.

## Comprobar los modelos

Desde la carpeta principal del repositorio:

```bash
shasum -a 256 -c huellas/modelos.sha256        # macOS; en Linux, sha256sum -c
```

Debe aparecer `OK` en los 10. El backend hace la misma comprobación cada vez que arranca.

| Archivo | SHA-256 |
|---|---|
| `models/l1_rf.joblib` | `1c07c71183132f8c197ce0464550c232a6d73bdb5c1ac8e65f411cc7ba3dd023` |
| `models/l1_lgb.txt` | `f32b05e2582c22678989740b0a8f8a389fcf2d9d2477fe6eb8edc25658b86aab` |
| `models/l1_iforest.joblib` | `aadda527d6b9a4300395a02f4e29ba40048597101c9267aeea41dc7f15e317d6` |
| `models/l2_family_lgb.txt` | `d704f2a1de967b70e326c0b2d40ca323488f4ee8ec9e30219cdfb005d9fdc084` |
| `models/calibrators.joblib` | `3d63b9a1112089bff3c003f1e0f5c1dbf698151f121286627c01affb024e5680` |
| `models/preprocessor.json` | `2ee69053ebf981c97f74aab0a8ab4fa4854a72f5176c41794c81c760c1578827` |
| `thresholds.json` | `5583ee9e10e3aaa225c75097203cb2b36f55df69ac1b8d8bc750eefb7c1dd7e8` |
| `classes.json` | `9086d9ce226a1528fcce27a25e9457dc4d10fbb3aaa63437758b943ea978830e` |
| `contract.json` | `afab0e808fbec02bfa237ef9c721c4b510599b3134f1c439afcf6061810decaf` |
| `configuracion_operativa.json` | `da553fefe4e3bfdb48452646d10b8ede8128f77c5d52ade816d9a47d33a1c189` |

## Comprobar los datos descargados

Dentro de la carpeta de cada conjunto, con los PCAP en una subcarpeta por clase (CICIoT2023) o por captura (IoT-23):

```bash
shasum -a 256 -c /ruta/al/repositorio/huellas/iot23.sha256
```

Si tu descarga ordena las carpetas de otra forma, compara solo la huella, por ejemplo con `shasum -a 256 archivo.pcap`.

# Pruebas

Instalar antes el entorno con `pip install -r requirements-dev.txt` (desde `backend/`).

## Pruebas unitarias

No necesitan servidor ni PostgreSQL, solo que exista `.env` (sirven los valores del ejemplo):

```bash
cd backend
cp -n .env.example .env
pytest tests --ignore=tests/manual_tests.py --ignore=tests/test_integration.py
```

Las 3 pruebas que usan capturas del laboratorio simulado GothAM se omiten, porque esos datos no están en el repositorio.

`test_unit_predictor_v4.py` comprueba que el backend toma las mismas decisiones que la ruta de entrenamiento sobre 1.063 flujos de referencia (`fixtures/equivalencia_v4c.parquet`, sin direcciones IP).

## Pruebas del panel

Comprueban que los datos de la API se muestran como texto y nunca como HTML. Solo necesitan Node 22:

```bash
node --test 'frontend/tests/*.test.js'
```

## Pruebas de integración

Necesitan PostgreSQL y el servidor en marcha. Crean y borran registros (y la cuenta del hogar, si no existe), así que conviene usar una base de datos de prueba:

```bash
# terminal 1
python run_server.py --port 8000
# terminal 2
IOT_TEST_BASE_URL=http://127.0.0.1:8000 IOT_TEST_PASSWORD='contraseña del panel' pytest tests/test_integration.py
```

`manual_tests.py` hace un recorrido básico de la API sin pytest: `python tests/manual_tests.py`.

## Pruebas del extractor

```bash
cd Datasets_IoT
python -m pytest extractor_v4/tests
```

Las que comparan con PCAP reales se omiten si no se indica dónde están con la variable `IOT_PCAP_ROOT`.

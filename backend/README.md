# IoT Security Platform - Backend

Backend de la plataforma integral de detección de tráfico malicioso en dispositivos IoT.

## 🚀 Inicio Rápido

### Prerrequisitos

- Python 3.12 (`.python-version`)
- PostgreSQL 15+
- pip y virtualenv, o `uv`

### Instalación

1. **Crear entorno virtual**
```bash
python3 -m venv venv
source venv/bin/activate  # En Windows: venv\Scripts\activate
```

2. **Instalar dependencias**
```bash
pip install --upgrade pip
pip install -r requirements.lock.txt   # versiones exactas probadas
```

3. **Configurar variables de entorno**
```bash
cp .env.example .env
# Editar .env con tus configuraciones
```

4. **Configurar PostgreSQL**
```bash
# Crear base de datos
createdb iot_security

# Crear usuario
createuser iot_user -P
# Ingresar contraseña cuando se solicite

# Otorgar permisos
psql -d iot_security -c "GRANT ALL PRIVILEGES ON DATABASE iot_security TO iot_user;"
```

5. **Inicializar base de datos**
```bash
# Opción única soportada hoy: crear tablas directamente
python -c "from app.database import init_db; init_db()"
```

> Las tablas se crean y se actualizan al arrancar, con las migraciones de `migrations/`. Tras cambiar un modelo: `alembic revision --autogenerate -m "descripción"`.

6. **Verificar instalación**
```bash
python app/config.py
python app/database.py
```

### Ejecutar el servidor

La plataforma es un **prototipo académico de ejecución local**; no está desplegada.

Ruta soportada — `run_server.py` aplica la validación de scheduler/workers:

```bash
# Desarrollo, con recarga automática
python run_server.py --reload

# Ejecución local sin recarga
python run_server.py --host 127.0.0.1 --port 8000
```

> **Uso local.** El servidor escucha por defecto solo en `127.0.0.1`. Se entra con contraseña, pero aún no usa TLS, así que no debe abrirse a la red (`--host 0.0.0.0`) sin un proxy con TLS. Amenazas y requisitos: [`SEGURIDAD.md`](SEGURIDAD.md).

Uvicorn directo (**elude** la validación de `run_server.py`):

```bash
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1
```

> ⚠️ **Scheduler y workers.** Con `SCHEDULER_ENABLED=true` (valor por defecto) debe usarse
> **un solo worker**. Cada worker de Uvicorn es un proceso independiente y arrancaría su
> propio scheduler embebido, duplicando la sincronización NVD y el reintento de
> notificaciones. **Varios workers solo son compatibles si `SCHEDULER_ENABLED=false`.**
>
> `run_server.py` rechaza esa combinación antes de arrancar. Es una comprobación local de
> coherencia, **no** coordinación distribuida: no hay locks, ni elección de líder, ni un
> proceso scheduler separado. Invocar `uvicorn` directamente con varios workers sigue siendo
> posible y queda bajo responsabilidad de quien ejecuta.

## 📁 Estructura del Proyecto

```
backend/
├── app/
│   ├── main.py            # Punto de entrada FastAPI
│   ├── config.py          # Configuración (lee .env)
│   ├── database.py        # Conexión y creación de tablas
│   ├── api/               # Rutas REST
│   ├── models/            # Tablas (SQLAlchemy)
│   ├── services/          # Lógica: alertas, NVD, correlación, contrato de entrada
│   ├── ml/                # Predictor v4-c, recomendador e integridad de artefactos
│   ├── tasks/             # Sincronización NVD y reintento de notificaciones
│   └── utils/
├── cve_baseline/          # Línea base de CVE por categoría de dispositivo
├── tests/
├── requirements.txt, requirements.lock.txt, requirements-dev.txt
├── run_server.py
├── SEGURIDAD.md
└── .env.example
```

## 🔧 Configuración

### Variables de Entorno Principales

```bash
# Base de datos
DATABASE_URL=postgresql://iot_user:password@localhost:5432/iot_security

# Modelos ML: carpeta de la corrida v4-c. Vacío = <raíz>/Datasets_IoT/output_v4/runs/final_v4c_20261130
ML_MODELS_BASE_PATH=

# NVD API (opcional pero recomendado)
NVD_API_KEY=your-api-key-here

# Seguridad
SECRET_KEY=            # vacía: se genera una propia en .clave_sesion
```

### Modelos ML (v4-c, corrida `final_v4c_20261130`)

- **Entrada:** las 68 columnas del extractor v4 (`Datasets_IoT/extractor_v4`, contrato
  `cicflow_base_v3`) con `feature_schema_version: "cicflow_base_v3"`. El backend calcula 8
  derivadas (76 características, contrato de modelo `cicflow_v4b`). Cualquier otra versión de
  esquema o columna desconocida se rechaza con 422.
- **Nivel 1:** malicioso si Random Forest o LightGBM dan P >= 0,5 (regla OR). Isolation Forest
  solo informa.
- **Nivel 2:** familia de ataque (7 familias) con LightGBM calibrado y umbral por clase; si la
  probabilidad máxima es menor que 0,776 se informa "Ataque desconocido".
- **Recomendación:** regla umbral sobre el lote (aislar si >= 50 % de flujos maliciosos; si no,
  monitorear). Es una sugerencia para una persona; la plataforma no ejecuta acciones en la red.
  El DQN v3 no superó a esta regla en la validación por captura.
- **Integridad:** los 10 artefactos se verifican por SHA-256 (`app/ml/artifacts_manifest.json`)
  antes de cargarlos, y deben coincidir con `configuracion_operativa.json`.
- **Equivalencia:** `tests/test_unit_predictor_v4.py` comprueba que el backend da las mismas
  decisiones que la ruta de entrenamiento sobre 1.063 flujos reales.

Enviar flujos: `gotham_integration/enviar_flujos_v4.py` (archivo del extractor, PCAP o en vivo).

## 🧪 Testing

Ver [`tests/README.md`](tests/README.md).

## 📚 API Documentation

Una vez que el servidor esté corriendo, acceder a:

- **Swagger UI**: http://localhost:8000/docs
- **ReDoc**: http://localhost:8000/redoc
- **OpenAPI JSON**: http://localhost:8000/openapi.json

## 🔐 Seguridad

### Obtener API Key de NVD

1. Ir a: https://nvd.nist.gov/developers/request-an-api-key
2. Registrarse con email
3. Recibir API key por correo
4. Agregar a `.env`: `NVD_API_KEY=your-key-here`

**Beneficios:**
- Sin API key: 5 requests / 30 segundos
- Con API key: 50 requests / 30 segundos

## 🚨 Troubleshooting

### Error: "Could not connect to database"

```bash
# Verificar que PostgreSQL esté corriendo
pg_isready

# Verificar credenciales
psql -U iot_user -d iot_security
```

### Error: "Models not found" o fallo de integridad

```bash
# La carpeta debe tener models/, thresholds.json, classes.json, contract.json y configuracion_operativa.json
ls -la ../Datasets_IoT/output_v4/runs/final_v4c_20261130/ ../Datasets_IoT/output_v4/runs/final_v4c_20261130/models/

# Verificar configuración y estado
python app/config.py
curl -s http://127.0.0.1:8000/api/ready
```

### Error: "Permission denied" al capturar tráfico

La captura la hace `tcpdump`, no el backend. Ejecutar solo `tcpdump` con `sudo` (ver el README de la raíz).

## 📊 Monitoreo

### Logs

Los logs se guardan en `logs/iot_security.log`

```bash
# Ver logs en tiempo real
tail -f logs/iot_security.log

# Buscar errores
grep ERROR logs/iot_security.log
```

### Métricas

```bash
# Estado de la base de datos
python -c "from app.database import get_db_info; print(get_db_info())"

# Estado de modelos ML
python -c "from app.config import validate_paths; print(validate_paths())"
```

## Reproducibilidad del entorno

| Archivo | Contenido |
|---|---|
| `requirements.txt` | **Dependencias directas**, todas con versión exacta (`==`) coincidente con el lock |
| `requirements.lock.txt` | **Entorno transitivo completo**, reproducible |
| `requirements-dev.txt` | El lock más lo necesario para ejecutar las pruebas |

Para reproducir el entorno auditado, **use el lock**:

```bash
pip install -r requirements.lock.txt
```

`scikit-learn==1.7.2` es la versión que entrenó los `.joblib` y **no debe cambiarse sin reentrenar**.

## Endpoints de estado

- `GET /health` — **liveness**, sin dependencias.
- `GET /api/ready` — **readiness**: base de datos y modelos ML; recomendador y scheduler informados aparte.
- `GET /api/health` — alias heredado de `/api/ready`.

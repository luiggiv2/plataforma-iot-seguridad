# Módulo de Integración con NVD (National Vulnerability Database)

## 📋 Descripción

Este módulo proporciona integración completa con la API pública de NVD del NIST para:
- Consultar vulnerabilidades (CVEs) relacionadas con dispositivos IoT
- Almacenar y actualizar CVEs en la base de datos local
- Sincronizar cambios periódicamente
- Filtrar vulnerabilidades por severidad, fecha y keywords

## 🏗️ Arquitectura

```
app/services/
├── nvd_service.py          # Servicio principal de integración con NVD
└── __init__.py

app/utils/
├── logger.py               # Sistema de logging
└── __init__.py

app/tasks/
└── nvd_sync.py             # Sincronización periódica
```

## 🔑 Características Principales

### 1. Búsqueda de CVEs
- Búsqueda por keyword, CVE ID, fechas, severidad
- Soporte para paginación
- Filtrado automático de CVEs relacionados con IoT

### 2. Parseo de Datos
- Extracción de información relevante de CVEs
- Normalización de datos para la BD
- Manejo de múltiples versiones de CVSS (v2, v3)

### 3. Gestión de Base de Datos
- Inserción de nuevos CVEs
- Actualización de CVEs existentes
- Detección automática de cambios

### 4. Rate Limiting
- Respeto automático de límites de la API
- Soporte para API key (aumenta límite)
- Sin API key: 5 requests/30s
- Con API key: 50 requests/30s

### 5. Keywords IoT
El servicio filtra CVEs usando 30+ keywords relacionados con IoT:
- Dispositivos: camera, sensor, router, gateway
- Smart home: smart tv, smart speaker, thermostat
- Industrial: SCADA, PLC, IIoT
- Embedded: firmware, microcontroller

## 📦 Instalación y Configuración

### 1. Dependencias
Ya incluidas en `requirements.txt`:
```
requests>=2.31.0
sqlalchemy>=2.0.0
```

### 2. Variables de Entorno (Opcional)
Agregar a `.env`:
```bash
# API Key de NVD (opcional, aumenta rate limit)
NVD_API_KEY=tu_api_key_aqui
```

Para obtener una API key gratuita:
1. Visitar: https://nvd.nist.gov/developers/request-an-api-key
2. Registrarse con email
3. Recibir API key por correo

## 🚀 Uso

### Uso Básico en Código

```python
from app.services.nvd_service import NVDService
from app.database import SessionLocal

# Crear sesión de BD
db = SessionLocal()

# Inicializar servicio
service = NVDService(db_session=db)

# Buscar CVEs
result = service.search_cves(keyword="camera", results_per_page=10)

# Obtener CVE específico
cve = service.get_cve_by_id("CVE-2021-44228")

# Buscar CVEs IoT recientes
iot_cves = service.search_iot_cves(days_back=30, severity="HIGH")

# Sincronizar con BD
nuevos, actualizados = service.sync_iot_vulnerabilities(days_back=7)

# Obtener estadísticas
stats = service.get_vulnerability_stats()
print(f"Total CVEs: {stats['total']}")
print(f"Critical: {stats['critical']}")

# Cerrar sesión
db.close()
```

### Pruebas

```bash
cd backend && pytest tests/test_unit_nvd_service.py
```

## 📊 Estructura de Datos

### CVE en Base de Datos

```python
{
    "cve_id": "CVE-2021-44228",
    "description": "Apache Log4j2 2.0-beta9 through 2.15.0...",
    "severity": "critical",
    "cvss_score": 10.0,
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    "published_date": "2021-12-10T10:00:00",
    "last_modified_date": "2021-12-14T12:00:00",
    "affected_products": [
        {
            "cpe": "cpe:2.3:a:apache:log4j:2.0:*:*:*:*:*:*:*",
            "version_start": "2.0",
            "version_end": "2.15.0"
        }
    ],
    "references": [
        {
            "url": "https://logging.apache.org/log4j/2.x/security.html",
            "source": "apache.org",
            "tags": ["Vendor Advisory"]
        }
    ],
    "cwe_ids": ["CWE-502", "CWE-400"]
}
```

## 🔄 Sincronización Automática

El backend sincroniza solo mientras está en marcha (`SCHEDULER_ENABLED=true`), cada `NVD_SYNC_INTERVAL_HOURS` horas (6 por defecto).

## 📈 Métricas y Monitoreo

### Logs
Se guardan en `logs/iot_security.log`.

### Estadísticas Disponibles

```python
stats = service.get_vulnerability_stats()
# {
#     "total": 1234,
#     "critical": 45,
#     "high": 234,
#     "medium": 567,
#     "low": 388
# }
```

## ⚠️ Consideraciones Importantes

### Rate Limiting
- **Sin API key:** 5 requests cada 30 segundos
- **Con API key:** 50 requests cada 30 segundos
- El servicio maneja automáticamente los delays

### Tiempo de Ejecución
- Búsqueda de 100 CVEs: ~2-5 minutos (sin API key)
- Sincronización de 30 días: ~10-30 minutos
- Con API key: 10x más rápido

### Almacenamiento
- Cada CVE: ~2-5 KB en BD
- 1000 CVEs: ~2-5 MB
- Incluye JSON para productos y referencias

## 🐛 Troubleshooting

### Error: "Connection timeout"
```python
# Aumentar timeout en requests
response = requests.get(url, timeout=60)  # default: 30
```

### Error: "Rate limit exceeded"
```python
# Obtener API key o aumentar delay
service = NVDService(api_key="tu_key")
# o
service.rate_limit_delay = 10  # segundos
```

### Error: "No CVEs found"
```python
# Verificar keywords o ampliar búsqueda
cves = service.search_iot_cves(days_back=90)  # más días
```

## 📚 Referencias

- [NVD API Documentation](https://nvd.nist.gov/developers/vulnerabilities)
- [CVE Program](https://www.cve.org/)
- [CVSS Calculator](https://www.first.org/cvss/calculator/3.1)
- [CWE List](https://cwe.mitre.org/)

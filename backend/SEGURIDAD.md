# Seguridad de la plataforma: uso local, amenazas y requisitos

Este documento delimita el uso local de la plataforma y describe las amenazas de la API y los requisitos de autenticación, autorización, TLS y seguridad de artefactos que harían falta antes de exponerla en red. Estado al 11-12-2026.

## 1. Alcance de uso

La plataforma es un **prototipo de uso local**. Funciona en un solo computador del hogar:

| Componente | Dónde escucha |
|---|---|
| Backend | `127.0.0.1:8000`, que es el valor por defecto de `run_server.py`. |
| Panel | `localhost:8080`. |
| PostgreSQL | Solo local. |

**No debe exponerse en la red local ni en internet** mientras no se cumplan los requisitos de la sección 4.

Lo que **no** tiene hoy:

- **Autenticación de usuarios en la API.** El JWT está configurado pero no se aplica a las rutas. Solo las rutas de gestión de claves de API usan una clave.
- **Autorización por roles.**
- **TLS.** Todo viaja por HTTP en claro, aunque sea dentro del mismo computador.
- **Límite de peticiones y límite de tamaño de lote.**
- **Cabecera Content-Security-Policy en el panel.**

Lo que sí tiene:

- **Escucha solo en 127.0.0.1 por defecto.**
- **CORS limitado a orígenes locales** (`ALLOWED_ORIGINS`).
- **Validación estricta de la entrada de análisis.** El contrato es `cicflow_base_v3` y cualquier otro esquema se rechaza con 422. Si el dispositivo no existe, la API responde 404.
- **Verificación de integridad de los 10 artefactos del modelo antes de deserializarlos** (`app/ml/artifact_integrity.py`), comparando su SHA-256 con el manifiesto `artifacts_manifest.json`.
- **Secretos fuera del código:** van en `.env`, que no se distribuye.
- **Texto de la red escapado en el panel** (`sanitize`).
- **Rutas de bloqueo desactivadas** (sección 3).

## 2. Amenazas

| # | Activo o punto de entrada | Amenaza | Situación actual | Requisito antes de exponer |
|---|---|---|---|---|
| A1 | API REST, todas las rutas | Cualquiera con acceso de red lee el inventario, las alertas y las vulnerabilidades, registra o borra dispositivos y marca alertas como resueltas. | Solo se mitiga escuchando en 127.0.0.1. | Autenticación en todas las rutas: JWT de corta duración u OIDC, con contraseñas almacenadas con hash. |
| A2 | Acciones de cambio | Un usuario sin permiso resuelve alertas, cambia el inventario o activa acciones. | No hay roles. | Roles de lectura y de administración, con las acciones de cambio reservadas a la administración. Registro de auditoría de quién hizo qué. |
| A3 | Transporte | Se espían o se manipulan tokens, alertas o datos del hogar en la red. | HTTP sin cifrar. | TLS 1.2 o superior detrás de un proxy inverso, con certificados válidos o de una CA local en la red del hogar, más HSTS y cookies `Secure`. |
| A4 | `/api/traffic/analyze-batch` | Un emisor falso envía flujos fabricados, lo que genera alertas falsas, o satura un dispositivo para tapar un ataque real. | No se autentica el emisor. | Una clave de API por sensor o mTLS, validación de que el emisor puede reportar ese `device_id` y límite de peticiones. |
| A5 | Disponibilidad | Lotes enormes o muchas peticiones agotan la CPU o la base de datos. | Sin límites. | Límite de tamaño de lote y de peticiones por cliente, y tiempos máximos. |
| A6 | Artefactos del modelo (`joblib`) | Sustituir un artefacto ejecuta código al deserializarlo. | SHA-256 contra el manifiesto antes de cargar. No es una firma, y queda una ventana residual entre la verificación y la carga. | Firma de artefactos, permisos de solo lectura en el directorio de modelos y carga desde el mismo descriptor ya verificado. |
| A7 | Secretos (`.env`) | Fuga de las credenciales de la base de datos, SMTP o Telegram, o de `SECRET_KEY`. | `.env` local, excluido del repositorio. | Gestor de secretos o permisos 600, y rotación tras cualquier fuga. |
| A8 | Base de datos | Acceso directo a los datos del hogar. | Solo local. | Usuario con privilegios mínimos, puerto 5432 sin exponer y copias cifradas. |
| A9 | Datos personales | IP, MAC y hábitos de conexión del hogar. | Se guardan sin plazo. | Política de retención y borrado, e informar a los habitantes. |
| A10 | Fuente externa (NVD) | Respuestas manipuladas o caída del servicio. | Consulta por HTTPS. | Validar el esquema de la respuesta y tolerar la caída sin perder el inventario. |
| A11 | Panel web | XSS con nombres o datos que vienen de la red. | Escapado con `sanitize`. | Cabecera Content-Security-Policy y revisión de todo `innerHTML`. |
| A12 | Acciones sobre la red | Presentar un bloqueo como ejecutado, o bloquear sin control humano. | La plataforma solo recomienda y las rutas de bloqueo están desactivadas. | Cualquier bloqueo futuro con aprobación humana explícita, autenticación fuerte, registro y reversión. |

## 3. Decisiones de diseño

- **Uso local por defecto.** `run_server.py` escucha en `127.0.0.1`. Usar `--host 0.0.0.0` solo detrás de un proxy con TLS y autenticación.
- **Bloqueo.** Las rutas `/api/devices/{id}/block` y `/unblock` solo cambiaban el estado en el inventario, sin efecto en la red. Ahora responden 403 salvo que se active `DEVICE_BLOCK_ENDPOINTS_ENABLED=true`, y el panel no las usa. La plataforma recomienda con la regla del umbral y nunca ejecuta acciones.
- **Vulnerabilidades: coincidencia frente a aplicabilidad.** La correlación clasifica cada vínculo en uno de tres tipos:

  | Tipo | Qué significa | Cómo lo presenta la plataforma |
  |---|---|---|
  | `version` | Coinciden fabricante y modelo en el CPE, y la versión de software del dispositivo está en el rango afectado. Es aplicabilidad comprobada. | "Vulnerabilidad …" |
  | `cpe` | Coincide el CPE, pero no se pudo comprobar la versión. | "Posible vulnerabilidad …" |
  | `descripcion` | Solo coincide el texto de la descripción. | "Posible vulnerabilidad …" |

  - El panel muestra "Dispositivos posiblemente afectados" y pide comprobar la versión de software.
  - Las versiones se comparan por partes numéricas: 1.10 es mayor que 1.9.
  - No se comprueba el hardware.
- **CVSS no es riesgo.** El panel aclara que el puntaje CVSS mide lo seria que es la falla en general. El riesgo en un hogar depende de la versión instalada y de la exposición del aparato.

## 4. Lista de comprobación antes de exponer la plataforma en red

1. Autenticación en todas las rutas (A1) y roles con auditoría (A2).
2. TLS en un proxy inverso (A3). Backend y panel detrás del proxy, con `ALLOWED_ORIGINS` solo en https.
3. Clave o mTLS por sensor para el envío de tráfico, y límites de tamaño y de peticiones (A4, A5).
4. Artefactos firmados y de solo lectura (A6).
5. Secretos fuera del disco en claro, y base de datos con privilegios mínimos y sin exponer (A7, A8).
6. Retención de datos y Content-Security-Policy (A9, A11).
7. Pruebas de seguridad (escaneo de la API, revisión de dependencias) antes de abrir puertos.

Todo esto es trabajo futuro. No se implementó porque la plataforma se evalúa en uso local.

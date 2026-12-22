# Seguridad de la plataforma: uso local, amenazas y requisitos

Este documento delimita el uso local de la plataforma y describe las amenazas de la API y los requisitos de autenticación, autorización, TLS y seguridad de artefactos que harían falta antes de exponerla en red. Estado de la v2 al 22-12-2026.

## 1. Alcance de uso

La plataforma es un **prototipo de uso local**. Funciona en un solo computador del hogar:

| Componente | Dónde escucha |
|---|---|
| Backend y panel | `127.0.0.1:8000`, que es el valor por defecto de `run_server.py`. |
| PostgreSQL | Solo local. |

**No debe exponerse en la red local ni en internet** mientras no se cumplan los requisitos de la sección 4.

Lo que **no** tiene hoy:

- **TLS.** Todo viaja por HTTP en claro, aunque sea dentro del mismo computador.
- **Plazo de borrado** de los datos del hogar y del historial.

Lo que sí tiene:

- **Contraseña en todas las rutas de datos.** Una prueba recorre todas las rutas y falla si alguna responde sin haber entrado. Solo son públicas el estado del servicio (`/health`, `/api/ready`), la entrada y los archivos del panel, que no contienen datos.
- **Una cuenta del hogar y un acceso «solo ver» opcional.** La primera contraseña solo se puede elegir desde el equipo de la plataforma. Se guarda con scrypt.
- **Sesión en un JWT dentro de una cookie** `HttpOnly` y `SameSite=Strict` (y `Secure` con HTTPS). Dura 30 días, o 60 minutos sin «mantener la sesión abierta», y se renueva con el uso. Cambiar la contraseña cierra las demás sesiones. «Salir» borra la cookie de ese navegador; para anular una sesión en otro equipo está «cerrar la sesión en los demás equipos».
- **Freno a los intentos de entrar:** 3 fallos y después esperas de 30 s a 15 min, por dirección. Se guarda en memoria y se pone a cero al reiniciar.
- **Protección frente a otras páginas web:** se comprueba el origen en cada cambio y solo se atienden los nombres de `ALLOWED_HOSTS`.
- **Límites:** 600 peticiones por minuto y equipo (`RATE_LIMIT_PER_MINUTE`), con un cupo aparte para el programa de captura; 1 MB por petición y 32 MB por lote de tráfico, que es lo que cabe en 10.000 flujos con margen. El tamaño se comprueba antes de leer la petición, pero la contraseña o la clave, después: alguien sin acceso todavía puede enviar peticiones de hasta 32 MB, dentro de su cupo.
- **Historial de cambios,** visible en «Cuenta»: entradas, intentos frenados, contraseñas, dispositivos, alertas y recomendaciones, con la cuenta y el equipo. Una prueba falla si se añade una ruta que cambia algo y no se anota. La plataforma no ofrece forma de editarlo, pero quien tenga acceso a la base de datos sí podría.
- **Content-Security-Policy:** el navegador solo ejecuta los archivos de la plataforma. Las bibliotecas web están en `frontend/lib`, así que el panel no carga nada de internet.
- **Clave propia del programa de captura,** que solo sirve para enviar tráfico y aparatos detectados, consultar los dispositivos y borrar los simulados. En la base se guarda su huella, no la clave.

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
| A1 | API REST, todas las rutas | Cualquiera con acceso de red lee el inventario, las alertas y las vulnerabilidades, registra o borra dispositivos y marca alertas como resueltas. | **Resuelto en la v2:** contraseña en todas las rutas de datos. | TLS (A3), para que la contraseña no viaje en claro. |
| A2 | Acciones de cambio | Un usuario sin permiso resuelve alertas, cambia el inventario o activa acciones. | **Resuelto en la v2:** el acceso «solo ver» no puede cambiar nada, y los cambios quedan en el historial. | — |
| A3 | Transporte | Se espían o se manipulan tokens, alertas o datos del hogar en la red. | HTTP sin cifrar. | TLS 1.2 o superior detrás de un proxy inverso, con certificados válidos o de una CA local en la red del hogar, más HSTS y cookies `Secure`. |
| A4 | `/api/traffic/analyze-batch` | Un emisor falso envía flujos fabricados, lo que genera alertas falsas, o satura un dispositivo para tapar un ataque real. | Se exige la clave de captura. | Validar que el emisor puede reportar ese `device_id` y límite de peticiones. |
| A5 | Disponibilidad | Lotes enormes o muchas peticiones agotan la CPU o la base de datos. | **Resuelto en parte:** máximo de 10.000 flujos por lote, de tamaño y de peticiones por equipo. | Comprobar el acceso antes de leer lotes grandes. |
| A6 | Artefactos del modelo (`joblib`) | Sustituir un artefacto ejecuta código al deserializarlo. | SHA-256 contra el manifiesto antes de cargar. No es una firma, y queda una ventana residual entre la verificación y la carga. | Firma de artefactos, permisos de solo lectura en el directorio de modelos y carga desde el mismo descriptor ya verificado. |
| A7 | Secretos (`.env`) | Fuga de las credenciales de la base de datos, SMTP o Telegram, o de `SECRET_KEY`. | `.env` local, excluido del repositorio. | Gestor de secretos o permisos 600, y rotación tras cualquier fuga. |
| A8 | Base de datos | Acceso directo a los datos del hogar. | Solo local. | Usuario con privilegios mínimos, puerto 5432 sin exponer y copias cifradas. |
| A9 | Datos personales | IP, MAC y hábitos de conexión del hogar. | Se guardan sin plazo. | Política de retención y borrado, e informar a los habitantes. |
| A10 | Fuentes externas (NVD, CISA y FIRST) | Respuestas manipuladas o caída del servicio. | Consulta por HTTPS. Solo salen la marca, el modelo y los identificadores de las fallas; el catálogo de CISA se descarga entero. | Validar el esquema de la respuesta y tolerar la caída sin perder el inventario. |
| A11 | Panel web | XSS con nombres o datos que vienen de la red. | Escapado con `sanitize` y Content-Security-Policy. | — |
| A12 | Acciones sobre la red | Presentar un bloqueo como ejecutado, o bloquear sin control humano. | La plataforma solo recomienda y las rutas de bloqueo están desactivadas. | Cualquier bloqueo futuro con aprobación humana explícita, autenticación fuerte, registro y reversión. |
| A13 | Reconocimiento de aparatos | Alguien en la red se anuncia con el nombre o la MAC de otro aparato, o anuncia muchos falsos. | Lo anunciado es una propuesta que la persona confirma; lo confirmado no se cambia, salvo la IP y la versión de software. Máximo de 256 aparatos por envío y 1.000 por escucha. | Avisar si un aparato conocido cambia de comportamiento. |

## 3. Decisiones de diseño

- **Uso local por defecto.** `run_server.py` escucha en `127.0.0.1`. Usar `--host 0.0.0.0` solo detrás de un proxy con TLS.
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

1. Hecho: contraseña en todas las rutas (A1) y acceso «solo ver» (A2), con historial de cambios.
2. TLS en un proxy inverso (A3). Backend y panel detrás del proxy, con `ALLOWED_ORIGINS` solo en https.
3. Hecho: clave para el envío de tráfico (A4). Hecho: límites de tamaño y de peticiones (A5).
4. Artefactos firmados y de solo lectura (A6).
5. Secretos fuera del disco en claro, y base de datos con privilegios mínimos y sin exponer (A7, A8).
6. Retención de datos (A9). Hecho: Content-Security-Policy (A11).
7. Pruebas de seguridad (escaneo de la API, revisión de dependencias) antes de abrir puertos.

Lo que no está marcado como hecho sigue pendiente.

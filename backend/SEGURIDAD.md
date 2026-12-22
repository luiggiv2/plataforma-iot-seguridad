# Seguridad de la plataforma: uso local, amenazas y requisitos

Este documento delimita el uso local de la plataforma y describe las amenazas de la API y lo que haría falta para abrirla fuera de casa. Estado de la v2 al 22-12-2026.

## 1. Alcance de uso

La plataforma es un **prototipo para usar dentro de casa**:

| Componente | Dónde escucha |
|---|---|
| Backend y panel | `127.0.0.1:8000`, sin cifrar y solo para el propio equipo. Con `--casa`, además, el puerto 8443 para la red de casa, solo por HTTPS. |
| PostgreSQL | Solo local. En Docker, en una red interna sin puerto hacia fuera. |

**No debe abrirse a internet** mientras no se cumplan los requisitos de la sección 4.

Lo que **no** tiene hoy:


- **Separación entre equipos con Docker en Mac o Windows.** Docker presenta a todos con la misma dirección, así que el freno a los intentos y los cupos son comunes: alguien en el wifi que falle la contraseña varias veces puede retrasar la entrada de los demás hasta 15 minutos. Tampoco se distingue el equipo en el historial.

Lo que sí tiene:

- **HTTPS en casa** (`app/casa.py`). Cada instalación crea su autoridad de certificados, limitada a direcciones privadas y nombres `.local`: si alguien robara su clave, no serviría para suplantar webs de internet. El certificado del servidor dura 13 meses y se renueva solo, también si cambia la IP. Las claves están en `backend/.certificados`, legibles solo por su dueño. Mientras no se instale el certificado en el móvil, el navegador avisa, y aceptar el aviso sin más no protege frente a alguien que intercepte el wifi.
- **Contraseña en todas las rutas de datos.** Una prueba recorre todas las rutas y falla si alguna responde sin haber entrado. Solo son públicas el estado del servicio (`/health`, `/api/ready`), la entrada y los archivos del panel, que no contienen datos.
- **Una cuenta del hogar y un acceso «solo ver» opcional.** La primera contraseña se elige en el equipo de la plataforma o, desde otro, con un código que solo se ve en la ventana del servidor. Se guarda con scrypt.
- **Sesión en un JWT dentro de una cookie** `HttpOnly` y `SameSite=Strict` (y `Secure` con HTTPS). Dura 30 días, o 60 minutos sin «mantener la sesión abierta», y se renueva con el uso. Cambiar la contraseña cierra las demás sesiones. «Salir» borra la cookie de ese navegador; para anular una sesión en otro equipo está «cerrar la sesión en los demás equipos».
- **Freno a los intentos de entrar:** 3 fallos y después esperas de 30 s a 15 min, por dirección. Se guarda en memoria y se pone a cero al reiniciar.
- **Protección frente a otras páginas web:** se comprueba el origen en cada cambio y solo se atienden los nombres de `ALLOWED_HOSTS`, el nombre `.local` del equipo y direcciones IP.
- **Límites:** 600 peticiones por minuto y equipo (`RATE_LIMIT_PER_MINUTE`), con un cupo aparte para el programa de captura; 1 MB por petición y 32 MB por lote de tráfico, que es lo que cabe en 10.000 flujos con margen. El tamaño se comprueba antes de leer la petición y, si pasa de 64 KB, también la sesión o la clave: quien no tiene acceso no puede ocupar memoria con envíos grandes.
- **Borrado automático:** tráfico a los 90 días; alertas cerradas e historial al año (`app/tasks/retencion.py`). No alcanza a los archivos de `logs/` ni a las copias que haga cada uno.
- **Falsas alarmas con límite** de tiempo y de intensidad (sección 3).
- **Historial de cambios,** visible en «Cuenta»: entradas, intentos frenados, contraseñas, dispositivos, alertas y recomendaciones, con la cuenta y el equipo. Una prueba falla si se añade una ruta que cambia algo y no se anota. La plataforma no ofrece forma de editarlo, pero quien tenga acceso a la base de datos sí podría.
- **Content-Security-Policy:** el navegador solo ejecuta los archivos de la plataforma. Las bibliotecas web están en `frontend/lib`, así que el panel no carga nada de internet.
- **Clave propia del programa de captura,** que solo sirve para enviar tráfico y aparatos detectados, consultar los dispositivos y borrar los simulados. En la base se guarda su huella, no la clave.

- **Escucha solo en 127.0.0.1 por defecto.**
- **CORS limitado a orígenes locales** (`ALLOWED_ORIGINS`).
- **Validación estricta de la entrada de análisis.** El contrato es `cicflow_base_v3` y cualquier otro esquema se rechaza con 422. Si el dispositivo no existe, la API responde 404.
- **Verificación de integridad de los 10 artefactos del modelo antes de deserializarlos** (`app/ml/artifact_integrity.py`), comparando su SHA-256 con el manifiesto `artifacts_manifest.json`.
- **Secretos fuera del código:** van en `.env`, que no se distribuye. Al arrancar, la plataforma le quita el acceso a las demás cuentas del equipo (permisos 600; no en Windows).
- **Texto de la red escapado en el panel** (`sanitize`).
- **Rutas de bloqueo desactivadas** (sección 3).

## 2. Amenazas

| # | Activo o punto de entrada | Amenaza | Situación actual | Requisito antes de exponer |
|---|---|---|---|---|
| A1 | API REST, todas las rutas | Cualquiera con acceso de red lee el inventario, las alertas y las vulnerabilidades, registra o borra dispositivos y marca alertas como resueltas. | **Resuelto en la v2:** contraseña en todas las rutas de datos. | — |
| A2 | Acciones de cambio | Un usuario sin permiso resuelve alertas, cambia el inventario o activa acciones. | **Resuelto en la v2:** el acceso «solo ver» no puede cambiar nada, y los cambios quedan en el historial. | — |
| A3 | Transporte | Se espían o se manipulan tokens, alertas o datos del hogar en la red. | **Resuelto en la v2 dentro de casa:** HTTPS con certificado propio. | Instalar el certificado en cada móvil. |
| A4 | `/api/traffic/analyze-batch` | Un emisor falso envía flujos fabricados, lo que genera alertas falsas, o satura un dispositivo para tapar un ataque real. | Se exige la clave de captura. | Validar que el emisor puede reportar ese `device_id` y límite de peticiones. |
| A5 | Disponibilidad | Lotes enormes o muchas peticiones agotan la CPU o la base de datos. | **Resuelto en parte:** máximo de 10.000 flujos por lote, de tamaño y de peticiones por equipo, y acceso comprobado antes de leer envíos grandes. | Límite de conexiones abiertas a la vez. |
| A6 | Artefactos del modelo (`joblib`) | Sustituir un artefacto ejecuta código al deserializarlo. | SHA-256 contra el manifiesto antes de cargar. No es una firma, y queda una ventana residual entre la verificación y la carga. LightGBM 4.6.0 tiene un fallo conocido con modelos manipulados (CVE-2026-92786), sin versión corregida al 22-12-2026; se activa al calcular contribuciones SHAP, que la plataforma no usa. | Firma de artefactos, permisos de solo lectura en el directorio de modelos y carga desde el mismo descriptor ya verificado. |
| A7 | Secretos (`.env`) | Fuga de las credenciales de la base de datos, SMTP o Telegram, o de `SECRET_KEY`. | `.env` local, excluido del repositorio y legible solo por su dueño. | Gestor de secretos y rotación tras cualquier fuga. |
| A8 | Base de datos | Acceso directo a los datos del hogar. | Solo local. | Usuario con privilegios mínimos, puerto 5432 sin exponer y copias cifradas. |
| A9 | Datos personales | IP, MAC y hábitos de conexión del hogar. | **Resuelto en la v2:** borrado automático por plazos. | Informar a los habitantes. |
| A10 | Fuentes externas (NVD, CISA y FIRST) | Respuestas manipuladas o caída del servicio. | Consulta por HTTPS. Solo salen la marca, el modelo y los identificadores de las fallas; el catálogo de CISA se descarga entero. | Validar el esquema de la respuesta y tolerar la caída sin perder el inventario. |
| A11 | Panel web | XSS con nombres o datos que vienen de la red. | Escapado con `sanitize` y Content-Security-Policy. | — |
| A12 | Acciones sobre la red | Presentar un bloqueo como ejecutado, o bloquear sin control humano. | La plataforma solo recomienda y las rutas de bloqueo están desactivadas. | Cualquier bloqueo futuro con aprobación humana explícita, autenticación fuerte, registro y reversión. |
| A13 | Reconocimiento de aparatos | Alguien en la red se anuncia con el nombre o la MAC de otro aparato, o anuncia muchos falsos. | Lo anunciado es una propuesta que la persona confirma; lo confirmado no se cambia, salvo la IP y la versión de software. Máximo de 256 aparatos por envío y 1.000 por escucha. | Avisar si un aparato conocido cambia de comportamiento. |

## 3. Decisiones de diseño

- **Uso local por defecto.** `run_server.py` escucha en `127.0.0.1`. Para el resto de la casa, `--casa`. No usar `--host 0.0.0.0`: abriría la conexión sin cifrar (en Docker sí se usa, porque el puerto solo se publica en el propio equipo).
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

### Silencio tras una falsa alarma

Callar un aviso puede ocultar un ataque, así que la regla se midió con `backend/calibrar_silencio.py`: 8 capturas de dos casas sin ataques y 7 ataques de laboratorio (GothAM). Se eligió con la casa A y se comprobó con la casa B.

| Regla | Avisos repetidos (A y B) | Ataques intensos que avisan | Ataques leves que avisan |
|---|---|---|---|
| Sin silencio | 171 y 39 | 28/28 y 4/4 | 64/64 y 10/10 |
| Callar todo 24 h (primera versión) | 0 y 0 | 0/28 y 0/4 | 0/64 y 0/10 |
| **Elegida:** avisa si supera el doble, y más de 3 conexiones; 1, 8 y 24 h | 6 y 0 | 27/28 y 4/4 | 0/64 y 0/10 |

«Intenso» es llegar a 10 conexiones sospechosas en 30 segundos. Cada caso es una falsa alarma real cruzada con un ataque del mismo tipo.

- **Riesgo que queda:** un ataque de pocas conexiones (una inyección, por ejemplo) no se distingue por intensidad de una falsa alarma. No avisa hasta que acaba el silencio, y por eso el primero dura solo 1 hora. Queda anotado en la alerta.
- **Límites de la medida:** solo hay dos ataques intensos (Mirai y Slowloris) y los casos no son independientes. La captura más larga dura 104 minutos, así que los plazos de 8 y 24 horas son un criterio de prudencia, no un resultado. La primera hora coincide con el valor por defecto de Zeek y el máximo de las reglas ET Open ([comparativa](../comparativa/README.md)).

## 4. Lista de comprobación antes de abrirla fuera de casa

1. Hecho: contraseña en todas las rutas (A1) y acceso «solo ver» (A2), con historial de cambios.
2. Hecho: HTTPS dentro de casa (A3). Fuera de casa, usar una VPN, no un puerto abierto en el router.
3. Hecho: clave para el envío de tráfico (A4). Hecho: límites de tamaño y de peticiones (A5).
4. Artefactos firmados y de solo lectura (A6).
5. Secretos fuera del disco en claro, y base de datos con privilegios mínimos y sin exponer (A7, A8).
6. Hecho: retención de datos (A9). Hecho: Content-Security-Policy (A11).
7. Pruebas de seguridad (escaneo de la API, revisión de dependencias) antes de abrir puertos.

Lo que no está marcado como hecho sigue pendiente.

# Cambios

## 2.0.0 (22-12-2026)

Los modelos y el detector son los mismos que en la 1.0.0. Cambia todo lo que los rodea.

**Acceso y seguridad**
- Contraseña del hogar, guardada con scrypt, y acceso opcional de «solo ver».
- Sesiones con JWT en una cookie que el código de la página no puede leer. Se pueden cerrar en los demás equipos.
- Espera creciente tras 3 intentos fallidos.
- HTTPS dentro de casa, con un certificado propio de cada instalación. Los datos viajan cifrados; en la base de datos no se cifran.
- Clave aparte para el programa de captura, que solo sirve para enviar datos.
- Límites de tamaño y de peticiones. El acceso se comprueba antes de leer envíos grandes.
- Historial de cambios y política de contenido (CSP). El panel ya no carga nada de internet.

**Aparatos y riesgo**
- Reconocimiento automático de los aparatos por lo que anuncian en la red, con un simulador para probarlo.
- El riesgo solo cuenta fallas comprobadas y tiene en cuenta si se están atacando (KEV y EPSS).

**Alertas**
- Los avisos repetidos se juntan en una sola alerta.
- «¿Qué fue?»: responder si fue un ataque o una falsa alarma, con un silencio que se rompe si el ataque es más intenso.
- Borrado automático de los datos antiguos.
- Comparación de los umbrales con Suricata, Snort, Zeek y Wazuh ([`comparativa/`](comparativa/README.md)).

**Instalación**
- Docker con un solo comando, uso desde el móvil y pruebas automáticas en GitHub.
- La base de datos se actualiza sola al arrancar.

**Al actualizar desde la 1.0.0**
- Haz antes una copia de la base de datos.
- La primera vez pide elegir una contraseña.
- El programa de captura necesita una clave: `python cuenta.py clave-captura`, en `backend/`.
- El tráfico de más de 90 días y las alertas cerradas de más de un año **se borran** a los 2 minutos de arrancar. Para conservarlos, pon `RETENTION_TRAFFIC_DAYS=0` y `RETENTION_HISTORY_DAYS=0` en `.env` antes de iniciarla.

## 1.0.0 (22-12-2026)

Primera versión publicada: detección en dos niveles, alertas, vulnerabilidades, recomendaciones, extractor, código de entrenamiento y modelos v4-c.

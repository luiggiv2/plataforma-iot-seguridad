# Umbrales de la plataforma frente a herramientas del mercado

Dos preguntas: si los umbrales de la plataforma son razonables comparados con los de herramientas en uso, y qué detecta cada una con **el mismo tráfico**. Medido el 22-12-2026.

## 1. Umbrales de fábrica

| Umbral de la plataforma | Valor | Referencias | Respaldo |
|---|---|---|---|
| Tamaño del lote | 30 s | Snort 3 (`port_scan`): 60–90 s. Wazuh: 120 s. Zeek: 5 min para escaneos | Más corto: avisa antes, a cambio de más falsas alarmas (sección 2) |
| Espera entre alertas del mismo aparato | 15 s | Reglas ET Open de Suricata: mediana de 60 s. Wazuh: 60 s | Más corta, pero las repeticiones ya se juntan en una alerta |
| Pasa a crítica al repetirse | 5 veces en 24 h | ET Open: lo más común, 5 o 10 en 60 s. Wazuh: 8 en 120 s. Zeek: 20–30 intentos en 15–30 min | El número es parecido. El plazo es mucho más largo, así que escala con más facilidad |
| Silencio tras la primera falsa alarma | 1 h | Zeek: 1 h por defecto entre avisos iguales. ET Open: 1 h como máximo | **Coincide** |
| Silencio tras confirmarla | 8 h y 24 h | Ninguna lo hace sola con plazos así. La supresión manual de Suricata (`suppress`) no caduca | Criterio propio. Más prudente que suprimir para siempre, y se rompe si el ataque es más del doble de intenso |
| Probabilidad 0,5 y 50 % del lote | — | No tienen equivalente: Suricata, Snort y Zeek usan firmas y conteos, no probabilidades | Se justifican midiendo (sección 2) |

Los datos de ET Open salen de contar las 2.508 reglas activas que limitan avisos por tiempo, de 53.786. Fuentes: [Suricata](https://docs.suricata.io/en/latest/rules/thresholding.html), [`suppress`](https://docs.suricata.io/en/latest/configuration/global-thresholds.html), [Snort 3](https://github.com/snort3/snort3/blob/master/lua/snort_defaults.lua), [Wazuh, regla 5712](https://github.com/wazuh/wazuh-ruleset/blob/master/rules/0095-sshd_rules.xml), [escaneos en Zeek 6.0](https://github.com/zeek/zeek/blob/v6.0.0/scripts/policy/misc/scan.zeek) y los archivos de Zeek 8.0.3 (`notice/main.zeek`, `ssh/detect-bruteforcing.zeek`, `ftp/detect-bruteforcing.zeek`).

## 2. Qué pasa si se mueve cada umbral

6,2 horas de dos casas sin ataques, 4,7 horas normales de laboratorio y 9 ataques (GothAM). Se mueve uno cada vez. En negrita, el actual.

| Umbral | Falsas alarmas por hora, aparatos IoT | Falsas alarmas en laboratorio | Ataques detectados |
|---|---|---|---|
| 25 % del lote | 4,2 | 2 | 7 de 9 |
| **50 %** | **1,1** | **0** | **7 de 9** |
| 75 % | 0,6 | 0 | 7 de 9 |
| Probabilidad 0,4 | 1,5 | 564 | 8 de 9 |
| **0,5** | **1,1** | **0** | **7 de 9** |
| 0,6 | 1,0 | 0 | 6 de 9 |
| Lote de 10 s | 2,9 | 1 | 8 de 9 |
| **30 s** | **1,1** | **0** | **7 de 9** |
| 60 s | 1,0 | 0 | 7 de 9 |
| 120 s | 0,0 | 0 | 7 de 9 |
| **Mínimo 1 conexión** | **1,1** | **0** | **7 de 9** |
| Mínimo 2 | 0,6 | 0 | 3 de 9 |

- **Probabilidad 0,5:** es el punto de equilibrio. Bajarla a 0,4 llena el laboratorio de falsas alarmas; subirla a 0,6 pierde un ataque.
- **50 % del lote:** por debajo de 40 % aumentan las falsas alarmas sin detectar más. Entre 60 % y 75 % habría algunas menos con los mismos ataques, pero la diferencia son 3 alertas en 6 horas.
- **30 segundos:** con 120 s desaparecen las falsas alarmas de los aparatos IoT, pero cada aviso puede tardar hasta un minuto y medio más.

Estos datos no sirven para elegir valores nuevos: son los mismos con los que se evalúa la plataforma. Los candidatos se probaron aparte.

### ¿Se pueden mejorar el 50 % y los 30 segundos?

Se probaron 12 combinaciones con otros datos y una regla escrita antes de ver resultados: elegir en la partición de validación (CICIoT2023 e IoT-23) la que diera menos falsas alarmas sin perder más de 1 punto de detección media ni más de 5 en ninguna familia, y confirmarla con Edge-IIoTset, que no se había usado para esto.

| Lote y porcentaje | Validación: falsas por hora de aparato | Validación: ataques (564) | Edge-IIoTset: falsas por hora de aparato | Edge-IIoTset: ataques (167) |
|---|---|---|---|---|
| **30 s y 50 %, actual** | **0,25** | **518** | **36,7** | **166** |
| 30 s y 60 % | 0,14 | 518 | 36,5 | 164 |
| 30 s y 75 % | 0,13 | 517 | 36,4 | **127** |
| 60 s y 60 % | 0,10 | 518 | 18,4 | 163 |
| 120 s y 50 % | 0,10 | 517 | 11,2 | 165 |
| 120 s y 60 %, la elegida | 0,06 | 517 | 11,1 | 163 |

**Se mantienen 30 segundos y 50 %.** La elegida no pasó la confirmación: en Edge-IIoTset la detección media baja 3,1 puntos y la de DoS, 11 (un episodio de 9). Además:

- **El 75 % queda descartado:** pierde 39 de los 166 ataques que hoy se detectan.
- **Alargar el lote sobre todo junta avisos:** en Edge-IIoTset los casos con alguna falsa alarma apenas bajan, de 405 a 389. La plataforma ya junta las repeticiones, y el aviso pasaría de 30 a 120 segundos.
- **El problema de fondo no es el umbral.** Con aparatos que el modelo no conoce, las falsas alarmas siguen siendo muchas con cualquier combinación. Eso pide ajustarse a cada casa.

Límites: las familias tienen pocos episodios, sobre todo DoS en Edge-IIoTset (9), y la validación también se usó para ajustar el modelo.

### Equipos que no son IoT

Contando todos los equipos, también ordenadores y otros de fondo, las falsas alarmas suben a **38 por hora**, antes de juntar las repetidas. Es el punto más débil de la plataforma.

## 3. Mismo tráfico, tres herramientas

Suricata 8.0.9 (ET Open) y Zeek 8.0.3, con su configuración de fábrica. En Suricata cuentan como alerta las prioridades 1 y 2.

| | Plataforma | Suricata, prioridad 1 y 2 | Suricata, todos los avisos | Zeek |
|---|---|---|---|---|
| Ataques detectados | **7 de 9** | 0 de 9 | 4 de 9, como «MQTT anómalo» | 0 de 9 |
| Ventanas de 30 s con falsas alarmas en casa | 38 por hora (1,1 en aparatos IoT) | **0** | 21 por hora | 121 avisos de certificados en total |

| Ataque | Plataforma | Suricata, todos los avisos | Zeek |
|---|---|---|---|
| Mirai | Sí | No | No |
| Mirai, inundación | No | No | No |
| Merlin | Sí | No | No |
| Metasploit (contraseñas MQTT) | No | No | No |
| Command injection | Sí | No | No |
| Script injection (2) | Sí | Mensaje MQTT fuera de orden | No |
| DoS | Sí | Mensaje MQTT fuera de orden | No |
| Slowloris | Sí | Mensaje MQTT mal formado | No |

Lectura:

- **La plataforma detecta ataques de red doméstica que las reglas gratuitas no conocen, y Suricata casi no molesta.** Se complementan: una firma dice exactamente qué pasó; el modelo ve comportamientos sin firma.
- **Dos ataques no los detecta ninguna** de las tres.
- Esto no demuestra que la plataforma sea mejor en general.

### Para que fuera justo

- Suricata busca de fábrica ataques que llegan desde fuera, y en el laboratorio el atacante está dentro. Se repitió vigilando también el tráfico interno: el resultado en prioridad 1 y 2 no cambió.
- Zeek ya no trae su detector de escaneos. Se añadió el de la versión 6.0 para las capturas de laboratorio: tampoco avisó.
- Las dos se comprobaron con tráfico de control: Suricata avisó de una respuesta con `uid=0(root)` y Zeek de un escaneo de puertos.
- Se descartan los avisos sobre paquetes dañados o recortados por la propia captura.

### Límites

- Son 9 capturas de ataque, y tres tienen un solo flujo de ataque. Con tan pocas no se puede dar un porcentaje fiable.
- Los umbrales de la plataforma se fijaron antes, con otros datos, pero el laboratorio lo montó el mismo equipo.
- Suricata y Zeek suelen ajustarse a cada red, y hay reglas de pago más completas. Aquí se usan como las tendría alguien en casa.
- Ninguna de las dos está pensada para avisar de fuerza bruta en MQTT sin escribir una regla propia.
- Se supone que en las casas no hubo ataques durante las capturas.

## Repetirlo

```bash
./ejecutar.sh CARPETA_CAPTURAS SALIDA        # Docker y Zeek; las capturas no salen del equipo
../backend/.venv/bin/python comparar.py CARPETA_FLUJOS SALIDA
python elegir_umbrales.py --help             # otros umbrales con datos de validación
```

Las capturas de las casas son privadas y no se distribuyen. Las reglas ET Open cambian a diario, así que otra fecha puede dar otro resultado.

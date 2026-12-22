"""
Pipeline de entrenamiento v4 (contrato de datos v4-a: post-proceso de los CSV legados).

Módulo independiente: no importa `training_v3` ni `unified_iot_pipeline`, no toca el
backend y nunca escribe dentro de los datos originales (ver `guard.py`).

  guard       guarda de escritura, rutas y medición de RSS
  schema      contratos de características enchufables por versión (v4-a hoy, v4-b después)
  taxonomy    taxonomía L2 jerárquica por comportamiento, mapa cerrado
  sources     configuración de fuentes (extractor declarado, agrupación, ablación)
  grouping    `group_id` sin etiquetas (captura, archivo + ventana, sesión + ventana)
  cache       CSV -> Parquet por fuente, normalizado ANTES de unir, esquema explícito
  uniq        almacén de vectores únicos con conteo (deduplicación con conteo)
  census      censo de filas, etiquetas y vectores únicos
  splits      componentes, partición 70/15/15 por grupos, sellado SHA-256 del test
  quotas      cuotas por (dataset, grupo, L1, L2) con equilibrio dentro de cada fuente
  sampling    selección determinista por hash y pesos de muestra
  preprocess  imputador ajustado solo con train; Protocol categórica
  lgbdata     `lgb.Sequence` sobre Parquet (sin materializar la matriz completa)
  models      LightGBM L1/L2, Random Forest acotado, Isolation Forest solo benigno
  metrics     métricas por dataset, domain-macro, bootstrap por grupo
  probe       sonda de procedencia
  manifest    manifiesto de artefactos con hashes
  run_pipeline  CLI por etapas
"""

PIPELINE_VERSION = "v4.0.0"

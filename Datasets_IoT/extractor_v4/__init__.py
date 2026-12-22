"""extractor_v4: extractor de flujos bidireccionales con contrato versionado.

Contrato por defecto: ``cicflow_base_v3`` (ver ``contract.py``).
Modo de compatibilidad: ``legacy_v2`` (reproduce ``pcap_to_cicflowmeter2.py``).

El extractor nunca borra ni modifica sus entradas.
"""

EXTRACTOR_NAME = "extractor_v4"
EXTRACTOR_VERSION = "4.1.0"

from .contract import CONTRACT_V3, CONTRACT_LEGACY  # noqa: E402,F401

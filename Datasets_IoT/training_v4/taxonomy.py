"""
Taxonomía L2 jerárquica por comportamiento observable en un flujo (decisión D10).

Tres niveles:

  L1        Benign / Malicious
  familia   comportamiento grueso (lo que el flujo HACE, no el nombre de la campaña)
  fino      subclase candidata; solo se usa como clase si aparece en dos fuentes o más
            (lo decide `supported_fine_classes` con los conteos del censo, no este archivo)

El mapa es CERRADO: `map_detailed_label` lanza `TaxonomyError` ante una etiqueta
desconocida. No existe `get(x, x)`.

Centinelas (no son clases de L2)
--------------------------------
`__BENIGN__`          benigno; L1 lo usa, L2 lo excluye.
`__EXCLUDE_L2__`      malicioso en L1, sin familia atribuible por comportamiento.
`__NOT_OBSERVABLE__`  el ataque ocurre en una capa que el extractor no ve (ARP). Por
                      defecto sale de L1 y de L2 y se reporta aparte.
`__INVALID__`         `Label` ausente o contradictoria; la fila no se usa.

Cambios frente a `taxonomy_v3` (puntos dudosos revisados)
---------------------------------------------------------
* `Generic` (UNSW-NB15) ya NO es Fuzzing. La categoría se define por su objetivo
  criptográfico (ataques válidos contra cualquier cifrado por bloques), no por un
  comportamiento de flujo. Va a `__EXCLUDE_L2__`: malicioso en L1, fuera de L2.
* `DictionaryBruteForce` sale de Exploitation y forma la familia `BruteForce`
  (una sola fuente: se reporta con aviso).
* `DNS_Spoofing` sale de Exploitation y forma `Spoofing_MITM` (una sola fuente).
* `MITM-ArpSpoofing` va a `__NOT_OBSERVABLE__`: el extractor descarta ARP, y lo que
  queda en el CSV es el tráfico IP de las víctimas durante el ataque.
* `Exploits` y `Shellcode` (UNSW-NB15) se unen a los ataques web de CICIoT2023 en
  `Exploit_Injection`, que así tiene dos fuentes.
* `Fuzzers` queda como familia `Fuzzing`, declarada de una sola fuente.
* `Analysis` (UNSW-NB15: escaneos de puertos, spam y penetración de archivos HTML)
  se mantiene en `Reconnaissance`, declarado como dudoso.
* `DoS` de UNSW-NB15 (DoS por explotación de servicio, no siempre volumétrico) se
  mantiene en `DoS_DDoS`, declarado como dudoso.
* `Backdoor` (UNSW-NB15) y `Backdoor_Malware` (CICIoT2023) comparten la clase fina
  `Backdoor`; los escaneos de puertos de CICIoT2023 e IoT-23 comparten `PortScan`.
"""

from __future__ import annotations

L2_FAMILIES = (
    "DoS_DDoS",
    "Reconnaissance",
    "BruteForce",
    "Exploit_Injection",
    "Spoofing_MITM",
    "Malware_C2",
    "Fuzzing",
)

BENIGN = "__BENIGN__"
EXCLUDE_L2 = "__EXCLUDE_L2__"
NOT_OBSERVABLE = "__NOT_OBSERVABLE__"
INVALID = "__INVALID__"
SENTINELS = (BENIGN, EXCLUDE_L2, NOT_OBSERVABLE, INVALID)

L1_BENIGN, L1_MALICIOUS, L1_INVALID = 0, 1, -1

# etiqueta cruda -> (familia o centinela, clase fina candidata)
_F = "DoS_DDoS"
_R = "Reconnaissance"
_E = "Exploit_Injection"
_M = "Malware_C2"

TAXONOMY: dict[str, tuple[str, str]] = {
    "Benign": (BENIGN, BENIGN),
    # Sin comportamiento atribuible
    "Attack": (EXCLUDE_L2, EXCLUDE_L2),      # genérica de IoT-23
    "-": (EXCLUDE_L2, EXCLUDE_L2),           # sin etiqueta detallada
    "Generic": (EXCLUDE_L2, EXCLUDE_L2),     # UNSW-NB15: definida por el objetivo, no por el flujo
    # No observable como flujo IP
    "MITM-ArpSpoofing": (NOT_OBSERVABLE, NOT_OBSERVABLE),
    # DoS / DDoS: inundación volumétrica o agotamiento de un servicio
    "DDoS": (_F, "Flood_Generic"),
    "DoS": (_F, "Flood_Generic"),
    "DDoS-ACK_Fragmentation": (_F, "Flood_Fragmentation"),
    "DDoS-ICMP_Fragmentation": (_F, "Flood_Fragmentation"),
    "DDoS-UDP_Fragmentation": (_F, "Flood_Fragmentation"),
    "DDoS-HTTP_Flood": (_F, "Flood_HTTP"),
    "DoS-HTTP_Flood": (_F, "Flood_HTTP"),
    "DDoS-SlowLoris": (_F, "Flood_HTTP"),
    "DDoS-ICMP_Flood": (_F, "Flood_ICMP"),
    "DDoS-PSHACK_Flood": (_F, "Flood_TCP"),
    "DDoS-RSTFINFlood": (_F, "Flood_TCP"),
    "DDoS-SYN_Flood": (_F, "Flood_TCP"),
    "DDoS-SynonymousIP_Flood": (_F, "Flood_TCP"),
    "DDoS-TCP_Flood": (_F, "Flood_TCP"),
    "DoS-SYN_Flood": (_F, "Flood_TCP"),
    "DoS-TCP_Flood": (_F, "Flood_TCP"),
    "DDoS-UDP_Flood": (_F, "Flood_UDP"),
    "DoS-UDP_Flood": (_F, "Flood_UDP"),
    "Mirai-greeth_flood": (_F, "Flood_Mirai_GRE"),
    "Mirai-greip_flood": (_F, "Flood_Mirai_GRE"),
    "Mirai-udpplain": (_F, "Flood_UDP"),
    # Reconocimiento
    "Reconnaissance": (_R, "Recon_Generic"),
    "Analysis": (_R, "Recon_Generic"),                       # dudoso, declarado
    "Recon-HostDiscovery": (_R, "HostDiscovery"),
    "Recon-PingSweep": (_R, "HostDiscovery"),
    "Recon-OSScan": (_R, "OS_VulnScan"),
    "VulnerabilityScan": (_R, "OS_VulnScan"),
    "Recon-PortScan": (_R, "PortScan"),
    "PartOfAHorizontalPortScan": (_R, "PortScan"),
    "PartOfAHorizontalPortScan-Attack": (_R, "PortScan"),
    "C&C-PartOfAHorizontalPortScan": (_R, "PortScan"),       # manda el comportamiento
    # Fuerza bruta de credenciales
    "DictionaryBruteForce": ("BruteForce", "DictionaryBruteForce"),
    # Explotación, ataques web e inyección
    "Exploits": (_E, "Exploit_Generic"),
    "Shellcode": (_E, "Exploit_Generic"),
    "SqlInjection": (_E, "Web_Injection"),
    "XSS": (_E, "Web_Injection"),
    "CommandInjection": (_E, "Web_Injection"),
    "Uploading_Attack": (_E, "Web_Injection"),
    "BrowserHijacking": (_E, "Web_Injection"),
    # Spoofing / MITM observable en IP
    "DNS_Spoofing": ("Spoofing_MITM", "DNS_Spoofing"),
    # Malware / C2
    "Backdoor": (_M, "Backdoor"),
    "Backdoor_Malware": (_M, "Backdoor"),
    "Worms": (_M, "Worm"),
    "Okiru": (_M, "Botnet_C2"),
    "Okiru-Attack": (_M, "Botnet_C2"),
    "C&C": (_M, "Botnet_C2"),
    "C&C-HeartBeat": (_M, "Botnet_C2"),
    "C&C-HeartBeat-Attack": (_M, "Botnet_C2"),
    "C&C-Torii": (_M, "Botnet_C2"),
    "C&C-Mirai": (_M, "Botnet_C2"),          # IoT-23 52-1 (v4-b, 31 flujos); misma regla que las demás C&C
    "C&C-HeartBeat-FileDownload": (_M, "Malware_Download"),
    "C&C-FileDownload": (_M, "Malware_Download"),
    "FileDownload": (_M, "Malware_Download"),
    # Fuzzing (una sola fuente)
    "Fuzzers": ("Fuzzing", "Fuzzers"),
}

# Decisiones declaradas como dudosas (se copian al documento y a los artefactos).
DOUBTFUL = {
    "Generic": "UNSW-NB15. No es fuzzing: se define por el objetivo criptográfico. Fuera de L2 (malicioso en L1).",
    "Analysis": "UNSW-NB15. Mezcla escaneos, spam y penetración HTML. Se deja en Reconnaissance.",
    "DoS": "UNSW-NB15. DoS por explotación, no siempre volumétrico. Se deja en DoS_DDoS.",
    "DictionaryBruteForce": "CICIoT2023. Familia BruteForce propia, de una sola fuente.",
    "DNS_Spoofing": "CICIoT2023. Familia Spoofing_MITM, de una sola fuente.",
    "MITM-ArpSpoofing": "CICIoT2023. No observable como flujo IP (el extractor descarta ARP). Fuera de L1 y L2 por defecto.",
    "Okiru": "IoT-23. Variante de Mirai; se trata como tráfico de botnet/C2, no como inundación.",
    "C&C-Mirai": "IoT-23 (captura 52-1, solo en v4-b). Canal C&C de Mirai: Botnet_C2, como el resto de C&C.",
    "Mirai-udpplain": "CICIoT2023. Se agrupa por mecanismo (UDP) y no por la campaña Mirai.",
    "Fuzzers": "UNSW-NB15. Familia Fuzzing de una sola fuente: puede estar reconociendo el dataset.",
    "Worms": "UNSW-NB15. Propagación; se deja en Malware_C2.",
}

INVALID_LABELS = {"-", "", "nan", "none", "null"}
BENIGN_LABELS = {"benign", "normal", "legitimate", "0"}
MALICIOUS_LABELS = {"malicious", "attack", "1"}


class TaxonomyError(ValueError):
    """Etiqueta fuera del universo cerrado. Aborta antes de entrenar."""

    def __init__(self, unknown):
        self.unknown = sorted(str(u) for u in unknown)
        super().__init__(f"{len(self.unknown)} etiqueta(s) sin mapear en la taxonomía v4: {self.unknown}")


def map_binary_label(raw) -> int:
    """`Label` -> 0 benigno, 1 malicioso, -1 inválida. Falla ante un valor desconocido."""
    key = str(raw).strip().lower()
    if key in INVALID_LABELS:
        return L1_INVALID
    if key in BENIGN_LABELS:
        return L1_BENIGN
    if key in MALICIOUS_LABELS:
        return L1_MALICIOUS
    raise TaxonomyError({f"Label={raw!r}"})


def map_detailed_label(raw) -> tuple[str, str]:
    """`Detailed_Label` -> (familia o centinela, clase fina candidata). Falla si es desconocida."""
    key = str(raw).strip()
    if key in TAXONOMY:
        return TAXONOMY[key]
    raise TaxonomyError({key})


def map_row(label, detailed) -> tuple[int, str, str]:
    """Combina `Label` y `Detailed_Label`. `Label` manda en L1; las contradicciones son inválidas."""
    l1 = map_binary_label(label)
    fam, fine = map_detailed_label(detailed)
    if l1 == L1_INVALID:
        return L1_INVALID, INVALID, INVALID
    if l1 == L1_BENIGN:
        if fam in (BENIGN, EXCLUDE_L2):          # "Benign" o "-" como detalle
            return L1_BENIGN, BENIGN, BENIGN
        return L1_INVALID, INVALID, INVALID      # benigno con detalle de ataque: contradicción
    if fam == BENIGN:                            # malicioso con detalle benigno: contradicción
        return L1_INVALID, INVALID, INVALID
    return L1_MALICIOUS, fam, fine


def validate_universe(observed) -> dict:
    unknown = {str(v).strip() for v in observed} - set(TAXONOMY)
    if unknown:
        raise TaxonomyError(unknown)
    return {"n_raw_labels": len(set(observed)), "n_mapped": len(TAXONOMY), "unknown": []}


def taxonomy_rows() -> list[tuple[str, str, str]]:
    """Tabla (cruda, familia, fina) para cargar en DuckDB."""
    return [(k, v[0], v[1]) for k, v in TAXONOMY.items()]


def supported_fine_classes(counts: list[dict], min_sources: int = 2, min_rows: int = 1) -> dict:
    """
    Decide qué clases finas tienen soporte. `counts`: filas con
    {dataset, l2_family, l2_fine, n}. Una clase fina es evaluable si aparece en
    `min_sources` fuentes o más con al menos `min_rows` cada una. Las demás se
    colapsan a `<familia>/otros`.
    """
    # Las clases finas "genéricas" (etiqueta sin subtipo) nunca son evaluables: coincidir
    # en que falta el subtipo no es un comportamiento común.
    seen: dict[tuple[str, str], set] = {}
    fam_sources: dict[str, set] = {}
    for r in counts:
        fam, fine = r["l2_family"], r["l2_fine"]
        if fam in SENTINELS or r["n"] < min_rows:
            continue
        if not fine.endswith("_Generic"):
            seen.setdefault((fam, fine), set()).add(r["dataset"])
        fam_sources.setdefault(fam, set()).add(r["dataset"])
    fine_ok = {f"{fam}/{fine}": sorted(ds) for (fam, fine), ds in seen.items() if len(ds) >= min_sources}
    return {
        "min_sources": min_sources,
        "supported_fine": fine_ok,
        "family_sources": {f: sorted(ds) for f, ds in fam_sources.items()},
        "multi_source_families": sorted(f for f, ds in fam_sources.items() if len(ds) >= min_sources),
        "single_source_families": sorted(f for f, ds in fam_sources.items() if len(ds) < min_sources),
    }


def fine_label(family: str, fine: str, supported: dict) -> str:
    """Etiqueta del nivel fino: la clase fina si tiene soporte; si no, `<familia>/otros`."""
    key = f"{family}/{fine}"
    return key if key in supported["supported_fine"] else f"{family}/otros"

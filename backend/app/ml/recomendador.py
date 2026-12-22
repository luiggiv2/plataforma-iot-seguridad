"""
Recomendador de acciones de la plataforma: **regla umbral**.

Por qué una regla y no el DQN
-----------------------------
El DQN v3 se entrenó y se validó una sola vez, con un protocolo sellado antes
de ejecutarlo. La validación dejaba
fuera una captura cada vez: 19 capturas reales de GothAM y de hogares, 801 lotes.
Bajo la matriz de costos `author_cost_policy_v2`, la recompensa macro por
captura fue:

    regla umbral            +2,15   <- la mejor
    costo mínimo esperado   +0,83
    DQN v2 congelado        +0,83
    DQN v3 (mediana)        -2,38
    azar                    -2,46
    DQN v1 (el que usaba la plataforma)  -2,75

El DQN v3 no cumplió el criterio de paso, de modo que, según lo decidido, la
plataforma usa la mejor regla.

Regla
-----
Sobre un lote (los flujos de un dispositivo en una ventana; el emisor de
referencia agrupa en ventanas de 30 s):

- sin ningún flujo marcado por la regla OR: no hay recomendación;
- con el 50 % o más de los flujos marcados: **isolate** (aislar);
- con menos del 50 %: **monitor** (mantener en observación).

La recomendación es solo una sugerencia: **no se ejecuta ninguna acción sobre
la red**. Decide una persona, que la ve en la alerta. No interviene en la
creación de alertas, que depende solo de la detección, el umbral del lote y el
tiempo de espera entre alertas.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

POLICY_ID = "regla_umbral_v3"
THRESHOLD = 0.5
#: Índices de la matriz de costos v2.
ACTION_IDS = {"monitor": 0, "rate_limit": 1, "isolate": 2, "block": 3, "block_and_scan": 4}
DESCRIPTIONS = {
    "monitor": "Mantener el dispositivo en observación; repetir el análisis si el aviso continúa.",
    "isolate": "Aislar el dispositivo del resto de la red hasta revisarlo.",
}
EVIDENCE = ("Validación cruzada por captura (19 capturas, 801 lotes), "
            "regla umbral +2,15 frente a DQN v3 -2,38 y azar -2,46")


class ThresholdRecommender:
    """Sin estado ni modelo: la regla es la misma para todos los lotes."""

    policy_id = POLICY_ID
    threshold = THRESHOLD

    def recommend(self, malicious_count: int, total_flows: int,
                  attack_type: Optional[str] = None) -> Optional[Dict[str, Any]]:
        if total_flows <= 0 or malicious_count <= 0:
            return None
        rate = malicious_count / total_flows
        action = "isolate" if rate >= THRESHOLD else "monitor"
        comparador = ">=" if action == "isolate" else "<"
        return {
            "action": action,
            "action_id": ACTION_IDS[action],
            "policy": POLICY_ID,
            "description": DESCRIPTIONS[action],
            "reasoning": (
                f"{malicious_count} de {total_flows} flujos del lote ({rate:.0%}) marcados como "
                f"maliciosos por la regla OR; {rate:.0%} {comparador} umbral {THRESHOLD:.0%}."
                + (f" Familia más frecuente: {attack_type}." if attack_type else "")
            ),
            "or_malicious_rate": round(rate, 4),
            "threshold": THRESHOLD,
            "requires_human_approval": True,
            "executed": False,
            "evidence": EVIDENCE,
        }

    def info(self) -> Dict[str, Any]:
        return {
            "policy": POLICY_ID,
            "rule": "isolate si >= 50 % de los flujos del lote son maliciosos (regla OR); si no, monitor",
            "executes_actions": False,
            "controls_alerts": False,
            "evidence": EVIDENCE,
            "dqn_status": "DQN v3 evaluado y descartado (no superó a la regla); DQN v1 y v2 retirados",
        }

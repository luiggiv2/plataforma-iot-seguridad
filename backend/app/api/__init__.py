"""
Paquete API REST

Contiene todos los routers de la API:
- dashboard: Vista general y métricas
- devices: Gestión de dispositivos IoT
- alerts: Gestión de alertas
- vulnerabilities: Gestión de vulnerabilidades CVE
- recommendations: Gestión de recomendaciones
- notifications: Gestión de notificaciones
- traffic: Análisis de tráfico con ML
"""

from app.api import dashboard, devices, alerts, vulnerabilities, recommendations, notifications, traffic

__all__ = [
    'dashboard',
    'devices',
    'alerts',
    'vulnerabilities',
    'recommendations',
    'notifications',
    'traffic'
]
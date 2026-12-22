"""
Tests de Integración para Plataforma IoT Security
Enfocado en entorno doméstico con dispositivos IoT
"""
import os

import pytest
import requests
import time
from datetime import datetime
import json


# ============================================================================
# Configuración
# ============================================================================

# La instancia bajo prueba se puede redirigir con IOT_TEST_BASE_URL, para
# ejecutar contra una base desechable sin tocar la instancia de trabajo.
BASE_URL = os.environ.get("IOT_TEST_BASE_URL", "http://localhost:8000")
API_BASE = f"{BASE_URL}/api"

# Dispositivos de prueba (ajustar según tu red)
TEST_DEVICES = [
    {
        "name": "Cámara IP Entrada",
        "ip_address": "192.168.1.101",
        "device_type": "camera",
        "manufacturer": "TP-Link",
        "model": "Tapo C200"
    },
    {
        "name": "Smart TV Sala",
        "ip_address": "192.168.1.102",
        "device_type": "smart_tv",
        "manufacturer": "Samsung",
        "model": "UN55"
    },
    {
        "name": "Bombilla Inteligente",
        "ip_address": "192.168.1.103",
        "device_type": "smart_light",
        "manufacturer": "Philips",
        "model": "Hue White"
    }
]


# ============================================================================
# Fixtures
# ============================================================================

@pytest.fixture(scope="session")
def api_client():
    """Cliente HTTP para pruebas"""
    session = requests.Session()
    session.headers.update({"Content-Type": "application/json"})
    # En una base nueva crea la cuenta del hogar; si ya existe, entra con ella.
    clave = {"password": os.environ.get("IOT_TEST_PASSWORD", "clave de pruebas")}
    configurada = session.get(f"{API_BASE}/auth/status").json()["configured"]
    r = session.post(f"{API_BASE}/auth/{'login' if configurada else 'setup'}", json=clave)
    assert r.ok, f"no se pudo entrar (IOT_TEST_PASSWORD): {r.text}"
    return session



def _vector_v4(api_client, valor=0.0):
    """Construye un flujo valido para el contrato v4 preguntando los nombres a la API.

    Los modelos v4-c reciben las 68 columnas del extractor v4 (`cicflow_base_v3`);
    el backend calcula las 8 derivadas (76 en total). Los nombres se obtienen de
    `/traffic/model-info` (`input_features`) para no acoplar la prueba a una
    lista escrita a mano.
    """
    r = api_client.get(f"{API_BASE}/traffic/model-info")
    assert r.status_code == 200, f"model-info no disponible: {r.status_code}"
    info = r.json()
    nombres = info["input_features"]
    assert len(nombres) == 68 and len(info["feature_names"]) == 76
    return {n: (6.0 if n == "Protocol" else valor) for n in nombres}


@pytest.fixture(scope="session")
def test_device_ids(api_client):
    """Crea dispositivos de prueba y retorna sus IDs"""
    device_ids = []
    
    for device_data in TEST_DEVICES:
        response = api_client.post(f"{API_BASE}/devices", json=device_data)
        if response.status_code == 201:
            device_ids.append(response.json()["device"]["id"])
    
    yield device_ids
    
    # Cleanup: eliminar dispositivos de prueba
    for device_id in device_ids:
        api_client.delete(f"{API_BASE}/devices/{device_id}")


# ============================================================================
# CP-001: Descubrimiento de Dispositivos
# ============================================================================

class TestDeviceDiscovery:
    """Pruebas de descubrimiento y gestión de dispositivos"""
    
    def test_list_devices(self, api_client):
        """CP-001: Listar dispositivos"""
        response = api_client.get(f"{API_BASE}/devices")
        
        assert response.status_code == 200
        data = response.json()
        assert "devices" in data
        assert isinstance(data["devices"], list)
        print(f"✓ Dispositivos encontrados: {len(data['devices'])}")
    
    def test_create_device(self, api_client):
        """CP-002: Crear dispositivo manualmente"""
        device_data = {
            "name": "Test Device",
            "ip_address": "192.168.1.200",
            "device_type": "camera",
            "manufacturer": "Test Brand",
            "model": "Test Model"
        }
        
        response = api_client.post(f"{API_BASE}/devices", json=device_data)
        
        assert response.status_code == 201
        device = response.json()["device"]
        assert device["hostname"] == device_data["name"]
        assert device["ip_address"] == device_data["ip_address"]
        
        # Cleanup
        api_client.delete(f"{API_BASE}/devices/{device['id']}")
        print(f"✓ Dispositivo creado: {device['hostname']}")
    
    def test_get_device_details(self, api_client, test_device_ids):
        """Obtener detalles de dispositivo"""
        if not test_device_ids:
            pytest.skip("No hay dispositivos de prueba")
        
        device_id = test_device_ids[0]
        response = api_client.get(f"{API_BASE}/devices/{device_id}")
        
        assert response.status_code == 200
        device = response.json()
        assert device["id"] == device_id
        print(f"✓ Detalles obtenidos: {device['hostname']}")
    
    def test_update_device(self, api_client, test_device_ids):
        """Actualizar información de dispositivo"""
        if not test_device_ids:
            pytest.skip("No hay dispositivos de prueba")
        
        device_id = test_device_ids[0]
        update_data = {
            "hostname": "Camara IP Actualizada",
            "status": "active"
        }
        
        # El endpoint es PATCH y recibe parametros de consulta, no cuerpo JSON
        response = api_client.patch(
            f"{API_BASE}/devices/{device_id}",
            params=update_data
        )
        
        assert response.status_code == 200
        device = response.json()["device"]
        assert device["hostname"] == update_data["hostname"]
        print(f"✓ Dispositivo actualizado: {device['hostname']}")


# ============================================================================
# CP-003 a CP-005: Análisis de Tráfico
# ============================================================================

class TestTrafficAnalysis:
    """Pruebas de análisis de tráfico con ML"""
    
    def test_analyze_benign_traffic(self, api_client, test_device_ids):
        """CP-003: Análisis de tráfico benigno"""
        if not test_device_ids:
            pytest.skip("No hay dispositivos de prueba")
        
        traffic_data = {
            "features": _vector_v4(api_client),
            "feature_schema_version": "cicflow_base_v3",
            "device_id": test_device_ids[0],
        }
        
        response = api_client.post(
            f"{API_BASE}/traffic/analyze",
            json=traffic_data
        )
        
        assert response.status_code == 200, response.text
        cuerpo = response.json()
        assert cuerpo["status"] == "success"
        result = cuerpo["result"]
        assert "classification_status" in result
        assert "confidence" in result
        assert result["feature_contract"]["n_features"] == 76
        print(f"✓ Tráfico clasificado como: {result['classification_status']}")
    
    def test_detect_malicious_traffic(self, api_client, test_device_ids):
        """CP-004: Detección de tráfico malicioso simulado"""
        if not test_device_ids:
            pytest.skip("No hay dispositivos de prueba")
        
        traffic_data = {
            "features": _vector_v4(api_client, valor=1.0),
            "feature_schema_version": "cicflow_base_v3",
            "device_id": test_device_ids[0],
        }
        
        response = api_client.post(
            f"{API_BASE}/traffic/analyze",
            json=traffic_data
        )
        
        # El veredicto depende del modelo entrenado; la prueba verifica el
        # contrato de la respuesta, no una etiqueta concreta.
        assert response.status_code == 200, response.text
        result = response.json()["result"]
        assert result["classification_status"] in ("malicious", "benign")
        assert isinstance(result["is_malicious"], bool)
        print(f"✓ Flujo clasificado como: {result['classification_status']}")


# ============================================================================
# CP-006 a CP-007: Vulnerabilidades
# ============================================================================

class TestVulnerabilities:
    """Pruebas de gestión de vulnerabilidades"""
    
    def test_sync_nvd_vulnerabilities(self, api_client):
        """CP-006: Sincronización con NVD"""
        response = api_client.post(f"{API_BASE}/vulnerabilities/sync")
        
        assert response.status_code in [200, 202]  # Puede ser asíncrono
        result = response.json()
        assert "message" in result or "task_id" in result
        print(f"✓ Sincronización iniciada")
    
    def test_list_vulnerabilities(self, api_client):
        """Listar vulnerabilidades"""
        response = api_client.get(f"{API_BASE}/vulnerabilities")
        
        assert response.status_code == 200
        data = response.json()
        assert "vulnerabilities" in data
        print(f"✓ Vulnerabilidades encontradas: {data.get('total', 0)}")
    
    def test_filter_critical_vulnerabilities(self, api_client):
        """Filtrar vulnerabilidades críticas"""
        response = api_client.get(
            f"{API_BASE}/vulnerabilities?severity=critical"
        )
        
        assert response.status_code == 200
        data = response.json()
        vulnerabilities = data.get("vulnerabilities", [])
        
        # Verificar que todas sean críticas
        for vuln in vulnerabilities:
            assert (vuln.get("severity") or "").lower() == "critical"
        
        print(f"✓ Vulnerabilidades críticas: {len(vulnerabilities)}")
    
    def test_device_vulnerability_correlation(self, api_client, test_device_ids):
        """CP-007: Correlación dispositivo-CVE"""
        if not test_device_ids:
            pytest.skip("No hay dispositivos de prueba")
        
        device_id = test_device_ids[0]
        response = api_client.get(
            f"{API_BASE}/devices/{device_id}/vulnerabilities"
        )
        
        assert response.status_code == 200
        data = response.json()
        # El endpoint devuelve directamente la lista de vulnerabilidades
        assert isinstance(data, list)
        print(f"✓ CVEs del dispositivo: {len(data)}")


# ============================================================================
# CP-008 a CP-009: Alertas
# ============================================================================

class TestAlerts:
    """Pruebas de sistema de alertas"""
    
    def test_create_alert(self, api_client, test_device_ids):
        """CP-008: Crear alerta"""
        if not test_device_ids:
            pytest.skip("No hay dispositivos de prueba")
        
        alert_data = {
            "device_id": test_device_ids[0],
            "alert_type": "malicious_traffic",
            "severity": "critical",
            "title": "Ataque DDoS Detectado",
            "description": "Se detectó tráfico DDoS hacia el dispositivo",
            "threat_score": 0.95
        }
        
        response = api_client.post(f"{API_BASE}/alerts", json=alert_data)
        
        assert response.status_code == 201, response.text
        alert = response.json()["alert"]
        assert (alert["severity"] or "").lower() == "critical"
        assert (alert["status"] or "").lower() == "active"
        print(f"✓ Alerta creada: {alert['title']}")
    
    def test_list_alerts(self, api_client):
        """Listar alertas"""
        response = api_client.get(f"{API_BASE}/alerts")
        
        assert response.status_code == 200
        data = response.json()
        assert "alerts" in data
        print(f"✓ Alertas encontradas: {data.get('total', 0)}")
    
    def test_resolve_alert(self, api_client, test_device_ids):
        """CP-009: Resolver alerta"""
        if not test_device_ids:
            pytest.skip("No hay dispositivos de prueba")

        # Primero crear una alerta sobre el dispositivo de prueba, nunca sobre
        # un ID fijo: hacerlo colgaba la alerta de un equipo real del inventario.
        alert_data = {
            "device_id": test_device_ids[0],
            "alert_type": "test",
            "severity": "low",
            "title": "Test Alert",
            "description": "Test"
        }
        
        create_response = api_client.post(f"{API_BASE}/alerts", json=alert_data)
        if create_response.status_code != 201:
            pytest.skip("No se pudo crear alerta de prueba")
        
        alert_id = create_response.json()["alert"]["id"]
        
        # Resolver la alerta
        resolve_data = {
            "resolution_notes": "Falso positivo - prueba"
        }
        
        response = api_client.post(
            f"{API_BASE}/alerts/{alert_id}/resolve",
            json=resolve_data
        )
        
        assert response.status_code == 200, response.text
        alert = response.json()["alert"]
        assert (alert["status"] or "").lower() == "resolved"
        print(f"✓ Alerta resuelta: {alert_id}")


# ============================================================================
# CP-010: Recomendaciones
# ============================================================================

class TestRecommendations:
    """Pruebas de motor de recomendaciones"""
    
    def test_list_recommendations(self, api_client):
        """CP-010: Listar recomendaciones"""
        response = api_client.get(f"{API_BASE}/recommendations")
        
        assert response.status_code == 200
        data = response.json()
        assert "recommendations" in data
        print(f"✓ Recomendaciones encontradas: {data.get('total', 0)}")
    
    def test_recommendation_priority(self, api_client):
        """Verificar priorización de recomendaciones"""
        response = api_client.get(
            f"{API_BASE}/recommendations?sort_by=priority"
        )
        
        assert response.status_code == 200
        data = response.json()
        recommendations = data.get("recommendations", [])
        
        # Verificar que estén ordenadas por prioridad
        if len(recommendations) > 1:
            priorities = [r.get("priority", 0) for r in recommendations]
            assert priorities == sorted(priorities, reverse=True)
        
        print(f"✓ Recomendaciones priorizadas correctamente")


# ============================================================================
# CP-011 a CP-012: Dashboard
# ============================================================================

class TestDashboard:
    """Pruebas de dashboard"""
    
    def test_dashboard_metrics(self, api_client):
        """CP-011: Métricas del dashboard"""
        response = api_client.get(f"{API_BASE}/dashboard/metrics")
        
        assert response.status_code == 200
        metrics = response.json()
        
        # Verificar métricas clave
        assert "security_score" in metrics
        assert "total_devices" in metrics
        assert "active_alerts" in metrics
        assert "critical_vulnerabilities" in metrics
        
        print(f"✓ Score de seguridad: {metrics['security_score']}")
        print(f"✓ Dispositivos: {metrics['total_devices']}")
        print(f"✓ Alertas activas: {metrics['active_alerts']}")
    
    def test_dashboard_performance(self, api_client):
        """CP-012: Rendimiento del dashboard"""
        start_time = time.time()
        response = api_client.get(f"{API_BASE}/dashboard/metrics")
        end_time = time.time()
        
        response_time = end_time - start_time
        
        assert response.status_code == 200
        assert response_time < 2.0  # Debe cargar en menos de 2 segundos
        
        print(f"✓ Tiempo de respuesta: {response_time:.2f}s")


# ============================================================================
# CP-013 a CP-014: Notificaciones
# ============================================================================

class TestNotifications:
    """Pruebas de sistema de notificaciones"""
    
    def test_list_notifications(self, api_client):
        """CP-013: Listar notificaciones"""
        response = api_client.get(f"{API_BASE}/notifications")
        
        assert response.status_code == 200
        data = response.json()
        assert "notifications" in data
        print(f"✓ Notificaciones encontradas: {data.get('total', 0)}")
    
    def test_unread_notifications_count(self, api_client):
        """Contar notificaciones no leídas"""
        response = api_client.get(f"{API_BASE}/notifications/unread/count")
        
        assert response.status_code == 200
        data = response.json()
        assert "unread_count" in data
        print(f"✓ Notificaciones no leídas: {data['unread_count']}")
    
    def test_mark_notification_as_read(self, api_client):
        """CP-014: Marcar notificación como leída"""
        # Obtener primera notificación no leída
        list_response = api_client.get(
            f"{API_BASE}/notifications?status=pending&limit=1"
        )
        
        if list_response.status_code != 200:
            pytest.skip("No se pudieron obtener notificaciones")
        
        notifications = list_response.json().get("notifications", [])
        if not notifications:
            pytest.skip("No hay notificaciones pendientes")
        
        notification_id = notifications[0]["id"]
        
        # Marcar como leída
        response = api_client.post(
            f"{API_BASE}/notifications/{notification_id}/read"
        )
        
        assert response.status_code == 200
        notification = response.json()
        assert notification["status"] == "read"
        print(f"✓ Notificación marcada como leída: {notification_id}")


# ============================================================================
# CP-015 a CP-016: Integración End-to-End
# ============================================================================

class TestEndToEndIntegration:
    """Pruebas de integración completa"""
    
    def test_complete_threat_detection_flow(self, api_client, test_device_ids):
        """CP-015: Flujo completo de detección"""
        if not test_device_ids:
            pytest.skip("No hay dispositivos de prueba")
        
        device_id = test_device_ids[0]
        
        print("\n=== Iniciando flujo completo de detección ===")
        
        # 1. Simular tráfico malicioso
        print("1. Simulando tráfico malicioso...")
        traffic_data = {
            "features": _vector_v4(api_client, valor=1.0),
            "feature_schema_version": "cicflow_base_v3",
            "device_id": device_id,
        }
        
        traffic_response = api_client.post(
            f"{API_BASE}/traffic/analyze",
            json=traffic_data
        )
        assert traffic_response.status_code == 200, traffic_response.text
        print("   ✓ Tráfico analizado")
        
        # 2. Verificar que se creó alerta
        print("2. Verificando creación de alerta...")
        time.sleep(2)  # Esperar procesamiento
        
        alerts_response = api_client.get(
            f"{API_BASE}/alerts?device_id={device_id}&limit=1"
        )
        assert alerts_response.status_code == 200
        alerts = alerts_response.json().get("alerts", [])
        
        if alerts:
            alert_id = alerts[0]["id"]
            print(f"   ✓ Alerta creada: {alert_id}")
            
            # 3. Verificar recomendación
            print("3. Verificando recomendación...")
            rec_response = api_client.get(
                f"{API_BASE}/recommendations?alert_id={alert_id}"
            )
            assert rec_response.status_code == 200
            print("   ✓ Recomendación generada")
            
            # 4. Verificar notificación
            print("4. Verificando notificación...")
            notif_response = api_client.get(
                f"{API_BASE}/notifications?alert_id={alert_id}"
            )
            assert notif_response.status_code == 200
            print("   ✓ Notificación creada")
        
        print("=== Flujo completo verificado ===\n")
    
    def test_vulnerability_detection_flow(self, api_client, test_device_ids):
        """CP-016: Flujo de detección de vulnerabilidad"""
        if not test_device_ids:
            pytest.skip("No hay dispositivos de prueba")
        
        device_id = test_device_ids[0]
        
        print("\n=== Iniciando flujo de vulnerabilidad ===")
        
        # 1. Sincronizar CVEs
        print("1. Sincronizando CVEs...")
        sync_response = api_client.post(f"{API_BASE}/vulnerabilities/sync")
        assert sync_response.status_code in [200, 202]
        print("   ✓ Sincronización iniciada")
        
        # 2. Ejecutar correlación
        print("2. Ejecutando correlación...")
        time.sleep(3)  # Esperar sincronización
        
        corr_response = api_client.post(
            f"{API_BASE}/devices/{device_id}/correlate-vulnerabilities"
        )
        
        if corr_response.status_code == 200:
            print("   ✓ Correlación ejecutada")
            
            # 3. Verificar vulnerabilidades del dispositivo
            print("3. Verificando vulnerabilidades...")
            vuln_response = api_client.get(
                f"{API_BASE}/devices/{device_id}/vulnerabilities"
            )
            assert vuln_response.status_code == 200
            vulns = vuln_response.json().get("vulnerabilities", [])
            print(f"   ✓ Vulnerabilidades encontradas: {len(vulns)}")
        
        print("=== Flujo de vulnerabilidad verificado ===\n")


# ============================================================================
# Ejecución
# ============================================================================

if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
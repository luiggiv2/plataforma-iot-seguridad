"""
Script de Pruebas Manuales para Plataforma IoT Security
Ejecutar con: python manual_tests.py
"""
import sys

import requests
import json
import time
from datetime import datetime


# ============================================================================
# Configuración
# ============================================================================

BASE_URL = "http://localhost:8000"
sesion = requests.Session()   # se identifica en main()
API_BASE = f"{BASE_URL}/api"

# Colores para output
class Colors:
    GREEN = '\033[92m'
    RED = '\033[91m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    END = '\033[0m'


def print_success(message):
    print(f"{Colors.GREEN}✓ {message}{Colors.END}")


def print_error(message):
    print(f"{Colors.RED}✗ {message}{Colors.END}")


def print_info(message):
    print(f"{Colors.BLUE}ℹ {message}{Colors.END}")


def print_warning(message):
    print(f"{Colors.YELLOW}⚠ {message}{Colors.END}")


def print_section(title):
    print(f"\n{Colors.BLUE}{'='*70}")
    print(f"  {title}")
    print(f"{'='*70}{Colors.END}\n")


# ============================================================================
# Funciones de Prueba
# ============================================================================

def test_server_connection():
    """Verificar que el servidor está corriendo"""
    print_section("TEST 1: Conexión al Servidor")
    
    try:
        response = sesion.get(f"{BASE_URL}/", timeout=5)
        if response.status_code == 200:
            print_success("Servidor está corriendo")
            return True
        else:
            print_error(f"Servidor respondió con código {response.status_code}")
            return False
    except requests.exceptions.ConnectionError:
        print_error("No se puede conectar al servidor")
        print_info("Asegúrate de que el servidor esté corriendo:")
        print_info("  cd backend && uvicorn app.main:app --reload")
        return False
    except Exception as e:
        print_error(f"Error: {e}")
        return False


def test_list_devices():
    """Probar listado de dispositivos"""
    print_section("TEST 2: Listar Dispositivos")
    
    try:
        response = sesion.get(f"{API_BASE}/devices")
        
        if response.status_code == 200:
            data = response.json()
            devices = data.get("devices", [])
            total = data.get("total", 0)
            
            print_success(f"Dispositivos encontrados: {total}")
            
            for device in devices[:5]:  # Mostrar primeros 5
                print(f"  - {device.get('name')} ({device.get('ip_address')})")
            
            if total > 5:
                print(f"  ... y {total - 5} más")
            
            return True
        else:
            print_error(f"Error {response.status_code}: {response.text}")
            return False
            
    except Exception as e:
        print_error(f"Error: {e}")
        return False


def test_create_device():
    """Probar creación de dispositivo"""
    print_section("TEST 3: Crear Dispositivo de Prueba")
    
    device_data = {
        "name": "Test Camera",
        "ip_address": "192.168.1.203",
        "device_type": "camera",
        "manufacturer": "Test Brand",
        "model": "Test Model",
        "status": "active"
    }
    
    try:
        response = sesion.post(f"{API_BASE}/devices", json=device_data)
        
        if response.status_code == 201:
            data = response.json()
            device = data.get('device', {})
            print_success(f"Dispositivo creado: {device.get('hostname')}")
            print_info(f"ID: {device.get('id')}")
            print_info(f"IP: {device.get('ip_address')}")
            print_info(f"MAC: {device.get('mac_address')}")
            return device.get('id')
        else:
            print_error(f"Error {response.status_code}: {response.text}")
            return None
            
    except Exception as e:
        print_error(f"Error: {e}")
        return None


def test_get_device(device_id):
    """Probar obtención de detalles de dispositivo"""
    print_section("TEST 4: Obtener Detalles del Dispositivo")
    
    if not device_id:
        print_error("No hay ID de dispositivo para consultar")
        return False
    
    try:
        response = sesion.get(f"{API_BASE}/devices/{device_id}")
        
        if response.status_code == 200:
            device = response.json()
            print_success("Detalles obtenidos:")
            print(f"  Hostname: {device.get('hostname')}")
            print(f"  IP: {device.get('ip_address')}")
            print(f"  MAC: {device.get('mac_address')}")
            print(f"  Tipo: {device.get('device_type')}")
            print(f"  Estado: {device.get('status')}")
            print(f"  Risk Score: {device.get('risk_score')}")
            return True
        else:
            print_error(f"Error {response.status_code}: {response.text}")
            return False
            
    except Exception as e:
        print_error(f"Error: {e}")
        return False


def test_list_alerts():
    """Probar listado de alertas"""
    print_section("TEST 5: Listar Alertas")
    
    try:
        response = sesion.get(f"{API_BASE}/alerts")
        
        if response.status_code == 200:
            data = response.json()
            alerts = data.get("alerts", [])
            total = data.get("total", 0)
            
            print_success(f"Alertas encontradas: {total}")
            
            # Contar por severidad
            severities = {}
            for alert in alerts:
                sev = alert.get('severity', 'unknown')
                severities[sev] = severities.get(sev, 0) + 1
            
            for sev, count in severities.items():
                print(f"  - {sev}: {count}")
            
            return True
        else:
            print_error(f"Error {response.status_code}: {response.text}")
            return False
            
    except Exception as e:
        print_error(f"Error: {e}")
        return False


def test_list_vulnerabilities():
    """Probar listado de vulnerabilidades"""
    print_section("TEST 6: Listar Vulnerabilidades")
    
    try:
        response = sesion.get(f"{API_BASE}/vulnerabilities?limit=10")
        
        if response.status_code == 200:
            data = response.json()
            vulns = data.get("vulnerabilities", [])
            total = data.get("total", 0)
            
            print_success(f"Vulnerabilidades encontradas: {total}")
            
            for vuln in vulns[:3]:  # Mostrar primeras 3
                print(f"  - {vuln.get('cve_id')}: {vuln.get('severity')}")
            
            return True
        else:
            print_error(f"Error {response.status_code}: {response.text}")
            return False
            
    except Exception as e:
        print_error(f"Error: {e}")
        return False


def test_list_recommendations():
    """Probar listado de recomendaciones"""
    print_section("TEST 7: Listar Recomendaciones")
    
    try:
        response = sesion.get(f"{API_BASE}/recommendations")
        
        if response.status_code == 200:
            data = response.json()
            recs = data.get("recommendations", [])
            total = data.get("total", 0)
            
            print_success(f"Recomendaciones encontradas: {total}")
            
            for rec in recs[:3]:  # Mostrar primeras 3
                print(f"  - {rec.get('title')}")
                print(f"    Prioridad: {rec.get('priority')}")
            
            return True
        else:
            print_error(f"Error {response.status_code}: {response.text}")
            return False
            
    except Exception as e:
        print_error(f"Error: {e}")
        return False


def test_dashboard_metrics():
    """Probar métricas del dashboard"""
    print_section("TEST 8: Métricas del Dashboard")
    
    try:
        start_time = time.time()
        response = sesion.get(f"{API_BASE}/dashboard/metrics")
        end_time = time.time()
        
        response_time = end_time - start_time
        
        if response.status_code == 200:
            metrics = response.json()
            
            print_success("Métricas obtenidas:")
            print(f"  Score de Seguridad: {metrics.get('security_score', 'N/A')}")
            print(f"  Total Dispositivos: {metrics.get('total_devices', 0)}")
            print(f"  Alertas Activas: {metrics.get('active_alerts', 0)}")
            print(f"  Vulnerabilidades Críticas: {metrics.get('critical_vulnerabilities', 0)}")
            print(f"  Tiempo de respuesta: {response_time:.2f}s")
            
            if response_time < 2.0:
                print_success("Rendimiento aceptable (< 2s)")
            else:
                print_warning(f"Rendimiento lento ({response_time:.2f}s)")
            
            return True
        else:
            print_error(f"Error {response.status_code}: {response.text}")
            return False
            
    except Exception as e:
        print_error(f"Error: {e}")
        return False


def test_list_notifications():
    """Probar listado de notificaciones"""
    print_section("TEST 9: Listar Notificaciones")
    
    try:
        response = sesion.get(f"{API_BASE}/notifications")
        
        if response.status_code == 200:
            data = response.json()
            notifs = data.get("notifications", [])
            total = data.get("total", 0)
            
            print_success(f"Notificaciones encontradas: {total}")
            
            # Contar no leídas
            unread = sum(1 for n in notifs if n.get('status') != 'read')
            print(f"  No leídas: {unread}")
            
            return True
        else:
            print_error(f"Error {response.status_code}: {response.text}")
            return False
            
    except Exception as e:
        print_error(f"Error: {e}")
        return False


def test_delete_device(device_id):
    """Probar eliminación de dispositivo"""
    print_section("TEST 10: Eliminar Dispositivo de Prueba")
    
    if not device_id:
        print_warning("No hay dispositivo para eliminar")
        return True
    
    try:
        response = sesion.delete(f"{API_BASE}/devices/{device_id}")
        
        if response.status_code == 200:
            print_success(f"Dispositivo {device_id} eliminado")
            return True
        else:
            print_error(f"Error {response.status_code}: {response.text}")
            return False
            
    except Exception as e:
        print_error(f"Error: {e}")
        return False


# ============================================================================
# Ejecución Principal
# ============================================================================

def run_all_tests():
    """Ejecutar todas las pruebas"""
    print(f"\n{Colors.BLUE}")
    print("╔" + "="*68 + "╗")
    print("║" + " "*15 + "PRUEBAS DE INTEGRACIÓN" + " "*31 + "║")
    print("║" + " "*15 + "IoT Security Platform" + " "*32 + "║")
    print("╚" + "="*68 + "╝")
    print(f"{Colors.END}")
    
    results = []
    test_device_id = None
    
    # Ejecutar pruebas
    results.append(("Conexión al Servidor", test_server_connection()))
    
    if results[0][1]:  # Si el servidor está corriendo
        results.append(("Listar Dispositivos", test_list_devices()))
        
        test_device_id = test_create_device()
        results.append(("Crear Dispositivo", test_device_id is not None))
        
        if test_device_id:
            results.append(("Obtener Detalles", test_get_device(test_device_id)))
        
        results.append(("Listar Alertas", test_list_alerts()))
        results.append(("Listar Vulnerabilidades", test_list_vulnerabilities()))
        results.append(("Listar Recomendaciones", test_list_recommendations()))
        results.append(("Métricas Dashboard", test_dashboard_metrics()))
        results.append(("Listar Notificaciones", test_list_notifications()))
        
        if test_device_id:
            results.append(("Eliminar Dispositivo", test_delete_device(test_device_id)))
    
    # Resumen
    print_section("RESUMEN DE PRUEBAS")
    
    passed = sum(1 for _, result in results if result)
    total = len(results)
    
    for test_name, result in results:
        if result:
            print_success(f"{test_name}")
        else:
            print_error(f"{test_name}")
    
    print(f"\n{Colors.BLUE}{'='*70}")
    print(f"  Total: {total} pruebas")
    print(f"  Exitosas: {passed} ({passed/total*100:.1f}%)")
    print(f"  Fallidas: {total-passed}")
    print(f"{'='*70}{Colors.END}\n")
    
    if passed == total:
        print_success("¡Todas las pruebas pasaron! ✨")
    elif passed > total / 2:
        print_warning(f"Algunas pruebas fallaron. Revisa los errores arriba.")
    else:
        print_error("Muchas pruebas fallaron. Verifica la configuración del sistema.")


def entrar():
    """Entra como la cuenta del hogar (pide la contraseña)."""
    import getpass
    r = sesion.post(f"{API_BASE}/auth/login", json={"password": getpass.getpass("Contraseña del panel: ")})
    if not r.ok:
        sys.exit(f"No se pudo entrar: {r.json().get('detail')}")


if __name__ == "__main__":
    try:
        entrar()
        run_all_tests()
    except KeyboardInterrupt:
        print(f"\n{Colors.YELLOW}Pruebas interrumpidas por el usuario{Colors.END}")
    except Exception as e:
        print_error(f"Error inesperado: {e}")
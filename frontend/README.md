# Frontend - Dashboard de Seguridad IoT

Dashboard web interactivo para la Plataforma de Detección de Tráfico Malicioso en Dispositivos IoT.

## 📋 Descripción

Interfaz web moderna y responsive que proporciona visualización en tiempo real de:
- Métricas de seguridad general
- Estado de dispositivos IoT
- Alertas activas y su severidad
- Vulnerabilidades críticas (CVEs)
- Recomendaciones prioritarias
- Gráficos y estadísticas

## 🏗️ Estructura del Proyecto

```
frontend/
├── index.html              # Resumen
├── devices.html            # Dispositivos
├── alerts.html             # Alertas
├── traffic.html            # Análisis de tráfico
├── ml-monitor.html         # Monitor de los modelos
├── vulnerabilities.html    # Vulnerabilidades (CVE)
├── recommendations.html    # Recomendaciones
├── notifications.html      # Notificaciones
├── css/style.css
└── js/                     # config.js y un archivo por página
```

## 🚀 Características Implementadas

### Dashboard Principal (index.html)
✅ **Métricas en Tiempo Real**
- Score de seguridad general (0-100)
- Total de dispositivos y estado
- Alertas activas por severidad
- Vulnerabilidades críticas
- Recomendaciones pendientes

✅ **Visualizaciones**
- Gráfico de gauge para security score
- Gráfico de dona para alertas por severidad
- Gráfico de línea para tendencia temporal
- Tabla de vulnerabilidades críticas

✅ **Listas Interactivas**
- Alertas recientes (últimas 5)
- Recomendaciones prioritarias (top 5)
- Vulnerabilidades críticas (top 10)

✅ **Actualización Automática**
- Refresh cada 30 segundos
- Timestamp de última actualización
- Manejo de errores y estados de carga

## 🛠️ Tecnologías Utilizadas

- **HTML5**: Estructura semántica
- **CSS3**: Estilos modernos con variables CSS
- **JavaScript (ES6+)**: Lógica del frontend
- **Bootstrap 5.3**: Framework CSS responsive
- **Font Awesome 6.4**: Iconos
- **Chart.js 4.4**: Gráficos interactivos

## 📡 Integración con API

El frontend consume la API REST del backend a través de:

```javascript
// Configuración en js/config.js
const CONFIG = {
    API_BASE_URL: 'http://localhost:8000',
    API_ENDPOINTS: {
        dashboard: { ... },
        devices: { ... },
        alerts: { ... },
        vulnerabilities: { ... },
        recommendations: { ... }
    }
};
```

### Endpoints Consumidos

**Dashboard:**
- `GET /api/dashboard/overview` - Resumen general
- `GET /api/dashboard/alerts/recent` - Alertas recientes
- `GET /api/dashboard/recommendations/top` - Top recomendaciones
- `GET /api/dashboard/vulnerabilities/critical` - Vulnerabilidades críticas
- `GET /api/dashboard/metrics/timeline` - Métricas temporales

## 🎨 Personalización

### Colores y Temas

Los colores se definen en `css/style.css`:

```css
:root {
    --primary-color: #0d6efd;
    --danger-color: #dc3545;
    --warning-color: #ffc107;
    --success-color: #198754;
    --info-color: #0dcaf0;
}
```

### Configuración de Severidad

En `js/config.js`:

```javascript
SEVERITY_CONFIG: {
    CRITICAL: { label: 'Crítica', color: '#dc3545', badge: 'danger' },
    HIGH: { label: 'Alta', color: '#fd7e14', badge: 'warning' },
    // ...
}
```

## 🔧 Configuración

### 1. Configurar URL de la API

Editar `js/config.js`:

```javascript
const CONFIG = {
    API_BASE_URL: 'http://tu-servidor:8000',  // Cambiar según tu entorno
    // ...
};
```

### 2. Ajustar Intervalo de Actualización

```javascript
AUTO_REFRESH_INTERVAL: 30000,  // 30 segundos (en milisegundos)
```

## 📱 Responsive Design

El dashboard es completamente responsive y se adapta a:
- 📱 Móviles (< 768px)
- 📱 Tablets (768px - 1024px)
- 💻 Desktop (> 1024px)

## 🎯 Uso

### Desarrollo Local

1. **Iniciar el backend:**
```bash
cd backend
python run_server.py --reload
```

2. **Abrir el frontend:**
```bash
cd frontend
python -m http.server 8080
```

3. **Acceder al dashboard:**
```
http://localhost:8080/index.html
```

Abrir `index.html` como archivo (`file://`) no funciona: el backend solo acepta los orígenes de `ALLOWED_ORIGINS`.

La plataforma es de uso local. Antes de exponerla en red, ver [`backend/SEGURIDAD.md`](../backend/SEGURIDAD.md).

## 🔍 Funciones JavaScript Principales

### config.js

- `apiRequest(endpoint, options)` - Wrapper para peticiones a la API
- `formatDate(dateString)` - Formatea fechas
- `formatRelativeTime(hours)` - Tiempo relativo ("hace 2 horas")
- `getSeverityConfig(severity)` - Configuración de severidad
- `showNotification(message, type)` - Muestra notificaciones

### dashboard.js

- `loadDashboardData()` - Carga todos los datos del dashboard
- `loadOverview()` - Carga resumen general
- `updateSecurityScore(score)` - Actualiza score de seguridad
- `loadRecentAlerts()` - Carga alertas recientes
- `loadTopRecommendations()` - Carga recomendaciones prioritarias
- `loadCriticalVulnerabilities()` - Carga vulnerabilidades críticas
- `loadMetricsTimeline()` - Carga timeline de métricas

## 🎨 Componentes UI

### Cards de Métricas

```html
<div class="card border-0 shadow-sm">
    <div class="card-body">
        <div class="icon-box bg-primary">
            <i class="fas fa-microchip fa-2x text-white"></i>
        </div>
        <h2>42</h2>
        <h6 class="text-muted">Dispositivos</h6>
    </div>
</div>
```

### Badges de Severidad

```html
<span class="badge bg-danger">CRÍTICA</span>
<span class="badge bg-warning">ALTA</span>
<span class="badge bg-info">BAJA</span>
```

### Gráficos Chart.js

```javascript
new Chart(ctx, {
    type: 'doughnut',
    data: { ... },
    options: { ... }
});
```

## 🐛 Debugging

### Console Logs

El dashboard registra eventos en la consola:

```javascript
console.log('Dashboard cargado');
console.log('Actualizando dashboard...');
console.error('Error cargando overview:', error);
```

### Network Tab

Verificar peticiones a la API en DevTools > Network:
- Estado HTTP (200, 404, 500, etc.)
- Tiempo de respuesta
- Payload de respuesta

## 📊 Métricas de Rendimiento

- **Tiempo de carga inicial**: < 2s
- **Actualización automática**: 30s
- **Tamaño total**: ~500KB (con CDNs)
- **Compatibilidad**: Chrome 90+, Firefox 88+, Safari 14+

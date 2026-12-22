/**
 * Configuración del Frontend
 * 
 * Define la URL base de la API y otras configuraciones globales
 */

const CONFIG = {
    // Vacía: el panel y la API los sirve el mismo servidor
    API_BASE_URL: '',
    
    // Endpoints de la API
    API_ENDPOINTS: {
        dashboard: {
            overview: '/api/dashboard/overview',
            recentAlerts: '/api/dashboard/alerts/recent',
            devicesStatus: '/api/dashboard/devices/status',
            topRecommendations: '/api/dashboard/recommendations/top',
            criticalVulnerabilities: '/api/vulnerabilities/critical',
            metricsTimeline: '/api/dashboard/metrics/timeline'
        },
        devices: {
            list: '/api/devices/',
            details: (id) => `/api/devices/${id}`,
            vulnerabilities: (id) => `/api/devices/${id}/vulnerabilities`,
            alerts: (id) => `/api/devices/${id}/alerts`,
            traffic: (id) => `/api/devices/${id}/traffic`,
            recommendations: (id) => `/api/devices/${id}/recommendations`
        },
        alerts: {
            list: '/api/alerts/',
            active: '/api/alerts/active',
            statistics: '/api/alerts/statistics',
            details: (id) => `/api/alerts/${id}`,
            acknowledge: (id) => `/api/alerts/${id}/acknowledge`,
            resolve: (id) => `/api/alerts/${id}/resolve`,
            bySeverity: (severity) => `/api/alerts/severity/${severity}`,
            byType: (type) => `/api/alerts/type/${type}`
        },
        vulnerabilities: {
            list: '/api/vulnerabilities/',
            critical: '/api/vulnerabilities/critical',
            statistics: '/api/vulnerabilities/statistics',
            exposureAnalysis: '/api/vulnerabilities/exposure-analysis',
            timeline: '/api/vulnerabilities/timeline',
            cvssDistribution: '/api/vulnerabilities/cvss-distribution',
            details: (cveId) => `/api/vulnerabilities/${cveId}`,
            affectedDevices: (cveId) => `/api/vulnerabilities/${cveId}/devices`,
            sync: '/api/vulnerabilities/sync',
            search: (keyword) => `/api/vulnerabilities/search/${keyword}`
        },
        recommendations: {
            list: '/api/recommendations/',
            pending: '/api/recommendations/pending',
            top: '/api/recommendations/top',
            statistics: '/api/recommendations/statistics',
            details: (id) => `/api/recommendations/${id}`,
            updateStatus: (id) => `/api/recommendations/${id}/status`,
            complete: (id) => `/api/recommendations/${id}/complete`,
            dismiss: (id) => `/api/recommendations/${id}/dismiss`,
            generate: (alertId) => `/api/recommendations/generate/alert/${alertId}`,
            byType: (type) => `/api/recommendations/type/${type}`
        },
        notifications: {
            list: '/api/notifications/',
            details: (id) => `/api/notifications/${id}`,
            unreadCount: '/api/notifications/unread/count',
            pending: '/api/notifications/pending',
            markRead: (id) => `/api/notifications/${id}/read`,
            processPending: '/api/notifications/process-pending'
        },
        traffic: {
            analyze: '/api/traffic/analyze',
            analyzeBatch: '/api/traffic/analyze-batch',
            modelInfo: '/api/traffic/model-info',
            architecture: '/api/traffic/architecture',
            history: '/api/traffic/history',
            health: '/api/traffic/health',
            statsDashboard: '/api/traffic/stats/dashboard'
        }
    },
    
    // Intervalo de actualización automática (en milisegundos)
    AUTO_REFRESH_INTERVAL: 30000, // 30 segundos
    
    // Colores para gráficos
    CHART_COLORS: {
        critical: '#dc3545',
        high: '#fd7e14',
        medium: '#ffc107',
        low: '#0dcaf0',
        info: '#6c757d',
        success: '#198754',
        primary: '#0d6efd'
    },

    // Configuración de severidad de ALERTAS — FUENTE ÚNICA de color, icono y
    // etiqueta. La consumen las tres vistas donde aparece una severidad:
    //   1. gráfico "Alertas por Severidad" del dashboard (usa `color`)
    //   2. lista "Alertas Recientes" del dashboard (usa `badge` + `label`)
    //   3. lista y detalle de la página de Alertas (usa `badge`, `icon`,
    //      `shortLabel` y `color`)
    // `color` es el hex exacto de la clase Bootstrap indicada en `badge`, para
    // que el gráfico y las insignias no puedan separarse.
    // OJO: es distinto de CHART_COLORS, que vulnerabilities.js usa para la
    // escala CVSS (otra cosa). No unificar ambos.
    SEVERITY_CONFIG: {
        CRITICAL: {
            label: 'Crítica',
            shortLabel: 'CRÍTICA',
            color: '#dc3545',   // bg-danger
            icon: 'fa-fire',
            badge: 'danger',
            textClass: ''
        },
        HIGH: {
            label: 'Alta',
            shortLabel: 'ALTA',
            color: '#ffc107',   // bg-warning
            icon: 'fa-exclamation-triangle',
            badge: 'warning',
            textClass: ''
        },
        MEDIUM: {
            label: 'Media',
            shortLabel: 'MEDIA',
            color: '#0dcaf0',   // bg-info
            icon: 'fa-exclamation-circle',
            badge: 'info',
            textClass: ''
        },
        LOW: {
            label: 'Baja',
            shortLabel: 'BAJA',
            color: '#6c757d',   // bg-secondary
            icon: 'fa-info-circle',
            badge: 'secondary',
            textClass: ''
        },
        INFO: {
            label: 'Informativa',
            shortLabel: 'INFO',
            // bg-light es casi blanco: para gráficos y bordes se usa un gris
            // claro visible, y la insignia lleva text-dark para poder leerse.
            color: '#adb5bd',
            icon: 'fa-info',
            badge: 'light',
            textClass: 'text-dark'
        }
    },
    
    // Configuración de estado de salud
    HEALTH_STATUS_CONFIG: {
        HEALTHY: {
            label: 'Sin problemas',
            color: '#198754',
            icon: 'fa-check-circle',
            badge: 'success'
        },
        ATTENTION: {
            label: 'Atención',
            color: '#0dcaf0',
            icon: 'fa-exclamation-circle',
            badge: 'info'
        },
        WARNING: {
            label: 'Advertencia',
            color: '#ffc107',
            icon: 'fa-exclamation-triangle',
            badge: 'warning'
        },
        CRITICAL: {
            label: 'Crítico',
            color: '#dc3545',
            icon: 'fa-times-circle',
            badge: 'danger'
        }
    }
};

/**
 * Sanitiza strings antes de insertarlos en innerHTML para prevenir XSS.
 * Usa el DOM para escapar caracteres especiales HTML de forma segura.
 * Aplicar a TODOS los valores provenientes de la API antes de usarlos en innerHTML.
 */
// "hace 1 minuto" / "hace 5 minutos"; 0 → "hace un momento"
function hace(n, singular, plural) {
    if (!n || n < 1) return 'hace un momento';
    return `hace ${n} ${n === 1 ? singular : plural}`;
}

function sanitize(str) {
    if (str === null || str === undefined) return '';
    // También las comillas: así sirve dentro de atributos (href="...").
    const entidades = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
    return String(str).replace(/[&<>"']/g, c => entidades[c]);
}

// Acciones de los botones. El HTML solo lleva el nombre (data-accion al pulsar,
// data-cambio al elegir); cada página registra aquí sus funciones. Así el
// navegador puede prohibir cualquier script escrito dentro del HTML.
const ACCIONES = new Map();
function registrarAcciones(funciones) {
    for (const [nombre, f] of Object.entries(funciones)) ACCIONES.set(nombre, f);
}
function ejecutarAccion(evento, atributo) {
    const el = evento.target.closest(`[data-${atributo}]`);
    if (!el) return;
    if (el.tagName === 'A' || evento.type === 'keydown') evento.preventDefault();
    const arg = el.dataset.arg;
    ACCIONES.get(el.dataset[atributo])?.(arg === undefined ? undefined : /^\d+$/.test(arg) ? Number(arg) : arg);
}
document.addEventListener('click', e => ejecutarAccion(e, 'accion'));
document.addEventListener('change', e => ejecutarAccion(e, 'cambio'));
document.addEventListener('keydown', e => {
    if ((e.key === 'Enter' || e.key === ' ') && e.target.matches('[role="button"][data-accion]')) ejecutarAccion(e, 'accion');
});

function enLogin() {
    return /\/login\.html$/.test(window.location.pathname || '');
}

async function salir() {
    try {
        await apiRequest('/api/auth/logout', { method: 'POST' });
    } finally {
        window.location.href = 'login.html';
    }
}

// Añade «Cuenta» y «Salir» al menú. Con el acceso «solo ver» se ocultan los
// botones que cambian datos (clase cambia-datos); la API los rechaza igualmente.
document.addEventListener('DOMContentLoaded', async () => {
    if (enLogin()) return;
    let estado;
    try {
        estado = await apiRequest('/api/auth/status');
    } catch (e) {
        return;
    }
    if (!estado.authenticated) {
        window.location.href = 'login.html';
        return;
    }
    if (estado.read_only) document.body.classList.add('solo-ver');
    const menu = document.querySelector('.navbar-nav');
    if (!menu) return;
    menu.insertAdjacentHTML('beforeend', `
        <li class="nav-item"><a class="nav-link" href="cuenta.html"><i class="fas fa-user-lock"></i> Cuenta</a></li>
        <li class="nav-item"><a class="nav-link" href="#" id="menuSalir"><i class="fas fa-sign-out-alt"></i> Salir</a></li>`);
    document.getElementById('menuSalir').addEventListener('click', e => { e.preventDefault(); salir(); });
    // Aparatos nuevos por confirmar: se avisa en el menú de todas las páginas.
    try {
        const { devices } = await apiRequest('/api/devices?limit=500');
        const n = devices.filter(d => d.recognition?.estado === 'por_confirmar').length;
        const enlace = menu.querySelector('a[href="devices.html"]');
        if (n && enlace) enlace.insertAdjacentHTML('beforeend', ` <span class="badge bg-primary" title="Aparatos por confirmar">${n}</span>`);
    } catch (e) { /* es solo un aviso */ }
});

/**
 * Función auxiliar para hacer peticiones a la API
 */
async function apiRequest(endpoint, options = {}) {
    const url = `${CONFIG.API_BASE_URL}${endpoint}`;
    
    try {
        const response = await fetch(url, {
            ...options,
            headers: {
                'Content-Type': 'application/json',
                ...options.headers
            }
        });
        
        if (response.status === 401 && !enLogin()) {
            window.location.href = 'login.html';
        }
        if (!response.ok) {
            const cuerpo = await response.json().catch(() => ({}));
            const error = new Error(typeof cuerpo.detail === 'string' ? cuerpo.detail : `HTTP error! status: ${response.status}`);
            error.status = response.status;
            throw error;
        }
        
        return response.status === 204 ? null : await response.json();
    } catch (error) {
        console.error('API Request Error:', error);
        throw error;
    }
}

/**
 * Función para formatear fechas
 */
/**
 * Convierte una fecha de la API en Date.
 * El backend guarda y devuelve la hora en UTC sin zona ("2026-12-11T22:38:19").
 * new Date() la leería como hora local; aquí se interpreta como UTC.
 * Una fecha sola ("2026-12-11") es un día del calendario: se lee como día local.
 */
function parseApiDate(value) {
    if (!value) return null;
    if (value instanceof Date) return value;
    const s = String(value);
    const soloDia = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s);
    if (soloDia) return new Date(+soloDia[1], +soloDia[2] - 1, +soloDia[3]);
    const tieneZona = /(Z|[+-]\d{2}:?\d{2})$/.test(s);
    return new Date(tieneZona ? s : s + 'Z');
}

function formatDate(dateString) {
    const date = parseApiDate(dateString);
    return date.toLocaleString('es-ES', {
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit'
    });
}

/**
 * Función para formatear tiempo relativo
 */
function formatRelativeTime(hours) {
    if (hours < 1) {
        const minutes = Math.floor(hours * 60);
        return `hace ${minutes} minuto${minutes !== 1 ? 's' : ''}`;
    } else if (hours < 24) {
        const h = Math.floor(hours);
        return `hace ${h} hora${h !== 1 ? 's' : ''}`;
    } else {
        const days = Math.floor(hours / 24);
        return `hace ${days} día${days !== 1 ? 's' : ''}`;
    }
}

/**
 * Función para obtener configuración de severidad
 */
function getSeverityConfig(severity) {
    // Tolera null/undefined: antes reventaba con .toUpperCase() sobre null.
    const key = String(severity ?? '').toUpperCase();
    return CONFIG.SEVERITY_CONFIG[key] || CONFIG.SEVERITY_CONFIG.INFO;
}

/**
 * Función para obtener configuración de estado de salud
 */
function getHealthStatusConfig(status) {
    return CONFIG.HEALTH_STATUS_CONFIG[status.toUpperCase()] || CONFIG.HEALTH_STATUS_CONFIG.HEALTHY;
}

/**
 * Función para mostrar notificaciones
 */
function showNotification(message, type = 'info') {
    // Implementación básica con alert
    // En producción, usar una librería de notificaciones como Toastr
    console.log(`[${type.toUpperCase()}] ${message}`);
    
    // Crear elemento de notificación
    const notification = document.createElement('div');
    notification.className = `alert alert-${type} alert-dismissible fade show position-fixed top-0 end-0 m-3`;
    notification.style.zIndex = '9999';
    // Fase 8B.2: el texto variable se inserta como texto, nunca como HTML.
    const msgNode = document.createElement('span');
    msgNode.textContent = String(message ?? '');
    notification.appendChild(msgNode);

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'btn-close';
    closeBtn.setAttribute('data-bs-dismiss', 'alert');
    notification.appendChild(closeBtn);
    
    document.body.appendChild(notification);
    
    // Auto-cerrar después de 5 segundos
    setTimeout(() => {
        notification.remove();
    }, 5000);
}

/**
 * Función para manejar errores de carga
 */
function handleLoadError(elementId, errorMessage = 'Error al cargar los datos') {
    const element = document.getElementById(elementId);
    if (element) {
        // Fase 8B.2: estructura estatica creada por DOM; el mensaje va como texto.
        const box = document.createElement('div');
        box.className = 'alert alert-danger m-3';
        const icon = document.createElement('i');
        icon.className = 'fas fa-exclamation-triangle';
        box.appendChild(icon);
        box.appendChild(document.createTextNode(' ' + String(errorMessage ?? '')));
        element.replaceChildren(box);
    }
}

// Exportar API_BASE_URL como variable global para compatibilidad
const API_BASE_URL = CONFIG.API_BASE_URL;
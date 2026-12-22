/**
 * Alerts Page - JavaScript
 * Gestión de alertas de seguridad
 */

let allAlerts = [];
let filteredAlerts = [];
let currentAlertId = null;
let alertModal = null;
let currentPage = 1;
let pageSize = 10;

// Deep-links via URL: ?id= abre el detalle de una alerta, ?device_id= filtra por dispositivo
let deviceFilterId = null;

// Inicializar página
document.addEventListener('DOMContentLoaded', function() {
    const params = new URLSearchParams(window.location.search);
    deviceFilterId = params.get('device_id') ? parseInt(params.get('device_id')) : null;
    const alertIdParam = params.get('id');

    loadAlerts().then(() => {
        if (alertIdParam) {
            showAlertDetail(parseInt(alertIdParam));
        }
    });
    setupEventListeners();
});

// Configurar event listeners
function setupEventListeners() {
    // Enter key en búsqueda
    document.getElementById('searchInput').addEventListener('keypress', function(e) {
        if (e.key === 'Enter') {
            applyFilters();
        }
    });
}

// Cargar alertas
async function loadAlerts() {
    try {
        showLoading();
        
        const data = await apiRequest('/api/alerts/?days=365&limit=500');
        allAlerts = data.alerts || [];

        if (deviceFilterId) {
            filteredAlerts = allAlerts.filter(a => a.device_id === deviceFilterId);
            renderDeviceFilterBanner();
        } else {
            filteredAlerts = [...allAlerts];
        }

        updateStatistics();
        applyFilters(false);
        
    } catch (error) {
        console.error('Error cargando alertas:', error);
        showError('Error al cargar las alertas. Por favor, intenta de nuevo.');
    }
}

// Actualizar estadísticas — se leen del resumen del sistema (dashboard overview),
// no de la lista cargada (que tiene un máximo de 500), para que coincidan
// con la página principal. El endpoint de alertas está topado a 500 y filtra por días.
async function updateStatistics() {
    try {
        const data = await apiRequest('/api/dashboard/overview');
        const a = data.alerts || {};
        const sev = a.by_severity || {};
        document.getElementById('totalAlertsCount').textContent = a.total_active ?? 0;
        document.getElementById('criticalCount').textContent = sev.critical ?? 0;
        document.getElementById('highCount').textContent = sev.high ?? 0;
        document.getElementById('mediumCount').textContent = sev.medium ?? 0;
        document.getElementById('lowCount').textContent = sev.low ?? 0;
    } catch (e) {
        // Respaldo: contar lo que haya cargado la lista
        document.getElementById('totalAlertsCount').textContent = allAlerts.length;
        document.getElementById('criticalCount').textContent = allAlerts.filter(a => a.severity === 'critical').length;
        document.getElementById('highCount').textContent = allAlerts.filter(a => a.severity === 'high').length;
        document.getElementById('mediumCount').textContent = allAlerts.filter(a => a.severity === 'medium').length;
        document.getElementById('lowCount').textContent = allAlerts.filter(a => a.severity === 'low').length;
    }
}

// Renderizar alertas con paginacion
function renderAlerts() {
    const container = document.getElementById('alertsList');
    const badge = document.getElementById('alertsCountBadge');

    badge.textContent = filteredAlerts.length;

    if (filteredAlerts.length === 0) {
        container.innerHTML = `
            <div class="text-center p-5">
                <i class="fas fa-inbox fa-3x text-muted mb-3"></i>
                <p class="text-muted">No se encontraron alertas</p>
            </div>
        `;
        renderPagination();
        return;
    }

    const totalPages = Math.ceil(filteredAlerts.length / pageSize);
    if (currentPage > totalPages) currentPage = totalPages;
    if (currentPage < 1) currentPage = 1;

    const start = (currentPage - 1) * pageSize;
    const end = start + pageSize;
    const pageItems = filteredAlerts.slice(start, end);

    const html = pageItems.map(alert => createAlertCard(alert)).join('');
    container.innerHTML = html;
    renderPagination();
}

// Renderizar controles de paginacion
function renderPagination() {
    const container = document.getElementById('paginationControls');
    const totalItems = filteredAlerts.length;
    const totalPages = Math.ceil(totalItems / pageSize);

    if (totalItems === 0 || totalPages <= 1) {
        container.innerHTML = `<small class="text-muted">${totalItems} alertas en total</small>`;
        return;
    }

    const start = (currentPage - 1) * pageSize + 1;
    const end = Math.min(currentPage * pageSize, totalItems);

    let pagesHtml = '';
    const maxVisible = 5;
    let startPage = Math.max(1, currentPage - Math.floor(maxVisible / 2));
    let endPage = Math.min(totalPages, startPage + maxVisible - 1);
    if (endPage - startPage < maxVisible - 1) startPage = Math.max(1, endPage - maxVisible + 1);

    if (startPage > 1) {
        pagesHtml += `<li class="page-item"><a class="page-link" href="#" data-accion="goToPage" data-arg="1">1</a></li>`;
        if (startPage > 2) pagesHtml += `<li class="page-item disabled"><span class="page-link">...</span></li>`;
    }

    for (let i = startPage; i <= endPage; i++) {
        pagesHtml += `<li class="page-item ${i === currentPage ? 'active' : ''}">
            <a class="page-link" href="#" data-accion="goToPage" data-arg="${i}">${i}</a>
        </li>`;
    }

    if (endPage < totalPages) {
        if (endPage < totalPages - 1) pagesHtml += `<li class="page-item disabled"><span class="page-link">...</span></li>`;
        pagesHtml += `<li class="page-item"><a class="page-link" href="#" data-accion="goToPage" data-arg="${totalPages}">${totalPages}</a></li>`;
    }

    container.innerHTML = `
        <small class="text-muted">Mostrando ${start}-${end} de ${totalItems}</small>
        <nav>
            <ul class="pagination pagination-sm mb-0">
                <li class="page-item ${currentPage === 1 ? 'disabled' : ''}">
                    <a class="page-link" href="#" data-accion="goToPage" data-arg="${currentPage - 1}">&laquo;</a>
                </li>
                ${pagesHtml}
                <li class="page-item ${currentPage === totalPages ? 'disabled' : ''}">
                    <a class="page-link" href="#" data-accion="goToPage" data-arg="${currentPage + 1}">&raquo;</a>
                </li>
            </ul>
        </nav>
    `;
}

function goToPage(page) {
    const totalPages = Math.ceil(filteredAlerts.length / pageSize);
    if (page < 1 || page > totalPages) return;
    currentPage = page;
    renderAlerts();
    document.querySelector('.card-header').scrollIntoView({ behavior: 'smooth' });
}

function changePageSize() {
    pageSize = parseInt(document.getElementById('pageSizeSelect').value);
    currentPage = 1;
    renderAlerts();
}

const esFalsa = alert => alert.status === 'false_positive';
const haceDesde = fecha => formatAge(Math.max(0, (Date.now() - parseApiDate(fecha)) / 3600000));

// Cuántas veces se repitió y si sigue
function contarRepeticiones(alert) {
    const n = Number(alert.occurrences) || 1;
    if (n < 2) return '';
    const despues = Number((alert.metadata || {}).tras_responder) || 0;
    return `
            <div class="mb-3">
                <strong>Ha pasado ${n} veces.</strong> Empezó ${haceDesde(alert.created_at)} y la última fue ${haceDesde(alert.last_seen)}.
                ${despues ? `<div class="small text-muted">${despues} de ellas después de marcarla como falsa alarma: se anotaron aquí sin volver a avisar.</div>` : ''}
            </div>`;
}

const RESPUESTAS = {
    attack: ['Fue un ataque', 'danger', 'Queda abierta hasta que la marques como resuelta.'],
    false_alarm: ['Falsa alarma', 'secondary', 'Era algo normal: se cierra y deja de contar en el riesgo.'],
    unsure: ['No lo sé', 'outline-secondary', 'Queda abierta y sigue contando.'],
};

const horaDe = fecha => parseApiDate(fecha).toLocaleString('es', { weekday: 'long', hour: '2-digit', minute: '2-digit' });
const avisoDeSilencio = fecha => fecha
    ? ` No volverá a avisar de lo mismo hasta el ${horaDe(fecha)}, salvo que sea más del doble de intenso.` : '';

// Ya se había respondido «falsa alarma» a lo mismo
function contarFalsasAntes(alert) {
    const f = (alert.metadata || {}).falsas_antes;
    if (!f) return '';
    return `
            <div class="alert alert-${f.mas_intenso ? 'warning' : 'light border'} small">
                ${f.mas_intenso
                    ? 'Ya marcaste algo parecido como falsa alarma, pero ahora es más del doble de intenso. Míralo de nuevo.'
                    : 'Ya marcaste lo mismo como falsa alarma y ha vuelto a pasar. Si sigue siendo normal, confírmalo: cada vez tardará más en volver a avisar, hasta un día.'}
            </div>`;
}

function preguntarQueFue(alert) {
    if (!alert.can_judge) return '';
    const dada = RESPUESTAS[alert.verdict];
    return `
            <div class="p-3 border rounded mb-3">
                <div class="fw-semibold mb-1">¿Qué fue?</div>
                ${dada ? `<div class="small mb-2">Tu respuesta: <strong>${dada[0]}</strong>. ${dada[2]}${avisoDeSilencio(alert.quiet_until)}</div>` : ''}
                <div class="cambia-datos">
                    <div class="small text-muted mb-2">Piensa si alguien en casa estaba usando, instalando o actualizando el aparato a esa hora.
                        Si tienes dudas, responde «No lo sé».</div>
                    ${Object.entries(RESPUESTAS).filter(([k]) => k !== alert.verdict).map(([k, [texto, color]]) =>
                        `<button type="button" class="btn btn-sm btn-${color} me-2 mb-1" data-accion="judgeAlert" data-arg="${k}">${texto}</button>`).join('')}
                </div>
            </div>`;
}

// Crear tarjeta de alerta
function createAlertCard(alert) {
    const severityConfig = getSeverityConfig(alert.severity);
    const severityClass = severityConfig.badge;
    const severityIcon = severityConfig.icon;
    const severityText = severityConfig.textClass;
    // El icono se pinta con el hex de la severidad: text-light (nivel "info")
    // sería invisible sobre el fondo blanco de la tarjeta.
    const severityColor = severityConfig.color;
    const typeLabel = sanitize(getTypeLabel(alert.type));
    const ageText = formatAge(alert.age_hours);
    
    return `
        <div class="alert-card border-start border-4 p-3 mb-2"
             style="cursor: pointer; border-left-color: ${severityColor} !important;"
             data-accion="showAlertDetail" data-arg="${alert.id}">
            <div class="row align-items-center">
                <div class="col-auto">
                    <i class="fas ${severityIcon} fa-2x" style="color: ${severityColor}"></i>
                </div>
                <div class="col">
                    <div class="d-flex justify-content-between align-items-start">
                        <div>
                            <h6 class="mb-1">
                                ${sanitize(alert.title)}
                                ${!alert.acknowledged ? '<span class="badge bg-warning text-dark ms-2">Nueva</span>' : ''}
                                ${alert.ongoing ? '<span class="badge bg-danger ms-2">Reciente</span>' : ''}
                                ${esFalsa(alert) ? '<span class="badge bg-secondary ms-2">Falsa alarma</span>'
                                    : alert.resolved ? '<span class="badge bg-success ms-2">Resuelta</span>' : ''}
                            </h6>
                            <p class="text-muted small mb-1">${sanitize(friendlyPreview(alert))}</p>
                            <div class="small text-muted">
                                <span class="badge bg-${severityClass} ${severityText} me-2">${getSeverityLabel(alert.severity)}</span>
                                <span class="badge bg-secondary me-2">${typeLabel}</span>
                                ${alert.device_hostname ? `<i class="fas fa-microchip me-1"></i>${sanitize(alert.device_hostname)}` : ''}
                                <span class="ms-3"><i class="fas fa-clock me-1"></i>${ageText}</span>
                                ${Number(alert.occurrences) > 1 ? `<span class="ms-3"><i class="fas fa-repeat me-1"></i>${Number(alert.occurrences)} veces, la última ${haceDesde(alert.last_seen)}</span>` : ''}
                            </div>
                        </div>
                        <div class="text-end">
                            <div class="badge bg-light text-dark">
                                Prioridad: ${sanitize(alert.priority)}
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    `;
}

// Mostrar detalle de alerta
async function showAlertDetail(alertId) {
    currentAlertId = alertId;
    
    try {
        const alert = await apiRequest(`/api/alerts/${alertId}`);
        
        const severityConfig = getSeverityConfig(alert.severity);
        const severityClass = severityConfig.badge;
        const severityIcon = severityConfig.icon;
        const severityText = severityConfig.textClass;
        const typeLabel = sanitize(getTypeLabel(alert.type));
        const friendly = buildFriendlyDescription(alert);
        // Mismo hex que la insignia de esta severidad (antes era un mapa aparte
        // con un amarillo distinto, #f0ad4e, que no coincidía con bg-warning).
        const accent = severityConfig.color;

        const content = `
            <div class="alert alert-${severityClass} border-${severityClass}">
                <div class="d-flex align-items-center">
                    <i class="fas ${severityIcon} fa-2x me-3"></i>
                    <div>
                        <h5 class="mb-0">${sanitize(alert.title)}</h5>
                        <small>ID: ${alert.id} | Creada: ${parseApiDate(alert.created_at).toLocaleString('es')}</small>
                    </div>
                </div>
            </div>
            
            <div class="row mb-3">
                <div class="col-md-6">
                    <strong>Severidad:</strong>
                    <span class="badge bg-${severityClass} ${severityText} ms-2">${severityConfig.shortLabel}</span>
                </div>
                <div class="col-md-6">
                    <strong>Tipo:</strong>
                    <span class="badge bg-secondary ms-2">${typeLabel}</span>
                </div>
            </div>
            
            <div class="row mb-3">
                <div class="col-md-6">
                    <strong>Prioridad:</strong> ${sanitize(alert.priority)}/100
                </div>
                <div class="col-md-6">
                    <strong>Estado:</strong>
                    ${esFalsa(alert) ? '<span class="badge bg-secondary">Falsa alarma</span>' :
                      alert.resolved ? '<span class="badge bg-success">Resuelta</span>' : 
                      alert.acknowledged ? '<span class="badge bg-info">Vista</span>' : 
                      '<span class="badge bg-warning text-dark">Pendiente</span>'}
                </div>
            </div>
            
            ${(alert.device && alert.device.hostname) ? `
            <div class="mb-3">
                <strong>Dispositivo Afectado:</strong>
                <div class="mt-2 p-2 bg-light rounded">
                    <i class="fas fa-microchip me-2"></i>${sanitize(alert.device.hostname)}
                    ${alert.device_id ? ` (ID: ${alert.device_id})` : ''}
                </div>
            </div>
            ` : ''}
            
            ${contarRepeticiones(alert)}

            <div class="mb-3">
                <strong>Descripción:</strong>
                ${friendly ? `
                <div class="p-3 rounded mt-2" style="background:#f8f9fa;border-left:4px solid ${accent};">
                    <div class="${friendly.meaning || friendly.action ? 'mb-3' : 'mb-0'}">
                        <div class="fw-semibold mb-1"><i class="fas fa-magnifying-glass text-primary me-2"></i>¿Qué ocurrió?</div>
                        <div>${friendly.what}</div>
                    </div>
                    ${friendly.meaning ? `
                    <div class="${friendly.action ? 'mb-3' : 'mb-0'}">
                        <div class="fw-semibold mb-1"><i class="fas fa-lightbulb text-warning me-2"></i>¿Qué significa?</div>
                        <div>${friendly.meaning}</div>
                    </div>` : ''}
                    ${friendly.action ? `
                    <div class="mb-0">
                        <div class="fw-semibold mb-1"><i class="fas fa-shield-halved text-success me-2"></i>¿Qué puedes hacer?</div>
                        <div>${friendly.action}</div>
                    </div>` : ''}
                </div>
                ` : `
                <p class="mt-2" style="white-space:pre-line;">${sanitize(alert.description)}</p>
                `}
            </div>
            
            ${contarFalsasAntes(alert)}
            ${preguntarQueFue(alert)}

            ${alert.acknowledged && !alert.resolved ? `
            <div class="alert alert-info">
                <i class="fas fa-check-circle me-2"></i>
                Vista el ${parseApiDate(alert.acknowledged_at).toLocaleString('es')}
                ${alert.acknowledged_by ? ` por ${sanitize(alert.acknowledged_by)}` : ''}
            </div>
            ` : ''}
            
            ${alert.resolved ? `
            <div class="alert alert-success">
                <i class="fas fa-check-double me-2"></i>
                Cerrada el ${parseApiDate(alert.resolved_at).toLocaleString('es')}
                ${alert.resolved_by ? ` por ${sanitize(alert.resolved_by)}` : ''}
            </div>
            ` : ''}
        `;
        
        document.getElementById('alertDetailContent').innerHTML = content;

        // Habilitar/deshabilitar botones segun estado
        const btnAck = document.getElementById('btnAcknowledge');
        const btnResolve = document.getElementById('btnResolve');
        if (btnAck) {
            btnAck.disabled = alert.acknowledged || alert.resolved;
        }
        if (btnResolve) {
            btnResolve.disabled = alert.resolved;
        }

        const modalEl = document.getElementById('alertDetailModal');
        if (!alertModal) {
            alertModal = new bootstrap.Modal(modalEl);
        }
        alertModal.show();
        
    } catch (error) {
        console.error('Error cargando detalle de alerta:', error);
        showError('Error al cargar el detalle de la alerta');
    }
}

// Reconocer alerta
async function acknowledgeAlert() {
    if (!currentAlertId) return;

    try {
        await apiRequest(`/api/alerts/${currentAlertId}/acknowledge`, {
            method: 'POST',
            body: JSON.stringify({ notes: 'Reconocida desde el panel web' })
        });

        showSuccess('Alerta marcada como vista');

        // Cerrar modal y recargar
        if (alertModal) alertModal.hide();
        loadAlerts();

    } catch (error) {
        console.error('Error reconociendo alerta:', error);
        showError('No se pudo marcar como vista: ' + error.message);
    }
}

// Resolver alerta
async function resolveAlert() {
    if (!currentAlertId) return;

    try {
        await apiRequest(`/api/alerts/${currentAlertId}/resolve`, {
            method: 'POST',
            body: JSON.stringify({ resolution_notes: 'Resuelta desde el panel web' })
        });

        showSuccess('Alerta resuelta exitosamente');

        // Cerrar modal y recargar
        if (alertModal) alertModal.hide();
        loadAlerts();

    } catch (error) {
        console.error('Error resolviendo alerta:', error);
        showError('Error al resolver la alerta: ' + error.message);
    }
}

// Responder qué fue
async function judgeAlert(respuesta) {
    if (!currentAlertId) return;
    try {
        const r = await apiRequest(`/api/alerts/${currentAlertId}/verdict`, {
            method: 'POST',
            body: JSON.stringify({ verdict: respuesta })
        });
        showSuccess('Respuesta guardada. ' + RESPUESTAS[respuesta][2] + avisoDeSilencio(r.quiet_until));
        if (alertModal) alertModal.hide();
        loadAlerts();
    } catch (error) {
        showError('No se pudo guardar la respuesta: ' + error.message);
    }
}

// Aplicar filtros
function applyFilters(desdeElPrincipio = true) {
    const severity = document.getElementById('severityFilter').value;
    const type = document.getElementById('typeFilter').value;
    const status = document.getElementById('statusFilter').value;
    const search = document.getElementById('searchInput').value.toLowerCase();
    
    if (desdeElPrincipio !== false) currentPage = 1;
    filteredAlerts = allAlerts.filter(alert => {
        // Filtro por dispositivo (deep-link ?device_id=)
        if (deviceFilterId && alert.device_id !== deviceFilterId) return false;

        // Filtro de severidad
        if (severity && alert.severity !== severity) return false;
        
        // Filtro de tipo
        if (type && alert.type !== type) return false;
        
        // Filtro de estado
        if (status === 'active' && (alert.acknowledged || alert.resolved)) return false;
        if (status === 'acknowledged' && (!alert.acknowledged || alert.resolved)) return false;
        if (status === 'resolved' && (!alert.resolved || esFalsa(alert))) return false;
        if (status === 'false_alarm' && !esFalsa(alert)) return false;
        
        // Búsqueda de texto
        if (search) {
            const searchText = `${alert.title} ${alert.description} ${alert.device_hostname || ''}`.toLowerCase();
            if (!searchText.includes(search)) return false;
        }
        
        return true;
    });
    
    renderAlerts();
}

// Limpiar filtros (incluye el filtro por dispositivo del deep-link)
function clearFilters() {
    document.getElementById('severityFilter').value = '';
    document.getElementById('typeFilter').value = '';
    document.getElementById('statusFilter').value = '';
    document.getElementById('searchInput').value = '';

    deviceFilterId = null;
    const banner = document.getElementById('deviceFilterBanner');
    if (banner) banner.innerHTML = '';

    currentPage = 1;
    filteredAlerts = [...allAlerts];
    renderAlerts();
}

// Banner informativo del filtro por dispositivo activo
function renderDeviceFilterBanner() {
    const container = document.getElementById('deviceFilterBanner');
    if (!container) return;

    const hostname = filteredAlerts.length > 0 && filteredAlerts[0].device_hostname
        ? filteredAlerts[0].device_hostname
        : `dispositivo #${deviceFilterId}`;

    container.innerHTML = `
        <div class="alert alert-info d-flex justify-content-between align-items-center mb-4">
            <span>
                <i class="fas fa-filter me-2"></i>
                Mostrando <strong>${filteredAlerts.length}</strong> alerta${filteredAlerts.length !== 1 ? 's' : ''} de
                <strong>${sanitize(hostname)}</strong>
            </span>
            <a href="alerts.html" class="btn btn-sm btn-outline-secondary">
                <i class="fas fa-times me-1"></i>Quitar filtro
            </a>
        </div>
    `;
}

// Refrescar alertas
function refreshAlerts() {
    loadAlerts();
}

// Utilidades
// ── Descripción amigable para el hogar (traduce la jerga técnica) ────────────
// Traduce el tipo de ataque (categoría técnica del modelo) a lenguaje sencillo.
function explainAttackType(type) {
    const map = {
        // Familias del modelo actual (v4-c)
        'dos_ddos': 'El dispositivo está recibiendo o enviando muchísimas conexiones, como cuando se intenta saturar un aparato o un servicio de internet.',
        'exploit_injection': 'Alguien intentó aprovechar una falla de seguridad del dispositivo para entrar en él.',
        'bruteforce': 'Alguien estaría probando muchas contraseñas seguidas para entrar en el dispositivo.',
        'spoofing_mitm': 'Un equipo de la red estaría haciéndose pasar por otro para ver o cambiar lo que envía el dispositivo.',
        'ataque desconocido': 'El tráfico no se parece al uso normal, pero el sistema no sabe de qué tipo es. Puede ser un ataque o algo inofensivo, como una actualización.',
        // Nombres de versiones anteriores
        'okiru': 'Alguien intentó tomar el control del dispositivo para sumarlo a una red de equipos infectados (una "botnet") y usarlo sin tu permiso.',
        'ddos_dos': 'El dispositivo mostró señales de estar siendo usado para saturar o atacar servicios en internet.',
        'c&c-heartbeat': 'El dispositivo estaría comunicándose en secreto con un servidor controlado por un atacante, algo típico de los programas maliciosos.',
        'malware_c2': 'El dispositivo estaría comunicándose con el servidor de control de un atacante, algo típico de los programas maliciosos (malware).',
        'exploitation': 'Alguien intentó aprovechar una falla de seguridad del dispositivo para entrar en él.',
        'reconnaissance': 'Alguien estaría explorando tu red para descubrir tus dispositivos y sus puntos débiles, normalmente como paso previo a un ataque.',
        'fuzzing': 'Se detectaron intentos de provocar fallos en el dispositivo enviándole datos extraños o malformados.',
        'attack': 'Se detectó actividad propia de un ataque en la red del dispositivo.'
    };
    return map[(type || '').toLowerCase()] ||
        'Se detectó tráfico de red con un comportamiento sospechoso, distinto al uso normal del dispositivo.';
}

// Traduce la acción recomendada por el agente a una recomendación práctica.
function explainAction(action) {
    const map = {
        'monitor': 'Por ahora no necesitas hacer nada. Mantén el dispositivo en observación por si el aviso se repite.',
        'rate_limit': 'Conviene limitar temporalmente la conexión del dispositivo para contener la actividad mientras lo revisas.',
        'isolate': 'Te recomendamos aislar el dispositivo del resto de la red para proteger tus otros equipos.',
        'block': 'Te recomendamos bloquear la conexión del dispositivo (desconectarlo de internet) hasta comprobar que está bien.',
        'block_and_scan': 'Te recomendamos desconectar el dispositivo y revisarlo: reinícialo, actualiza su software y, si el aviso continúa, restablécelo de fábrica.'
    };
    return map[(action || '').toLowerCase()] || null;
}

// Construye un resumen en lenguaje sencillo a partir de los datos estructurados
// de la alerta. Devuelve null si no es una alerta de tráfico ML (se muestra tal cual).
function buildFriendlyDescription(alert) {
    const meta = alert.metadata || {};
    const hostname = alert.device && alert.device.hostname;
    const deviceName = hostname
        ? `"${sanitize(hostname)}"`
        : 'uno de tus dispositivos';

    // Alerta de patrón/correlación (una misma amenaza que se repite muchas veces)
    if (meta.pattern_type && typeof meta.alert_count === 'number') {
        const horas = sanitize(meta.time_window_hours || 24);
        return {
            what: `El dispositivo ${deviceName} generó ${meta.alert_count} avisos de seguridad en las últimas ${horas} horas.`,
            meaning: 'Que una misma amenaza se repita muchas veces en poco tiempo suele indicar un ataque coordinado o un dispositivo ya comprometido.',
            action: 'Te recomendamos revisar el dispositivo cuanto antes y, si el problema continúa, aislarlo de la red.'
        };
    }

    // Alerta de vulnerabilidad (correlación CVE): coincidencia ≠ aplicabilidad comprobada
    if (meta.cve_id) {
        const comprobada = meta.aplicabilidad_comprobada === true;
        const cvss = typeof meta.cvss_score === 'number' ? meta.cvss_score.toFixed(1) : null;
        return {
            what: `Una falla de seguridad publicada (${sanitize(meta.cve_id)}) coincide con el fabricante y el modelo de ${deviceName}.`,
            meaning: (comprobada
                ? 'La versión de software del aparato está entre las afectadas.'
                : 'No se pudo comprobar la versión de software del aparato, así que es una posible coincidencia: puede que no le afecte.')
                + (cvss ? ` Su gravedad publicada es ${cvss} de 10; mide lo seria que es la falla en general, no el riesgo en tu casa.` : ''),
            action: 'Revisa la versión de software del aparato y si el fabricante tiene una actualización. Si la falla le afecta y no hay actualización, aíslalo del resto de la red.'
        };
    }

    const attackTypes = meta.attack_types || {};
    const rec = meta.recommendation || meta.dqn_decision;   // dqn_decision: alertas anteriores a v4-c
    const isML = Object.keys(attackTypes).length > 0 || rec ||
                 (typeof meta.source === 'string' && meta.source.startsWith('ml_traffic'));
    if (!isML) return null;

    // ¿Qué ocurrió?
    let what;
    const total = meta.total_flows;
    const mal = meta.malicious_count;
    if (typeof total === 'number' && typeof mal === 'number') {
        const conexiones = total === 1 ? 'conexión de red' : 'conexiones de red';
        const sospechosas = mal === 1 ? 'mostró' : 'mostraron';
        what = `Revisamos ${total.toLocaleString('es')} ${conexiones} del dispositivo ${deviceName} y ${mal.toLocaleString('es')} ${sospechosas} señales de actividad sospechosa.`;
    } else {
        what = `Detectamos actividad de red sospechosa en el dispositivo ${deviceName}.`;
    }

    // ¿Qué significa? (tipo de ataque predominante)
    const primary = Object.keys(attackTypes).length
        ? Object.entries(attackTypes).sort((a, b) => b[1] - a[1])[0][0]
        : null;
    const meaning = primary ? explainAttackType(primary) : null;

    // ¿Qué puedes hacer? (acción recomendada)
    const action = rec ? explainAction(rec.action) : null;

    return { what, meaning, action };
}

// Resumen de una sola línea para la lista (segunda línea de cada tarjeta).
// Reutiliza la versión amigable; si no aplica, muestra la descripción original.
function friendlyPreview(alert) {
    const f = buildFriendlyDescription(alert);
    if (f) return f.meaning || f.what;
    return alert.description || '';
}

// Color, icono y etiqueta de severidad salen de SEVERITY_CONFIG (config.js),
// la misma fuente que usan el gráfico y la lista de alertas del dashboard.
// No duplicar los mapas aquí: si se separan, el mismo nivel de severidad
// termina de un color en una página y de otro en la siguiente.
function getSeverityClass(severity) {
    return getSeverityConfig(severity).badge;
}

function getSeverityIcon(severity) {
    return getSeverityConfig(severity).icon;
}

// Etiqueta en español y en mayúsculas para las insignias. La API devuelve la
// severidad en inglés (critical/high/...); aquí solo se traduce lo que ve el
// usuario, el valor interno no cambia.
function getSeverityLabel(severity) {
    return getSeverityConfig(severity).shortLabel;
}

function getTypeLabel(type) {
    const labels = {
        'malicious_traffic': 'Tráfico Malicioso',
        'anomaly_detected': 'Anomalía Detectada',
        'vulnerability_found': 'Vulnerabilidad',
        'suspicious_behavior': 'Comportamiento Sospechoso',
        'device_compromised': 'Dispositivo Comprometido',
        'policy_violation': 'Violación de Política'
    };
    return labels[type] || type;
}

function formatAge(hours) {
    if (hours < 1) {
        return hace(Math.round(hours * 60), 'minuto', 'minutos');
    } else if (hours < 24) {
        return hace(Math.round(hours), 'hora', 'horas');
    } else {
        return hace(Math.round(hours / 24), 'día', 'días');
    }
}

function showLoading() {
    document.getElementById('alertsList').innerHTML = `
        <div class="text-center p-5">
            <div class="spinner-border text-primary" role="status">
                <span class="visually-hidden">Cargando...</span>
            </div>
            <p class="mt-3 text-muted">Cargando alertas...</p>
        </div>
    `;
}

function showError(message) {
    document.getElementById('alertsList').innerHTML = `
        <div class="alert alert-danger m-3">
            <i class="fas fa-exclamation-triangle me-2"></i><span data-msg></span>
        </div>
    `;
    // Fase 8B.2: el mensaje se inserta como texto, no como HTML.
    const _t = document.getElementById('alertsList').querySelector('[data-msg]');
    if (_t) _t.textContent = String(message ?? '');
}

function showSuccess(message) {
    // Crear toast de éxito
    const toast = document.createElement('div');
    toast.className = 'toast align-items-center text-white bg-success border-0 position-fixed top-0 end-0 m-3';
    toast.setAttribute('role', 'alert');
    toast.style.zIndex = '9999';
    toast.innerHTML = `
        <div class="d-flex">
            <div class="toast-body">
                <i class="fas fa-check-circle me-2"></i><span data-msg></span>
            </div>
            <button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast"></button>
        </div>
    `;
    document.body.appendChild(toast);
    const bsToast = new bootstrap.Toast(toast, { autohide: false });
    bsToast.show();
    setTimeout(() => toast.remove(), message.length > 80 ? 8000 : 3000);
    // Fase 8B.2: mensaje como texto.
    const _s = toast.querySelector('[data-msg]');
    if (_s) _s.textContent = String(message ?? '');
}

registrarAcciones({ acknowledgeAlert, judgeAlert, applyFilters, changePageSize, clearFilters, goToPage, refreshAlerts, resolveAlert, showAlertDetail });

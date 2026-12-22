/**
 * Devices Page - JavaScript
 * Gestión de dispositivos IoT
 */

let allDevices = [];
let filteredDevices = [];
let currentDeviceId = null;

// Filtro por CVE via parámetro URL (?cve_id=CVE-XXXX-YYYY), deep-link desde vulnerabilidades
let cveFilter = null;
let cveDeviceIds = null;  // Set de IDs afectados por la CVE (se compone con los demás filtros)

// Inicializar página
document.addEventListener('DOMContentLoaded', function() {
    const params = new URLSearchParams(window.location.search);
    cveFilter = params.get('cve_id');
    loadDevices();
    setupEventListeners();
    setInterval(actualizarSolo, 5000);
});

// Configurar event listeners
function setupEventListeners() {
    document.getElementById('searchInput').addEventListener('keypress', function(e) {
        if (e.key === 'Enter') {
            applyFilters();
        }
    });
}

// Cargar dispositivos
async function loadDevices() {
    try {
        showLoading();
        
        const data = await apiRequest('/api/devices?limit=500');
        allDevices = data.devices || [];

        if (cveFilter) {
            await applyCveFilter();
        } else {
            filteredDevices = [...allDevices];
        }

        ultimaRespuesta = JSON.stringify(allDevices);
        updateStatistics();
        renderPorConfirmar();
        renderDevices();

    } catch (error) {
        console.error('Error cargando dispositivos:', error);
        showError('Error al cargar los dispositivos. Por favor, intenta de nuevo.');
    }
}

// Los aparatos nuevos aparecen solos: se pregunta cada 5 s y solo se redibuja si
// algo cambió, sin tocar los filtros ni molestar con una ventana abierta.
let ultimaRespuesta = '';
async function actualizarSolo() {
    if (document.hidden || document.querySelector('.modal.show') || !ultimaRespuesta) return;
    try {
        const data = await apiRequest('/api/devices?limit=500');
        const texto = JSON.stringify(data.devices || []);
        if (texto === ultimaRespuesta || document.querySelector('.modal.show')) return;
        ultimaRespuesta = texto;
        allDevices = data.devices || [];
        updateStatistics();
        renderPorConfirmar();
        applyFilters();
    } catch (e) {
        // Sin respuesta: se deja lo que había y se vuelve a intentar.
    }
}

const pendiente = d => d.recognition?.estado === 'por_confirmar';

// Aviso «¿Los reconoces?»
function renderPorConfirmar() {
    const lista = allDevices.filter(pendiente);
    const caja = document.getElementById('porConfirmar');
    caja.innerHTML = !lista.length ? '' : `
        <div class="card border-primary shadow-sm mb-4">
            <div class="card-body">
                <h5 class="mb-1"><i class="fas fa-question-circle text-primary me-2"></i>${lista.length === 1
                    ? 'Hay un aparato nuevo en tu red' : `Hay ${lista.length} aparatos nuevos en tu red`}</h5>
                <p class="text-muted mb-2">¿Lo${lista.length === 1 ? '' : 's'} reconoces? Los datos son una propuesta: puedes corregirlos.</p>
                ${lista.map(d => `
                <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 border-top py-2">
                    <div>
                        <i class="fas ${getDeviceTypeIcon(d.device_type)} me-2"></i><strong>${sanitize(d.hostname)}</strong>
                        ${etiquetaSimulado(d)}
                        <div class="small text-muted">${sanitize(d.ip_address || 'sin IP')}${d.recognition.motivos?.length
                            ? ' · ' + sanitize(d.recognition.motivos.join('; ')) : ''}</div>
                    </div>
                    <div class="cambia-datos">
                        <button class="btn btn-sm btn-success" data-accion="loReconozco" data-arg="${d.id}">Sí, es de casa</button>
                        <button class="btn btn-sm btn-outline-primary" data-accion="corregir" data-arg="${d.id}">Corregir</button>
                        <button class="btn btn-sm btn-outline-danger" data-accion="noLoReconozco" data-arg="${d.id}">No lo reconozco</button>
                    </div>
                </div>`).join('')}
            </div>
        </div>`;
}

function etiquetaSimulado(d) {
    return d.recognition?.simulado ? '<span class="badge bg-info text-dark">Simulado</span>' : '';
}

function etiquetaReconocimiento(d) {
    if (pendiente(d)) return '<span class="badge bg-primary">Por confirmar</span>';
    return d.recognition?.estado === 'desconocido' ? '<span class="badge bg-danger">Desconocido</span>' : '';
}

function estadoBusqueda(d) {
    const e = d.recognition?.busqueda?.estado;
    const porComprobar = d.possible_vulnerabilities;
    if (e === 'buscando') return '<i class="fas fa-spinner fa-spin me-1"></i>Buscando fallas conocidas…';
    if (e === 'sin_conexion') return 'No se pudieron buscar sus fallas. Se volverá a intentar.';
    if (porComprobar) return `<i class="fas fa-search me-1"></i>${porComprobar} falla${porComprobar === 1 ? '' : 's'} posible${porComprobar === 1 ? '' : 's'} por comprobar`;
    return d.recognition && !d.model ? 'Sin modelo no se pueden buscar sus fallas.' : '';
}

async function responderReconocimiento(id, datos) {
    await apiRequest(`/api/devices/${id}/recognize`, { method: 'POST', body: JSON.stringify(datos) });
    await loadDevices();
}

async function loReconozco(id) {
    try { await responderReconocimiento(id, { reconocido: true }); } catch (e) { showError(e.message); }
}

async function noLoReconozco(id) {
    try { await responderReconocimiento(id, { reconocido: false }); } catch (e) { showError(e.message); }
}

async function yaEstaAlDia(id) {
    try {
        await apiRequest(`/api/devices/${id}/up-to-date`, { method: 'POST', body: '{}' });
        bootstrap.Modal.getInstance(document.getElementById('deviceDetailModal')).hide();
        await loadDevices();
    } catch (e) { showError(e.message); }
}

// Una misma ventana para corregir un aparato y para añadir uno a mano.
let editando = null;
function abrirFicha(d) {
    editando = d ? d.id : null;
    document.getElementById('fichaTitulo').textContent = d ? 'Datos del aparato' : 'Añadir un aparato';
    document.getElementById('fichaNombre').value = d?.hostname || '';
    document.getElementById('fichaMarca').value = d?.manufacturer || '';
    document.getElementById('fichaModelo').value = d?.model || '';
    document.getElementById('fichaVersion').value = d?.firmware_version || '';
    const tipo = document.getElementById('fichaTipo');
    tipo.innerHTML = Object.entries(TIPOS_DISPOSITIVO).map(([k, v]) => `<option value="${k}">${v}</option>`).join('');
    tipo.value = d && TIPOS_DISPOSITIVO[d.device_type] ? d.device_type : 'unknown';
    document.getElementById('fichaIp').value = d?.ip_address || '';
    document.getElementById('fichaIp').disabled = Boolean(d);
    document.getElementById('fichaError').textContent = '';
    bootstrap.Modal.getOrCreateInstance(document.getElementById('fichaModal')).show();
}
const corregir = id => abrirFicha(allDevices.find(d => d.id === id));
const anadirAparato = () => abrirFicha(null);
function editarDetalle() {
    const detalle = document.getElementById('deviceDetailModal');
    detalle.addEventListener('hidden.bs.modal', () => corregir(currentDeviceId), { once: true });
    bootstrap.Modal.getInstance(detalle).hide();
}

async function guardarFicha() {
    const v = id => document.getElementById(id).value.trim();
    const error = document.getElementById('fichaError');
    const datos = { name: v('fichaNombre'), device_type: v('fichaTipo'), manufacturer: v('fichaMarca'), model: v('fichaModelo'), firmware_version: v('fichaVersion') };
    if (!datos.name) { error.textContent = 'Escribe un nombre.'; return; }
    if (editando === null && !v('fichaIp')) { error.textContent = 'Escribe la dirección IP.'; return; }
    try {
        if (editando === null) {
            await apiRequest('/api/devices/', { method: 'POST', body: JSON.stringify({ ...datos, ip_address: v('fichaIp') }) });
            await loadDevices();
        } else {
            await responderReconocimiento(editando, { ...datos, reconocido: true });
        }
        bootstrap.Modal.getInstance(document.getElementById('fichaModal')).hide();
    } catch (e) {
        error.textContent = e.message;
    }
}

// Filtrar el grid a los dispositivos afectados por la CVE del parámetro URL
async function applyCveFilter() {
    try {
        const affected = await apiRequest(CONFIG.API_ENDPOINTS.vulnerabilities.affectedDevices(cveFilter));
        cveDeviceIds = new Set(affected.map(d => d.device_id));
        filteredDevices = allDevices.filter(d => cveDeviceIds.has(d.id));
        renderCveFilterBanner(filteredDevices.length);
    } catch (error) {
        console.error('Error aplicando filtro por CVE:', error);
        filteredDevices = [...allDevices];
        renderCveFilterBanner(null);
    }
}

// Banner informativo del filtro por CVE activo
function renderCveFilterBanner(count) {
    const container = document.getElementById('cveFilterBanner');
    if (!container) return;

    if (count === null) {
        container.innerHTML = `
            <div class="alert alert-warning d-flex justify-content-between align-items-center mb-4">
                <span><i class="fas fa-exclamation-triangle me-2"></i>No se pudo aplicar el filtro por <strong>${sanitize(cveFilter)}</strong>. Mostrando todos los dispositivos.</span>
                <a href="devices.html" class="btn btn-sm btn-outline-secondary">Cerrar</a>
            </div>
        `;
        return;
    }

    container.innerHTML = `
        <div class="alert alert-info d-flex justify-content-between align-items-center mb-4">
            <span>
                <i class="fas fa-filter me-2"></i>
                Mostrando <strong>${count}</strong> dispositivo${count !== 1 ? 's' : ''} afectado${count !== 1 ? 's' : ''} por
                <strong>${sanitize(cveFilter)}</strong>
            </span>
            <a href="devices.html" class="btn btn-sm btn-outline-secondary">
                <i class="fas fa-times me-1"></i>Quitar filtro
            </a>
        </div>
    `;
}

// Actualizar estadísticas
function updateStatistics() {
    const stats = {
        total: allDevices.length,
        active: allDevices.filter(d => (d.status || '').toUpperCase() === 'ACTIVE').length,
        withVulns: allDevices.filter(d => d.open_vulnerabilities > 0).length,
        atRisk: allDevices.filter(d => d.risk_score >= 70).length
    };
    
    document.getElementById('totalDevicesCount').textContent = stats.total;
    document.getElementById('activeCount').textContent = stats.active;
    document.getElementById('vulnCount').textContent = stats.withVulns;
    document.getElementById('riskCount').textContent = stats.atRisk;
}

// Renderizar dispositivos
function renderDevices() {
    const container = document.getElementById('devicesGrid');
    
    if (filteredDevices.length === 0) {
        container.innerHTML = `
            <div class="col-12 text-center p-5">
                <i class="fas fa-inbox fa-3x text-muted mb-3"></i>
                <p class="text-muted">No se encontraron dispositivos</p>
            </div>
        `;
        return;
    }
    
    const html = filteredDevices.map(device => createDeviceCard(device)).join('');
    container.innerHTML = html;
}

// Crear tarjeta de dispositivo
function createDeviceCard(device) {
    const healthClass = getHealthClass(device.health_status);
    const healthIcon = getHealthIcon(device.health_status);
    const statusBadge = getStatusBadge(device.status);
    const riskColor = getRiskColor(device.risk_score);
    
    return `
        <div class="col-md-6 col-lg-4 mb-3">
            <div class="card border-0 shadow-sm h-100" style="cursor: pointer;" data-accion="showDeviceDetail" data-arg="${device.id}">
                <div class="card-body">
                    <div class="d-flex justify-content-between align-items-start mb-3">
                        <div>
                            <h5 class="card-title mb-1">
                                <i class="fas fa-microchip me-2"></i>${sanitize(device.hostname)}
                            </h5>
                            <small class="text-muted">${sanitize(device.ip_address)}</small>
                            <div>${etiquetaReconocimiento(device)} ${etiquetaSimulado(device)}</div>
                        </div>
                        <div>
                            ${statusBadge}
                        </div>
                    </div>
                    
                    <div class="mb-3">
                        <div class="d-flex justify-content-between align-items-center mb-2">
                            <span class="small text-muted">Estado de Salud</span>
                            <span class="badge bg-${healthClass}">
                                <i class="fas ${healthIcon} me-1"></i>${getHealthLabel(device.health_status)}
                            </span>
                        </div>
                        <div class="d-flex justify-content-between align-items-center mb-2">
                            <span class="small text-muted">Nivel de riesgo</span>
                            <span class="badge" style="background-color: ${riskColor}">
                                ${sanitize(device.risk_score)}/100
                            </span>
                        </div>
                    </div>
                    
                    <div class="row text-center">
                        <div class="col-4">
                            <div class="small text-muted">Alertas</div>
                            <div class="h5 mb-0 ${device.active_alerts > 0 ? 'text-danger' : 'text-muted'}">
                                ${device.active_alerts}
                            </div>
                        </div>
                        <div class="col-4">
                            <div class="small text-muted">Fallas</div>
                            <div class="h5 mb-0 ${device.open_vulnerabilities > 0 ? 'text-warning' : 'text-muted'}">
                                ${device.open_vulnerabilities}
                            </div>
                        </div>
                        <div class="col-4">
                            <div class="small text-muted">Tipo</div>
                            <div class="h6 mb-0 text-muted">
                                <i class="fas ${getDeviceTypeIcon(device.device_type)}"></i>
                            </div>
                        </div>
                    </div>
                    
                    ${estadoBusqueda(device) ? `<div class="mt-3 text-center small text-muted">${estadoBusqueda(device)}</div>` : ''}
                    ${device.last_seen ? `
                    <div class="mt-3 text-center">
                        <small class="text-muted">
                            <i class="fas fa-clock me-1"></i>
                            Última conexión: ${formatLastSeen(device.last_seen)}
                        </small>
                    </div>
                    ` : ''}
                </div>
            </div>
        </div>
    `;
}

// Mostrar detalle de dispositivo
async function showDeviceDetail(deviceId) {
    currentDeviceId = deviceId;
    
    try {
        const device = await apiRequest(`/api/devices/${deviceId}`);
        
        const healthClass = getHealthClass(device.health_status);
        const healthIcon = getHealthIcon(device.health_status);
        const statusBadge = getStatusBadge(device.status);
        const riskColor = getRiskColor(device.risk_score);
        // El endpoint de detalle devuelve los contadores anidados en `statistics`
        const stats = device.statistics || {};
        const activeAlerts = stats.active_alerts || 0;
        const openVulns = stats.open_vulnerabilities || 0;
        const trafficAnalyzed = stats.traffic_analyses || 0;

        const content = `
            <div class="row">
                <div class="col-md-6">
                    <div class="card mb-3">
                        <div class="card-header bg-light">
                            <h6 class="mb-0"><i class="fas fa-info-circle me-2"></i>Información General</h6>
                        </div>
                        <div class="card-body">
                            <table class="table table-sm">
                                <tr>
                                    <td><strong>Nombre:</strong></td>
                                    <td>${sanitize(device.hostname)}</td>
                                </tr>
                                <tr>
                                    <td><strong>Dirección IP:</strong></td>
                                    <td>${sanitize(device.ip_address)}</td>
                                </tr>
                                <tr>
                                    <td><strong>Dirección MAC:</strong></td>
                                    <td>${sanitize(device.mac_address || 'No disponible')}</td>
                                </tr>
                                <tr>
                                    <td><strong>Tipo:</strong></td>
                                    <td>
                                        <i class="fas ${getDeviceTypeIcon(device.device_type)} me-2"></i>
                                        ${sanitize(getDeviceTypeLabel(device.device_type))}
                                    </td>
                                </tr>
                                <tr>
                                    <td><strong>Fabricante:</strong></td>
                                    <td>${sanitize(device.manufacturer || 'No disponible')}</td>
                                </tr>
                                <tr>
                                    <td><strong>Modelo:</strong></td>
                                    <td>${sanitize(device.model || 'No disponible')}</td>
                                </tr>
                                <tr>
                                    <td><strong>Versión de software:</strong></td>
                                    <td>${sanitize(device.firmware_version || 'No disponible')}</td>
                                </tr>
                                <tr>
                                    <td><strong>Estado:</strong></td>
                                    <td>${statusBadge}</td>
                                </tr>
                            </table>
                        </div>
                    </div>
                </div>
                
                <div class="col-md-6">
                    <div class="card mb-3">
                        <div class="card-header bg-light">
                            <h6 class="mb-0"><i class="fas fa-shield-alt me-2"></i>Estado de Seguridad</h6>
                        </div>
                        <div class="card-body">
                            <div class="mb-3">
                                <div class="d-flex justify-content-between align-items-center mb-2">
                                    <span>Estado de Salud:</span>
                                    <span class="badge bg-${healthClass}">
                                        <i class="fas ${healthIcon} me-1"></i>${getHealthLabel(device.health_status)}
                                    </span>
                                </div>
                                <div class="d-flex justify-content-between align-items-center mb-2">
                                    <span>Nivel de riesgo:</span>
                                    <span class="badge" style="background-color: ${riskColor}">
                                        ${sanitize(device.risk_score)}/100
                                    </span>
                                </div>
                            </div>
                            
                            <hr>
                            
                            <div class="row text-center">
                                <div class="col-4">
                                    <div class="h2 mb-0 ${activeAlerts > 0 ? 'text-danger' : 'text-muted'}">
                                        ${activeAlerts}
                                    </div>
                                    <div class="small text-muted">Alertas Activas</div>
                                </div>
                                <div class="col-4">
                                    <div class="h2 mb-0 ${openVulns > 0 ? 'text-warning' : 'text-muted'}">
                                        ${openVulns}
                                    </div>
                                    <div class="small text-muted">Fallas comprobadas</div>
                                </div>
                                <div class="col-4">
                                    <div class="h2 mb-0 text-info">
                                        ${trafficAnalyzed}
                                    </div>
                                    <div class="small text-muted">Tráfico Analizado</div>
                                </div>
                            </div>
                            
                            ${device.last_seen ? `
                            <div class="mt-3 text-center">
                                <small class="text-muted">
                                    <i class="fas fa-clock me-1"></i>
                                    Última conexión: ${parseApiDate(device.last_seen).toLocaleString('es')}
                                </small>
                            </div>
                            ` : ''}
                        </div>
                    </div>
                </div>
            </div>
            
            ${(device.reasons || []).length ? `
            <div class="card mb-3">
                <div class="card-header bg-light">
                    <h6 class="mb-0"><i class="fas fa-clipboard-check me-2"></i>Por qué y qué hacer</h6>
                </div>
                <div class="card-body">
                    <ul class="mb-0">${device.reasons.map(t => `<li>${sanitize(t)}</li>`).join('')}</ul>
                    ${(device.what_to_do || []).length ? `<hr><ol class="mb-0">${device.what_to_do.map(t => `<li>${sanitize(t)}</li>`).join('')}</ol>` : ''}
                    ${stats.possible_vulnerabilities ? `
                    <button class="btn btn-outline-success mt-3 cambia-datos" data-accion="yaEstaAlDia" data-arg="${device.id}">
                        <i class="fas fa-check me-1"></i>Ya está al día
                    </button>` : ''}
                </div>
            </div>
            ` : ''}

            ${device.description ? `
            <div class="card mb-3">
                <div class="card-header bg-light">
                    <h6 class="mb-0"><i class="fas fa-file-alt me-2"></i>Descripción</h6>
                </div>
                <div class="card-body">
                    <p class="mb-0">${sanitize(device.description)}</p>
                </div>
            </div>
            ` : ''}
        `;
        
        document.getElementById('deviceDetailContent').innerHTML = content;
        
        const modal = new bootstrap.Modal(document.getElementById('deviceDetailModal'));
        modal.show();
        
    } catch (error) {
        console.error('Error cargando detalle de dispositivo:', error);
        showError('Error al cargar el detalle del dispositivo');
    }
}

// Ver alertas del dispositivo
function viewDeviceAlerts() {
    if (currentDeviceId) {
        window.location.href = `alerts.html?device_id=${currentDeviceId}`;
    }
}

// Ver vulnerabilidades del dispositivo
function viewDeviceVulnerabilities() {
    if (currentDeviceId) {
        window.location.href = `vulnerabilities.html?device_id=${currentDeviceId}`;
    }
}

// Aplicar filtros
function applyFilters() {
    const status = document.getElementById('statusFilter').value;
    const type = document.getElementById('typeFilter').value;
    const health = document.getElementById('healthFilter').value;
    const search = document.getElementById('searchInput').value.toLowerCase();
    
    filteredDevices = allDevices.filter(device => {
        if (cveDeviceIds && !cveDeviceIds.has(device.id)) return false;
        if (status && (device.status || '').toUpperCase() !== status) return false;
        if (type && device.device_type !== type) return false;
        if (health && device.health_status !== health) return false;
        
        if (search) {
            const searchText = `${device.hostname} ${device.ip_address} ${device.manufacturer || ''} ${device.model || ''}`.toLowerCase();
            if (!searchText.includes(search)) return false;
        }
        
        return true;
    });
    
    renderDevices();
}

// Limpiar filtros (incluye el filtro por CVE del deep-link)
function clearFilters() {
    document.getElementById('statusFilter').value = '';
    document.getElementById('typeFilter').value = '';
    document.getElementById('healthFilter').value = '';
    document.getElementById('searchInput').value = '';

    cveFilter = null;
    cveDeviceIds = null;
    const banner = document.getElementById('cveFilterBanner');
    if (banner) banner.innerHTML = '';

    filteredDevices = [...allDevices];
    renderDevices();
}

// Refrescar dispositivos
function refreshDevices() {
    loadDevices();
}

// Utilidades
function getHealthClass(health) {
    const classes = {
        'HEALTHY': 'success',
        'ATTENTION': 'info',
        'WARNING': 'warning',
        'CRITICAL': 'danger'
    };
    return classes[health] || 'secondary';
}

function getHealthIcon(health) {
    const icons = {
        'HEALTHY': 'fa-check-circle',
        'ATTENTION': 'fa-info-circle',
        'WARNING': 'fa-exclamation-triangle',
        'CRITICAL': 'fa-fire'
    };
    return icons[health] || 'fa-question-circle';
}

// Etiqueta del estado de salud en español (el API lo devuelve en inglés).
function getHealthLabel(health) {
    const labels = {
        'HEALTHY': 'Sin problemas',
        'ATTENTION': 'Atención',
        'WARNING': 'Advertencia',
        'CRITICAL': 'Crítico'
    };
    return labels[health] || 'Sin datos';
}

function getStatusBadge(status) {
    const badges = {
        'ACTIVE': '<span class="badge bg-success">Activo</span>',
        'INACTIVE': '<span class="badge bg-secondary">Inactivo</span>',
        'MAINTENANCE': '<span class="badge bg-warning">Mantenimiento</span>'
    };
    return badges[(status || '').toUpperCase()] || '<span class="badge bg-secondary">Desconocido</span>';
}

function getRiskColor(score) {
    if (score >= 80) return '#dc2626';
    if (score >= 60) return '#ea580c';
    if (score >= 40) return '#f59e0b';
    return '#10b981';
}

function getDeviceTypeIcon(type) {
    const icons = {
        'camera': 'fa-video',
        'sensor': 'fa-thermometer-half',
        'router': 'fa-network-wired',
        'gateway': 'fa-server',
        'smart_device': 'fa-lightbulb',
        'thermostat': 'fa-temperature-high',
        'lock': 'fa-lock',
        'switch': 'fa-toggle-on',
        'light': 'fa-lightbulb',
        'smart_speaker': 'fa-volume-up',
        'smart_tv': 'fa-tv',
        'phone': 'fa-mobile-alt',
        'printer': 'fa-print',
        'computer': 'fa-laptop'
    };
    return icons[type] || 'fa-microchip';
}

// Nombre del tipo de dispositivo en español (el API usa claves en inglés).
const TIPOS_DISPOSITIVO = {
    'unknown': 'No lo sé', 'camera': 'Cámara', 'smart_speaker': 'Altavoz', 'smart_tv': 'Televisor',
    'light': 'Bombilla', 'switch': 'Enchufe o interruptor', 'thermostat': 'Termostato', 'lock': 'Cerradura',
    'sensor': 'Sensor', 'router': 'Router', 'gateway': 'Central del hogar', 'phone': 'Móvil',
    'computer': 'Ordenador', 'printer': 'Impresora', 'smart_device': 'Otro aparato inteligente'
};
function getDeviceTypeLabel(type) {
    if (!type || type === 'unknown') return 'Desconocido';
    return TIPOS_DISPOSITIVO[type] || type;
}

function formatLastSeen(lastSeen) {
    const date = parseApiDate(lastSeen);
    const now = new Date();
    const diffMs = now - date;
    const diffMins = Math.floor(diffMs / 60000);
    const diffHours = Math.floor(diffMs / 3600000);
    const diffDays = Math.floor(diffMs / 86400000);
    
    if (diffMins < 1) return 'Ahora';
    if (diffMins < 60) return hace(diffMins, 'minuto', 'minutos');
    if (diffHours < 24) return hace(diffHours, 'hora', 'horas');
    return hace(diffDays, 'día', 'días');
}

function showLoading() {
    document.getElementById('devicesGrid').innerHTML = `
        <div class="col-12 text-center p-5">
            <div class="spinner-border text-primary" role="status">
                <span class="visually-hidden">Cargando...</span>
            </div>
            <p class="mt-3 text-muted">Cargando dispositivos...</p>
        </div>
    `;
}

function showError(message) {
    document.getElementById('devicesGrid').innerHTML = `
        <div class="col-12">
            <div class="alert alert-danger">
                <i class="fas fa-exclamation-triangle me-2"></i><span data-msg></span>
            </div>
        </div>
    `;
    // Fase 8B.2: el mensaje se inserta como texto, no como HTML.
    const _t = document.getElementById('devicesGrid').querySelector('[data-msg]');
    if (_t) _t.textContent = String(message ?? '');
}

registrarAcciones({ yaEstaAlDia, loReconozco, noLoReconozco, corregir, anadirAparato, editarDetalle, guardarFicha, applyFilters, clearFilters, refreshDevices, showDeviceDetail, viewDeviceAlerts, viewDeviceVulnerabilities });

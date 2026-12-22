/**
 * Vulnerabilities Page - JavaScript
 * Gestión de vulnerabilidades (CVEs)
 */

let allVulnerabilities = [];
let filteredVulnerabilities = [];
let allDevices = [];
let currentCveId = null;
// Dispositivos con CVEs vinculadas (top_exposed_devices del analisis de
// exposicion). Alimenta la ventana que abre la tarjeta "Dispositivos de tu
// Hogar afectados".
let affectedDevices = [];

// Paginación (client-side sobre filteredVulnerabilities)
let currentPage = 1;
let pageSize = 10;

// Chart instances
let severityChartInstance = null;
let cvssDistChartInstance = null;
let timelineChartInstance = null;

// Inicializar página
document.addEventListener('DOMContentLoaded', async function() {
    // Deep-links via URL: ?cve= abre el detalle, ?device_id= preselecciona el filtro
    const params = new URLSearchParams(window.location.search);
    const cveParam = params.get('cve');
    const deviceParam = params.get('device_id');

    setupEventListeners();
    loadExposureAnalysis();

    await Promise.all([loadDevices(), loadVulnerabilities()]);

    if (deviceParam) {
        const select = document.getElementById('deviceFilter');
        select.value = deviceParam;
        // Solo aplicar si el dispositivo existe en el filtro
        if (select.value === deviceParam) {
            applyFilters();
        }
    }

    if (cveParam) {
        showVulnerabilityDetail(cveParam);
    }
});

// Configurar event listeners
function setupEventListeners() {
    document.getElementById('searchInput').addEventListener('keypress', function(e) {
        if (e.key === 'Enter') {
            applyFilters();
        }
    });
}

// Cargar dispositivos para el filtro
async function loadDevices() {
    try {
        const data = await apiRequest('/api/devices');
        // El endpoint puede devolver un array directamente o un objeto con propiedad devices
        allDevices = Array.isArray(data) ? data : (data.devices || []);
        populateDeviceFilter();
        
    } catch (error) {
        console.error('Error cargando dispositivos:', error);
        allDevices = []; // Asegurar que sea un array vacío en caso de error
    }
}

// Poblar filtro de dispositivos
function populateDeviceFilter() {
    const select = document.getElementById('deviceFilter');
    
    // Verificar que allDevices sea un array antes de iterar
    if (Array.isArray(allDevices) && allDevices.length > 0) {
        allDevices.forEach(device => {
            const option = document.createElement('option');
            option.value = device.id;
            option.textContent = `${device.hostname} (${device.ip_address})`;
            select.appendChild(option);
        });
    }
}

// Cargar vulnerabilidades (tabla de gestión: solo críticas y altas, según objetivo)
// Los gráficos del panorama sí incluyen todas las severidades (loadExposureAnalysis)
async function loadVulnerabilities() {
    try {
        showLoading();

        const data = await apiRequest('/api/vulnerabilities/?days=365&limit=500&severity=critical,high');
        allVulnerabilities = data.vulnerabilities || [];
        filteredVulnerabilities = [...allVulnerabilities];
        currentPage = 1;

        renderVulnerabilities();

    } catch (error) {
        console.error('Error cargando vulnerabilidades:', error);
        showError('Error al cargar las vulnerabilidades. Por favor, intenta de nuevo.');
    }
}

// Renderizar vulnerabilidades (página actual)
function renderVulnerabilities() {
    const tbody = document.getElementById('vulnerabilitiesTableBody');

    if (filteredVulnerabilities.length === 0) {
        tbody.innerHTML = `
            <tr>
                <td colspan="7" class="text-center p-5">
                    <i class="fas fa-inbox fa-3x text-muted mb-3"></i>
                    <p class="text-muted">No se encontraron vulnerabilidades</p>
                </td>
            </tr>
        `;
        renderPagination();
        return;
    }

    const totalPages = Math.max(1, Math.ceil(filteredVulnerabilities.length / pageSize));
    if (currentPage > totalPages) currentPage = totalPages;
    if (currentPage < 1) currentPage = 1;

    const start = (currentPage - 1) * pageSize;
    const pageItems = filteredVulnerabilities.slice(start, start + pageSize);

    tbody.innerHTML = pageItems.map(vuln => createVulnerabilityRow(vuln)).join('');

    // Fase 8B.2R: el identificador NO se interpola en ningun atributo HTML.
    // sanitize() escapa <, > y & pero NO las comillas, por lo que usarlo dentro
    // de un atributo reintroducia el mismo defecto que se queria evitar. Se
    // asigna por DOM: `dataset` almacena el valor literal y no interpreta codigo.
    const filas = tbody.querySelectorAll('tr.vuln-row');
    filas.forEach((fila, i) => {
        const cve = pageItems[i] ? pageItems[i].cve_id : '';
        fila.dataset.cve = cve == null ? '' : String(cve);
        const boton = fila.querySelector('.vuln-detail-btn');
        if (boton) boton.dataset.cve = fila.dataset.cve;
    });

    renderPagination();
    initVulnerabilityRowHandlers();
}

// Renderizar controles de paginación
function renderPagination() {
    const container = document.getElementById('paginationControls');
    if (!container) return;

    const totalItems = filteredVulnerabilities.length;
    const totalPages = Math.ceil(totalItems / pageSize);

    if (totalItems === 0 || totalPages <= 1) {
        container.innerHTML = `<small class="text-muted">${totalItems} CVEs en total</small>`;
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

// Ir a una página específica
function goToPage(page) {
    const totalPages = Math.ceil(filteredVulnerabilities.length / pageSize);
    if (page < 1 || page > totalPages) return;
    currentPage = page;
    renderVulnerabilities();
}

// Cambiar tamaño de página
function changePageSize() {
    pageSize = parseInt(document.getElementById('pageSizeSelect').value);
    currentPage = 1;
    renderVulnerabilities();
}

// Crear fila de vulnerabilidad
function createVulnerabilityRow(vuln) {
    const severityBadge = getSeverityBadge(vuln.severity);
    const statusBadge = getStatusBadge(vuln.status);
    const affectedCount = vuln.device_vulnerabilities_count || 0;
    const cvssScore = vuln.cvss_score ? vuln.cvss_score.toFixed(1) : 'N/A';
    const publishedDate = vuln.published_date ? parseApiDate(vuln.published_date).toLocaleDateString('es') : 'N/A';
    
    return `
        <tr style="cursor: pointer;" class="vuln-row">
            <td>
                <strong>${sanitize(vuln.cve_id)}</strong>
            </td>
            <td>${severityBadge}</td>
            <td>
                <span class="badge ${getCvssClass(vuln.cvss_score)}">
                    ${cvssScore}
                </span>
            </td>
            <td>
                <span class="badge bg-info">${affectedCount}</span>
            </td>
            <td>${statusBadge}</td>
            <td>${publishedDate}</td>
            <td>
                <button class="btn btn-sm btn-outline-primary vuln-detail-btn">
                    <i class="fas fa-eye"></i>
                </button>
            </td>
        </tr>
    `;
}

// Explicación en lenguaje sencillo (español) según la gravedad de la vulnerabilidad.
// La descripción original de NVD viene en inglés y con jerga técnica; para el usuario
// doméstico se muestra este resumen entendible con una recomendación práctica.
function friendlyVulnExplanation(vuln) {
    const sev = (vuln.severity || '').toUpperCase();
    const base = {
        'CRITICAL': 'Esta es una falla de seguridad muy grave. Un atacante podría aprovecharla para tomar el control del dispositivo, acceder a tu información o dejarlo fuera de servicio, a veces sin que lo notes.',
        'HIGH': 'Esta es una falla de seguridad grave. Un atacante podría aprovecharla para afectar el funcionamiento del dispositivo o acceder a información que debería estar protegida.',
        'MEDIUM': 'Esta es una falla de seguridad de riesgo moderado. Por sí sola es menos peligrosa, pero conviene no dejarla sin atender.',
        'LOW': 'Esta es una falla de seguridad de riesgo bajo. Su impacto probable es limitado, pero es buena práctica mantenerla vigilada.'
    }[sev] || 'Este dispositivo tiene una falla de seguridad conocida.';
    const action = (sev === 'CRITICAL' || sev === 'HIGH')
        ? ' Te recomendamos actuar cuanto antes: revisa si el fabricante tiene una actualización para este dispositivo y aplícala; si no existe, considera desconectarlo o aislarlo del resto de tu red.'
        : ' Te recomendamos mantener el dispositivo actualizado con la última versión de software del fabricante.';
    // El puntaje CVSS no es el riesgo real en el hogar.
    const nota = ' El puntaje de gravedad (CVSS) indica qué tan seria es la falla en general; '
        + 'el riesgo real en tu casa depende de la versión de software de tu aparato y de si está expuesto a internet.';
    return base + action + nota;
}

// Mostrar detalle de vulnerabilidad
async function showVulnerabilityDetail(cveId) {
    currentCveId = cveId;
    
    try {
        const vuln = await apiRequest(`/api/vulnerabilities/${cveId}`);
        
        const severityBadge = getSeverityBadge(vuln.severity);
        const statusBadge = getStatusBadge(vuln.status);
        const cvssScore = vuln.cvss_score ? vuln.cvss_score.toFixed(1) : 'N/A';
        const publishedDate = vuln.published_date ? parseApiDate(vuln.published_date).toLocaleDateString('es') : 'N/A';
        const lastModified = vuln.last_modified ? parseApiDate(vuln.last_modified).toLocaleDateString('es') : 'N/A';
        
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
                                    <td><strong>Identificador:</strong></td>
                                    <td>${sanitize(vuln.cve_id)}</td>
                                </tr>
                                <tr>
                                    <td><strong>Gravedad:</strong></td>
                                    <td>${severityBadge}</td>
                                </tr>
                                <tr>
                                    <td><strong>Puntaje de gravedad:</strong></td>
                                    <td>
                                        <span class="badge ${getCvssClass(vuln.cvss_score)}">
                                            ${cvssScore}
                                        </span>
                                        <span class="text-muted ms-1">de 10</span>
                                    </td>
                                </tr>
                                <tr>
                                    <td><strong>Estado:</strong></td>
                                    <td>${statusBadge}</td>
                                </tr>
                                <tr>
                                    <td><strong>Fecha de publicación:</strong></td>
                                    <td>${publishedDate}</td>
                                </tr>
                                <tr>
                                    <td><strong>Última actualización:</strong></td>
                                    <td>${lastModified}</td>
                                </tr>
                            </table>
                        </div>
                    </div>
                </div>
                
                <div class="col-md-6">
                    <div class="card mb-3">
                        <div class="card-header bg-light">
                            <h6 class="mb-0"><i class="fas fa-microchip me-2"></i>Dispositivos posiblemente afectados</h6>
                        </div>
                        <div class="card-body">
                            ${renderAffectedDevices(vuln.affected_devices)}
                        </div>
                    </div>
                </div>
            </div>
            
            <div class="card mb-3">
                <div class="card-header bg-light">
                    <h6 class="mb-0"><i class="fas fa-lightbulb me-2"></i>¿Qué significa y qué hacer?</h6>
                </div>
                <div class="card-body">
                    <p class="mb-0">${friendlyVulnExplanation(vuln)}</p>
                </div>
            </div>

            ${vuln.mitigation ? `
            <div class="card">
                <div class="card-header bg-light">
                    <h6 class="mb-0"><i class="fas fa-shield-alt me-2"></i>Mitigación</h6>
                </div>
                <div class="card-body">
                    <p class="mb-0">${sanitize(vuln.mitigation)}</p>
                </div>
            </div>
            ` : ''}
        `;
        
        document.getElementById('vulnerabilityDetailContent').innerHTML = content;

        // Habilitar el botón solo si la CVE tiene dispositivos afectados
        const devicesBtn = document.getElementById('viewAffectedDevicesBtn');
        if (devicesBtn) {
            const affectedCount = (vuln.affected_devices || []).length;
            devicesBtn.disabled = affectedCount === 0;
            devicesBtn.innerHTML = affectedCount > 0
                ? `<i class="fas fa-microchip me-2"></i>Ver Dispositivos (${affectedCount})`
                : `<i class="fas fa-microchip me-2"></i>Sin dispositivos que coincidan`;
        }

        const modal = new bootstrap.Modal(document.getElementById('vulnerabilityDetailModal'));
        modal.show();
        
    } catch (error) {
        console.error('Error cargando detalle de vulnerabilidad:', error);
        showError('Error al cargar el detalle de la vulnerabilidad');
    }
}

// Renderizar dispositivos afectados
function renderAffectedDevices(deviceIds) {
    if (!deviceIds || deviceIds.length === 0) {
        return '<p class="text-muted mb-0">Ninguno de tus dispositivos coincide con esta falla</p>';
    }
    
    const devices = deviceIds.map(id => {
        const device = allDevices.find(d => d.id === id);
        return device ? device : { id, hostname: 'Desconocido', ip_address: 'N/A' };
    });
    
    return `
        <ul class="list-unstyled mb-0">
            ${devices.map(device => `
                <li class="mb-2">
                    <i class="fas fa-microchip me-2"></i>
                    <strong>${sanitize(device.hostname)}</strong>
                    <small class="text-muted">(${sanitize(device.ip_address)})</small>
                </li>
            `).join('')}
        </ul>
        <p class="small text-muted mt-2 mb-0">Coinciden el fabricante y el modelo. Para saber si la falla
        de verdad les afecta, comprueba la versión de software de cada aparato.</p>
    `;
}

// Ver dispositivos afectados
// ══════════════════════════════════════════════════════════════
// Ventana "Dispositivos de tu Hogar afectados" (se abre desde la tarjeta)
// ══════════════════════════════════════════════════════════════

// Estado del vinculo CVE-dispositivo (device_vulnerabilities.status).
// Son valores distintos de los de getStatusBadge(), que aplica a la CVE.
const DEVICE_VULN_STATUS = {
    open: { label: 'Abierta', badge: 'danger' },
    in_progress: { label: 'En curso', badge: 'warning' },
    resolved: { label: 'Resuelta', badge: 'success' },
    accepted_risk: { label: 'Riesgo aceptado', badge: 'secondary' }
};

async function showAffectedDevicesModal() {
    const content = document.getElementById('affectedDevicesContent');
    const modal = new bootstrap.Modal(document.getElementById('affectedDevicesModal'));
    modal.show();

    if (!affectedDevices.length) {
        content.innerHTML = `
            <div class="text-center text-muted p-4">
                <i class="fas fa-check-circle fa-2x mb-3 text-success"></i>
                <p class="mb-0">Ninguno de tus dispositivos tiene vulnerabilidades asociadas.</p>
            </div>
        `;
        return;
    }

    content.innerHTML = `
        <div class="text-center p-4">
            <div class="spinner-border text-danger" role="status">
                <span class="visually-hidden">Cargando...</span>
            </div>
        </div>
    `;

    try {
        // Un dispositivo por peticion: son pocos y asi se ve que CVE tiene cada uno
        const detalles = await Promise.all(affectedDevices.map(async (dev) => {
            try {
                const vulns = await apiRequest(
                    CONFIG.API_ENDPOINTS.devices.vulnerabilities(dev.device_id)
                );
                return { dev, vulns: Array.isArray(vulns) ? vulns : [], error: false };
            } catch (e) {
                console.error(`Error cargando CVEs del dispositivo ${dev.device_id}:`, e);
                return { dev, vulns: [], error: true };
            }
        }));

        content.innerHTML = detalles.map(({ dev, vulns, error }) => `
            <div class="card border-0 shadow-sm mb-3">
                <div class="card-header bg-white d-flex justify-content-between align-items-center">
                    <div>
                        <h6 class="mb-0">
                            <i class="fas fa-microchip me-2 text-danger"></i>${sanitize(dev.hostname)}
                        </h6>
                        <small class="text-muted">
                            ${sanitize(dev.ip_address || 'sin IP')} · ${sanitize(dev.device_type || 'tipo desconocido')}
                        </small>
                    </div>
                    <span class="badge bg-danger">
                        ${dev.vulnerability_count} vulnerabilidad${dev.vulnerability_count !== 1 ? 'es' : ''}
                    </span>
                </div>
                <div class="card-body p-0">
                    ${error
                        ? '<p class="text-muted small m-3 mb-0">No se pudo cargar el detalle de este dispositivo.</p>'
                        : renderDeviceVulnList(vulns)}
                </div>
            </div>
        `).join('');

    } catch (error) {
        console.error('Error cargando dispositivos afectados:', error);
        content.innerHTML = `
            <div class="alert alert-danger mb-0">
                <i class="fas fa-exclamation-triangle me-2"></i>No se pudieron cargar los dispositivos afectados.
            </div>
        `;
    }
}

function renderDeviceVulnList(vulns) {
    if (!vulns.length) {
        return '<p class="text-muted small m-3 mb-0">Sin vulnerabilidades registradas.</p>';
    }

    return `
        <div class="table-responsive">
            <table class="table table-sm table-hover mb-0">
                <thead class="table-light">
                    <tr>
                        <th>CVE</th>
                        <th>Gravedad</th>
                        <th class="text-center">CVSS</th>
                        <th>Estado</th>
                    </tr>
                </thead>
                <tbody>
                    ${vulns.map(v => {
                        // En BD conviven "open" y "OPEN" segun como se creo el vinculo
                        const estado = DEVICE_VULN_STATUS[(v.status || '').toLowerCase()] ||
                            { label: v.status || 'Desconocido', badge: 'secondary' };
                        const score = (v.cvss_score ?? 0).toFixed(1);
                        return `
                            <tr>
                                <td><strong>${sanitize(v.cve_id)}</strong></td>
                                <td>${getSeverityBadge(v.severity)}</td>
                                <td class="text-center"><span class="badge bg-dark">${score}</span></td>
                                <td><span class="badge bg-${estado.badge}">${sanitize(estado.label)}</span></td>
                            </tr>
                        `;
                    }).join('')}
                </tbody>
            </table>
        </div>
    `;
}

function viewAffectedDevices() {
    if (currentCveId) {
        const vuln = allVulnerabilities.find(v => v.cve_id === currentCveId);
        if (vuln && vuln.affected_devices && vuln.affected_devices.length > 0) {
            window.location.href = `devices.html?cve_id=${currentCveId}`;
        }
    }
}

// Aplicar filtros
function applyFilters() {
    const severity = document.getElementById('severityFilter').value;
    const status = document.getElementById('statusFilter').value;
    const deviceId = document.getElementById('deviceFilter').value;
    const search = document.getElementById('searchInput').value.toLowerCase();
    
    filteredVulnerabilities = allVulnerabilities.filter(vuln => {
        if (severity && vuln.severity !== severity) return false;
        if (status && vuln.status !== status) return false;
        
        if (deviceId) {
            if (!vuln.affected_devices || !vuln.affected_devices.includes(parseInt(deviceId))) {
                return false;
            }
        }
        
        if (search) {
            const searchText = `${vuln.cve_id} ${vuln.description || ''}`.toLowerCase();
            if (!searchText.includes(search)) return false;
        }

        return true;
    });

    currentPage = 1;
    renderVulnerabilities();
}

// Limpiar filtros
function clearFilters() {
    document.getElementById('severityFilter').value = '';
    document.getElementById('statusFilter').value = '';
    document.getElementById('deviceFilter').value = '';
    document.getElementById('searchInput').value = '';

    filteredVulnerabilities = [...allVulnerabilities];
    currentPage = 1;
    renderVulnerabilities();
}

// Refrescar vulnerabilidades
function refreshVulnerabilities() {
    loadVulnerabilities();
    loadExposureAnalysis();
}

// ══════════════════════════════════════════════════════════════
// Análisis de Exposición y Visualizaciones
// ══════════════════════════════════════════════════════════════

async function loadExposureAnalysis() {
    try {
        const [exposureData, timelineData, cvssData] = await Promise.all([
            apiRequest(CONFIG.API_ENDPOINTS.vulnerabilities.exposureAnalysis + '?days=365'),
            apiRequest(CONFIG.API_ENDPOINTS.vulnerabilities.timeline + '?days=365'),
            apiRequest(CONFIG.API_ENDPOINTS.vulnerabilities.cvssDistribution)
        ]);

        updateExposureCards(exposureData);
        renderSeverityChart(exposureData);
        renderCvssDistributionChart(cvssData);
        renderTimelineChart(timelineData);

    } catch (error) {
        console.error('Error cargando análisis de exposición:', error);
    }
}

function updateExposureCards(data) {
    if (!data || !data.severity_distribution) return;

    const dist = data.severity_distribution;
    const critCount = dist.critical ? dist.critical.count : 0;
    const highCount = dist.high ? dist.high.count : 0;
    const total = data.total_vulnerabilities || 0;
    const critHighTotal = critCount + highCount;

    document.getElementById('totalCvesCount').textContent = total;
    document.getElementById('critHighCount').textContent = critHighTotal;

    if (data.cvss_stats) {
        document.getElementById('cvssAverage').textContent = data.cvss_stats.average || '0.0';
    }

    // Dispositivos únicos afectados + cuántas CVEs los vinculan.
    // La lista de dispositivos se guarda para la ventana que abre la tarjeta.
    affectedDevices = data.top_exposed_devices || [];
    document.getElementById('affectedDevicesCount').textContent = data.affected_devices_count ?? 0;
    const linkedCvesEl = document.getElementById('linkedCvesCount');
    if (linkedCvesEl) {
        // affecting_devices = CVEs distintas vinculadas a algun dispositivo
        // (no es un conteo por dispositivo: la misma CVE puede afectar a varios)
        const n = data.affecting_devices || 0;
        linkedCvesEl.textContent = n === 1
            ? '1 vulnerabilidad podría afectar a tus dispositivos'
            : `${n} vulnerabilidades distintas podrían afectar a tus dispositivos`;
    }
}

function renderSeverityChart(data) {
    if (!data || !data.severity_distribution) return;

    const ctx = document.getElementById('severityChart');
    if (!ctx) return;

    if (severityChartInstance) severityChartInstance.destroy();

    const dist = data.severity_distribution;
    const unknownCount = dist.unknown ? dist.unknown.count : 0;
    const labels = ['Critica', 'Alta', 'Media', 'Baja'];
    const values = [
        dist.critical ? dist.critical.count : 0,
        dist.high ? dist.high.count : 0,
        dist.medium ? dist.medium.count : 0,
        dist.low ? dist.low.count : 0
    ];
    const colors = [
        CONFIG.CHART_COLORS.critical,
        CONFIG.CHART_COLORS.high,
        CONFIG.CHART_COLORS.medium,
        CONFIG.CHART_COLORS.low
    ];
    // Las CVE sin severidad/score en NVD ("sin datos") no se muestran.

    severityChartInstance = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: labels,
            datasets: [{
                data: values,
                backgroundColor: colors,
                borderWidth: 2,
                borderColor: '#fff'
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { position: 'bottom' },
                tooltip: {
                    callbacks: {
                        label: function(context) {
                            const label = context.label || '';
                            const value = context.parsed || 0;
                            const total = context.dataset.data.reduce((a, b) => a + b, 0);
                            const pct = total > 0 ? ((value / total) * 100).toFixed(1) : '0.0';
                            return `${label}: ${value} (${pct}%)`;
                        }
                    }
                }
            }
        }
    });
}

function renderCvssDistributionChart(data) {
    if (!data || !data.ranges) return;

    const ctx = document.getElementById('cvssDistributionChart');
    if (!ctx) return;

    if (cvssDistChartInstance) cvssDistChartInstance.destroy();

    const barColors = data.ranges.map((_, i) => {
        if (i >= 9) return CONFIG.CHART_COLORS.critical;
        if (i >= 7) return CONFIG.CHART_COLORS.high;
        if (i >= 4) return CONFIG.CHART_COLORS.medium;
        return CONFIG.CHART_COLORS.low;
    });

    cvssDistChartInstance = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: data.ranges,
            datasets: [{
                label: 'Cantidad de vulnerabilidades',
                data: data.counts,
                backgroundColor: barColors,
                borderWidth: 1,
                borderColor: '#fff'
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                y: {
                    beginAtZero: true,
                    ticks: { stepSize: 1 },
                    title: { display: true, text: 'Cantidad' }
                },
                x: {
                    title: { display: true, text: 'Puntaje de gravedad (0 a 10)' }
                }
            },
            plugins: {
                legend: { display: false }
            }
        }
    });
}

function renderTimelineChart(data) {
    if (!data || !Array.isArray(data) || data.length === 0) return;

    const ctx = document.getElementById('timelineChart');
    if (!ctx) return;

    if (timelineChartInstance) timelineChartInstance.destroy();

    const labels = data.map(d => d.period);

    timelineChartInstance = new Chart(ctx, {
        type: 'line',
        data: {
            labels: labels,
            datasets: [
                {
                    label: 'Critica',
                    data: data.map(d => d.critical || 0),
                    borderColor: CONFIG.CHART_COLORS.critical,
                    backgroundColor: CONFIG.CHART_COLORS.critical + '20',
                    fill: true,
                    tension: 0.3
                },
                {
                    label: 'Alta',
                    data: data.map(d => d.high || 0),
                    borderColor: CONFIG.CHART_COLORS.high,
                    backgroundColor: CONFIG.CHART_COLORS.high + '20',
                    fill: true,
                    tension: 0.3
                },
                {
                    label: 'Media',
                    data: data.map(d => d.medium || 0),
                    borderColor: CONFIG.CHART_COLORS.medium,
                    backgroundColor: CONFIG.CHART_COLORS.medium + '20',
                    fill: true,
                    tension: 0.3
                },
                {
                    label: 'Baja',
                    data: data.map(d => d.low || 0),
                    borderColor: CONFIG.CHART_COLORS.low,
                    backgroundColor: CONFIG.CHART_COLORS.low + '20',
                    fill: true,
                    tension: 0.3
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                y: {
                    beginAtZero: true,
                    stacked: false,
                    title: { display: true, text: 'Cantidad de vulnerabilidades' }
                },
                x: {
                    title: { display: true, text: 'Mes' }
                }
            },
            plugins: {
                legend: { position: 'bottom' }
            }
        }
    });
}

// Utilidades
function getSeverityBadge(severity) {
    const badges = {
        'CRITICAL': '<span class="badge bg-danger"><i class="fas fa-fire me-1"></i>Crítica</span>',
        'HIGH': '<span class="badge bg-warning"><i class="fas fa-exclamation-triangle me-1"></i>Alta</span>',
        'MEDIUM': '<span class="badge bg-info"><i class="fas fa-info-circle me-1"></i>Media</span>',
        'LOW': '<span class="badge bg-secondary"><i class="fas fa-check-circle me-1"></i>Baja</span>'
    };
    return badges[(severity || '').toUpperCase()] || '<span class="badge bg-secondary">Desconocida</span>';
}

function getStatusBadge(status) {
    const badges = {
        'OPEN': '<span class="badge bg-danger">Abierta</span>',
        'PATCHED': '<span class="badge bg-success">Parcheada</span>',
        'MITIGATED': '<span class="badge bg-info">Mitigada</span>',
        'IGNORED': '<span class="badge bg-secondary">Ignorada</span>'
    };
    return badges[status] || '<span class="badge bg-secondary">Desconocido</span>';
}

function getCvssClass(score) {
    if (!score) return 'bg-secondary';
    if (score >= 9.0) return 'bg-danger';
    if (score >= 7.0) return 'bg-warning';
    if (score >= 4.0) return 'bg-info';
    return 'bg-success';
}

function showLoading() {
    document.getElementById('vulnerabilitiesTableBody').innerHTML = `
        <tr>
            <td colspan="7" class="text-center p-5">
                <div class="spinner-border text-primary" role="status">
                    <span class="visually-hidden">Cargando...</span>
                </div>
                <p class="mt-3 text-muted">Cargando vulnerabilidades...</p>
            </td>
        </tr>
    `;
}

function showError(message) {
    document.getElementById('vulnerabilitiesTableBody').innerHTML = `
        <tr>
            <td colspan="7">
                <div class="alert alert-danger mb-0">
                    <i class="fas fa-exclamation-triangle me-2"></i><span data-msg></span>
                </div>
            </td>
        </tr>
    `;
    // Fase 8B.2: el mensaje se inserta como texto, no como HTML.
    const _t = document.getElementById('vulnerabilitiesTableBody').querySelector('[data-msg]');
    if (_t) _t.textContent = String(message ?? '');
}

// ── Fase 8B.2: delegacion de eventos en lugar de onclick con cve_id ──────
// Se elimina la interpolacion de cve_id dentro de un atributo JavaScript:
// sanitize() escapa <, > y &, pero NO las comillas, por lo que un cve_id con
// comilla simple podia romper el argumento. El identificador viaja ahora en
// data-cve y se lee con dataset, que no interpreta codigo.
function initVulnerabilityRowHandlers() {
    const tbody = document.getElementById('vulnerabilitiesTableBody');
    if (!tbody || tbody.dataset.handlersBound === '1') return;
    tbody.dataset.handlersBound = '1';

    tbody.addEventListener('click', (event) => {
        const btn = event.target.closest('.vuln-detail-btn');
        if (btn) {
            event.stopPropagation();
            showVulnerabilityDetail(btn.dataset.cve);
            return;
        }
        const row = event.target.closest('.vuln-row');
        if (row) showVulnerabilityDetail(row.dataset.cve);
    });
}

registrarAcciones({ applyFilters, changePageSize, clearFilters, goToPage, refreshVulnerabilities, showAffectedDevicesModal, viewAffectedDevices });

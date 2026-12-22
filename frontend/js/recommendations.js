/**
 * Recommendations Page - JavaScript
 * Gestión de recomendaciones de seguridad
 */

let allRecommendations = [];
let filteredRecommendations = [];
let currentRecommendationId = null;
let currentPage = 1;
let pageSize = 10;

// Inicializar página
document.addEventListener('DOMContentLoaded', function() {
    // Deep-link via URL: ?id= abre el detalle de una recomendación
    const params = new URLSearchParams(window.location.search);
    const recIdParam = params.get('id');

    loadRecommendations().then(() => {
        if (recIdParam) {
            showRecommendationDetail(parseInt(recIdParam));
        }
    });
    setupEventListeners();
});

// Configurar event listeners
function setupEventListeners() {
    document.getElementById('searchInput').addEventListener('keypress', function(e) {
        if (e.key === 'Enter') {
            applyFilters();
        }
    });
}

// Cargar recomendaciones
async function loadRecommendations() {
    try {
        showLoading();
        
        const data = await apiRequest('/api/recommendations/?limit=500');
        allRecommendations = data.recommendations || [];
        filteredRecommendations = [...allRecommendations];
        
        updateStatistics();
        renderRecommendations();
        
    } catch (error) {
        console.error('Error cargando recomendaciones:', error);
        showError('Error al cargar las recomendaciones. Por favor, intenta de nuevo.');
    }
}

// Actualizar estadísticas — se leen del resumen del sistema (dashboard overview),
// con conteos reales del servidor, no de la lista cargada (que está topada a 500),
// para que coincidan con la página principal.
async function updateStatistics() {
    try {
        const data = await apiRequest('/api/dashboard/overview');
        const r = data.recommendations || {};
        document.getElementById('totalRecsCount').textContent = r.total ?? 0;
        document.getElementById('pendingCount').textContent = r.total_pending ?? 0;
        document.getElementById('inProgressCount').textContent = r.in_progress ?? 0;
        document.getElementById('completedCount').textContent = r.completed ?? 0;
    } catch (e) {
        // Respaldo: contar lo que haya cargado la lista
        document.getElementById('totalRecsCount').textContent = allRecommendations.length;
        document.getElementById('pendingCount').textContent = allRecommendations.filter(r => r.status === 'pending').length;
        document.getElementById('inProgressCount').textContent = allRecommendations.filter(r => r.status === 'in_progress').length;
        document.getElementById('completedCount').textContent = allRecommendations.filter(r => r.status === 'completed').length;
    }
}

// Renderizar recomendaciones con paginacion
function renderRecommendations() {
    const container = document.getElementById('recommendationsList');
    const badge = document.getElementById('recsCountBadge');

    badge.textContent = filteredRecommendations.length;

    if (filteredRecommendations.length === 0) {
        container.innerHTML = `
            <div class="text-center p-5">
                <i class="fas fa-inbox fa-3x text-muted mb-3"></i>
                <p class="text-muted">No se encontraron recomendaciones</p>
            </div>
        `;
        renderPagination();
        return;
    }

    const totalPages = Math.ceil(filteredRecommendations.length / pageSize);
    if (currentPage > totalPages) currentPage = totalPages;
    if (currentPage < 1) currentPage = 1;

    const start = (currentPage - 1) * pageSize;
    const end = start + pageSize;
    const pageItems = filteredRecommendations.slice(start, end);

    const html = pageItems.map(rec => createRecommendationCard(rec)).join('');
    container.innerHTML = html;
    renderPagination();
}

// Renderizar controles de paginacion
function renderPagination() {
    const container = document.getElementById('paginationControls');
    const totalItems = filteredRecommendations.length;
    const totalPages = Math.ceil(totalItems / pageSize);

    if (totalItems === 0 || totalPages <= 1) {
        container.innerHTML = `<small class="text-muted">${totalItems} recomendaciones en total</small>`;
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
    const totalPages = Math.ceil(filteredRecommendations.length / pageSize);
    if (page < 1 || page > totalPages) return;
    currentPage = page;
    renderRecommendations();
    document.querySelector('.card-header').scrollIntoView({ behavior: 'smooth' });
}

function changePageSize() {
    pageSize = parseInt(document.getElementById('pageSizeSelect').value);
    currentPage = 1;
    renderRecommendations();
}

// Crear tarjeta de recomendación
function createRecommendationCard(rec) {
    const priorityClass = getPriorityClass(rec.priority);
    const priorityIcon = getPriorityIcon(rec.priority);
    const statusBadge = getStatusBadge(rec.status);
    const typeLabel = sanitize(getTypeLabel(rec.recommendation_type));
    const ageText = formatAge(rec.age_hours);
    
    return `
        <div class="recommendation-card border-start border-${priorityClass} border-4 p-3 mb-2" 
             style="cursor: pointer;" 
             data-accion="showRecommendationDetail" data-arg="${rec.id}">
            <div class="row align-items-center">
                <div class="col-auto">
                    <i class="fas ${priorityIcon} fa-2x text-${priorityClass}"></i>
                </div>
                <div class="col">
                    <div class="d-flex justify-content-between align-items-start">
                        <div>
                            <h6 class="mb-1">
                                ${sanitize(rec.title || 'Sin título')}
                                ${statusBadge}
                            </h6>
                            <p class="text-muted small mb-1">${rec.description ? (sanitize(friendlyText(rec.description).substring(0, 150)) + '...') : 'Sin descripción disponible'}</p>
                            <div class="small text-muted">
                                <span class="badge bg-${priorityClass} me-2">Prioridad ${sanitize(rec.priority || 'N/A')}</span>
                                <span class="badge bg-secondary me-2">${typeLabel}</span>
                                ${rec.device_hostname ? `<i class="fas fa-microchip me-1"></i>${sanitize(rec.device_hostname)}` : ''}
                                <span class="ms-3"><i class="fas fa-clock me-1"></i>${ageText}</span>
                            </div>
                        </div>
                        <div class="text-end">
                            <div class="badge bg-light text-dark">
                                ${rec.action_items ? rec.action_items.length : 0} pasos
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    `;
}

// ── Traducción de jerga técnica a lenguaje sencillo (para usuario doméstico) ──
// Glosario: reemplaza términos técnicos por su equivalente entendible. El orden
// importa: las frases más largas van primero.
const FRIENDLY_GLOSSARY = [
    [/principio de m[ií]nimo privilegio/gi, 'la regla de dar solo los permisos necesarios'],
    [/m[ií]nimo privilegio/gi, 'los permisos mínimos necesarios'],
    [/autenticaci[oó]n multifactor/gi, 'verificación en dos pasos'],
    [/\bMFA\b/gi, 'la verificación en dos pasos'],
    [/an[aá]lisis forense/gi, 'análisis detallado'],
    [/evidencia forense/gi, 'evidencia'],
    [/IPs?\/dominios maliciosos/gi, 'direcciones peligrosas'],
    [/IPs?\/dominios/gi, 'direcciones'],
    [/malicious_traffic/gi, 'tráfico malicioso'],
    [/\blogging\b/gi, 'registro de actividad'],
    [/\blogs?\b/gi, 'registros'],
    [/\bfirmware\b/gi, 'software del dispositivo'],
    [/\bcredenciales\b/gi, 'contraseñas'],
    [/\bfirewall\b/gi, 'firewall (cortafuegos)'],
    [/\bbackup\b/gi, 'copia de seguridad'],
    [/\bmalware\b/gi, 'programas maliciosos'],
    [/\bVLAN\b/gi, 'red separada'],
    [/\bIPs?\b/gi, 'direcciones'],
    [/\bauditar\b/gi, 'revisar'],
    [/\bmonitorear\b/gi, 'vigilar'],
    [/\bmitigar\b/gi, 'reducir'],
    [/\bforense\b/gi, 'detallado'],
    [/\breimplementar\b/gi, 'reinstalar'],
];

function friendlyText(text) {
    if (!text) return '';
    let out = String(text);
    for (const [re, rep] of FRIENDLY_GLOSSARY) out = out.replace(re, rep);
    return out;
}

// Igual que friendlyText pero capitaliza la primera letra (para títulos de paso).
function friendlyTitle(text) {
    const t = friendlyText(text);
    return t ? t.charAt(0).toUpperCase() + t.slice(1) : t;
}

// Mostrar detalle de recomendación
async function showRecommendationDetail(recId) {
    currentRecommendationId = recId;
    
    try {
        const rec = await apiRequest(`/api/recommendations/${recId}`);
        
        const priorityClass = getPriorityClass(rec.priority);
        const priorityIcon = getPriorityIcon(rec.priority);
        const statusBadge = getStatusBadge(rec.status);
        const typeLabel = sanitize(getTypeLabel(rec.recommendation_type));
        
        let content = `
            <div class="alert alert-${priorityClass} border-${priorityClass}">
                <div class="d-flex align-items-center">
                    <i class="fas ${priorityIcon} fa-2x me-3"></i>
                    <div>
                        <h5 class="mb-0">${sanitize(rec.title)}</h5>
                        <small>ID: ${rec.id} | Creada: ${parseApiDate(rec.created_at).toLocaleString('es')}</small>
                    </div>
                </div>
            </div>
            
            <div class="row mb-3">
                <div class="col-md-6">
                    <strong>Prioridad:</strong>
                    <span class="badge bg-${priorityClass} ms-2">Nivel ${sanitize(rec.priority)}</span>
                </div>
                <div class="col-md-6">
                    <strong>Estado:</strong>
                    ${statusBadge}
                </div>
            </div>
            
            <div class="row mb-3">
                <div class="col-md-6">
                    <strong>Tipo:</strong>
                    <span class="badge bg-secondary ms-2">${typeLabel}</span>
                </div>
            </div>
            
            ${rec.device_hostname ? `
            <div class="mb-3">
                <strong>Dispositivo Afectado:</strong>
                <div class="mt-2 p-2 bg-light rounded">
                    <i class="fas fa-microchip me-2"></i>${sanitize(rec.device_hostname)}
                </div>
            </div>
            ` : ''}
            
            ${rec.alert_title ? `
            <div class="mb-3">
                <strong>Alerta Relacionada:</strong>
                <div class="mt-2 p-2 bg-light rounded">
                    <i class="fas fa-exclamation-triangle me-2"></i>${sanitize(friendlyText(rec.alert_title))}
                </div>
            </div>
            ` : ''}

            <div class="mb-3">
                <strong>Descripción:</strong>
                <p class="mt-2">${sanitize(friendlyText(rec.description))}</p>
            </div>
        `;
        
        // Pasos de acción
        if (rec.action_items && rec.action_items.length > 0) {
            content += `
                <div class="mb-3">
                    <strong>Pasos de Acción:</strong>
                    <div class="mt-2">
            `;
            
            rec.action_items.forEach(item => {
                content += `
                    <div class="card mb-2">
                        <div class="card-body">
                            <h6 class="card-title">
                                <span class="badge bg-primary me-2">Paso ${sanitize(item.step)}</span>
                                ${sanitize(friendlyTitle(item.action))}
                            </h6>
                            <p class="card-text small text-muted mb-0">${sanitize(friendlyText(item.details))}</p>
                        </div>
                    </div>
                `;
            });
            
            content += `
                    </div>
                </div>
            `;
        }
        
        // Sección "Para aprender más" (referencias) eliminada a propósito:
        // eran enlaces externos en inglés, poco útiles para el usuario doméstico.

        // Información de aplicación
        if (rec.applied && rec.applied_at) {
            content += `
                <div class="alert alert-success">
                    <i class="fas fa-check-circle me-2"></i>
                    Aplicada el ${parseApiDate(rec.applied_at).toLocaleString('es')}
                </div>
            `;
        }
        
        document.getElementById('recommendationDetailContent').innerHTML = content;
        
        const modal = new bootstrap.Modal(document.getElementById('recommendationDetailModal'));
        modal.show();
        
    } catch (error) {
        console.error('Error cargando detalle de recomendación:', error);
        showError('Error al cargar el detalle de la recomendación');
    }
}

// Marcar en progreso
async function markInProgress() {
    if (!currentRecommendationId) return;
    
    try {
        await apiRequest(`/api/recommendations/${currentRecommendationId}/status`, {
            method: 'PATCH',
            body: JSON.stringify({ status: 'in_progress' })
        });
        showSuccess('Recomendación marcada como en progreso');
        bootstrap.Modal.getInstance(document.getElementById('recommendationDetailModal')).hide();
        loadRecommendations();
        
    } catch (error) {
        console.error('Error actualizando recomendación:', error);
        showError('Error al actualizar la recomendación');
    }
}

// Marcar completada
async function markCompleted() {
    if (!currentRecommendationId) return;
    
    try {
        await apiRequest(`/api/recommendations/${currentRecommendationId}/complete`, { method: 'POST' });
        showSuccess('Recomendación marcada como completada');
        bootstrap.Modal.getInstance(document.getElementById('recommendationDetailModal')).hide();
        loadRecommendations();
        
    } catch (error) {
        console.error('Error completando recomendación:', error);
        showError('Error al completar la recomendación');
    }
}

// Aplicar filtros
function applyFilters() {
    const priority = document.getElementById('priorityFilter').value;
    const status = document.getElementById('statusFilter').value;
    const type = document.getElementById('typeFilter').value;
    const search = document.getElementById('searchInput').value.toLowerCase();
    
    currentPage = 1;
    filteredRecommendations = allRecommendations.filter(rec => {
        if (priority && rec.priority !== parseInt(priority)) return false;
        if (status && rec.status !== status) return false;
        if (type && rec.recommendation_type !== type) return false;
        
        if (search) {
            const searchText = `${rec.title || ''} ${rec.description || ''} ${rec.device_hostname || ''}`.toLowerCase();
            if (!searchText.includes(search)) return false;
        }
        
        return true;
    });
    
    renderRecommendations();
}

// Limpiar filtros
function clearFilters() {
    document.getElementById('priorityFilter').value = '';
    document.getElementById('statusFilter').value = '';
    document.getElementById('typeFilter').value = '';
    document.getElementById('searchInput').value = '';
    
    currentPage = 1;
    filteredRecommendations = [...allRecommendations];
    renderRecommendations();
}

// Refrescar recomendaciones
function refreshRecommendations() {
    loadRecommendations();
}

// Utilidades
function getPriorityClass(priority) {
    if (priority === 1) return 'danger';
    if (priority === 2) return 'warning';
    if (priority === 3) return 'info';
    return 'secondary';
}

function getPriorityIcon(priority) {
    if (priority === 1) return 'fa-exclamation-circle';
    if (priority === 2) return 'fa-exclamation-triangle';
    if (priority === 3) return 'fa-info-circle';
    return 'fa-lightbulb';
}

function getStatusBadge(status) {
    const badges = {
        'pending': '<span class="badge bg-warning text-dark ms-2">Pendiente</span>',
        'in_progress': '<span class="badge bg-info ms-2">En Progreso</span>',
        'completed': '<span class="badge bg-success ms-2">Completada</span>',
        'dismissed': '<span class="badge bg-secondary ms-2">Descartada</span>'
    };
    return badges[status] || '<span class="badge bg-secondary ms-2">Desconocido</span>';
}

function getTypeLabel(type) {
    const labels = {
        'patch_management': 'Gestión de Parches',
        'network_isolation': 'Aislamiento de Red',
        'incident_response': 'Respuesta a Incidentes',
        'access_control': 'Control de Acceso',
        'monitoring_enhancement': 'Mejora de Monitoreo',
        'policy_enforcement': 'Aplicación de Políticas',
        'vulnerability_remediation': 'Remediación de Vulnerabilidad'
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
    document.getElementById('recommendationsList').innerHTML = `
        <div class="text-center p-5">
            <div class="spinner-border text-success" role="status">
                <span class="visually-hidden">Cargando...</span>
            </div>
            <p class="mt-3 text-muted">Cargando recomendaciones...</p>
        </div>
    `;
}

function showError(message) {
    document.getElementById('recommendationsList').innerHTML = `
        <div class="alert alert-danger m-3">
            <i class="fas fa-exclamation-triangle me-2"></i><span data-msg></span>
        </div>
    `;
    // Fase 8B.2: el mensaje se inserta como texto, no como HTML.
    const _t = document.getElementById('recommendationsList').querySelector('[data-msg]');
    if (_t) _t.textContent = String(message ?? '');
}

function showSuccess(message) {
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
    const bsToast = new bootstrap.Toast(toast);
    bsToast.show();
    setTimeout(() => toast.remove(), 3000);
    // Fase 8B.2: mensaje como texto.
    const _s = toast.querySelector('[data-msg]');
    if (_s) _s.textContent = String(message ?? '');
}

registrarAcciones({ applyFilters, changePageSize, clearFilters, goToPage, markCompleted, markInProgress, refreshRecommendations, showRecommendationDetail });

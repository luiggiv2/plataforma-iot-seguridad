/**
 * Módulo de Notificaciones - IoT Security Platform
 * Gestión y visualización de notificaciones del sistema
 */

// Estado global
let currentNotifications = [];
let selectedNotificationId = null;

// Paginación (server-side)
let currentPage = 1;
let pageSize = 10;
let totalNotifications = 0;

// Configuración de prioridades
const PRIORITY_CONFIG = {
    critical: { color: '#dc2626', icon: 'fa-exclamation-circle', label: 'Crítica' },
    high: { color: '#ea580c', icon: 'fa-exclamation-triangle', label: 'Alta' },
    medium: { color: '#f59e0b', icon: 'fa-info-circle', label: 'Media' },
    low: { color: '#10b981', icon: 'fa-check-circle', label: 'Baja' }
};

// Configuración de estados
const STATUS_CONFIG = {
    pending: { color: '#6b7280', icon: 'fa-clock', label: 'Pendiente' },
    sent: { color: '#3b82f6', icon: 'fa-paper-plane', label: 'Enviada' },
    failed: { color: '#dc2626', icon: 'fa-times-circle', label: 'Fallida' },
    // Correo o Telegram desactivados: el aviso solo queda en la plataforma.
    not_sent: { color: '#9ca3af', icon: 'fa-ban', label: 'No enviada' },
    delivered: { color: '#10b981', icon: 'fa-check', label: 'Entregada' },
    read: { color: '#059669', icon: 'fa-check-double', label: 'Leída' }
};

// Configuración de tipos
const TYPE_CONFIG = {
    email: { icon: 'fa-envelope', label: 'Correo' },
    telegram: { icon: 'fa-paper-plane', label: 'Telegram' },
    sms: { icon: 'fa-sms', label: 'SMS' },
    webhook: { icon: 'fa-link', label: 'Webhook' },
    in_app: { icon: 'fa-bell', label: 'En la app' },
    push: { icon: 'fa-mobile-alt', label: 'Push' }
};

// ── Texto amigable para el hogar (traduce la jerga técnica del mensaje) ──────
const NOTIF_GLOSSARY = [
    [/malicious_traffic/gi, 'tráfico malicioso'],
    [/anomaly_detected/gi, 'anomalía detectada'],
    [/suspicious_behavior/gi, 'comportamiento sospechoso'],
    [/vulnerability_found/gi, 'vulnerabilidad detectada'],
    [/device_compromised/gi, 'dispositivo comprometido'],
    [/policy_violation/gi, 'violación de política'],
    [/Severidad:\s*CRITICAL/gi, 'Gravedad: crítica'],
    [/Severidad:\s*HIGH/gi, 'Gravedad: alta'],
    [/Severidad:\s*MEDIUM/gi, 'Gravedad: media'],
    [/Severidad:\s*LOW/gi, 'Gravedad: baja'],
];
function friendlyMessage(text) {
    if (!text) return '';
    let o = String(text);
    for (const [re, rep] of NOTIF_GLOSSARY) o = o.replace(re, rep);
    return o;
}

// Destinatario en lenguaje entendible: correo tal cual, chat de Telegram → "Telegram".
function friendlyRecipient(n) {
    const r = (n.recipient || '').trim();
    if (r.includes('@')) return r;                    // correo electrónico
    if (/^-?\d{5,}$/.test(r)) return 'Telegram';      // id de chat de Telegram (número)
    const t = (n.notification_type || '').toLowerCase();
    if (t === 'telegram') return 'Telegram';
    if (t === 'in_app') return 'Esta aplicación';
    return r || '—';
}

/**
 * Inicializar la página
 */
document.addEventListener('DOMContentLoaded', function() {
    console.log('Inicializando módulo de notificaciones...');
    loadNotifications();
    loadStatistics();
    
    // Auto-refresh cada 30 segundos
    setInterval(() => {
        loadNotifications();
        loadStatistics();
    }, 30000);
});

/**
 * Cargar estadísticas de notificaciones
 */
async function loadStatistics() {
    try {
        const stats = await apiRequest('/api/notifications/stats');
        document.getElementById('total-notifications').textContent = stats.total || 0;
        document.getElementById('unread-notifications').textContent = stats.unread || 0;
        document.getElementById('read-notifications').textContent = stats.read || 0;

    } catch (error) {
        console.error('Error al cargar estadísticas:', error);
    }
}

/**
 * Cargar notificaciones con filtros
 */
async function loadNotifications() {
    try {
        const params = new URLSearchParams();
        
        // Aplicar filtros si existen
        const status = document.getElementById('filter-status')?.value;
        const priority = document.getElementById('filter-priority')?.value;
        const type = document.getElementById('filter-type')?.value;
        const recipient = document.getElementById('filter-recipient')?.value;
        
        if (status) params.append('status', status);
        if (priority) params.append('priority', priority);
        if (type) params.append('notification_type', type);
        if (recipient) params.append('recipient', recipient);

        params.append('limit', pageSize);
        params.append('offset', (currentPage - 1) * pageSize);

        const data = await apiRequest(`/api/notifications?${params.toString()}`);
        currentNotifications = data.notifications || [];
        totalNotifications = data.total || 0;

        // Si la página actual quedó fuera de rango (p.ej. tras filtrar), retroceder
        const totalPages = Math.max(1, Math.ceil(totalNotifications / pageSize));
        if (currentPage > totalPages) {
            currentPage = totalPages;
            return loadNotifications();
        }

        displayNotifications(currentNotifications);
        updateNotificationsCount(totalNotifications);
        renderPagination();

    } catch (error) {
        console.error('Error al cargar notificaciones:', error);
        showError('No se pudieron cargar las notificaciones');
    }
}

/**
 * Renderizar controles de paginación (server-side)
 */
function renderPagination() {
    const container = document.getElementById('paginationControls');
    if (!container) return;

    const totalPages = Math.ceil(totalNotifications / pageSize);

    if (totalNotifications === 0 || totalPages <= 1) {
        container.innerHTML = `<small class="text-muted">${totalNotifications} notificaciones en total</small>`;
        return;
    }

    const start = (currentPage - 1) * pageSize + 1;
    const end = Math.min(currentPage * pageSize, totalNotifications);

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
        <small class="text-muted">Mostrando ${start}-${end} de ${totalNotifications}</small>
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

/**
 * Ir a una página específica
 */
function goToPage(page) {
    const totalPages = Math.ceil(totalNotifications / pageSize);
    if (page < 1 || page > totalPages) return;
    currentPage = page;
    loadNotifications();
}

/**
 * Cambiar tamaño de página
 */
function changePageSize() {
    pageSize = parseInt(document.getElementById('pageSizeSelect').value);
    currentPage = 1;
    loadNotifications();
}

/**
 * Mostrar notificaciones en la interfaz
 */
function displayNotifications(notifications) {
    const container = document.getElementById('notifications-container');
    
    if (!notifications || notifications.length === 0) {
        container.innerHTML = `
            <div class="text-center p-5">
                <i class="fas fa-inbox fa-3x text-muted mb-3 d-block"></i>
                <p class="text-muted">No hay notificaciones para mostrar</p>
            </div>
        `;
        return;
    }
    
    const notificationsHTML = notifications.map(notification => {
        const priority = PRIORITY_CONFIG[notification.priority] || PRIORITY_CONFIG.low;
        const status = STATUS_CONFIG[notification.status] || STATUS_CONFIG.pending;
        const type = TYPE_CONFIG[notification.notification_type] || TYPE_CONFIG.in_app;
        
        const isUnread = notification.status !== 'read';
        const unreadClass = isUnread ? 'notification-unread' : '';
        
        return `
            <div class="notification-item ${unreadClass}" data-accion="showNotificationDetails" data-arg="${notification.id}">
                <div class="notification-header">
                    <div class="notification-type">
                        <i class="fas ${type.icon}"></i>
                        <span>${type.label}</span>
                    </div>
                    <div class="notification-badges">
                        <span class="badge" style="background-color: ${priority.color};">
                            <i class="fas ${priority.icon}"></i> ${priority.label}
                        </span>
                        <span class="badge" style="background-color: ${status.color};">
                            <i class="fas ${status.icon}"></i> ${status.label}
                        </span>
                    </div>
                </div>
                <div class="notification-content">
                    <h3>${sanitize(notification.title)}</h3>
                    <p>${sanitize(friendlyMessage(notification.message))}</p>
                    <div class="notification-meta">
                        <span><i class="fas fa-user"></i> ${sanitize(friendlyRecipient(notification))}</span>
                        <span><i class="fas fa-clock"></i> ${formatDate(notification.created_at)}</span>
                        ${notification.attempts > 0 ? `<span><i class="fas fa-redo"></i> ${notification.attempts} intentos</span>` : ''}
                    </div>
                </div>
                ${isUnread ? '<div class="notification-indicator"></div>' : ''}
            </div>
        `;
    }).join('');
    
    container.innerHTML = notificationsHTML;
}

/**
 * Mostrar detalles de una notificación
 */
async function showNotificationDetails(notificationId) {
    try {
        const notification = await apiRequest(`/api/notifications/${notificationId}`);
        selectedNotificationId = notificationId;
        
        const priority = PRIORITY_CONFIG[notification.priority] || PRIORITY_CONFIG.low;
        const status = STATUS_CONFIG[notification.status] || STATUS_CONFIG.pending;
        const type = TYPE_CONFIG[notification.notification_type] || TYPE_CONFIG.in_app;
        
        const detailsHTML = `
            <div class="notification-details">
                <div class="detail-section">
                    <h3>Información General</h3>
                    <div class="detail-grid">
                        <div class="detail-item">
                            <label>Tipo:</label>
                            <span><i class="fas ${type.icon}"></i> ${type.label}</span>
                        </div>
                        <div class="detail-item">
                            <label>Prioridad:</label>
                            <span style="color: ${priority.color};">
                                <i class="fas ${priority.icon}"></i> ${priority.label}
                            </span>
                        </div>
                        <div class="detail-item">
                            <label>Estado:</label>
                            <span style="color: ${status.color};">
                                <i class="fas ${status.icon}"></i> ${status.label}
                            </span>
                        </div>
                    </div>
                </div>
                
                <div class="detail-section">
                    <h3>Contenido</h3>
                    <div class="detail-content">
                        <h4>${sanitize(notification.title)}</h4>
                        <p>${sanitize(friendlyMessage(notification.message))}</p>
                    </div>
                </div>

                <div class="detail-section">
                    <h3>Destinatario</h3>
                    <div class="detail-item">
                        <i class="fas fa-user"></i> ${sanitize(friendlyRecipient(notification))}
                    </div>
                </div>
                
                ${notification.alert_id ? `
                <div class="detail-section">
                    <h3>Alerta Relacionada</h3>
                    <div class="detail-item">
                        <a href="alerts.html?id=${notification.alert_id}" class="btn btn-link">
                            <i class="fas fa-external-link-alt"></i> Ver Alerta #${notification.alert_id}
                        </a>
                    </div>
                </div>
                ` : ''}
                
                <div class="detail-section">
                    <h3>Fechas</h3>
                    <div class="detail-grid">
                        <div class="detail-item">
                            <label>Creada:</label>
                            <span>${formatDate(notification.created_at)}</span>
                        </div>
                        ${notification.sent_at ? `
                        <div class="detail-item">
                            <label>Enviada:</label>
                            <span>${formatDate(notification.sent_at)}</span>
                        </div>
                        ` : ''}
                        ${notification.read_at ? `
                        <div class="detail-item">
                            <label>Leída:</label>
                            <span>${formatDate(notification.read_at)}</span>
                        </div>
                        ` : ''}
                    </div>
                </div>
                
                ${(notification.status === 'not_sent' || notification.status === 'failed') && notification.error_message ? `
                <div class="detail-section">
                    <h3>¿Por qué no se envió?</h3>
                    <div class="detail-item">
                        <span>${sanitize(notification.error_message)}</span>
                    </div>
                </div>
                ` : ''}

                ${notification.attempts > 0 ? `
                <div class="detail-section">
                    <h3>Intentos de Envío</h3>
                    <div class="detail-item">
                        <span class="badge badge-warning">${notification.attempts} intentos</span>
                    </div>
                </div>
                ` : ''}
                
            </div>
        `;
        
        document.getElementById('notification-details').innerHTML = detailsHTML;
        
        // Mostrar/ocultar botón de marcar como leída
        const markReadBtn = document.getElementById('mark-read-btn');
        if (notification.status === 'read') {
            markReadBtn.style.display = 'none';
        } else {
            markReadBtn.style.display = 'inline-block';
        }
        
        // Mostrar modal
        new bootstrap.Modal(document.getElementById('notificationModal')).show();
        
    } catch (error) {
        console.error('Error al cargar detalles:', error);
        showError('No se pudieron cargar los detalles de la notificación');
    }
}

/**
 * Marcar notificación como leída desde el modal
 */
async function markAsReadFromModal() {
    if (!selectedNotificationId) return;
    
    try {
        await apiRequest(`/api/notifications/${selectedNotificationId}/read`, { method: 'POST' });
        showSuccess('Notificación marcada como leída');
        bootstrap.Modal.getInstance(document.getElementById('notificationModal'))?.hide();
        loadNotifications();
        loadStatistics();
        
    } catch (error) {
        console.error('Error al marcar como leída:', error);
        showError('No se pudo marcar la notificación como leída');
    }
}

/**
 * Marcar todas las notificaciones como leídas
 */
async function markAllAsRead() {
    if (!confirm('¿Deseas marcar todas las notificaciones como leídas?')) {
        return;
    }
    
    try {
        const result = await apiRequest('/api/notifications/read-all', { method: 'POST' });

        showSuccess(`${result.marked_read} notificaciones marcadas como leídas`);
        loadNotifications();
        loadStatistics();

    } catch (error) {
        console.error('Error al marcar todas como leídas:', error);
        showError('No se pudieron marcar todas las notificaciones como leídas');
    }
}

/**
 * Aplicar filtros
 */
function applyFilters() {
    currentPage = 1;
    loadNotifications();
}

/**
 * Limpiar filtros
 */
function clearFilters() {
    document.getElementById('filter-status').value = '';
    document.getElementById('filter-priority').value = '';
    document.getElementById('filter-type').value = '';
    document.getElementById('filter-recipient').value = '';
    currentPage = 1;
    loadNotifications();
}

/**
 * Actualizar contador de notificaciones
 */
function updateNotificationsCount(count) {
    document.getElementById('notifications-count').textContent = count;
}

/**
 * Formatear fecha
 */
function formatDate(dateString) {
    if (!dateString) return 'N/A';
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
 * Mostrar mensaje de éxito
 */
function showSuccess(message) {
    showNotification(message, 'success');
}

/**
 * Mostrar mensaje de error
 */
function showError(message) {
    showNotification(message, 'danger');
}

registrarAcciones({ applyFilters, changePageSize, clearFilters, goToPage, markAllAsRead, markAsReadFromModal, showNotificationDetails });

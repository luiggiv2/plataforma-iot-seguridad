/**
 * Dashboard Principal - JavaScript
 * 
 * Maneja la lógica del dashboard principal:
 * - Carga de datos desde la API
 * - Actualización de métricas
 * - Renderizado de gráficos
 * - Actualización automática
 */

// Variables globales para los gráficos
let securityScoreChart = null;
let alertsBySeverityChart = null;
let alertsTimelineChart = null;
let autoRefreshInterval = null;

/**
 * Inicialización al cargar la página
 */
document.addEventListener('DOMContentLoaded', function() {
    console.log('Dashboard cargado');
    
    // Cargar datos iniciales
    loadDashboardData();
    
    // Configurar actualización automática
    setupAutoRefresh();
});

/**
 * Configurar actualización automática
 */
function setupAutoRefresh() {
    // Limpiar intervalo existente si hay uno
    if (autoRefreshInterval) {
        clearInterval(autoRefreshInterval);
    }
    
    // Configurar nuevo intervalo
    autoRefreshInterval = setInterval(() => {
        console.log('Actualizando dashboard...');
        loadDashboardData();
    }, CONFIG.AUTO_REFRESH_INTERVAL);
}

/**
 * Cargar todos los datos del dashboard
 */
async function loadDashboardData() {
    try {
        // Actualizar timestamp
        updateTimestamp();
        
        // Cargar datos en paralelo
        await Promise.all([
            loadOverview(),
            loadRecentAlerts(),
            loadTopRecommendations(),
            loadCriticalVulnerabilities(),
            loadMetricsTimeline()
        ]);
        
        console.log('Dashboard actualizado exitosamente');
    } catch (error) {
        console.error('Error cargando dashboard:', error);
        showNotification('Error al cargar los datos del dashboard', 'danger');
    }
}

/**
 * Actualizar timestamp de última actualización
 */
function updateTimestamp() {
    const now = new Date();
    // Fecha completa DD/MM/AAAA seguida de la hora
    const dateString = now.toLocaleDateString('es-ES', {
        day: '2-digit',
        month: '2-digit',
        year: 'numeric'
    });
    const timeString = now.toLocaleTimeString('es-ES');
    document.getElementById('updateTime').textContent = `${dateString} ${timeString}`;
}

/**
 * Cargar resumen general (overview)
 */
async function loadOverview() {
    try {
        const data = await apiRequest(CONFIG.API_ENDPOINTS.dashboard.overview);
        
        // Actualizar métricas de dispositivos
        document.getElementById('totalDevices').textContent = data.devices.total;

        // Actualizar métricas de alertas
        document.getElementById('totalAlerts').textContent = data.alerts.total_active;

        // Actualizar métricas de vulnerabilidades
        document.getElementById('totalVulnerabilities').textContent = data.vulnerabilities.total_count ?? data.vulnerabilities.total_devices_affected;

        // Actualizar métricas de recomendaciones
        document.getElementById('totalRecommendations').textContent = data.recommendations.total_pending;

        // Actualizar metricas de analisis de trafico ML
        if (data.traffic_analysis) {
            document.getElementById('totalAnalyzed').textContent = data.traffic_analysis.total_analyzed.toLocaleString('es-ES');
            document.getElementById('maliciousDetected').textContent = data.traffic_analysis.malicious_detected.toLocaleString('es-ES');
            document.getElementById('benignCount').textContent = data.traffic_analysis.benign_count.toLocaleString('es-ES');

            // Porcentajes sobre el total de flujos analizados: maliciosos + benignos = 100%
            // El benigno se deriva del malicioso (benign = total - malicious en el backend)
            // para que ambos porcentajes sumen exactamente 100 tras el redondeo.
            const maliciousRate = data.traffic_analysis.total_analyzed > 0
                ? data.traffic_analysis.detection_rate
                : 0;
            document.getElementById('detectionRate').textContent = maliciousRate;
            document.getElementById('benignRate').textContent = data.traffic_analysis.total_analyzed > 0
                ? Number((100 - maliciousRate).toFixed(2))
                : 0;
        }

        // Actualizar security score
        updateSecurityScore(data.security_score);

        // Actualizar gráfico de alertas por severidad
        updateAlertsBySeverityChart(data.alerts.by_severity);
        
    } catch (error) {
        console.error('Error cargando overview:', error);
        handleLoadError('totalDevices', 'Error al cargar resumen');
    }
}

/**
 * Actualizar Security Score
 */
function updateSecurityScore(score) {
    const scoreText = document.getElementById('securityScoreText');
    scoreText.textContent = `${score}/100`;
    
    // Determinar color según el score
    let color, status;
    if (score >= 80) {
        color = CONFIG.CHART_COLORS.success;
        status = 'Excelente';
    } else if (score >= 60) {
        color = CONFIG.CHART_COLORS.primary;
        status = 'Bueno';
    } else if (score >= 40) {
        color = CONFIG.CHART_COLORS.medium;
        status = 'Regular';
    } else {
        color = CONFIG.CHART_COLORS.critical;
        status = 'Crítico';
    }
    
    scoreText.style.color = color;
    scoreText.innerHTML = `${score}/100 <small class="text-muted">(${status})</small>`;
    
    // Actualizar gráfico de gauge
    updateSecurityScoreChart(score, color);
}

/**
 * Actualizar gráfico de Security Score (gauge)
 */
function updateSecurityScoreChart(score, color) {
    const ctx = document.getElementById('securityScoreChart');
    
    if (securityScoreChart) {
        securityScoreChart.destroy();
    }
    
    securityScoreChart = new Chart(ctx, {
        type: 'doughnut',
        data: {
            datasets: [{
                data: [score, 100 - score],
                backgroundColor: [color, '#e9ecef'],
                borderWidth: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: true,
            cutout: '75%',
            plugins: {
                legend: {
                    display: false
                },
                tooltip: {
                    enabled: false
                }
            }
        }
    });
}

/**
 * Actualizar gráfico de alertas por severidad
 */
function updateAlertsBySeverityChart(severityData) {
    const ctx = document.getElementById('alertsBySeverityChart');
    
    if (alertsBySeverityChart) {
        alertsBySeverityChart.destroy();
    }
    
    alertsBySeverityChart = new Chart(ctx, {
        type: 'doughnut',
        data: {
            // Sin "Info": las alertas informativas no se muestran en el gráfico.
            // Color de cada porción tomado de SEVERITY_CONFIG (config.js), la
            // misma fuente que pinta las insignias de la lista de alertas.
            labels: ['Críticas', 'Altas', 'Medias', 'Bajas'],
            datasets: [{
                data: [
                    severityData.critical,
                    severityData.high,
                    severityData.medium,
                    severityData.low
                ],
                backgroundColor: ['critical', 'high', 'medium', 'low']
                    .map(sev => getSeverityConfig(sev).color)
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: true,
            plugins: {
                legend: {
                    position: 'bottom'
                }
            }
        }
    });
}

/**
 * Cargar alertas recientes
 */
async function loadRecentAlerts() {
    try {
        const data = await apiRequest(CONFIG.API_ENDPOINTS.dashboard.recentAlerts + '?limit=5');
        
        const listContainer = document.getElementById('recentAlertsList');
        
        if (data.length === 0) {
            listContainer.innerHTML = `
                <div class="list-group-item text-center text-muted">
                    <i class="fas fa-check-circle"></i> No hay alertas recientes
                </div>
            `;
            return;
        }
        
        listContainer.innerHTML = data.map(alert => {
            const severityConfig = getSeverityConfig(alert.severity);
            return `
                <a href="alerts.html?id=${alert.id}" class="list-group-item list-group-item-action">
                    <div class="d-flex w-100 justify-content-between align-items-start">
                        <div class="flex-grow-1">
                            <h6 class="mb-1">
                                <i class="fas ${severityConfig.icon}" style="color: ${severityConfig.color}"></i>
                                ${sanitize(alert.title)}
                            </h6>
                            <p class="mb-1 small text-muted">${sanitize(alert.device_hostname || 'Dispositivo desconocido')}</p>
                        </div>
                        <div class="text-end">
                            <span class="badge bg-${severityConfig.badge} ${severityConfig.textClass}">${severityConfig.label}</span>
                            <small class="d-block text-muted mt-1">${formatRelativeTime(alert.age_hours)}</small>
                        </div>
                    </div>
                </a>
            `;
        }).join('');
        
    } catch (error) {
        console.error('Error cargando alertas recientes:', error);
        handleLoadError('recentAlertsList', 'Error al cargar alertas');
    }
}

/**
 * Cargar recomendaciones prioritarias
 */
async function loadTopRecommendations() {
    try {
        const data = await apiRequest(CONFIG.API_ENDPOINTS.dashboard.topRecommendations + '?limit=5');
        
        const listContainer = document.getElementById('topRecommendationsList');
        
        if (data.length === 0) {
            listContainer.innerHTML = `
                <div class="list-group-item text-center text-muted">
                    <i class="fas fa-check-circle"></i> No hay recomendaciones pendientes
                </div>
            `;
            return;
        }
        
        listContainer.innerHTML = data.map(rec => {
            const priorityStars = '⭐'.repeat(6 - rec.priority);
            return `
                <a href="recommendations.html?id=${rec.id}" class="list-group-item list-group-item-action">
                    <div class="d-flex w-100 justify-content-between align-items-start">
                        <div class="flex-grow-1">
                            <h6 class="mb-1">
                                <i class="fas fa-lightbulb text-warning"></i>
                                ${sanitize(rec.title)}
                            </h6>
                            <p class="mb-1 small text-muted">${sanitize(rec.device_hostname || rec.device_name || 'General')}</p>
                        </div>
                        <div class="text-end">
                            <span class="badge bg-warning text-dark" title="Prioridad ${sanitize(rec.priority)}">${priorityStars}</span>
                            <small class="d-block text-muted mt-1">${formatRelativeTime(rec.age_hours)}</small>
                        </div>
                    </div>
                </a>
            `;
        }).join('');
        
    } catch (error) {
        console.error('Error cargando recomendaciones:', error);
        handleLoadError('topRecommendationsList', 'Error al cargar recomendaciones');
    }
}

/**
 * Cargar vulnerabilidades críticas
 */
async function loadCriticalVulnerabilities() {
    try {
        const data = await apiRequest(CONFIG.API_ENDPOINTS.dashboard.criticalVulnerabilities + '?limit=5&affecting_devices=false');
        
        const tbody = document.getElementById('criticalVulnsBody');
        
        // Verificar si data es un array
        const vulns = Array.isArray(data) ? data : [];
        
        if (vulns.length === 0) {
            tbody.innerHTML = `
                <tr>
                    <td colspan="5" class="text-center text-muted p-4">
                        <i class="fas fa-check-circle"></i> No hay vulnerabilidades críticas
                    </td>
                </tr>
            `;
            return;
        }
        
        tbody.innerHTML = vulns.map(vuln => {
            const sev = (vuln.severity || '').toLowerCase();
            const severityBadge = sev === 'critical' ? 'danger' : sev === 'high' ? 'warning' : 'secondary';
            const cvssScore = vuln.cvss_score || 0;
            const description = vuln.description || 'Sin descripción';
            const shortDesc = description.length > 100 ? description.substring(0, 100) + '...' : description;
            const publishedDate = vuln.published_date || vuln.created_at;
            const devicesCount = vuln.affected_devices_count || vuln.device_vulnerabilities_count || 0;
            
            return `
                <tr>
                    <td>
                        <a href="vulnerabilities.html?cve=${sanitize(vuln.cve_id)}" class="text-decoration-none">
                            <strong>${sanitize(vuln.cve_id)}</strong>
                        </a>
                    </td>
                    <td>
                        <span class="badge bg-${severityBadge}">${sanitize(vuln.severity ? vuln.severity.toUpperCase() : 'UNKNOWN')}</span>
                    </td>
                    <td>
                        <span class="badge bg-dark">${cvssScore.toFixed(1)}</span>
                    </td>
                    <td>
                        <small>${sanitize(shortDesc)}</small>
                    </td>
                    <td class="text-center">
                        <span class="badge bg-info">${devicesCount} dispositivo${devicesCount !== 1 ? 's' : ''}</span>
                        <br>
                        <small class="text-muted">${publishedDate ? formatDate(publishedDate) : 'N/A'}</small>
                    </td>
                </tr>
            `;
        }).join('');
        
    } catch (error) {
        console.error('Error cargando vulnerabilidades críticas:', error);
        handleLoadError('criticalVulnsBody', 'Error al cargar vulnerabilidades');
    }
}

/**
 * Cargar timeline de métricas
 */
async function loadMetricsTimeline() {
    try {
        const data = await apiRequest(CONFIG.API_ENDPOINTS.dashboard.metricsTimeline + '?days=7');
        
        const ctx = document.getElementById('alertsTimelineChart');
        
        if (alertsTimelineChart) {
            alertsTimelineChart.destroy();
        }
        
        const labels = data.timeline.map(item => {
            const date = parseApiDate(item.date);
            return date.toLocaleDateString('es-ES', { month: 'short', day: 'numeric' });
        });
        
        alertsTimelineChart = new Chart(ctx, {
            type: 'line',
            data: {
                labels: labels,
                datasets: [
                    {
                        label: 'Alertas Creadas',
                        data: data.timeline.map(item => item.alerts_created),
                        borderColor: CONFIG.CHART_COLORS.critical,
                        backgroundColor: CONFIG.CHART_COLORS.critical + '20',
                        tension: 0.4
                    },
                    {
                        label: 'Alertas Resueltas',
                        data: data.timeline.map(item => item.alerts_resolved),
                        borderColor: CONFIG.CHART_COLORS.success,
                        backgroundColor: CONFIG.CHART_COLORS.success + '20',
                        tension: 0.4
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: true,
                plugins: {
                    legend: {
                        position: 'bottom'
                    }
                },
                scales: {
                    y: {
                        beginAtZero: true,
                        ticks: {
                            stepSize: 1
                        }
                    }
                }
            }
        });
        
    } catch (error) {
        console.error('Error cargando timeline:', error);
    }
}

/**
 * Limpiar recursos al salir de la página
 */
window.addEventListener('beforeunload', function() {
    if (autoRefreshInterval) {
        clearInterval(autoRefreshInterval);
    }
    
    // Destruir gráficos
    if (securityScoreChart) securityScoreChart.destroy();
    if (alertsBySeverityChart) alertsBySeverityChart.destroy();
    if (alertsTimelineChart) alertsTimelineChart.destroy();
});
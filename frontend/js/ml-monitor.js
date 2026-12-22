/**
 * Monitoreo ML - JavaScript
 *
 * Página dedicada al análisis de todo el tráfico recibido por la
 * plataforma y procesado por los modelos de Machine Learning:
 * - Métricas acumuladas (flujos, maliciosos, benignos, anomalías)
 * - Estado de los modelos (health check)
 * - Timeline de actividad de análisis
 * - Distribución por tipo de ataque
 * - Últimas detecciones maliciosas
 */

let trafficTimelineChart = null;
let attackTypesChart = null;
let autoRefreshInterval = null;

// Ventana del panel: 'auto' (adaptativa 24h→7d→30d) o horas fijas ('24'|'168'|'720')
let panelWindowMode = 'auto';

document.addEventListener('DOMContentLoaded', function() {
    loadAll();
    autoRefreshInterval = setInterval(loadAll, CONFIG.AUTO_REFRESH_INTERVAL);
});

async function loadAll() {
    updateTimestamp();
    await Promise.all([
        loadMLCards(),
        loadModelHealth(),
        loadTrafficPanel()
    ]);
}

function updateTimestamp() {
    const el = document.getElementById('updateTime');
    if (!el) return;
    // Fecha completa DD/MM/AAAA seguida de la hora (igual que el dashboard)
    const now = new Date();
    const dateString = now.toLocaleDateString('es-ES', {
        day: '2-digit',
        month: '2-digit',
        year: 'numeric'
    });
    el.textContent = `${dateString} ${now.toLocaleTimeString('es-ES')}`;
}

/**
 * Tarjetas de métricas acumuladas (mismas cifras que el dashboard)
 */
async function loadMLCards() {
    try {
        const data = await apiRequest(CONFIG.API_ENDPOINTS.dashboard.overview);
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
    } catch (error) {
        console.error('Error cargando métricas ML:', error);
    }
}

/**
 * Estado de los modelos ML (health check)
 */
async function loadModelHealth() {
    try {
        const health = await apiRequest(CONFIG.API_ENDPOINTS.traffic.health);
        const el = document.getElementById('modelsStatus');
        if (!el) return;

        if (health.models_loaded) {
            // Todo correcto: no se muestra detalle técnico (conteo de modelos y
            // features). El indicador solo aparece cuando algo falla.
            el.innerHTML = '';
        } else {
            el.innerHTML = `
                <i class="fas fa-times-circle text-danger me-1"></i>
                Modelos ML no cargados
            `;
        }
    } catch (error) {
        console.error('Error cargando estado de modelos:', error);
        const el = document.getElementById('modelsStatus');
        if (el) el.innerHTML = '<i class="fas fa-question-circle text-muted me-1"></i>Estado de modelos no disponible';
    }
}

/**
 * Panel de tráfico ML: timeline, tipos de ataque y últimas detecciones.
 * Ventana seleccionable: 'auto' (intenta 24h; si no hay datos amplía a 7 y
 * 30 días) o fija (24h / 7d / 30d) via el selector del encabezado.
 */
async function loadTrafficPanel() {
    try {
        const windows = [
            { hours: 24, label: 'últimas 24 horas' },
            { hours: 168, label: 'últimos 7 días' },
            { hours: 720, label: 'últimos 30 días' }
        ];

        let data = null;
        let windowUsed = windows[0];

        if (panelWindowMode === 'auto') {
            for (const w of windows) {
                data = await apiRequest(`${CONFIG.API_ENDPOINTS.traffic.statsDashboard}?hours=${w.hours}`);
                windowUsed = w;
                if (data.totals.analyzed > 0) break;
            }
        } else {
            const hours = parseInt(panelWindowMode);
            windowUsed = windows.find(w => w.hours === hours) || windows[0];
            data = await apiRequest(`${CONFIG.API_ENDPOINTS.traffic.statsDashboard}?hours=${hours}`);
        }

        document.getElementById('trafficPanelWindow').textContent = windowUsed.label;
        const attackWindowEl = document.getElementById('attackTypesWindow');
        if (attackWindowEl) attackWindowEl.textContent = windowUsed.label;

        renderTrafficTimeline(data);
        renderAttackTypes(data);
        renderRecentDetections(data.recent_detections);

    } catch (error) {
        console.error('Error cargando panel de tráfico ML:', error);
    }
}

/**
 * Cambiar la ventana del panel desde el selector
 */
function changePanelWindow() {
    panelWindowMode = document.getElementById('panelWindowSelect').value;
    loadTrafficPanel();
}

/**
 * Gráfico de área apilada: análisis por intervalo, separados por clasificación
 */
function renderTrafficTimeline(data) {
    const ctx = document.getElementById('trafficTimelineChart');
    if (!ctx) return;

    if (trafficTimelineChart) trafficTimelineChart.destroy();

    const labels = data.timeline.map(item => {
        if (data.interval === 'hour') {
            const date = new Date(item.period + ':00Z');
            return date.toLocaleString('es-ES', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
        }
        const date = new Date(item.period + 'T12:00:00Z');
        return date.toLocaleDateString('es-ES', { day: 'numeric', month: 'short' });
    });

    trafficTimelineChart = new Chart(ctx, {
        type: 'line',
        data: {
            labels: labels,
            datasets: [
                {
                    label: 'Maliciosos',
                    data: data.timeline.map(item => item.malicious),
                    borderColor: CONFIG.CHART_COLORS.critical,
                    backgroundColor: CONFIG.CHART_COLORS.critical + '40',
                    fill: true,
                    tension: 0.3
                },
                {
                    label: 'Benignos',
                    data: data.timeline.map(item => item.benign),
                    borderColor: CONFIG.CHART_COLORS.success,
                    backgroundColor: CONFIG.CHART_COLORS.success + '40',
                    fill: true,
                    tension: 0.3
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            interaction: { mode: 'index', intersect: false },
            plugins: {
                legend: { position: 'bottom' }
            },
            scales: {
                y: {
                    stacked: true,
                    beginAtZero: true,
                    title: { display: true, text: 'Flujos analizados' }
                }
            }
        }
    });
}

/**
 * Doughnut de distribución por tipo de ataque (en flujos detectados)
 */
function renderAttackTypes(data) {
    const ctx = document.getElementById('attackTypesChart');
    if (!ctx) return;

    if (attackTypesChart) {
        attackTypesChart.destroy();
        attackTypesChart = null;
    }

    const emptyEl = document.getElementById('attackTypesEmpty');
    const isEmpty = !data.attack_types || data.attack_types.length === 0;
    if (emptyEl) emptyEl.style.display = isEmpty ? 'block' : 'none';
    if (isEmpty) {
        return;
    }

    const palette = ['#dc3545', '#fd7e14', '#ffc107', '#6f42c1', '#0d6efd', '#20c997', '#e83e8c', '#6c757d', '#17a2b8', '#28a745'];

    attackTypesChart = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: data.attack_types.map(a => a.type),
            datasets: [{
                data: data.attack_types.map(a => a.count),
                backgroundColor: data.attack_types.map((_, i) => palette[i % palette.length]),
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
                            const value = context.parsed || 0;
                            const total = context.dataset.data.reduce((a, b) => a + b, 0);
                            const pct = total > 0 ? ((value / total) * 100).toFixed(1) : '0.0';
                            return `${context.label}: ${value.toLocaleString('es-ES')} flujos (${pct}%)`;
                        }
                    }
                }
            }
        }
    });
}

/**
 * Tabla de últimas detecciones maliciosas
 */
function renderRecentDetections(detections) {
    const tbody = document.getElementById('recentDetectionsBody');
    const badge = document.getElementById('recentDetectionsCount');
    if (!tbody) return;

    if (badge) badge.textContent = detections.length;

    if (!detections || detections.length === 0) {
        tbody.innerHTML = `
            <tr>
                <td colspan="4" class="text-center text-muted p-4">
                    <i class="fas fa-check-circle"></i> No hay detecciones maliciosas registradas
                </td>
            </tr>
        `;
        return;
    }

    tbody.innerHTML = detections.map(d => {
        const time = d.timestamp ? new Date(d.timestamp + 'Z').toLocaleString('es-ES', {
            day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit'
        }) : 'N/A';
        const deviceCell = d.device_hostname
            ? `<a href="alerts.html?device_id=${d.device_id}" class="text-decoration-none" title="Ver alertas del dispositivo">
                   <i class="fas fa-microchip me-1"></i>${sanitize(d.device_hostname)}
               </a>`
            : '<span class="text-muted">Desconocido</span>';
        const flowsCell = d.malicious_flows && d.flows > 1
            ? `<span class="badge bg-danger">${d.malicious_flows}</span> / ${d.flows}`
            : `<span class="badge bg-danger">${d.flows}</span>`;

        return `
            <tr>
                <td><small>${time}</small></td>
                <td>${deviceCell}</td>
                <td><span class="badge bg-dark">${sanitize(d.attack_type)}</span></td>
                <td class="text-center">${flowsCell}</td>
            </tr>
        `;
    }).join('');
}

/**
 * Limpiar recursos al salir de la página
 */
window.addEventListener('beforeunload', function() {
    if (autoRefreshInterval) clearInterval(autoRefreshInterval);
    if (trafficTimelineChart) trafficTimelineChart.destroy();
    if (attackTypesChart) attackTypesChart.destroy();
});

registrarAcciones({ changePanelWindow });

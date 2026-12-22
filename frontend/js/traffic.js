/**
 * Traffic Analysis Page Logic
 *
 * Handles:
 * - Submitting flows for ML analysis
 * - Displaying prediction results
 * - Loading model info
 * - Sample data loading
 */

// ── Sample flow data ────────────────────────────────────────────
// Dos flujos reales del extractor v4 (contrato cicflow_base_v3, 68 columnas)
// tomados de CICIoT2023 (conjunto público): Benign_Final y DDoS-ACK_Fragmentation.
// Con los modelos v4-c el primero sale benigno y el segundo malicioso (DoS_DDoS).
const FEATURE_SCHEMA_VERSION = 'cicflow_base_v3';

const SAMPLE_FLOWS = {
    benign: {
        "Protocol": 17,
        "Flow Duration": 0,
        "Tot Fwd Pkts": 1,
        "Tot Bwd Pkts": 0,
        "TotLen Fwd Pkts": 64,
        "TotLen Bwd Pkts": 0,
        "Fwd Pkt Len Max": 64,
        "Fwd Pkt Len Min": 64,
        "Fwd Pkt Len Mean": 64,
        "Fwd Pkt Len Std": 0,
        "Bwd Pkt Len Max": 0,
        "Bwd Pkt Len Min": 0,
        "Bwd Pkt Len Mean": 0,
        "Bwd Pkt Len Std": 0,
        "Flow Byts/s": 0,
        "Flow Pkts/s": 0,
        "Flow IAT Mean": 0,
        "Flow IAT Std": 0,
        "Flow IAT Max": 0,
        "Flow IAT Min": 0,
        "Fwd IAT Tot": 0,
        "Fwd IAT Mean": 0,
        "Fwd IAT Std": 0,
        "Fwd IAT Max": 0,
        "Fwd IAT Min": 0,
        "Bwd IAT Tot": 0,
        "Bwd IAT Mean": 0,
        "Bwd IAT Std": 0,
        "Bwd IAT Max": 0,
        "Bwd IAT Min": 0,
        "Fwd PSH Flags": 0,
        "Bwd PSH Flags": 0,
        "Fwd URG Flags": 0,
        "Bwd URG Flags": 0,
        "Fwd Header Len": 8,
        "Bwd Header Len": 0,
        "Fwd Pkts/s": 0,
        "Bwd Pkts/s": 0,
        "Pkt Len Min": 64,
        "Pkt Len Max": 64,
        "Pkt Len Mean": 64,
        "Pkt Len Std": 0,
        "Pkt Len Var": 0,
        "FIN Flag Cnt": 0,
        "SYN Flag Cnt": 0,
        "RST Flag Cnt": 0,
        "PSH Flag Cnt": 0,
        "ACK Flag Cnt": 0,
        "URG Flag Cnt": 0,
        "CWE Flag Count": 0,
        "ECE Flag Cnt": 0,
        "Down/Up Ratio": 0,
        "Pkt Size Avg": 64,
        "Fwd Seg Size Avg": 64,
        "Bwd Seg Size Avg": 0,
        "Init Fwd Win Byts": -1,
        "Init Bwd Win Byts": -1,
        "Fwd Act Data Pkts": 1,
        "Fwd Seg Size Min": 8,
        "Active Mean": 0,
        "Active Std": 0,
        "Active Max": 0,
        "Active Min": 0,
        "Idle Mean": 0,
        "Idle Std": 0,
        "Idle Max": 0,
        "Idle Min": 0,
        "is_single_packet": 1
    },
    ddos: {
        "Protocol": 6,
        "Flow Duration": 1,
        "Tot Fwd Pkts": 2,
        "Tot Bwd Pkts": 0,
        "TotLen Fwd Pkts": 1800,
        "TotLen Bwd Pkts": 0,
        "Fwd Pkt Len Max": 1460,
        "Fwd Pkt Len Min": 340,
        "Fwd Pkt Len Mean": 900,
        "Fwd Pkt Len Std": 791.9595949289333,
        "Bwd Pkt Len Max": 0,
        "Bwd Pkt Len Min": 0,
        "Bwd Pkt Len Mean": 0,
        "Bwd Pkt Len Std": 0,
        "Flow Byts/s": 1800000000,
        "Flow Pkts/s": 2000000,
        "Flow IAT Mean": 1,
        "Flow IAT Std": 0,
        "Flow IAT Max": 1,
        "Flow IAT Min": 1,
        "Fwd IAT Tot": 1,
        "Fwd IAT Mean": 1,
        "Fwd IAT Std": 0,
        "Fwd IAT Max": 1,
        "Fwd IAT Min": 1,
        "Bwd IAT Tot": 0,
        "Bwd IAT Mean": 0,
        "Bwd IAT Std": 0,
        "Bwd IAT Max": 0,
        "Bwd IAT Min": 0,
        "Fwd PSH Flags": 0,
        "Bwd PSH Flags": 0,
        "Fwd URG Flags": 0,
        "Bwd URG Flags": 0,
        "Fwd Header Len": 20,
        "Bwd Header Len": 0,
        "Fwd Pkts/s": 2000000,
        "Bwd Pkts/s": 0,
        "Pkt Len Min": 340,
        "Pkt Len Max": 1460,
        "Pkt Len Mean": 900,
        "Pkt Len Std": 791.9595949289333,
        "Pkt Len Var": 627200,
        "FIN Flag Cnt": 0,
        "SYN Flag Cnt": 0,
        "RST Flag Cnt": 0,
        "PSH Flag Cnt": 0,
        "ACK Flag Cnt": 1,
        "URG Flag Cnt": 0,
        "CWE Flag Count": 0,
        "ECE Flag Cnt": 0,
        "Down/Up Ratio": 0,
        "Pkt Size Avg": 900,
        "Fwd Seg Size Avg": 900,
        "Bwd Seg Size Avg": 0,
        "Init Fwd Win Byts": 512,
        "Init Bwd Win Byts": -1,
        "Fwd Act Data Pkts": 2,
        "Fwd Seg Size Min": 20,
        "Active Mean": 1,
        "Active Std": 0,
        "Active Max": 1,
        "Active Min": 1,
        "Idle Mean": 0,
        "Idle Std": 0,
        "Idle Max": 0,
        "Idle Min": 0,
        "is_single_packet": 0
    }
};

// ── Page initialization ─────────────────────────────────────────

document.addEventListener('DOMContentLoaded', () => {
    loadModelInfo();
});

// ── Load model info ─────────────────────────────────────────────

async function loadModelInfo() {
    try {
        const data = await apiRequest(CONFIG.API_ENDPOINTS.traffic.modelInfo);

        // L1 info
        const l1 = data.levels?.level1_binary;
        if (l1) {
            const l1Metrics = l1.metrics || {};
            // Fase 8B.2: los valores de la API se insertan como texto seguro.
            renderModelInfo('l1ModelInfo', l1, renderMetricsTable(l1Metrics));
        }

        // L2 info
        const l2 = data.levels?.level2_detailed;
        if (l2) {
            const l2Metrics = l2.metrics || {};
            // Fase 8B.2: los valores de la API se insertan como texto seguro.
            renderModelInfo('l2ModelInfo', l2, renderMetricsTable(l2Metrics));

            // Attack classes in architecture diagram
            const attackEl = document.getElementById('attackClassesList');
            if (attackEl && l2.classes) {
                attackEl.textContent = l2.classes.join(', ');
            }
        }
    } catch (error) {
        console.error('Error loading model info:', error);
        document.getElementById('l1ModelInfo').innerHTML = `
            <div class="alert alert-warning">
                <i class="fas fa-exclamation-triangle"></i>
                No se pudo cargar la informacion de modelos. Verifique que el backend esta activo.
            </div>`;
        document.getElementById('l2ModelInfo').innerHTML = `
            <div class="alert alert-warning">
                <i class="fas fa-exclamation-triangle"></i>
                No se pudo cargar la informacion de modelos.
            </div>`;
    }
}

function renderMetricsTable(metrics) {
    if (!metrics || Object.keys(metrics).length === 0) {
        return '<p class="text-muted">Metricas no disponibles</p>';
    }
    const pct = (v) => (typeof v === 'number') ? (v * 100).toFixed(1) + '%' : '-';
    let html = '<table class="table table-sm table-bordered mt-2"><thead><tr><th>Modelo</th><th>F1-macro</th><th>FPR</th><th>FNR</th></tr></thead><tbody>';
    for (const [model, m] of Object.entries(metrics)) {
        html += `<tr>
            <td>${sanitize(model)}</td>
            <td>${pct(m.f1_macro)}</td>
            <td>${pct(m.fpr)}</td>
            <td>${pct(m.fnr)}</td>
        </tr>`;
    }
    html += '</tbody></table><p class="small text-muted mb-0">Test de los conjuntos públicos (domain-macro). En redes no vistas el detector generaliza mal.</p>';
    return html;
}

// ── Sample data ─────────────────────────────────────────────────

function loadSample(type) {
    const sample = SAMPLE_FLOWS[type];
    if (sample) {
        document.getElementById('sampleJsonInput').value = JSON.stringify(sample, null, 2);
        // Also fill the main input
        document.getElementById('flowJsonInput').value = JSON.stringify(sample, null, 2);
    }
}

// ── Submit analysis ─────────────────────────────────────────────

async function submitAnalysis() {
    const btn = document.getElementById('analyzeBtn');
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner-border spinner-border-sm"></span> Analizando...';

    try {
        // Get features from the active tab
        let jsonStr = document.getElementById('flowJsonInput').value.trim();
        if (!jsonStr) {
            jsonStr = document.getElementById('sampleJsonInput').value.trim();
        }

        if (!jsonStr) {
            showNotification('Ingrese las features del flujo de red', 'warning');
            return;
        }

        let features;
        try {
            features = JSON.parse(jsonStr);
        } catch (e) {
            showNotification('JSON invalido. Verifique el formato.', 'danger');
            return;
        }

        const payload = { features, feature_schema_version: FEATURE_SCHEMA_VERSION };

        const deviceId = document.getElementById('deviceIdInput').value;
        if (deviceId) payload.device_id = parseInt(deviceId);

        const srcIp = document.getElementById('sourceIpInput').value;
        if (srcIp) payload.source_ip = srcIp;

        const dstIp = document.getElementById('destIpInput').value;
        if (dstIp) payload.destination_ip = dstIp;

        const response = await apiRequest(CONFIG.API_ENDPOINTS.traffic.analyze, {
            method: 'POST',
            body: JSON.stringify(payload)
        });

        displayResults(response);

    } catch (error) {
        console.error('Error analyzing traffic:', error);
        showNotification('Error al analizar el trafico: ' + error.message, 'danger');
    } finally {
        btn.disabled = false;
        btn.innerHTML = '<i class="fas fa-play"></i> Analizar Flujo';
    }
}

// ── Display results ─────────────────────────────────────────────

function displayResults(response) {
    const section = document.getElementById('resultsSection');
    section.style.display = 'block';
    section.scrollIntoView({ behavior: 'smooth' });

    const result = response.result;

    // Classification badge
    const classEl = document.getElementById('classificationResult');
    const classBadge = document.getElementById('classificationBadge');
    if (result.is_malicious) {
        classEl.textContent = 'MALICIOSO';
        classBadge.className = 'text-center p-3 rounded bg-danger text-white';
    } else {
        classEl.textContent = 'BENIGNO';
        classBadge.className = 'text-center p-3 rounded bg-success text-white';
    }

    // Attack type
    const attackEl = document.getElementById('attackTypeResult');
    attackEl.textContent = result.attack_type || 'N/A';

    // Confidence
    const confEl = document.getElementById('confidenceResult');
    confEl.textContent = (result.confidence * 100).toFixed(1) + '%';

    // Anomaly
    const anomEl = document.getElementById('anomalyResult');
    anomEl.textContent = result.is_anomaly ? 'Si' : 'No';
    anomEl.className = result.is_anomaly ? 'text-danger' : 'text-success';

    // Predictions table
    const tbody = document.getElementById('predictionsTable');
    tbody.innerHTML = '';

    for (const [key, pred] of Object.entries(result.predictions || {})) {
        const parts = key.split('_');
        const level = parts[0].toUpperCase();
        const model = parts.slice(1).join('_');

        let predLabel = '';
        let confidence = '';

        if ('label' in pred) {
            predLabel = pred.label;
            confidence = (pred.confidence * 100).toFixed(1) + '%';
        } else if ('is_anomaly' in pred) {
            predLabel = pred.is_anomaly ? 'Anomalia' : 'Normal';
            confidence = pred.anomaly_score ? pred.anomaly_score.toFixed(4) : '-';
        }

        const labelClass = (predLabel !== 'Benign' && predLabel !== 'BENIGN' && predLabel !== 'Normal')
            ? 'text-danger fw-bold' : 'text-success';

        // Fase 8B.2: fila construida por DOM; los valores van como texto.
        const tr = document.createElement('tr');
        const tdLevel = document.createElement('td');
        const badge = document.createElement('span');
        badge.className = 'badge ' + (level === 'L1' ? 'bg-primary' : 'bg-warning text-dark');
        badge.textContent = String(level ?? '');
        tdLevel.appendChild(badge);
        tr.appendChild(tdLevel);
        for (const [cls, value] of [[null, model], [labelClass, predLabel], [null, confidence]]) {
            const td = document.createElement('td');
            if (cls) td.className = cls;
            td.textContent = String(value ?? '');
            tr.appendChild(td);
        }
        tbody.appendChild(tr);
    }

    // Alert info
    const alertSection = document.getElementById('alertCreatedInfo');
    if (response.alert) {
        alertSection.style.display = 'block';
        document.getElementById('alertDetails').textContent =
            `ID: ${response.alert.alert_id}, Severidad: ${response.alert.severity}, Prioridad: ${response.alert.priority}`;
    } else {
        alertSection.style.display = 'none';
    }
}

// ── Toggle architecture ─────────────────────────────────────────

function toggleArchitecture() {
    const section = document.getElementById('architectureSection');
    const icon = document.getElementById('archToggleIcon');
    const text = document.getElementById('archToggleText');

    if (section.style.display === 'none') {
        section.style.display = 'block';
        icon.className = 'fas fa-eye';
        text.textContent = 'Ocultar';
    } else {
        section.style.display = 'none';
        icon.className = 'fas fa-eye-slash';
        text.textContent = 'Mostrar';
    }
}

// ── Fase 8B.2: render seguro de la info de modelo ────────────────
// Los campos provienen de la API (derivados de metadata.joblib). Se insertan
// como texto; solo la tabla de metricas, generada localmente, es HTML.
function renderModelInfo(elementId, info, metricsHtml) {
    const el = document.getElementById(elementId);
    if (!el) return;
    el.replaceChildren();

    const desc = document.createElement('p');
    desc.className = 'text-muted';
    desc.textContent = String(info.description ?? '');
    el.appendChild(desc);

    const rows = [
        ['Clases:', (info.classes || []).join(', ')],
        ['Features:', info.features_count],
        ['Modelos cargados:', (info.models_loaded || []).join(', ')],
    ];
    for (const [label, value] of rows) {
        const p = document.createElement('p');
        const b = document.createElement('strong');
        b.textContent = label;
        p.appendChild(b);
        p.appendChild(document.createTextNode(' ' + String(value ?? '')));
        el.appendChild(p);
    }

    const metrics = document.createElement('div');
    metrics.innerHTML = metricsHtml;   // generado localmente, sin datos de usuario
    el.appendChild(metrics);
}

registrarAcciones({ loadSample, submitAnalysis, toggleArchitecture });

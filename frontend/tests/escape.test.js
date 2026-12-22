// Ningún dato de la API debe llegar al panel como HTML.
// Ejecutar: node --test frontend/tests/
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const MALO = `"'><img src=x onerror=alert(1)>`;
const FECHA = '2026-12-22T10:00:00';

// Navegador mínimo: guarda todo lo que se escribe en innerHTML.
function pagina(script, respuesta) {
    const escrito = [];
    const elementos = {};
    const elemento = () => new Proxy({ style: {}, dataset: {}, value: '', classList: { add() {}, remove() {}, toggle() {} } }, {
        get: (o, k) => k in o ? o[k]
            : k === 'querySelectorAll' ? () => []
            : ['querySelector', 'appendChild', 'closest'].includes(k) ? () => elemento()
            : typeof k === 'string' && /^(addEventListener|setAttribute|removeAttribute|insertAdjacentHTML|remove|focus)$/.test(k) ? () => {}
            : undefined,
        set: (o, k, v) => { if (k === 'innerHTML') escrito.push(String(v)); o[k] = v; return true; },
    });
    const ctx = vm.createContext({
        console: { log() {}, warn() {}, error() {} },
        document: {
            getElementById: id => (elementos[id] ??= elemento()),
            querySelector: () => elemento(), querySelectorAll: () => [],
            createElement: () => elemento(), addEventListener() {}, body: elemento(),
        },
        bootstrap: { Modal: class { show() {} hide() {} static getInstance() { return null; } } },
        fetch: async () => ({ ok: true, json: async () => respuesta }),
        URLSearchParams, URL, setInterval() {}, setTimeout() {}, clearTimeout() {},
        location: { search: '', href: '', hostname: 'localhost' }, localStorage: { getItem: () => null, setItem() {} },
    });
    ctx.window = ctx;
    for (const f of ['config.js', script]) {
        vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'js', f), 'utf8'), ctx, { filename: f });
    }
    return { ctx, escrito };
}

function limpio(html, contiene = true) {
    assert.ok(!html.includes('<img'), 'dato sin escapar: ' + html.slice(Math.max(0, html.indexOf('<img') - 120), html.indexOf('<img') + 40));
    if (contiene) assert.ok(html.includes('&lt;img'), 'el dato de prueba no llegó a la página');
}

const dispositivo = {
    id: 1, hostname: MALO, ip_address: MALO, mac_address: MALO, device_type: MALO, manufacturer: MALO,
    model: MALO, firmware_version: MALO, description: MALO, status: MALO, health_status: MALO,
    risk_score: MALO, active_alerts: 1, open_vulnerabilities: 1, last_seen: FECHA, statistics: {},
};
const alerta = {
    id: 1, title: MALO, description: MALO, type: MALO, severity: MALO, priority: MALO, device_id: 1,
    device_hostname: MALO, device: dispositivo, created_at: FECHA, age_hours: 1,
    acknowledged: true, acknowledged_at: FECHA, acknowledged_by: MALO,
    resolved: true, resolved_at: FECHA, resolved_by: MALO,
};
const recomendacion = {
    id: 1, title: MALO, description: MALO, recommendation_type: MALO, status: MALO, priority: MALO,
    device_hostname: MALO, alert_title: MALO, created_at: FECHA, applied_at: FECHA, age_hours: 1,
    action_items: [{ step: MALO, action: MALO, details: MALO }],
};
const cve = {
    cve_id: MALO, severity: MALO, status: MALO, description: MALO, mitigation: MALO, cvss_score: 9.8,
    published_date: FECHA, last_modified: FECHA, affected_devices: [], references: [],
};

test('sanitize escapa etiquetas y comillas', () => {
    const { ctx } = pagina('devices.js', {});
    assert.equal(ctx.sanitize(`<a b="c" d='e'>&`), '&lt;a b=&quot;c&quot; d=&#39;e&#39;&gt;&amp;');
    assert.equal(ctx.sanitize(null), '');
    assert.equal(ctx.sanitize(0), '0');
});

for (const [nombre, script, datos, tarjeta, detalle, arg] of [
    ['dispositivos', 'devices.js', dispositivo, 'createDeviceCard', 'showDeviceDetail', 1],
    ['alertas', 'alerts.js', alerta, 'createAlertCard', 'showAlertDetail', 1],
    ['recomendaciones', 'recommendations.js', recomendacion, 'createRecommendationCard', 'showRecommendationDetail', 1],
    ['vulnerabilidades', 'vulnerabilities.js', cve, 'createVulnerabilityRow', 'showVulnerabilityDetail', 'CVE-1'],
]) {
    test(`${nombre}: tarjeta y detalle`, async () => {
        const { ctx, escrito } = pagina(script, datos);
        assert.equal(typeof ctx[tarjeta], 'function', tarjeta);
        limpio(ctx[tarjeta](datos));
        assert.equal(typeof ctx[detalle], 'function', detalle);
        await ctx[detalle](arg);
        limpio(escrito.join('\n'));
    });
}

test('alertas de patrón, CVE y tráfico', () => {
    const { ctx } = pagina('alerts.js', {});
    for (const metadata of [
        { pattern_type: 'x', alert_count: 3, time_window_hours: MALO },
        { cve_id: MALO, cvss_score: 9 },
        { attack_types: { [MALO]: 3 }, total_flows: 5, malicious_count: 3, recommendation: { action: MALO } },
    ]) {
        const f = ctx.buildFriendlyDescription({ ...alerta, metadata });
        limpio(`${f.what}${f.meaning}${f.action}`);
    }
});

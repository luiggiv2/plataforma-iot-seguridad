// Página «Cuenta»: contraseña, acceso «solo ver» y sesiones.
const $ = id => document.getElementById(id);

async function pedir(ruta, method, body, mensaje) {
    try {
        await apiRequest(`/api/auth/${ruta}`, { method, body: body && JSON.stringify(body) });
        showNotification(mensaje, 'success');
        cargarHistorial(true);
        return true;
    } catch (e) {
        showNotification(e.message, 'danger');
        return false;
    }
}

function mostrarSoloVer(activo) {
    $('estadoSoloVer').textContent = activo ? 'Activado' : 'Desactivado';
    $('btnSoloVer').textContent = activo ? 'Cambiar su contraseña' : 'Activar';
    $('btnQuitarSoloVer').hidden = !activo;
}

$('formContrasena').addEventListener('submit', async e => {
    e.preventDefault();
    if ($('nueva').value !== $('nuevaRepetida').value) {
        return showNotification('Las dos contraseñas nuevas no coinciden.', 'danger');
    }
    if (await pedir('password', 'POST', { current: $('actual').value, password: $('nueva').value }, 'Contraseña cambiada')) {
        e.target.reset();
    }
});

$('formSoloVer').addEventListener('submit', async e => {
    e.preventDefault();
    if (await pedir('viewer', 'PUT', { password: $('claveSoloVer').value }, 'Acceso «solo ver» guardado')) {
        e.target.reset();
        mostrarSoloVer(true);
    }
});

$('btnQuitarSoloVer').addEventListener('click', async () => {
    if (await pedir('viewer', 'DELETE', null, 'Acceso «solo ver» quitado')) mostrarSoloVer(false);
});

$('btnSalir').addEventListener('click', salir);
$('btnSalirTodos').addEventListener('click', () => pedir('logout-all', 'POST', null, 'Sesiones cerradas en los demás equipos'));

// Historial de cambios
let mostrados = 0;
async function cargarHistorial(desdeElPrincipio = false) {
    if (desdeElPrincipio) mostrados = 0;
    const datos = await apiRequest(`/api/history/?limit=20&offset=${mostrados}`).catch(() => null);
    if (!datos) return;
    const filas = datos.events.map(e => `
        <li class="list-group-item px-0">
            <div>${sanitize(e.description)}</div>
            <small class="text-muted">${sanitize(formatDate(e.timestamp))} · cuenta: ${sanitize(e.account)} · desde ${sanitize(e.origin)}</small>
        </li>`).join('');
    if (!mostrados) $('historial').innerHTML = '';
    $('historial').insertAdjacentHTML('beforeend', filas);
    mostrados += datos.events.length;
    $('btnMasHistorial').hidden = mostrados >= datos.total;
}
$('btnMasHistorial').addEventListener('click', () => cargarHistorial());

// Dirección, código QR y certificado para el móvil
async function cargarMovil() {
    const c = await apiRequest('/api/casa').catch(() => null);
    if (!c) return;
    $('movilApagado').hidden = c.active;
    $('movilEncendido').hidden = !c.active;
    if (!c.active) return;
    $('movilQr').src = c.qr;
    $('movilEnlaces').innerHTML = c.links.map(l => `<code>${sanitize(l)}</code>`).join(' o ');
    $('movilHuella').textContent = c.fingerprint;
}

// Plazos de borrado
async function cargarPlazos() {
    const p = await apiRequest('/api/history/retention').catch(() => null);
    if (!p) return;
    const texto = dias => !p.active || !dias ? 'sin plazo' : dias === 365 ? '1 año' : dias === 1 ? '1 día' : `${dias} días`;
    $('plazoTrafico').textContent = texto(p.traffic_days);
    $('plazoHistorial').textContent = texto(p.history_days);
    $('tarjetaPlazos').hidden = false;
}

apiRequest('/api/auth/status').then(estado => {
    mostrarSoloVer(estado.viewer_enabled);
    if (estado.authenticated && !estado.read_only) { cargarHistorial(); cargarMovil(); cargarPlazos(); }
}).catch(() => {});

// Página «Cuenta»: contraseña, acceso «solo ver» y sesiones.
const $ = id => document.getElementById(id);

async function pedir(ruta, method, body, mensaje) {
    try {
        await apiRequest(`/api/auth/${ruta}`, { method, body: body && JSON.stringify(body) });
        showNotification(mensaje, 'success');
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

apiRequest('/api/auth/status').then(estado => mostrarSoloVer(estado.viewer_enabled)).catch(() => {});

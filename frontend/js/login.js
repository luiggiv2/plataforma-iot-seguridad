// Entrada al panel, y elección de la contraseña la primera vez.
(async () => {
    const $ = id => document.getElementById(id);
    const error = texto => { $('error').textContent = texto; $('error').hidden = !texto; };
    let primera, conCodigo;

    try {
        const estado = await apiRequest('/api/auth/status');
        if (estado.authenticated) return void (window.location.href = 'index.html');
        primera = !estado.configured;
        conCodigo = Boolean(estado.needs_code);
    } catch (e) {
        return error(e.status === 503 ? e.message
            : e.status ? 'La plataforma tuvo un error interno. Revisa la ventana donde se inició.'
            : 'La plataforma no responde. Comprueba que esté en marcha y recarga la página.');
    }

    if (primera) {
        $('titulo').textContent = 'Crea tu contraseña';
        $('boton').textContent = 'Guardar y entrar';
        $('contrasena').minLength = 10;
        $('repetir').required = true;
        $('grupoRecordar').hidden = true;
    }
    for (const id of ['explicacion', 'ayuda', 'grupoRepetir']) $(id).hidden = !primera;
    $('olvido').hidden = primera;
    $('grupoCodigo').hidden = !conCodigo;
    $('codigo').required = conCodigo;
    $('contrasena').autocomplete = primera ? 'new-password' : 'current-password';
    $('formulario').hidden = false;
    $('contrasena').focus();

    $('formulario').addEventListener('submit', async e => {
        e.preventDefault();
        error('');
        const password = $('contrasena').value;
        if (primera && password !== $('repetir').value) return error('Las dos contraseñas no coinciden.');
        $('boton').disabled = true;
        try {
            await apiRequest(primera ? '/api/auth/setup' : '/api/auth/login', {
                method: 'POST',
                body: JSON.stringify(primera ? { password, code: $('codigo').value } : { password, remember: $('recordar').checked }),
            });
            window.location.href = 'index.html';
        } catch (e) {
            error(e.status ? e.message : 'La plataforma no responde. Inténtalo de nuevo.');
            $('boton').disabled = false;
        }
    });
})();

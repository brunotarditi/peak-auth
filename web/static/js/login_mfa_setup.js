(() => {
    'use strict';

    document.addEventListener('DOMContentLoaded', async () => {
        PeakTotp.bindCodeInput({
            input: document.getElementById('totp-code'),
            button: document.getElementById('totp-btn'),
            onSubmit: verifyTotp
        });

        const box = document.getElementById('qr-code-box');
        const showBoxError = (message) => {
            const p = document.createElement('p');
            p.className = 'auth-inline-error';
            p.textContent = message;
            box.replaceChildren(p);
        };

        // El token MFA viaja en una cookie HttpOnly, no es necesario enviarlo manualmente
        try {
            const res = await fetch('/admin/mfa/setup', {
                method: 'POST',
                credentials: 'same-origin'
            });
            if (!res.ok) {
                showBoxError('Error al cargar QR');
                return;
            }
            const data = await res.json();
            if (!PeakTotp.renderSetup(box, data, { imageClass: 'auth-qr-image' })) {
                showBoxError('QR inválido');
            }
        } catch (err) {
            console.error(err);
            showBoxError('Error al cargar QR');
        }
    });

    // Lanza un Error si el código es inválido: PeakTotp muestra el mensaje y devuelve el foco al input
    async function verifyTotp(code) {
        let res;
        try {
            res = await fetch('/admin/mfa/verify', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                credentials: 'same-origin',
                body: JSON.stringify({ code: code, is_setup: true })
            });
        } catch (err) {
            throw new Error('Error de conexión con el servidor');
        }

        if (!res.ok) {
            throw new Error('Código incorrecto. Verifica el código e intenta de nuevo.');
        }

        const data = await res.json().catch(() => ({}));
        if (data.recovery_codes) {
            const themeConfig = window.getPeakThemeConfig ? window.getPeakThemeConfig() : { background: '#fff', color: '#0f172a' };
            await showRecoveryCodes(data.recovery_codes, null, themeConfig);
        }
        window.location.href = '/admin';
    }
})();

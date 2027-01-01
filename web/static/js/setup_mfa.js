(() => {
    'use strict';

    document.addEventListener('DOMContentLoaded', () => {
        const codeInput = document.getElementById('totpCodeInput');
        const feedback = document.getElementById('setupMfaFeedback');
        const submitBtn = document.getElementById('btnSubmitMfa');
        const setupStep = document.getElementById('mfaSetupStep');
        const recoveryStep = document.getElementById('mfaRecoveryStep');
        const recoveryCodesContainer = document.getElementById('recoveryCodesContainer');
        const btnCopyCodes = document.getElementById('btnCopyCodes');
        const btnDownloadCodes = document.getElementById('btnDownloadCodes');
        const qrBox = document.getElementById('setupMfaQrBox');

        let generatedCodes = [];

        if (qrBox && window.PeakTotp) {
            PeakTotp.renderSetup(qrBox, {
                qr_code: qrBox.dataset.qrCode || '',
                secret: qrBox.dataset.secret || '',
                otpauth: qrBox.dataset.otpauth || ''
            }, { imageClass: 'auth-qr-image' });
        }

        function showFeedback(msg, isSuccess) {
            if (!feedback) return;
            feedback.textContent = msg;
            feedback.classList.toggle('is-success', isSuccess);
            feedback.classList.toggle('is-error', !isSuccess);
            feedback.classList.add('is-visible');
        }

        async function verifySetupCode(code) {
            if (feedback) feedback.classList.remove('is-visible');

            const csrfToken = document.querySelector('input[name="csrf_token"]')?.value ||
                (document.cookie.match(/(?:^|;\s*)csrf_token=([^;]+)/)?.[1] || '');

            let res;
            try {
                res = await fetch('/setup/mfa/verify', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-CSRF-Token': csrfToken
                    },
                    body: JSON.stringify({ code })
                });
            } catch (err) {
                showFeedback('Error de conexión con el servidor', false);
                throw new Error('Error de conexión con el servidor');
            }

            const data = await res.json().catch(() => ({}));
            if (res.ok && data.success) {
                generatedCodes = data.recovery_codes || [];
                recoveryCodesContainer.replaceChildren();
                generatedCodes.forEach(c => {
                    const codeEl = document.createElement('div');
                    codeEl.textContent = c;
                    codeEl.className = 'recovery-code';
                    recoveryCodesContainer.appendChild(codeEl);
                });

                setupStep.classList.add('hidden');
                recoveryStep.classList.remove('hidden');
                return;
            }

            const errMsg = data.error || 'Código incorrecto. Verifica la hora de tu dispositivo e intenta de nuevo.';
            showFeedback(errMsg, false);
            throw new Error(errMsg);
        }

        if (codeInput && submitBtn && window.PeakTotp) {
            PeakTotp.bindCodeInput({
                input: codeInput,
                button: submitBtn,
                onSubmit: verifySetupCode,
                errorTarget: feedback
            });
        }

        if (btnCopyCodes) {
            btnCopyCodes.addEventListener('click', () => {
                if (generatedCodes.length === 0) return;
                navigator.clipboard.writeText(generatedCodes.join('\n')).then(() => {
                    btnCopyCodes.textContent = '¡Copiados!';
                    setTimeout(() => { btnCopyCodes.textContent = 'Copiar códigos'; }, 2000);
                });
            });
        }

        if (btnDownloadCodes) {
            btnDownloadCodes.addEventListener('click', () => {
                if (generatedCodes.length === 0) return;
                const content = 'Peak Auth - Códigos de recuperación (ROOT)\nFecha: ' + new Date().toISOString() + '\n\n' + generatedCodes.join('\n');
                const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = 'peak-auth-recovery-codes-root.txt';
                a.click();
                URL.revokeObjectURL(url);
            });
        }
    });
})();

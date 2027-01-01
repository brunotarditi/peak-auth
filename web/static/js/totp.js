/**
 * PeakTotp: utilidades compartidas para pantallas de MFA TOTP.
 *
 *  - renderSetup(box, data): renderiza el QR (clickeable con otpauth://), el botón
 *    "Abrir en app de autenticación" y la clave manual con botón "Copiar clave".
 *  - bindCodeInput(options): sanitiza el input de 6 dígitos, habilita/deshabilita el
 *    botón, envía con Enter, auto-envía al completar el 6.º dígito y evita envíos duplicados.
 *
 * Sin dependencias ni HTML inline: todo el DOM se construye con createElement para
 * respetar la CSP (script-src sin 'unsafe-inline').
 */
(() => {
    'use strict';

    const CODE_LENGTH = 6;
    const CODE_REGEX = /^\d{6}$/;
    // Códigos de recuperación (ej: XXXX-XXXX). Solo se aceptan donde allowRecovery = true.
    const RECOVERY_REGEX = /^[A-Za-z0-9]{4,}(-[A-Za-z0-9]{4,})+$|^[A-Za-z0-9]{8,32}$/;

    function sanitizeDigits(value) {
        return String(value || '').replace(/\D/g, '').slice(0, CODE_LENGTH);
    }

    function isSafeOtpAuth(uri) {
        return typeof uri === 'string' && /^otpauth:\/\/totp\//i.test(uri.trim());
    }

    function isSafeQrImage(src) {
        return typeof src === 'string' && /^data:image\/(png|jpeg|webp);base64,/i.test(src.trim());
    }

    function formatSecret(secret) {
        return String(secret || '').replace(/\s+/g, '').replace(/(.{4})/g, '$1 ').trim();
    }

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined) node.textContent = text;
        return node;
    }

    async function copyText(text) {
        if (navigator.clipboard && window.isSecureContext) {
            await navigator.clipboard.writeText(text);
            return;
        }
        // Fallback para contextos no seguros (http en desarrollo)
        const area = document.createElement('textarea');
        area.value = text;
        area.setAttribute('readonly', '');
        area.className = 'totp-copy-buffer';
        document.body.appendChild(area);
        area.select();
        const ok = document.execCommand('copy');
        document.body.removeChild(area);
        if (!ok) throw new Error('No se pudo copiar');
    }

    /**
     * Renderiza el bloque de configuración TOTP dentro de `box`.
     * @param {HTMLElement} box Contenedor del QR.
     * @param {{qr_code?: string, secret?: string, otpauth?: string}} data Respuesta de TOTPSetupResponse.
     * @param {{imageClass?: string}} [options]
     * @returns {boolean} true si se pudo renderizar el QR o la clave manual.
     */
    function renderSetup(box, data, options = {}) {
        if (!box) return false;
        const qr = data && data.qr_code;
        const secret = data && typeof data.secret === 'string' ? data.secret.trim() : '';
        const otpauth = data && isSafeOtpAuth(data.otpauth) ? data.otpauth.trim() : '';

        const wrapper = el('div', 'totp-setup');

        if (isSafeQrImage(qr)) {
            const img = el('img', options.imageClass || 'totp-qr-image');
            img.src = qr;
            img.alt = 'Código QR para configurar la app de autenticación';
            img.width = 180;
            img.height = 180;

            if (otpauth) {
                const link = el('a', 'totp-qr-link');
                link.href = otpauth;
                link.setAttribute('aria-label', 'Abrir en app de autenticación');
                link.title = 'Toca el código para abrir tu app de autenticación';
                link.appendChild(img);
                wrapper.appendChild(link);
            } else {
                wrapper.appendChild(img);
            }
        }

        if (otpauth) {
            const open = el('a', 'peak-btn peak-btn-secondary totp-open-app', 'Abrir en app de autenticación');
            open.href = otpauth;
            wrapper.appendChild(open);
        }

        if (secret) {
            const secretBox = el('div', 'totp-secret');
            secretBox.appendChild(el('span', 'totp-secret-label', '¿No puedes escanear el código? Ingresa esta clave manualmente:'));

            const row = el('div', 'totp-secret-row');
            const code = el('code', 'totp-secret-value', formatSecret(secret));
            code.setAttribute('translate', 'no');
            row.appendChild(code);

            const copyBtn = el('button', 'peak-btn peak-btn-secondary totp-copy-btn', 'Copiar clave');
            copyBtn.type = 'button';
            let resetTimer = null;
            copyBtn.addEventListener('click', async () => {
                try {
                    await copyText(secret);
                    copyBtn.textContent = '¡Copiada!';
                    copyBtn.classList.add('is-copied');
                } catch (err) {
                    copyBtn.textContent = 'No se pudo copiar';
                }
                clearTimeout(resetTimer);
                resetTimer = setTimeout(() => {
                    copyBtn.textContent = 'Copiar clave';
                    copyBtn.classList.remove('is-copied');
                }, 2000);
            });
            row.appendChild(copyBtn);
            secretBox.appendChild(row);
            wrapper.appendChild(secretBox);
        }

        if (!wrapper.childElementCount) return false;
        box.replaceChildren(wrapper);
        return true;
    }

    /**
     * Conecta un input de código TOTP con su botón de verificación.
     * @param {{
     *   input: HTMLInputElement,
     *   button: HTMLButtonElement,
     *   onSubmit: (code: string) => Promise<void>,
     *   allowRecovery?: boolean,
     *   errorTarget?: HTMLElement
     * }} options onSubmit debe lanzar un Error (con mensaje para el usuario) si la verificación falla.
     */
    function bindCodeInput(options) {
        const { input, button, onSubmit } = options || {};
        if (!input || !button || typeof onSubmit !== 'function') return null;
        const allowRecovery = !!options.allowRecovery;

        let isSubmitting = false;
        let isDone = false;

        // Mensaje de error inline (accesible) debajo del input
        let errorEl = options.errorTarget || null;
        if (!errorEl) {
            errorEl = el('p', 'totp-inline-error');
            errorEl.setAttribute('role', 'alert');
            errorEl.hidden = true;
            input.insertAdjacentElement('afterend', errorEl);
        }

        function looksLikeRecovery(value) {
            return allowRecovery && /[A-Za-z-]/.test(value);
        }

        function isComplete() {
            const value = input.value.trim();
            if (CODE_REGEX.test(value)) return true;
            return looksLikeRecovery(value) && RECOVERY_REGEX.test(value);
        }

        function updateButton() {
            button.disabled = isSubmitting || isDone || !isComplete();
        }

        function showError(message) {
            errorEl.textContent = message || 'Código incorrecto. Intenta de nuevo.';
            errorEl.hidden = false;
            input.setAttribute('aria-invalid', 'true');
        }

        function clearError() {
            errorEl.hidden = true;
            errorEl.textContent = '';
            input.removeAttribute('aria-invalid');
        }

        function normalize() {
            const raw = input.value;
            if (looksLikeRecovery(raw)) {
                const cleaned = raw.replace(/\s+/g, '').toUpperCase().slice(0, 32);
                if (cleaned !== raw) input.value = cleaned;
                return;
            }
            const digits = sanitizeDigits(raw);
            if (digits !== raw) input.value = digits;
        }

        async function submit() {
            if (isSubmitting || isDone) return;
            normalize();
            if (!isComplete()) {
                updateButton();
                return;
            }

            isSubmitting = true;
            button.setAttribute('aria-busy', 'true');
            updateButton();
            clearError();

            try {
                await onSubmit(input.value.trim());
                isDone = true; // Evita reenvíos mientras la página navega o muestra el siguiente paso
            } catch (err) {
                showError(err && err.message);
                // Los códigos TOTP se limpian para reintentar; los de recuperación se seleccionan para corregirlos
                if (!looksLikeRecovery(input.value)) input.value = '';
                input.focus();
                input.select();
            } finally {
                isSubmitting = false;
                button.removeAttribute('aria-busy');
                updateButton();
            }
        }

        input.addEventListener('input', () => {
            normalize();
            if (!input.value) clearError();
            updateButton();
            if (CODE_REGEX.test(input.value)) submit();
        });

        input.addEventListener('paste', (event) => {
            const text = (event.clipboardData || window.clipboardData)?.getData('text') || '';
            if (looksLikeRecovery(text)) return; // Se normaliza en el evento input
            event.preventDefault();
            input.value = sanitizeDigits(text);
            input.dispatchEvent(new Event('input', { bubbles: true }));
        });

        input.addEventListener('keydown', (event) => {
            if (event.key === 'Enter') {
                event.preventDefault();
                submit();
            }
        });

        button.addEventListener('click', (event) => {
            event.preventDefault();
            submit();
        });

        // Si el formulario contenedor se envía (ej. Enter en otro campo), pasa por el mismo flujo
        const form = input.closest('form');
        if (form) {
            form.addEventListener('submit', (event) => {
                event.preventDefault();
                submit();
            });
        }

        updateButton();

        return {
            submit,
            showError,
            unlock() {
                isDone = false;
                updateButton();
            }
        };
    }

    window.PeakTotp = { renderSetup, bindCodeInput, sanitizeDigits, formatSecret };
})();

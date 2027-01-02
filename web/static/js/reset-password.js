(() => {
    'use strict';

    let policyRules = [];

    function parseBool(val, fallback) {
        if (val === 'true') return true;
        if (val === 'false') return false;
        return fallback;
    }

    function readPolicyFromForm(form) {
        const ds = form ? form.dataset : {};
        const parsedMin = parseInt(ds.minLength, 10);
        const minLength = !Number.isNaN(parsedMin) && parsedMin > 0 ? parsedMin : 8;
        const requireUpper = parseBool(ds.requireUppercase, true);
        const requireLower = parseBool(ds.requireLowercase, false);
        const requireNumbers = parseBool(ds.requireNumbers, true);
        const requireSymbols = parseBool(ds.requireSymbols, true);

        const rules = [
            {
                id: 'min-length',
                label: `Al menos ${minLength} caracteres`,
                test: (pwd) => pwd.length >= minLength
            }
        ];

        if (requireUpper) {
            rules.push({
                id: 'uppercase',
                label: 'Al menos una letra mayúscula (A-Z)',
                test: (pwd) => /[A-Z]/.test(pwd)
            });
        }
        if (requireLower) {
            rules.push({
                id: 'lowercase',
                label: 'Al menos una letra minúscula (a-z)',
                test: (pwd) => /[a-z]/.test(pwd)
            });
        }
        if (requireNumbers) {
            rules.push({
                id: 'numbers',
                label: 'Al menos un número (0-9)',
                test: (pwd) => /[0-9]/.test(pwd)
            });
        }
        if (requireSymbols) {
            rules.push({
                id: 'symbols',
                label: 'Al menos un símbolo (ej. !@#$%&*)',
                test: (pwd) => /[^A-Za-z0-9]/.test(pwd)
            });
        }

        return rules;
    }

    function renderChecklist(listEl, rules) {
        if (!listEl) return;
        listEl.replaceChildren();
        rules.forEach((rule) => {
            const li = document.createElement('li');
            li.className = 'pwd-checklist-item';
            li.dataset.ruleId = rule.id;

            const icon = document.createElement('span');
            icon.className = 'pwd-checklist-icon';
            icon.setAttribute('aria-hidden', 'true');
            icon.textContent = '○';

            const text = document.createElement('span');
            text.textContent = rule.label;

            li.appendChild(icon);
            li.appendChild(text);
            listEl.appendChild(li);
        });
    }

    function updateChecklist(listEl, rules, password) {
        if (!listEl) return [];
        const missing = [];
        const hasInput = password.length > 0;

        rules.forEach((rule) => {
            const met = rule.test(password);
            if (!met) missing.push(rule.label.toLowerCase());

            const li = listEl.querySelector(`[data-rule-id="${rule.id}"]`);
            if (!li) return;
            const icon = li.querySelector('.pwd-checklist-icon');
            li.classList.toggle('is-met', met);
            li.classList.toggle('is-unmet', hasInput && !met);
            if (icon) {
                icon.textContent = met ? '✓' : (hasInput ? '✕' : '○');
            }
        });

        return missing;
    }

    function updateConfirmHint(hintEl, password, confirm) {
        if (!hintEl) return;
        if (!confirm) {
            hintEl.hidden = true;
            hintEl.textContent = '';
            hintEl.classList.remove('is-match', 'is-mismatch');
            return;
        }
        const matches = password === confirm;
        hintEl.hidden = false;
        hintEl.textContent = matches ? '✓ Las contraseñas coinciden' : '✕ Las contraseñas no coinciden';
        hintEl.classList.toggle('is-match', matches);
        hintEl.classList.toggle('is-mismatch', !matches);
    }

    document.addEventListener('DOMContentLoaded', () => {
        const form = document.getElementById('resetForm');
        const passwordInput = document.getElementById('password_field');
        const confirmInput = document.getElementById('confirm_password_field');
        const checklistEl = document.getElementById('passwordChecklist');
        const confirmHintEl = document.getElementById('confirmMatchHint');

        if (!form) return;

        policyRules = readPolicyFromForm(form);
        renderChecklist(checklistEl, policyRules);

        const syncState = () => {
            const pwd = passwordInput ? passwordInput.value : '';
            const confirm = confirmInput ? confirmInput.value : '';
            updateChecklist(checklistEl, policyRules, pwd);
            updateConfirmHint(confirmHintEl, pwd, confirm);
        };

        if (passwordInput) passwordInput.addEventListener('input', syncState);
        if (confirmInput) confirmInput.addEventListener('input', syncState);

        form.addEventListener('submit', handleReset);
    });

    /**
     * Maneja el restablecimiento de contraseña y activación de cuenta.
     */
    async function handleReset(e) {
        e.preventDefault();

        const form = e.target;
        const submitBtn = form.querySelector('button[type="submit"]');
        const token = document.getElementById('reset_token')?.value;
        const passwordInput = document.getElementById('password_field');
        const confirmInput = document.getElementById('confirm_password_field');
        const checklistEl = document.getElementById('passwordChecklist');
        const password = passwordInput?.value || '';
        const confirm = confirmInput?.value || '';

        if (!token || !password) {
            peakAlert('Atención', 'Por favor, completa todos los campos requeridos.', 'warning');
            return;
        }

        const missing = updateChecklist(checklistEl, policyRules, password);
        if (missing.length > 0) {
            peakAlert(
                'Contraseña incompleta',
                `Tu contraseña debe incluir: ${missing.join(', ')}.`,
                'warning'
            );
            if (passwordInput) passwordInput.focus();
            return;
        }

        if (password !== confirm) {
            peakAlert('Error', 'Las contraseñas no coinciden.', 'error');
            if (confirmInput) confirmInput.focus();
            return;
        }

        submitBtn.disabled = true;

        const body = new URLSearchParams();
        body.append('token', token);
        body.append('password', password);
        body.append('confirm_password', confirm);

        try {
            const response = await fetch('/reset-password', {
                method: 'POST',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                body: body
            });

            const text = await response.text();

            if (response.ok) {
                const params = new URLSearchParams(window.location.search);
                const isRequired = params.get('required') === 'true' || params.get('expired') === 'true';
                PeakModal.fire({
                    title: isRequired ? '¡Contraseña actualizada!' : '¡Cuenta activada!',
                    text: text,
                    icon: 'success',
                    timer: 2500,
                    showConfirmButton: false
                }).then(() => {
                    if (params.get('client_id')) {
                        params.delete('required');
                        params.delete('expired');
                        params.delete('token');
                        window.location.href = '/oauth/login?' + params.toString();
                    } else {
                        window.location.href = '/admin/login';
                    }
                });
            } else {
                throw new Error(text || 'Ocurrió un error al procesar la solicitud');
            }
        } catch (err) {
            peakAlert('Error', err.message, 'error');
        } finally {
            submitBtn.disabled = false;
        }
    }

    window.handleReset = handleReset;
})();

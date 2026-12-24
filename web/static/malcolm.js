(() => {
    const panel = document.getElementById('malcolm-runtime');
    if (!panel || panel.dataset.active !== 'true') return;
    const status = document.getElementById('malcolm-runtime-status');
    const message = document.getElementById('malcolm-runtime-message');
    let failures = 0;
    async function refresh() {
        try {
            const response = await fetch('/malcolm/runtime/status', { credentials: 'same-origin', cache: 'no-store' });
            if (!response.ok) throw new Error('status unavailable');
            const job = await response.json();
            failures = 0;
            status.textContent = job.action && job.state ? `${job.action}: ${job.state}` : 'Refresh for the current runtime status.';
            message.textContent = job.active ? 'The local action is running. Startup may take several minutes.' : job.message;
            if (job.active) {
                setTimeout(refresh, 3000);
            } else {
                panel.dataset.active = 'false';
                if (typeof job.controls_available === 'boolean') panel.dataset.available = String(job.controls_available);
                panel.querySelectorAll('button').forEach(button => {
                    button.disabled = panel.dataset.available !== 'true';
                });
                if (typeof job.connected === 'boolean') {
                    document.getElementById('malcolm-connection').textContent = job.connected ? 'Connected' : 'Unavailable';
                    document.getElementById('malcolm-version').textContent = job.health?.version || '—';
                    document.getElementById('malcolm-readiness').textContent = job.connected ? (job.health?.ready ? 'Ready' : 'Starting or degraded') : 'Unknown';
                    document.getElementById('malcolm-connection-problem').textContent = '';
                }
            }
        } catch (_) {
            failures += 1;
            if (failures < 10) setTimeout(refresh, 5000);
            else message.textContent = 'Status updates are unavailable. Refresh the page to check the local action.';
        }
    }
    setTimeout(refresh, 3000);
})();

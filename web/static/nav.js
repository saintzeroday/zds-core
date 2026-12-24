// ZDS Core Cockpit Controller — Command Palette (⌘K), Toast System,
// Mobile Drawer, Slide-Over Inspector Drawer, and HTMX Icon Re-Init.
(function () {
  'use strict';

  // --- Toast notifications (replaces blocking alert() calls) ---
  window.zdsToast = function (msg, kind) {
    var stack = document.getElementById('zds-toast-stack');
    if (!stack) return;
    var el = document.createElement('div');
    el.className = 'zds-toast';
    if (kind === 'error') {
      el.style.borderColor = 'rgba(230,25,46,0.55)';
      el.style.color = '#ffd6da';
    } else if (kind === 'success') {
      el.style.borderColor = 'rgba(34,197,94,0.45)';
      el.style.color = '#bbf7d0';
    }
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(function () {
      el.style.opacity = '0';
      el.style.transition = 'opacity 200ms ease';
      setTimeout(function () { el.remove(); }, 220);
    }, 3400);
  };

  // --- Mobile Navigation Sheet ---
  var navToggle = document.getElementById('nav-toggle');
  var navDrawer = document.getElementById('nav-drawer');
  var navBackdrop = document.getElementById('nav-backdrop');
  function setNavOpen(open) {
    if (!navDrawer || !navBackdrop) return;
    navDrawer.classList.toggle('translate-x-0', open);
    navDrawer.classList.toggle('-translate-x-full', !open);
    navBackdrop.classList.toggle('hidden', !open);
    if (navToggle) navToggle.setAttribute('aria-expanded', open ? 'true' : 'false');
  }
  if (navToggle) {
    navToggle.addEventListener('click', function () {
      setNavOpen(!navDrawer.classList.contains('translate-x-0'));
    });
  }
  if (navBackdrop) {
    navBackdrop.addEventListener('click', function () { setNavOpen(false); });
  }

  // --- Global Command Palette (⌘K / Ctrl+K) ---
  var palette = document.getElementById('zds-palette');
  var paletteInput = document.getElementById('zds-palette-input');
  var paletteList = document.getElementById('zds-palette-list');
  var commands = [
    { label: 'Command Bridge (3D Constellation)', tag: 'BRIDGE', href: '/' },
    { label: 'Findings & Vulnerability Triage', tag: 'TRIAGE', href: '/findings' },
    { label: 'Asset Inventory', tag: 'FLEET', href: '/assets' },
    { label: 'Network Topology Map', tag: 'FLEET', href: '/network-map' },
    { label: 'Attack Surface (EASM)', tag: 'FLEET', href: '/easm' },
    { label: 'EDR Overview', tag: 'ENDPOINT', href: '/edr' },
    { label: 'EDR Agents & Command Dispatch', tag: 'ENDPOINT', href: '/edr/agents' },
    { label: 'EDR Alerts', tag: 'ENDPOINT', href: '/edr/alerts' },
    { label: 'Sentinel Swarm & Containment', tag: 'SWARM', href: '/edr/sentinel' },
    { label: 'EDR Shield (BYOVD & Canaries)', tag: 'SHIELD', href: '/edr/shield' },
    { label: 'File Integrity Monitoring (FIM)', tag: 'ENDPOINT', href: '/edr/fim' },
    { label: 'Patch Management', tag: 'FLEET', href: '/patches' },
    { label: 'Identity Threats (ITDR / OAuth / Passkeys)', tag: 'IDENTITY', href: '/itdr' },
    { label: 'AI Security & Prompt Guard', tag: 'AI', href: '/aisec' },
    { label: 'Shadow AI & MCP Audit', tag: 'AI', href: '/shadow-ai' },
    { label: 'Shadow Builders', tag: 'AI', href: '/shadow-builders' },
    { label: 'CISA SCuBA Cloud Baselines', tag: 'CLOUD', href: '/scuba' },
    { label: 'Active Directory Assessment', tag: 'IDENTITY', href: '/ad-results' },
    { label: 'Threat Intel Feeds & IOCs', tag: 'INTEL', href: '/threatintel' },
    { label: 'Global 3D Threat Map', tag: 'INTEL', href: '/global-intel' },
    { label: 'Diamond Model', tag: 'INTEL', href: '/diamond' },
    { label: 'Attack Paths', tag: 'INTEL', href: '/attackpath' },
    { label: 'Red Team & Adversary Emulation', tag: 'INTEL', href: '/redteam' },
    { label: 'Incidents', tag: 'RESPONSE', href: '/incidents' },
    { label: 'Workflows & Playbooks', tag: 'RESPONSE', href: '/workflows' },
    { label: 'CIRP Plans', tag: 'RESPONSE', href: '/cirp' },
    { label: 'Tabletop Exercises', tag: 'RESPONSE', href: '/tabletop' },
    { label: 'Remote Terminal & Desktop', tag: 'REMOTE', href: '/remote' },
    { label: 'Run Scan / Sync Feeds (Actions)', tag: 'ACTION', href: '/actions' },
    { label: 'Scan History', tag: 'OPS', href: '/scans' },
    { label: 'Executive & OSCAL Reports', tag: 'REPORTS', href: '/reports' },
    { label: 'Audit Log', tag: 'OPS', href: '/audit' },
    { label: 'Integrations', tag: 'OPS', href: '/integrations' },
    { label: 'CALDERA Emulation', tag: 'LAB', href: '/caldera' },
    { label: 'Malcolm Network Telemetry', tag: 'LAB', href: '/malcolm' },
    { label: 'Customers / Tenants', tag: 'SYSTEM', href: '/tenants' },
    { label: 'Settings & Modules', tag: 'SYSTEM', href: '/settings' }
  ];

  function renderPalette(q) {
    if (!paletteList) return;
    var query = (q || '').trim().toLowerCase();
    var hits = commands.filter(function (c) {
      return !query || c.label.toLowerCase().indexOf(query) !== -1 || c.tag.toLowerCase().indexOf(query) !== -1;
    }).slice(0, 9);
    paletteList.innerHTML = '';
    if (hits.length === 0) {
      var empty = document.createElement('div');
      empty.className = 'px-5 py-6 text-sm text-zds-dim text-center';
      empty.textContent = 'No matching workspace or command';
      paletteList.appendChild(empty);
      return;
    }
    hits.forEach(function (item) {
      var a = document.createElement('a');
      a.href = item.href;
      a.className = 'flex items-center justify-between px-5 py-3 text-sm text-zds-muted hover:text-zds-text hover:bg-white/5 border-b border-white/5 last:border-none transition-colors';
      var lbl = document.createElement('span');
      lbl.textContent = item.label;
      var tag = document.createElement('span');
      tag.className = 'font-mono text-[10px] tracking-wider text-zds-dim';
      tag.textContent = item.tag;
      a.appendChild(lbl);
      a.appendChild(tag);
      paletteList.appendChild(a);
    });
  }

  function openPalette() {
    if (!palette) return;
    palette.classList.remove('hidden');
    palette.classList.add('grid');
    if (paletteInput) {
      paletteInput.value = '';
      renderPalette('');
      setTimeout(function () { paletteInput.focus(); }, 20);
    }
  }
  function closePalette() {
    if (!palette) return;
    palette.classList.add('hidden');
    palette.classList.remove('grid');
  }
  window.zdsOpenPalette = openPalette;

  document.querySelectorAll('[data-open-palette]').forEach(function (btn) {
    btn.addEventListener('click', openPalette);
  });
  if (palette) {
    palette.addEventListener('click', function (e) {
      if (e.target === palette) closePalette();
    });
  }
  if (paletteInput) {
    paletteInput.addEventListener('input', function () { renderPalette(paletteInput.value); });
    paletteInput.addEventListener('keydown', function (e) {
      if (e.key === 'Enter') {
        var first = paletteList && paletteList.querySelector('a');
        if (first) window.location.href = first.href;
      }
    });
  }

  document.addEventListener('keydown', function (e) {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (palette && !palette.classList.contains('hidden')) closePalette();
      else openPalette();
    } else if (e.key === 'Escape') {
      closePalette();
      setNavOpen(false);
      if (typeof window.zdsCloseDrawer === 'function') window.zdsCloseDrawer();
    }
  });

  // --- Re-render Lucide icons automatically after every HTMX partial swap ---
  document.addEventListener('htmx:afterSwap', function () {
    if (window.lucide && typeof window.lucide.createIcons === 'function') {
      window.lucide.createIcons();
    }
  });
})();

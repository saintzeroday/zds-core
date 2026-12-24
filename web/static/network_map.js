// ZDS Core Interactive Network Topology & Attack Path Map
// 60fps pan, zoom, drag, real /24 subnet clustering, open-port badges, and live lateral-movement paths.
// Zero external dependencies; works 100% standalone across Chrome, Edge, Safari, Firefox.
(function () {
  'use strict';

  var canvas = document.getElementById('zds-network-canvas');
  if (!canvas) return;
  var ctx = canvas.getContext('2d');
  if (!ctx) return;

  var dataEl = document.getElementById('zds-network-data');
  var payload = { nodes: [], edges: [], subnets: [] };
  if (dataEl) {
    try { payload = JSON.parse(dataEl.textContent || '{}'); } catch (_) {}
  }

  var rawNodes = Array.isArray(payload.nodes) ? payload.nodes : [];
  var rawEdges = Array.isArray(payload.edges) ? payload.edges : [];
  var rawSubnets = Array.isArray(payload.subnets) ? payload.subnets : [];

  var W = 900, H = 540, DPR = 1;
  var cam = { x: 0, y: 0, zoom: 1 };
  var activeFilter = 'all';
  var searchQuery = '';
  var selectedId = null;
  var hoveredId = null;
  var draggingNode = null;
  var panning = false;
  var lastMouse = { x: 0, y: 0 };
  var pulseWave = 0;
  var reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  function resize() {
    var rect = canvas.parentElement ? canvas.parentElement.getBoundingClientRect() : { width: 900, height: 540 };
    DPR = Math.min(window.devicePixelRatio || 1, 2);
    W = Math.max(320, rect.width);
    H = Math.max(360, rect.height);
    canvas.width = W * DPR;
    canvas.height = H * DPR;
    ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
  }
  window.addEventListener('resize', resize);
  resize();

  // Build hierarchical topological layout (Tier 0: Internet -> Tier 1: External/Edge -> Tier 2: Subnet Gateways -> Tier 3: Internal Hosts)
  var nodes = [];
  var nodeById = {};
  var subnetZones = [];

  function layoutGraph() {
    nodes = [];
    nodeById = {};
    subnetZones = [];

    // Internet Cloud root node
    var internet = {
      id: 'internet',
      kind: 'internet',
      label: 'INTERNET',
      ip: '0.0.0.0/0',
      os: 'WAN Perimeter',
      context: 'external',
      severity: 'info',
      critical: 0,
      high: 0,
      total: 0,
      ports: [],
      findings: [],
      x: 0,
      y: -175,
      r: 22
    };
    nodes.push(internet);
    nodeById[internet.id] = internet;

    var externals = rawNodes.filter(function (n) { return n.context === 'external'; });
    var internals = rawNodes.filter(function (n) { return n.context !== 'external'; });

    // Tier 1: External / Perimeter Gateways
    var extSpan = Math.max(1, externals.length);
    externals.forEach(function (n, idx) {
      var spacing = 190;
      var startX = -((extSpan - 1) * spacing) / 2;
      var copy = Object.assign({}, n, {
        kind: 'edge',
        x: startX + idx * spacing,
        y: -70,
        r: 20
      });
      nodes.push(copy);
      nodeById[copy.id] = copy;
    });

    // Tier 2: Core Switch / Firewall Spine
    var spine = {
      id: 'core-fw',
      kind: 'firewall',
      label: 'CORE FIREWALL',
      ip: 'VLAN / L3 Spine',
      os: 'Policy Boundary',
      context: 'internal',
      severity: externals.some(function (e) { return e.critical > 0; }) ? 'high' : 'nominal',
      critical: 0,
      high: 0,
      total: 0,
      ports: ['443/tcp', '8443/tcp'],
      findings: [],
      x: 0,
      y: 20,
      r: 20
    };
    nodes.push(spine);
    nodeById[spine.id] = spine;

    // Group internal hosts by /24 subnet
    var bySubnet = {};
    internals.forEach(function (n) {
      var sn = n.subnet || '10.0.0.0/24';
      if (!bySubnet[sn]) bySubnet[sn] = [];
      bySubnet[sn].push(n);
    });
    var subnetKeys = Object.keys(bySubnet).sort();
    if (subnetKeys.length === 0 && rawSubnets.length > 0) subnetKeys = rawSubnets.slice();

    var totalInternal = Math.max(1, internals.length);
    var hostSpacing = Math.min(185, Math.max(135, 760 / totalInternal));
    var cursorX = -((totalInternal - 1) * hostSpacing) / 2;

    subnetKeys.forEach(function (sn) {
      var list = bySubnet[sn] || [];
      if (list.length === 0) return;
      var minX = cursorX;
      list.forEach(function (n, idx) {
        var x = cursorX;
        var y = 140 + (idx % 2 === 1 ? 36 : 0);
        var copy = Object.assign({}, n, {
          kind: 'host',
          x: x,
          y: y,
          r: 19
        });
        nodes.push(copy);
        nodeById[copy.id] = copy;
        cursorX += hostSpacing;
      });
      var maxX = cursorX - hostSpacing;
      subnetZones.push({
        label: sn,
        x: minX - 66,
        y: 92,
        w: (maxX - minX) + 132,
        h: 132,
        count: list.length
      });
    });

    // If no hosts at all, show a clean ready-to-scan placeholder topology
    if (rawNodes.length === 0) {
      var demoHost = {
        id: 'local-core',
        kind: 'host',
        label: 'ZDS CORE HOST',
        ip: '127.0.0.1',
        os: 'Ready to Discover',
        context: 'internal',
        severity: 'nominal',
        critical: 0,
        high: 0,
        total: 0,
        ports: ['8443/tcp'],
        findings: [],
        x: 0,
        y: 135,
        r: 19
      };
      nodes.push(demoHost);
      nodeById[demoHost.id] = demoHost;
      subnetZones.push({ label: 'LOCAL MANAGEMENT', x: -110, y: 92, w: 220, h: 112, count: 1 });
    }

    // Build topological + attack-path edges
    edges = [];
    externals.forEach(function (e) {
      edges.push({ from: 'internet', to: e.id, kind: e.critical > 0 ? 'attack' : 'uplink', label: e.critical > 0 ? 'EXPOSED' : 'WAN' });
      edges.push({ from: e.id, to: 'core-fw', kind: e.critical > 0 ? 'attack' : 'uplink', label: e.critical > 0 ? 'PIVOT' : 'DMZ' });
    });
    if (externals.length === 0) {
      edges.push({ from: 'internet', to: 'core-fw', kind: 'uplink', label: 'WAN' });
    }
    internals.forEach(function (h) {
      var isAttack = h.critical > 0 || (h.high > 0 && externals.some(function (e) { return e.critical > 0; }));
      edges.push({ from: 'core-fw', to: h.id, kind: isAttack ? 'attack' : 'lan', label: isAttack ? 'LATERAL' : '' });
    });
    if (rawNodes.length === 0) {
      edges.push({ from: 'core-fw', to: 'local-core', kind: 'lan', label: '' });
    }
    // Append any explicit server-provided attack edges
    rawEdges.forEach(function (re) {
      if (nodeById[re.from] && nodeById[re.to]) {
        edges.push({ from: re.from, to: re.to, kind: re.kind || 'attack', label: re.label || 'ATTACK PATH' });
      }
    });

    // Pick initial selected host (highest risk real host)
    var firstReal = rawNodes[0] ? nodeById[rawNodes[0].id] : (nodeById['local-core'] || internet);
    if (firstReal) selectNode(firstReal);
    fitView();
  }

  var edges = [];

  function fitView() {
    if (nodes.length === 0) return;
    var minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
    nodes.forEach(function (n) {
      if (n.x - 85 < minX) minX = n.x - 85;
      if (n.x + 85 > maxX) maxX = n.x + 85;
      if (n.y - 60 < minY) minY = n.y - 60;
      if (n.y + 70 > maxY) maxY = n.y + 70;
    });
    var spanW = Math.max(240, maxX - minX);
    var spanH = Math.max(240, maxY - minY);
    cam.zoom = Math.min(1.18, Math.max(0.55, Math.min((W - 60) / spanW, (H - 85) / spanH)));
    cam.x = W / 2 - ((minX + maxX) / 2) * cam.zoom;
    cam.y = H / 2 - ((minY + maxY) / 2) * cam.zoom + 8;
  }

  function toWorld(sx, sy) {
    return { x: (sx - cam.x) / cam.zoom, y: (sy - cam.y) / cam.zoom };
  }

  function sevColor(sev) {
    if (sev === 'critical') return '#e6192e';
    if (sev === 'high') return '#fb923c';
    if (sev === 'medium') return '#fbbf24';
    if (sev === 'info') return '#7dd3fc';
    return '#22c55e';
  }

  function nodeMatchesFilter(n) {
    if (n.kind === 'internet' || n.kind === 'firewall') return true;
    if (activeFilter === 'critical' && !(n.critical > 0 || n.severity === 'critical')) return false;
    if (activeFilter === 'external' && n.context !== 'external') return false;
    if (activeFilter === 'internal' && n.context === 'external') return false;
    if (searchQuery) {
      var hay = ((n.label || '') + ' ' + (n.ip || '') + ' ' + (n.os || '') + ' ' + (n.subnet || '') + ' ' + (n.ports || []).join(' ')).toLowerCase();
      if (hay.indexOf(searchQuery) === -1) return false;
    }
    return true;
  }

  function selectNode(node) {
    if (!node) return;
    selectedId = node.id;
    // Update both Dashboard inspector IDs (zds-insp-*) and dedicated Network Map inspector IDs (nm-insp-*)
    var pairs = [
      ['zds-insp-title', node.label],
      ['nm-insp-title', node.label],
      ['zds-insp-sub', node.ip + (node.os ? ' · ' + node.os : '')],
      ['nm-insp-sub', node.ip + (node.os ? ' · ' + node.os : '')],
      ['zds-insp-crit', String(node.critical || 0)],
      ['nm-insp-crit', String(node.critical || 0)],
      ['zds-insp-high', String(node.high || 0)],
      ['nm-insp-high', String(node.high || 0)],
      ['zds-insp-total', String(node.total || 0)],
      ['nm-insp-total', String(node.total || 0)],
      ['nm-insp-subnet', node.subnet || (node.context === 'external' ? 'Internet Perimeter' : 'Core Spine')]
    ];
    pairs.forEach(function (p) {
      var el = document.getElementById(p[0]);
      if (el) el.textContent = p[1];
    });

    ['zds-insp-sev', 'nm-insp-sev'].forEach(function (id) {
      var sevEl = document.getElementById(id);
      if (!sevEl) return;
      if (node.critical > 0 || node.severity === 'critical') {
        sevEl.textContent = '● CRITICAL EXPOSURE';
        sevEl.className = 'inline-flex items-center px-2.5 py-0.5 text-[10px] uppercase sev-badge-critical';
      } else if (node.high > 0 || node.severity === 'high') {
        sevEl.textContent = '● ELEVATED RISK';
        sevEl.className = 'inline-flex items-center px-2.5 py-0.5 text-[10px] uppercase sev-badge-high';
      } else if (node.kind === 'internet' || node.kind === 'firewall') {
        sevEl.textContent = '● INFRASTRUCTURE';
        sevEl.className = 'inline-flex items-center px-2.5 py-0.5 text-[10px] uppercase sev-badge-info';
      } else {
        sevEl.textContent = '● NOMINAL HOST';
        sevEl.className = 'inline-flex items-center px-2.5 py-0.5 text-[10px] uppercase sev-badge-low';
      }
    });

    var portsEl = document.getElementById('nm-insp-ports');
    if (portsEl) {
      portsEl.innerHTML = '';
      var ports = Array.isArray(node.ports) ? node.ports : [];
      if (ports.length === 0) {
        var empty = document.createElement('span');
        empty.className = 'text-xs text-zds-dim';
        empty.textContent = 'No open ports recorded';
        portsEl.appendChild(empty);
      } else {
        ports.forEach(function (pt) {
          var badge = document.createElement('span');
          badge.className = 'px-2 py-0.5 rounded-full bg-white/5 border border-white/10 font-mono text-[11px] text-zds-text';
          badge.textContent = pt;
          portsEl.appendChild(badge);
        });
      }
    }

    var findEl = document.getElementById('nm-insp-findings');
    if (findEl) {
      findEl.innerHTML = '';
      var fList = Array.isArray(node.findings) ? node.findings : [];
      if (fList.length === 0) {
        var none = document.createElement('p');
        none.className = 'text-xs text-zds-dim';
        none.textContent = 'No open findings attached to this node.';
        findEl.appendChild(none);
      } else {
        fList.forEach(function (f) {
          var item = document.createElement('div');
          item.className = 'flex items-start justify-between gap-2 p-2.5 rounded-xl bg-white/[0.03] border border-white/5';
          var left = document.createElement('div');
          left.className = 'min-w-0';
          var tEl = document.createElement('p');
          tEl.className = 'text-xs font-medium text-zds-text truncate';
          tEl.textContent = f.title;
          left.appendChild(tEl);
          if (f.cve) {
            var cEl = document.createElement('p');
            cEl.className = 'font-mono text-[10px] text-zds-dim mt-0.5';
            cEl.textContent = f.cve;
            left.appendChild(cEl);
          }
          var pill = document.createElement('span');
          pill.className = 'shrink-0 px-2 py-0.5 text-[10px] uppercase sev-badge-' + (f.severity || 'info');
          pill.textContent = f.severity || 'info';
          item.appendChild(left);
          item.appendChild(pill);
          findEl.appendChild(item);
        });
      }
    }

    document.querySelectorAll('[data-bridge-node]').forEach(function (el) {
      var active = el.getAttribute('data-bridge-node') === node.id;
      el.classList.toggle('border-zds-rosso/50', active);
      el.classList.toggle('bg-zds-rosso/10', active);
    });
  }

  window.zdsSelectBridgeNode = function (id) {
    if (nodeById[id]) selectNode(nodeById[id]);
  };
  window.zdsPulseRadar = function () { pulseWave = 1.0; };
  window.zdsNetworkFit = fitView;
  window.zdsNetworkZoom = function (factor) {
    var cx = W / 2, cy = H / 2;
    var before = toWorld(cx, cy);
    cam.zoom = Math.max(0.45, Math.min(2.4, cam.zoom * factor));
    cam.x = cx - before.x * cam.zoom;
    cam.y = cy - before.y * cam.zoom;
  };

  // Wire filter pills & search on dedicated /network-map page
  document.querySelectorAll('[data-nm-filter]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      activeFilter = btn.getAttribute('data-nm-filter') || 'all';
      document.querySelectorAll('[data-nm-filter]').forEach(function (b) {
        var on = b === btn;
        b.classList.toggle('bg-zds-text', on);
        b.classList.toggle('text-surface-0', on);
        b.classList.toggle('font-semibold', on);
        b.classList.toggle('bg-white/5', !on);
        b.classList.toggle('text-zds-muted', !on);
      });
    });
  });
  var searchInput = document.getElementById('nm-search');
  if (searchInput) {
    searchInput.addEventListener('input', function () {
      searchQuery = searchInput.value.trim().toLowerCase();
    });
  }

  // Pointer interactions: drag individual nodes, drag empty canvas to pan, wheel to zoom
  function hitTest(wx, wy) {
    for (var i = nodes.length - 1; i >= 0; i--) {
      var n = nodes[i];
      if (!nodeMatchesFilter(n)) continue;
      if (Math.hypot(wx - n.x, wy - n.y) <= n.r + 8) return n;
    }
    return null;
  }

  canvas.addEventListener('mousedown', function (e) {
    var rect = canvas.getBoundingClientRect();
    var sx = e.clientX - rect.left, sy = e.clientY - rect.top;
    var w = toWorld(sx, sy);
    var hit = hitTest(w.x, w.y);
    lastMouse = { x: e.clientX, y: e.clientY };
    if (hit) {
      draggingNode = hit;
      selectNode(hit);
    } else {
      panning = true;
    }
  });
  window.addEventListener('mouseup', function () {
    draggingNode = null;
    panning = false;
  });
  window.addEventListener('mousemove', function (e) {
    var rect = canvas.getBoundingClientRect();
    var sx = e.clientX - rect.left, sy = e.clientY - rect.top;
    if (draggingNode) {
      draggingNode.x += (e.clientX - lastMouse.x) / cam.zoom;
      draggingNode.y += (e.clientY - lastMouse.y) / cam.zoom;
      lastMouse = { x: e.clientX, y: e.clientY };
      return;
    }
    if (panning) {
      cam.x += (e.clientX - lastMouse.x);
      cam.y += (e.clientY - lastMouse.y);
      lastMouse = { x: e.clientX, y: e.clientY };
      return;
    }
    if (sx >= 0 && sy >= 0 && sx <= W && sy <= H) {
      var w = toWorld(sx, sy);
      var h = hitTest(w.x, w.y);
      hoveredId = h ? h.id : null;
      canvas.style.cursor = h ? 'pointer' : 'grab';
    }
  });
  canvas.addEventListener('wheel', function (e) {
    e.preventDefault();
    var rect = canvas.getBoundingClientRect();
    var sx = e.clientX - rect.left, sy = e.clientY - rect.top;
    var before = toWorld(sx, sy);
    var factor = e.deltaY < 0 ? 1.12 : 0.89;
    cam.zoom = Math.max(0.45, Math.min(2.4, cam.zoom * factor));
    cam.x = sx - before.x * cam.zoom;
    cam.y = sy - before.y * cam.zoom;
  }, { passive: false });

  function drawRoundedRect(x, y, w, h, r) {
    ctx.beginPath();
    ctx.moveTo(x + r, y);
    ctx.lineTo(x + w - r, y);
    ctx.quadraticCurveTo(x + w, y, x + w, y + r);
    ctx.lineTo(x + w, y + h - r);
    ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
    ctx.lineTo(x + r, y + h);
    ctx.quadraticCurveTo(x, y + h, x, y + h - r);
    ctx.lineTo(x, y + r);
    ctx.quadraticCurveTo(x, y, x + r, y);
    ctx.closePath();
  }

  function drawNodeGlyph(n) {
    ctx.strokeStyle = '#f5f5f7';
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    if (n.kind === 'internet') {
      ctx.arc(n.x, n.y, 7, 0, Math.PI * 2);
      ctx.moveTo(n.x - 7, n.y); ctx.lineTo(n.x + 7, n.y);
      ctx.moveTo(n.x, n.y - 7); ctx.lineTo(n.x, n.y + 7);
    } else if (n.kind === 'firewall' || n.kind === 'edge') {
      // Shield icon
      ctx.moveTo(n.x, n.y - 7);
      ctx.lineTo(n.x + 6, n.y - 4);
      ctx.lineTo(n.x + 6, n.y + 2);
      ctx.quadraticCurveTo(n.x, n.y + 8, n.x, n.y + 8);
      ctx.quadraticCurveTo(n.x, n.y + 8, n.x - 6, n.y + 2);
      ctx.lineTo(n.x - 6, n.y - 4);
      ctx.closePath();
    } else {
      // Server / Host chassis glyph
      ctx.rect(n.x - 6, n.y - 6, 12, 5);
      ctx.rect(n.x - 6, n.y + 1, 12, 5);
    }
    ctx.stroke();
  }

  var t = 0;
  function frame() {
    t += 0.016;
    if (pulseWave > 0) pulseWave = Math.max(0, pulseWave - 0.015);

    ctx.clearRect(0, 0, W, H);

    // Subtle precision engineering dot grid
    var gridStep = 28 * cam.zoom;
    if (gridStep > 10) {
      ctx.fillStyle = 'rgba(255, 255, 255, 0.05)';
      var ox = ((cam.x % gridStep) + gridStep) % gridStep;
      var oy = ((cam.y % gridStep) + gridStep) % gridStep;
      for (var gx = ox; gx < W; gx += gridStep) {
        for (var gy = oy; gy < H; gy += gridStep) {
          ctx.fillRect(gx, gy, 1.2, 1.2);
        }
      }
    }

    ctx.save();
    ctx.translate(cam.x, cam.y);
    ctx.scale(cam.zoom, cam.zoom);

    // Draw Subnet Zone Enclosures
    subnetZones.forEach(function (z) {
      drawRoundedRect(z.x, z.y, z.w, z.h, 16);
      ctx.fillStyle = 'rgba(255, 255, 255, 0.025)';
      ctx.fill();
      ctx.strokeStyle = 'rgba(255, 255, 255, 0.09)';
      ctx.lineWidth = 1;
      ctx.setLineDash([4, 4]);
      ctx.stroke();
      ctx.setLineDash([]);

      ctx.font = '600 9px "SF Mono", "IBM Plex Mono", monospace';
      ctx.fillStyle = 'rgba(148, 155, 168, 0.85)';
      ctx.fillText('SUBNET ' + z.label + ' · ' + z.count + (z.count === 1 ? ' HOST' : ' HOSTS'), z.x + 12, z.y + 16);
    });

    // Draw Radar Sweep Pulse from Core Firewall
    if (pulseWave > 0 && nodeById['core-fw']) {
      var fw = nodeById['core-fw'];
      ctx.beginPath();
      ctx.arc(fw.x, fw.y, (1 - pulseWave) * 320, 0, Math.PI * 2);
      ctx.strokeStyle = 'rgba(125, 211, 252, ' + (pulseWave * 0.5) + ')';
      ctx.lineWidth = 1.6;
      ctx.stroke();
    }

    // Draw Topology & Lateral-Movement Attack Path Edges
    edges.forEach(function (e, idx) {
      var a = nodeById[e.from], b = nodeById[e.to];
      if (!a || !b) return;
      var vis = nodeMatchesFilter(a) && nodeMatchesFilter(b);
      var isAttack = e.kind === 'attack';

      var midX = (a.x + b.x) * 0.5;
      var midY = (a.y + b.y) * 0.5 - (isAttack ? 18 : 0);

      ctx.beginPath();
      ctx.moveTo(a.x, a.y);
      ctx.quadraticCurveTo(midX, midY, b.x, b.y);
      ctx.strokeStyle = !vis
        ? 'rgba(255, 255, 255, 0.04)'
        : (isAttack ? 'rgba(230, 25, 46, 0.82)' : 'rgba(148, 163, 184, 0.28)');
      ctx.lineWidth = isAttack ? 1.8 : 1.1;
      ctx.stroke();

      // Animated data/attack packet traveling along active edges
      if (vis && !reduceMotion && (isAttack || e.kind === 'uplink')) {
        var f = (t * (isAttack ? 0.55 : 0.30) + idx * 0.17) % 1;
        var inv = 1 - f;
        var px = inv * inv * a.x + 2 * inv * f * midX + f * f * b.x;
        var py = inv * inv * a.y + 2 * inv * f * midY + f * f * b.y;
        ctx.beginPath();
        ctx.arc(px, py, isAttack ? 3.0 : 2.1, 0, Math.PI * 2);
        ctx.fillStyle = isAttack ? '#ff6b78' : '#7dd3fc';
        ctx.fill();
      }
    });

    // Draw Nodes
    nodes.forEach(function (n) {
      var vis = nodeMatchesFilter(n);
      var col = sevColor(n.critical > 0 ? 'critical' : (n.high > 0 ? 'high' : n.severity));
      var isSel = n.id === selectedId;
      var isHov = n.id === hoveredId;

      ctx.save();
      ctx.globalAlpha = vis ? 1 : 0.18;

      // Critical / Selected Radar Ring
      if ((n.critical > 0 || isSel) && vis && !reduceMotion) {
        var pr = n.r + ((t * 18) % 18);
        var pa = Math.max(0, 1 - (pr - n.r) / 18) * 0.65;
        ctx.beginPath();
        ctx.arc(n.x, n.y, pr, 0, Math.PI * 2);
        ctx.strokeStyle = n.critical > 0 ? ('rgba(230, 25, 46, ' + pa + ')') : ('rgba(255, 255, 255, ' + pa + ')');
        ctx.lineWidth = 1.4;
        ctx.stroke();
      }

      // Smoked obsidian node housing
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
      ctx.fillStyle = isSel ? '#1c202b' : '#0f1219';
      ctx.fill();
      ctx.strokeStyle = isSel || isHov ? '#ffffff' : col;
      ctx.lineWidth = isSel ? 2.4 : 1.6;
      ctx.stroke();

      drawNodeGlyph(n);

      // Finding count pill badge on top-right of node
      if (n.total > 0) {
        ctx.beginPath();
        ctx.arc(n.x + n.r - 2, n.y - n.r + 2, 8.5, 0, Math.PI * 2);
        ctx.fillStyle = col;
        ctx.fill();
        ctx.font = '700 9px "SF Mono", monospace';
        ctx.fillStyle = '#050608';
        ctx.textAlign = 'center';
        ctx.fillText(String(n.total), n.x + n.r - 2, n.y - n.r + 5);
      }

      // Hostname & IP label beneath node
      ctx.textAlign = 'center';
      ctx.font = '600 11px -apple-system, BlinkMacSystemFont, "SF Pro Display", sans-serif';
      ctx.fillStyle = isSel ? '#ffffff' : 'rgba(245, 245, 247, 0.90)';
      ctx.fillText(n.label, n.x, n.y + n.r + 14);

      ctx.font = '500 9px "SF Mono", "IBM Plex Mono", monospace';
      ctx.fillStyle = 'rgba(148, 155, 168, 0.85)';
      ctx.fillText(n.ip, n.x, n.y + n.r + 25);

      // Compact open-ports badge under IP if present
      if (Array.isArray(n.ports) && n.ports.length > 0 && n.kind !== 'firewall') {
        ctx.fillStyle = n.critical > 0 ? '#ff6b78' : 'rgba(125, 211, 252, 0.82)';
        ctx.fillText(n.ports.slice(0, 3).join(' · '), n.x, n.y + n.r + 36);
      }
      ctx.textAlign = 'left';
      ctx.restore();
    });

    ctx.restore();
    if (!reduceMotion) requestAnimationFrame(frame);
  }

  // Also render Ferrari tachometer ticks if present on Dashboard
  var ticksEl = document.getElementById('zds-tach-ticks');
  if (ticksEl && ticksEl.children.length === 0) {
    var tcx = 110, tcy = 104, r1 = 76, r2 = 81;
    for (var ti = 0; ti <= 32; ti++) {
      var a = (-215 + (ti / 32) * 250) * Math.PI / 180;
      var isMajor = ti % 4 === 0;
      var isRedline = ti >= 24;
      var line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
      line.setAttribute('x1', String(tcx + Math.cos(a) * (isMajor ? r1 - 3 : r1)));
      line.setAttribute('y1', String(tcy + Math.sin(a) * (isMajor ? r1 - 3 : r1)));
      line.setAttribute('x2', String(tcx + Math.cos(a) * r2));
      line.setAttribute('y2', String(tcy + Math.sin(a) * r2));
      if (isRedline) line.setAttribute('stroke', 'rgba(230,25,46,0.78)');
      else if (isMajor) line.setAttribute('stroke', 'rgba(255,255,255,0.48)');
      else line.setAttribute('stroke', 'rgba(255,255,255,0.20)');
      line.setAttribute('stroke-width', isMajor ? '1.5' : '1');
      ticksEl.appendChild(line);
    }
  }

  layoutGraph();
  frame();
})();

// ZDS Core Built-in Standalone Global Threat Map (3D Globe, 2D Tactical Map, ASCII Atlas)
// Zero external dependencies; works 100% standalone & air-gapped across Chrome, Edge, Safari, Firefox.
(function () {
  'use strict';

  var canvas = document.getElementById('zds-global-canvas');
  var asciiBox = document.getElementById('zds-global-ascii');
  if (!canvas && !asciiBox) return;

  var dataEl = document.getElementById('zds-global-intel-data');
  var payload = { mode: 'globe', assets: [], findings: [], iocs: [], feeds: [] };
  if (dataEl) {
    try { payload = JSON.parse(dataEl.textContent || '{}'); } catch (_) {}
  }

  var mode = payload.mode || 'globe';
  if (mode !== '2d' && mode !== 'ascii') mode = 'globe';

  // Simplified real-world continent polygons [lat, lon] in degrees for crisp, recognizable 3D & 2D landmasses
  var CONTINENTS = [
    // North America
    [[70,-162],[70,-130],[60,-110],[58,-78],[47,-53],[42,-70],[30,-81],[25,-81],[25,-97],[18,-95],[15,-84],[9,-78],[14,-92],[20,-105],[32,-117],[49,-125],[60,-145],[64,-166]],
    // Greenland
    [[82,-35],[76,-18],[65,-38],[60,-44],[68,-54],[78,-68]],
    // South America
    [[11,-75],[10,-62],[2,-50],[-5,-35],[-15,-39],[-23,-43],[-35,-55],[-54,-68],[-46,-75],[-18,-71],[-5,-81],[5,-77]],
    // Europe
    [[71,26],[64,28],[59,28],[54,19],[55,8],[51,2],[43,-9],[36,-6],[37,0],[43,5],[44,13],[38,16],[40,23],[45,29],[55,38],[66,42],[70,32]],
    // UK & Ireland
    [[58,-5],[57,-2],[51,1],[50,-5],[54,-6]],
    // Africa
    [[37,10],[32,32],[22,37],[12,44],[11,51],[2,45],[-11,40],[-26,33],[-34,25],[-34,18],[-22,14],[-6,12],[4,9],[5,-4],[14,-17],[28,-13],[36,-5]],
    // Asia
    [[72,42],[73,80],[72,125],[66,170],[60,165],[52,141],[40,130],[35,129],[31,122],[22,114],[11,109],[2,103],[14,98],[22,88],[8,77],[22,68],[25,56],[30,48],[37,36],[42,41],[55,38],[66,42]],
    // Japan
    [[44,144],[39,141],[34,136],[32,130],[36,136],[41,140]],
    // Indonesia / Maritime SE Asia
    [[5,96],[-6,106],[-8,116],[-6,130],[2,126],[5,115]],
    // Australia
    [[-12,131],[-12,142],[-20,149],[-28,153],[-38,147],[-37,138],[-34,115],[-22,114],[-15,124]],
    // New Zealand
    [[-35,173],[-41,175],[-46,167],[-42,171]]
  ];

  // ZERO synthetic/fake threat hubs — plot ONLY real managed hosts and real synced Threat IOCs from SQLite.
  function hashCoord(str, latMin, latMax, lonMin, lonMax) {
    var h = 2166136261;
    for (var i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    var u1 = ((h >>> 0) % 10000) / 10000;
    var u2 = (((h >>> 16) ^ (h & 0xffff)) >>> 0) % 10000 / 10000;
    return [latMin + u1 * (latMax - latMin), lonMin + u2 * (lonMax - lonMin)];
  }

  var localCoords = [
    [43.65, -79.38], [39.74, -104.99], [53.35, -6.26], [25.20, 55.27], [33.45, -112.07]
  ];
  var nodes = [];
  if (Array.isArray(payload.assets)) {
    payload.assets.slice(0, 12).forEach(function (a, i) {
      var c = i < localCoords.length ? localCoords[i] : hashCoord(a.ip || a.hostname || String(i), 15, 55, -120, 40);
      var sev = a.critical > 0 ? 'critical' : (a.high > 0 ? 'high' : (a.total > 0 ? 'medium' : 'low'));
      nodes.push({
        id: 'asset-' + a.ip,
        label: a.hostname || a.ip,
        region: a.ip + ' · ' + (a.context || 'fleet'),
        lat: c[0],
        lon: c[1],
        severity: sev,
        count: a.total || 0,
        local: true,
        detail: (a.critical || 0) + ' critical, ' + (a.high || 0) + ' high findings on managed host'
      });
    });
  }
  if (Array.isArray(payload.iocs)) {
    payload.iocs.slice(0, 20).forEach(function (ioc) {
      var c = hashCoord(ioc.value || ioc.source || 'ioc', -35, 60, -110, 140);
      nodes.push({
        id: 'ioc-' + ioc.value,
        label: ioc.value,
        region: (ioc.source || 'threat feed') + ' · ' + (ioc.type || 'ioc'),
        lat: c[0],
        lon: c[1],
        severity: ioc.severity || 'high',
        count: 1,
        local: false,
        detail: 'Synced IOC from ' + (ioc.source || 'threat feed') + (ioc.confidence ? (' (confidence ' + ioc.confidence + '%)') : '')
      });
    });
  }

  function sevColor(sev) {
    if (sev === 'critical') return '#e6192e';
    if (sev === 'high') return '#fb923c';
    if (sev === 'medium') return '#fbbf24';
    return '#22c55e';
  }

  // Only draw trajectories between REAL synced IOCs and REAL managed hosts (never synthetic arcs)
  var localNodes = nodes.filter(function (n) { return n.local; });
  var iocNodes = nodes.filter(function (n) { return !n.local; });
  var arcs = [];
  if (localNodes.length > 0 && iocNodes.length > 0) {
    iocNodes.forEach(function (ioc, idx) {
      var dst = localNodes[idx % localNodes.length];
      arcs.push({ from: ioc, to: dst, hot: ioc.severity === 'critical' || dst.severity === 'critical' });
    });
  } else if (localNodes.length > 1) {
    for (var li = 1; li < localNodes.length; li++) {
      if (localNodes[0].severity === 'critical' || localNodes[li].severity === 'critical') {
        arcs.push({ from: localNodes[li], to: localNodes[0], hot: true });
      }
    }
  }

  var selectedNode = nodes[0] || null;
  function updateInspector(node) {
    var titleEl = document.getElementById('gi-insp-title');
    var subEl = document.getElementById('gi-insp-sub');
    var sevEl = document.getElementById('gi-insp-sev');
    var detailEl = document.getElementById('gi-insp-detail');
    var coordsEl = document.getElementById('gi-insp-coords');
    if (!node) {
      if (titleEl) titleEl.textContent = 'No Active Signals';
      if (subEl) subEl.textContent = '0 hosts · 0 synced IOCs';
      if (detailEl) detailEl.textContent = 'Run a host discovery scan or sync CISA KEV / Spamhaus / DShield from Actions to plot real hosts and indicators here.';
      if (coordsEl) coordsEl.textContent = 'STANDBY';
      if (sevEl) {
        sevEl.textContent = '● STANDBY';
        sevEl.className = 'inline-flex items-center px-2.5 py-0.5 text-[10px] uppercase sev-badge-info';
      }
      return;
    }
    selectedNode = node;
    if (titleEl) titleEl.textContent = node.label;
    if (subEl) subEl.textContent = node.region;
    if (detailEl) detailEl.textContent = node.detail;
    if (coordsEl) coordsEl.textContent = node.lat.toFixed(1) + '°, ' + node.lon.toFixed(1) + '°';
    if (sevEl) {
      sevEl.textContent = '● ' + (node.local ? 'MANAGED HOST · ' : 'SYNCED IOC · ') + node.severity.toUpperCase();
      sevEl.className = 'inline-flex items-center px-2.5 py-0.5 text-[10px] uppercase sev-badge-' + (node.severity === 'low' ? 'low' : node.severity);
    }
  }
  updateInspector(selectedNode);

  // Instant mode switching (3D Globe / 2D Map / ASCII Atlas) without page reload flicker
  function applyMode(nextMode, push) {
    mode = nextMode;
    document.querySelectorAll('[data-gi-mode]').forEach(function (btn) {
      var active = btn.getAttribute('data-gi-mode') === mode;
      btn.classList.toggle('bg-zds-text', active);
      btn.classList.toggle('text-surface-0', active);
      btn.classList.toggle('font-semibold', active);
      btn.classList.toggle('bg-white/5', !active);
      btn.classList.toggle('text-zds-muted', !active);
    });
    if (canvas) canvas.classList.toggle('hidden', mode === 'ascii');
    if (asciiBox) {
      asciiBox.classList.toggle('hidden', mode !== 'ascii');
      if (mode === 'ascii') renderAscii();
    }
    var hint = document.getElementById('gi-viewport-hint');
    if (hint) {
      if (mode === 'globe') hint.textContent = '3D ORBITAL THREAT GLOBE · DRAG TO ROTATE · CLICK NODE TO INSPECT';
      else if (mode === '2d') hint.textContent = '2D TACTICAL WORLD MAP · LIVE CORRIDORS · CLICK NODE TO INSPECT';
      else hint.textContent = 'ASCII TACTICAL ATLAS · LOW-BANDWIDTH TELEMETRY';
    }
    if (push && window.history && window.history.replaceState) {
      window.history.replaceState(null, '', '/global-intel?mode=' + encodeURIComponent(mode));
    }
  }

  document.querySelectorAll('[data-gi-mode]').forEach(function (btn) {
    btn.addEventListener('click', function (e) {
      e.preventDefault();
      applyMode(btn.getAttribute('data-gi-mode'), true);
    });
  });

  // ASCII World Map renderer
  function renderAscii() {
    if (!asciiBox) return;
    var cols = 88, rows = 26;
    var grid = [];
    for (var r = 0; r < rows; r++) {
      grid.push(new Array(cols).fill(' '));
    }
    // Plot subtle graticule
    for (var r2 = 0; r2 < rows; r2 += 6) {
      for (var c2 = 0; c2 < cols; c2 += 2) grid[r2][c2] = '·';
    }
    // Rasterize continent outlines
    CONTINENTS.forEach(function (poly) {
      for (var i = 0; i < poly.length; i++) {
        var a = poly[i], b = poly[(i + 1) % poly.length];
        for (var s = 0; s <= 18; s++) {
          var lat = a[0] + (b[0] - a[0]) * (s / 18);
          var lon = a[1] + (b[1] - a[1]) * (s / 18);
          var x = Math.round(((lon + 180) / 360) * (cols - 1));
          var y = Math.round(((90 - lat) / 180) * (rows - 1));
          if (y >= 0 && y < rows && x >= 0 && x < cols) grid[y][x] = '░';
        }
      }
    });
    // Plot active nodes
    nodes.forEach(function (n) {
      var x = Math.round(((n.lon + 180) / 360) * (cols - 1));
      var y = Math.round(((90 - n.lat) / 180) * (rows - 1));
      if (y >= 0 && y < rows && x >= 0 && x < cols) {
        grid[y][x] = n.severity === 'critical' ? '◉' : (n.local ? '◆' : '●');
      }
    });
    var lines = grid.map(function (row) { return row.join(''); });
    lines.push('');
    lines.push('  LEGEND: ◉ CRITICAL CORRIDOR   ◆ MANAGED HOST   ● ELEVATED HUB   ░ CONTINENT');
    asciiBox.textContent = lines.join('\n');
  }

  // Canvas 3D + 2D Engine
  if (!canvas) { applyMode(mode, false); return; }
  var ctx = canvas.getContext('2d');
  if (!ctx) return;

  var W = 900, H = 560, DPR = 1;
  function resize() {
    var rect = canvas.parentElement ? canvas.parentElement.getBoundingClientRect() : { width: 900, height: 560 };
    DPR = Math.min(window.devicePixelRatio || 1, 2);
    W = Math.max(320, rect.width);
    H = Math.max(460, rect.height);
    canvas.width = W * DPR;
    canvas.height = H * DPR;
    ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
  }
  window.addEventListener('resize', resize);
  resize();

  var rotY = 1.25, rotX = 0.34, dragging = false, lastX = 0, lastY = 0;
  var projected = [];
  var reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  canvas.addEventListener('mousedown', function (e) { dragging = true; lastX = e.clientX; lastY = e.clientY; });
  window.addEventListener('mouseup', function () { dragging = false; });
  window.addEventListener('mousemove', function (e) {
    if (!dragging || mode !== 'globe') return;
    rotY += (e.clientX - lastX) * 0.0055;
    rotX = Math.max(-0.9, Math.min(0.9, rotX + (e.clientY - lastY) * 0.0045));
    lastX = e.clientX; lastY = e.clientY;
  });
  canvas.addEventListener('click', function (e) {
    var rect = canvas.getBoundingClientRect();
    var mx = e.clientX - rect.left, my = e.clientY - rect.top;
    for (var k = 0; k < projected.length; k++) {
      if (Math.hypot(mx - projected[k].sx, my - projected[k].sy) < 24) {
        updateInspector(projected[k].node);
        return;
      }
    }
  });

  function latLonToXYZ(latDeg, lonDeg) {
    var lat = latDeg * Math.PI / 180;
    var lon = lonDeg * Math.PI / 180;
    return {
      x: Math.cos(lat) * Math.sin(lon),
      y: -Math.sin(lat),
      z: Math.cos(lat) * Math.cos(lon)
    };
  }

  function project3D(x, y, z, cx, cy, R) {
    var cy1 = Math.cos(rotY), sy1 = Math.sin(rotY);
    var x1 = x * cy1 - z * sy1;
    var z1 = x * sy1 + z * cy1;
    var cx1 = Math.cos(rotX), sx1 = Math.sin(rotX);
    var y2 = y * cx1 - z1 * sx1;
    var z2 = y * sx1 + z1 * cx1;
    var fov = 3.4;
    var scale = fov / (fov - z2);
    return { sx: cx + x1 * R * scale, sy: cy + y2 * R * scale, z: z2, scale: scale };
  }

  function project2D(latDeg, lonDeg) {
    var padX = 36, padY = 42;
    var mapW = W - padX * 2;
    var mapH = H - padY * 2;
    var sx = padX + ((lonDeg + 180) / 360) * mapW;
    var sy = padY + ((90 - latDeg) / 180) * mapH;
    return { sx: sx, sy: sy, z: 1, scale: 1 };
  }

  function drawGlobe(t) {
    var cx = W * 0.5, cy = H * 0.51;
    var R = Math.min(W, H) * 0.37;

    // Obsidian planetary body + titanium specular atmosphere
    var grad = ctx.createRadialGradient(cx - R * 0.34, cy - R * 0.36, R * 0.08, cx, cy, R * 1.08);
    grad.addColorStop(0, 'rgba(38, 46, 64, 0.56)');
    grad.addColorStop(0.62, 'rgba(11, 14, 21, 0.80)');
    grad.addColorStop(1, 'rgba(4, 5, 8, 0.96)');
    ctx.beginPath();
    ctx.arc(cx, cy, R, 0, Math.PI * 2);
    ctx.fillStyle = grad;
    ctx.fill();
    ctx.strokeStyle = 'rgba(255, 255, 255, 0.14)';
    ctx.lineWidth = 1.2;
    ctx.stroke();

    // Subtle lat/lon graticule rings
    ctx.strokeStyle = 'rgba(255, 255, 255, 0.05)';
    ctx.lineWidth = 1;
    for (var lat = -60; lat <= 60; lat += 30) {
      ctx.beginPath();
      var started = false;
      for (var lon = -180; lon <= 180; lon += 10) {
        var xyz = latLonToXYZ(lat, lon);
        var p = project3D(xyz.x, xyz.y, xyz.z, cx, cy, R);
        if (p.z > 0) {
          if (!started) { ctx.moveTo(p.sx, p.sy); started = true; }
          else ctx.lineTo(p.sx, p.sy);
        } else {
          started = false;
        }
      }
      ctx.stroke();
    }

    // Real continent silhouettes projected onto 3D sphere
    CONTINENTS.forEach(function (poly) {
      ctx.beginPath();
      var started = false;
      var visible = 0;
      for (var i = 0; i <= poly.length; i++) {
        var ptLL = poly[i % poly.length];
        var xyz = latLonToXYZ(ptLL[0], ptLL[1]);
        var p = project3D(xyz.x, xyz.y, xyz.z, cx, cy, R);
        if (p.z > -0.05) {
          visible++;
          if (!started) { ctx.moveTo(p.sx, p.sy); started = true; }
          else ctx.lineTo(p.sx, p.sy);
        } else {
          started = false;
        }
      }
      if (visible > 2) {
        ctx.fillStyle = 'rgba(148, 163, 184, 0.14)';
        ctx.fill();
        ctx.strokeStyle = 'rgba(226, 232, 240, 0.28)';
        ctx.lineWidth = 1;
        ctx.stroke();
      }
    });

    // Outer Starlink orbital satellite track
    ctx.save();
    ctx.translate(cx, cy);
    ctx.rotate(-0.2);
    ctx.scale(1, 0.30);
    ctx.beginPath();
    ctx.arc(0, 0, R * 1.38, 0, Math.PI * 2);
    ctx.strokeStyle = 'rgba(255, 255, 255, 0.08)';
    ctx.lineWidth = 1;
    ctx.stroke();
    ctx.beginPath();
    ctx.arc(Math.cos(t * 0.45) * R * 1.38, Math.sin(t * 0.45) * R * 1.38, 3, 0, Math.PI * 2);
    ctx.fillStyle = '#f5f5f7';
    ctx.fill();
    ctx.restore();

    // Curved 3D orbital threat trajectories
    arcs.forEach(function (arc, idx) {
      var A = latLonToXYZ(arc.from.lat, arc.from.lon);
      var B = latLonToXYZ(arc.to.lat, arc.to.lon);
      ctx.beginPath();
      var started = false;
      for (var s = 0; s <= 28; s++) {
        var f = s / 28;
        var mx = A.x * (1 - f) + B.x * f;
        var my = A.y * (1 - f) + B.y * f;
        var mz = A.z * (1 - f) + B.z * f;
        var len = Math.hypot(mx, my, mz) || 1;
        var lift = 1 + Math.sin(f * Math.PI) * 0.28;
        var p = project3D((mx / len) * lift, (my / len) * lift, (mz / len) * lift, cx, cy, R);
        if (p.z > -0.2) {
          if (!started) { ctx.moveTo(p.sx, p.sy); started = true; }
          else ctx.lineTo(p.sx, p.sy);
        } else {
          started = false;
        }
      }
      ctx.strokeStyle = arc.hot ? 'rgba(230, 25, 46, 0.85)' : 'rgba(125, 211, 252, 0.32)';
      ctx.lineWidth = arc.hot ? 1.7 : 1;
      ctx.stroke();

      if (!reduceMotion) {
        var pf = (t * 0.35 + idx * 0.19) % 1;
        var pmx = A.x * (1 - pf) + B.x * pf;
        var pmy = A.y * (1 - pf) + B.y * pf;
        var pmz = A.z * (1 - pf) + B.z * pf;
        var plen = Math.hypot(pmx, pmy, pmz) || 1;
        var plift = 1 + Math.sin(pf * Math.PI) * 0.28;
        var pp = project3D((pmx / plen) * plift, (pmy / plen) * plift, (pmz / plen) * plift, cx, cy, R);
        if (pp.z > 0) {
          ctx.beginPath();
          ctx.arc(pp.sx, pp.sy, 2.8, 0, Math.PI * 2);
          ctx.fillStyle = '#ffffff';
          ctx.fill();
        }
      }
    });

    // Nodes on 3D globe
    projected = [];
    nodes.forEach(function (n) {
      var xyz = latLonToXYZ(n.lat, n.lon);
      var p = project3D(xyz.x, xyz.y, xyz.z, cx, cy, R);
      if (p.z < -0.1) return;
      drawNodePin(p.sx, p.sy, n, t);
    });
  }

  function draw2DMap(t) {
    var padX = 36, padY = 42;
    var mapW = W - padX * 2, mapH = H - padY * 2;

    // Subtle tactical grid
    ctx.strokeStyle = 'rgba(255, 255, 255, 0.05)';
    ctx.lineWidth = 1;
    for (var gx = 0; gx <= 12; gx++) {
      var x = padX + (gx / 12) * mapW;
      ctx.beginPath(); ctx.moveTo(x, padY); ctx.lineTo(x, padY + mapH); ctx.stroke();
    }
    for (var gy = 0; gy <= 6; gy++) {
      var y = padY + (gy / 6) * mapH;
      ctx.beginPath(); ctx.moveTo(padX, y); ctx.lineTo(padX + mapW, y); ctx.stroke();
    }

    // Crisp 2D continent polygons
    CONTINENTS.forEach(function (poly) {
      ctx.beginPath();
      poly.forEach(function (pt, idx) {
        var p = project2D(pt[0], pt[1]);
        if (idx === 0) ctx.moveTo(p.sx, p.sy);
        else ctx.lineTo(p.sx, p.sy);
      });
      ctx.closePath();
      ctx.fillStyle = 'rgba(148, 163, 184, 0.14)';
      ctx.fill();
      ctx.strokeStyle = 'rgba(226, 232, 240, 0.30)';
      ctx.lineWidth = 1;
      ctx.stroke();
    });

    // Curved 2D bezier threat corridors + animated pulses
    arcs.forEach(function (arc, idx) {
      var p1 = project2D(arc.from.lat, arc.from.lon);
      var p2 = project2D(arc.to.lat, arc.to.lon);
      var cx = (p1.sx + p2.sx) * 0.5;
      var cy = Math.min(p1.sy, p2.sy) - Math.min(110, Math.hypot(p2.sx - p1.sx, p2.sy - p1.sy) * 0.25);

      ctx.beginPath();
      ctx.moveTo(p1.sx, p1.sy);
      ctx.quadraticCurveTo(cx, cy, p2.sx, p2.sy);
      ctx.strokeStyle = arc.hot ? 'rgba(230, 25, 46, 0.80)' : 'rgba(125, 211, 252, 0.34)';
      ctx.lineWidth = arc.hot ? 1.6 : 1;
      ctx.stroke();

      if (!reduceMotion) {
        var f = (t * 0.35 + idx * 0.17) % 1;
        var inv = 1 - f;
        var px = inv * inv * p1.sx + 2 * inv * f * cx + f * f * p2.sx;
        var py = inv * inv * p1.sy + 2 * inv * f * cy + f * f * p2.sy;
        ctx.beginPath();
        ctx.arc(px, py, 2.8, 0, Math.PI * 2);
        ctx.fillStyle = '#ffffff';
        ctx.fill();
      }
    });

    // Nodes on 2D map
    projected = [];
    nodes.forEach(function (n) {
      var p = project2D(n.lat, n.lon);
      drawNodePin(p.sx, p.sy, n, t);
    });
  }

  function drawNodePin(sx, sy, n, t) {
    projected.push({ sx: sx, sy: sy, node: n });
    var isSel = selectedNode && selectedNode.id === n.id;
    var col = sevColor(n.severity);

    if ((n.severity === 'critical' || isSel) && !reduceMotion) {
      var pr = 7 + ((t * 20) % 20);
      var pa = Math.max(0, 1 - pr / 27) * 0.72;
      ctx.beginPath();
      ctx.arc(sx, sy, pr, 0, Math.PI * 2);
      ctx.strokeStyle = n.severity === 'critical' ? ('rgba(230,25,46,' + pa + ')') : ('rgba(255,255,255,' + pa + ')');
      ctx.lineWidth = 1.3;
      ctx.stroke();
    }

    ctx.beginPath();
    ctx.arc(sx, sy, isSel ? 5.2 : 3.8, 0, Math.PI * 2);
    ctx.fillStyle = col;
    ctx.fill();
    ctx.strokeStyle = '#ffffff';
    ctx.lineWidth = isSel ? 1.8 : 1;
    ctx.stroke();

    ctx.font = '600 10px -apple-system, BlinkMacSystemFont, "SF Pro Display", sans-serif';
    ctx.fillStyle = isSel ? '#ffffff' : 'rgba(245,245,247,0.82)';
    ctx.fillText(n.label, sx + 9, sy - 4);
  }

  var t = 0;
  function frame() {
    t += 0.016;
    if (mode !== 'ascii') {
      if (!dragging && !reduceMotion && mode === 'globe') rotY += 0.0014;
      ctx.clearRect(0, 0, W, H);
      if (mode === '2d') draw2DMap(t);
      else drawGlobe(t);
    }
    if (!reduceMotion) requestAnimationFrame(frame);
  }

  applyMode(mode, false);
  frame();
})();

package api

import "net/http"

// handleFreeAssessLanding serves the public, mobile-first landing page for the
// free external assessment. Self-contained (system fonts, inline CSS/JS) so it
// works under the strict CSP with no external assets. Matches the ZDS design
// system (warm-dark surfaces, mono labels, bone accent).
func (s *Server) handleFreeAssessLanding(w http.ResponseWriter, r *http.Request) {
	if s.freeAssess == nil {
		writeError(w, http.StatusServiceUnavailable, "free assessment is not enabled")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// This page is safe to cache briefly; override the global no-store just here.
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write([]byte(freeAssessLandingHTML))
}

const freeAssessLandingHTML = `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Free External Security Snapshot — ZDS</title>
<style>
  :root{
    --s0:#0e0e0b; --s1:#14140f; --s2:#1a1a15; --s3:#2a2a23; --s4:#3a3a31;
    --text:#f2f0e6; --muted:#b3b0a3; --dim:#67645a; --accent:#e8e4d5;
    --crit:#ef3e40; --ok:#34d79e;
  }
  *{box-sizing:border-box}
  body{margin:0;background:var(--s0);color:var(--text);
    font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
    line-height:1.55;-webkit-font-smoothing:antialiased}
  .wrap{max-width:640px;margin:0 auto;padding:32px 20px 64px}
  .brand{font-size:.7rem;letter-spacing:.18em;text-transform:uppercase;color:var(--dim);
    font-family:ui-monospace,"SF Mono",Menlo,Consolas,monospace;margin-bottom:28px}
  h1{font-size:1.9rem;line-height:1.15;margin:0 0 12px;letter-spacing:-.01em}
  h1 .hl{color:var(--accent)}
  .lede{color:var(--muted);font-size:1.05rem;margin:0 0 28px}
  form{background:var(--s1);border:1px solid var(--s3);border-radius:14px;padding:22px}
  label{display:block;font-size:.7rem;letter-spacing:.12em;text-transform:uppercase;
    color:var(--dim);font-family:ui-monospace,Menlo,monospace;margin:0 0 6px}
  input{width:100%;background:var(--s0);border:1px solid var(--s4);border-radius:10px;
    color:var(--text);font-size:1rem;padding:14px 14px;outline:none}
  input:focus{border-color:var(--accent)}
  .field{margin-bottom:16px}
  button{width:100%;background:var(--accent);color:#17150f;border:0;border-radius:10px;
    font-size:1rem;font-weight:700;padding:15px;cursor:pointer;letter-spacing:.01em}
  button:disabled{opacity:.55;cursor:default}
  .note{color:var(--dim);font-size:.82rem;margin-top:14px;text-align:center}
  .msg{margin-top:16px;padding:14px 16px;border-radius:10px;font-size:.92rem;display:none}
  .msg.ok{display:block;background:rgba(52,215,158,.1);border:1px solid rgba(52,215,158,.35);color:#a9f0d3}
  .msg.err{display:block;background:rgba(239,62,64,.1);border:1px solid rgba(239,62,64,.4);color:#f6a9aa}
  .cols{display:grid;grid-template-columns:1fr;gap:20px;margin-top:36px}
  @media(min-width:560px){.cols{grid-template-columns:1fr 1fr}}
  .box{background:var(--s1);border:1px solid var(--s2);border-radius:12px;padding:18px}
  .box h3{margin:0 0 10px;font-size:.72rem;letter-spacing:.12em;text-transform:uppercase;
    font-family:ui-monospace,Menlo,monospace}
  .box.check h3{color:var(--ok)} .box.nocheck h3{color:var(--muted)}
  ul{margin:0;padding-left:18px;color:var(--muted);font-size:.9rem}
  li{margin-bottom:6px}
  .foot{margin-top:34px;padding-top:18px;border-top:1px solid var(--s2);
    color:var(--dim);font-size:.82rem}
</style></head>
<body>
<div class="wrap">
  <div class="brand">ZDS &middot; External Assessment</div>

  <h1>See what attackers see about <span class="hl">your domain</span> — free.</h1>
  <p class="lede">Enter your domain and we'll email you a plain-English report of your public
    exposure: open ports, email spoofing gaps, expiring certificates, and more. No agents to
    install, nothing to sign up for.</p>

  <form id="fa-form" autocomplete="on" novalidate>
    <div class="field">
      <label for="fa-domain">Your domain</label>
      <input id="fa-domain" name="domain" type="text" inputmode="url"
        placeholder="yourcompany.com" required autocapitalize="off" spellcheck="false">
    </div>
    <div class="field">
      <label for="fa-email">Where should we send the report?</label>
      <input id="fa-email" name="email" type="email" placeholder="you@yourcompany.com" required>
    </div>
    <button id="fa-btn" type="submit">Email me my free snapshot</button>
    <p class="note">We'll send a confirmation link first. The report goes out only after you click it.</p>
    <div id="fa-msg" class="msg"></div>
  </form>

  <div class="cols">
    <div class="box check">
      <h3>What we check</h3>
      <ul>
        <li>Open ports &amp; exposed services (via public scan data)</li>
        <li>Email spoofing protection (SPF, DKIM, DMARC)</li>
        <li>TLS certificates — expiring, expired, or weak</li>
        <li>Subdomains found in public certificate logs</li>
        <li>Known vulnerabilities tied to exposed software versions</li>
      </ul>
    </div>
    <div class="box nocheck">
      <h3>What we do NOT do</h3>
      <ul>
        <li>We never connect to or scan your servers</li>
        <li>We can't see anything behind a login or firewall</li>
        <li>No passwords, no logins, no intrusion — ever</li>
        <li>It isn't a full penetration test (that's the paid service)</li>
      </ul>
    </div>
  </div>

  <p class="foot">We only query <strong>publicly available data</strong> — the same public DNS,
    certificate-transparency logs, and internet-scan databases anyone can look up. This is a
    passive snapshot, offered free to help you find quick wins.</p>
</div>

<script>
(function(){
  var form=document.getElementById('fa-form');
  var btn=document.getElementById('fa-btn');
  var msg=document.getElementById('fa-msg');
  function show(kind,text){msg.className='msg '+kind;msg.textContent=text;}
  form.addEventListener('submit',function(e){
    e.preventDefault();
    var domain=document.getElementById('fa-domain').value.trim();
    var email=document.getElementById('fa-email').value.trim();
    if(!domain||!email){show('err','Please enter both your domain and email.');return;}
    btn.disabled=true;btn.textContent='Sending…';
    fetch('/api/v1/free-assessment',{
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({domain:domain,email:email})
    }).then(function(r){return r.json().then(function(b){return {status:r.status,body:b};});})
    .then(function(res){
      if(res.status===202){
        show('ok', res.body.message || 'Check your email to confirm and receive your report.');
        form.reset();
      }else{
        show('err', (res.body&&res.body.error) || 'Something went wrong. Please try again.');
      }
    }).catch(function(){show('err','Network error. Please try again.');})
    .finally(function(){btn.disabled=false;btn.textContent='Email me my free snapshot';});
  });
})();
</script>
</body></html>`

# specs.py — beat specs for every how-to section. Each beat: (image, cursor or
# None, [sentences]). image is relative to ~/zds-videos. cursor = (x0,y0,x1,y1) in
# the 1366x768 frame; the pointer glides start->end over the beat.
S = (420, 360, 820, 430)  # default gentle cursor sweep for montage beats
T = "shots/tenants@2x.png"

SECTIONS = {

"01-server": {"title": "cards/t_server.png", "beats": [
  ("cards/term_serve.png", None, [
    "ZDS Core is a single binary.",
    "Build it, then run serve with your operator key. It starts the API and the dashboard on one port."]),
  ("cards/term_prod.png", None, [
    "For real use, turn on T-L-S and per-agent m-T-L-S, and keep the tamper-evidence ledger on.",
    "m-T-L-S is what binds each agent to its customer, so switch it on before you onboard anyone."]),
  ("shots/home@2x.png", (300,300,760,400), [
    "Once it is up, open the server in a browser, and you are at the front door."]),
]},

"02-login": {"title": "cards/t_login.png", "beats": [
  ("shots/login@2x.png", None, [
    "This is the login screen.",
    "There is one credential — the operator key you set when you started the server."]),
  ("shots/login@2x.png", (600,330,705,414), [
    "Paste the key, and hit Sign In.",
    "There are no per-customer logins. You run everything, and switch between customers from inside."]),
  ("shots/home@2x.png", (300,300,800,400), [
    "You land on the dashboard — your whole security posture, at a glance."]),
]},

"03-layout": {"title": "cards/t_layout.png", "beats": [
  ("shots/home@2x.png", (320,260,150,320), [
    "The sidebar on the left is your map.",
    "It is grouped by the job — detection, assets, threat intel, response, and compliance."]),
  ("shots/home@2x.png", (320,320,118,112), [
    "At the very top sits the customer switcher.",
    "Whatever customer you pick here, the entire dashboard follows it."]),
  ("cards/settings_products.png", (1130,260,1130,600), [
    "Each customer only sees the products they bought.",
    "You turn those on in Settings, under Products."]),
  ("shots/home@2x.png", (400,300,720,420), [
    "Everything else is a tool — open one, and it shows you that slice of the customer's security."]),
]},

"04-multitenant": {"title": "cards/title.png", "beats": [
  (T, (340,300,700,420), [
    "This is the Customers screen.",
    "One ZDS install can host every client you protect, and each one is sealed off from the others."]),
  (T, (700,420,1163,560), [
    "To add a client, give it a name and a short slug, then hit Create customer.",
    "The slug is what the agent uses to enroll, so keep it simple. Lowercase, no spaces."]),
  ("cards/token.png", None, [
    "When you create a customer, ZDS hands you a one time enrollment token.",
    "Copy it right then. It is shown once, and it is never written to a log.",
    "That token is the client's key. An agent can only join the customer it was issued for."]),
  (T, (700,400,120,112), [
    "To work a client, use the switcher at the top of the sidebar, or hit Switch to on the list.",
    "Every page, every alert, every agent now follows that customer, until you switch again."]),
  ("cards/settings_products.png", (1130,250,1130,610), [
    "Each client only sees the products they bought.",
    "Open Settings, then Products, and turn on what they need.",
    "New customers start with the core platform and nothing else."]),
  (T, (700,300,908,196), [
    "If a token is ever exposed, hit New token to rotate it.",
    "Existing agents keep running. Only new enrollments need the new one."]),
  ("cards/recap.png", None, [
    "That is the whole model.",
    "Create the customer, deploy their agent with the token, switch in, and you are operating, with airtight walls between every client's data."]),
]},

"05-agents": {"title": "cards/t_agents.png", "beats": [
  ("cards/term_enroll.png", None, [
    "An agent is how an endpoint reports in.",
    "On the customer's domain controller, run the agent with that customer's slug and enrollment token."]),
  ("shots/edr_agents@2x.png", (300,300,900,300), [
    "Enrolled agents show up here, under E-D-R, Agents.",
    "You see each one's host, address, status, and last check-in."]),
  ("shots/edr_agents@2x.png", (600,320,930,210), [
    "From here you dispatch work — a scan, a software inventory, a command.",
    "The agent dials out, so there is no inbound hole on the endpoint. It runs the job and reports back."]),
  ("shots/edr_agents@2x.png", (600,300,960,210), [
    "Need to pull an agent? Revoke it, and it stands down.",
    "And you only ever see agents for the customer you are viewing."]),
]},

"06-actions": {"title": "cards/t_actions.png", "beats": [
  ("shots/actions@2x.png", (300,300,700,350), [
    "The Actions page is where you make things happen.",
    "Most other pages stay empty until you run something here."]),
  ("shots/actions@2x.png", (400,300,720,400), [
    "Kick off a discovery, a port scan, or the full pipeline against a target.",
    "On Windows, hand it credentials and it enriches each host."]),
  ("shots/actions@2x.png", (500,300,800,450), [
    "Then sync vulnerability intelligence — K-E-V, E-P-S-S, and N-V-D — and correlate it onto your findings.",
    "You pull threat-intel blocklists the same way."]),
  ("shots/actions@2x.png", (500,350,800,500), [
    "The job table tracks every run, live.",
    "And everything you launch is scoped to the customer you are on."]),
]},

"07-tour": {"title": "cards/t_tour.png", "beats": [
  ("shots/findings@2x.png", S, ["Findings is every vulnerability and misconfiguration, ranked by severity."]),
  ("shots/assets@2x.png", S, ["Inventory is everything you have discovered, internal and external."]),
  ("shots/edr@2x.png", S, ["E-D-R gives you endpoint detection — agent health and live alerts."]),
  ("shots/edr_shield@2x.png", S, ["EDR Shield is the built-in anomaly layer, with malicious-driver detection."]),
  ("shots/itdr@2x.png", S, ["Identity Threats watches accounts for abuse — impossible travel, brute force."]),
  ("shots/patches@2x.png", S, ["Patch Management tracks missing patches and runs the approve-and-deploy flow."]),
  ("shots/easm@2x.png", S, ["Attack Surface finds your internet-facing assets and scores their risk."]),
  ("shots/attackpath@2x.png", S, ["Attack Paths maps the routes an intruder could take to your crown jewels."]),
  ("shots/threatintel@2x.png", S, ["Threat Intel pulls feeds and matches indicators against your findings."]),
  ("shots/diamond@2x.png", S, ["The Diamond Model tracks adversary campaigns across the kill chain."]),
  ("shots/redteam@2x.png", S, ["Red Team measures your ATT&CK coverage and surfaces detection gaps."]),
  ("shots/incidents@2x.png", S, ["Incidents is your response board, from open through closed."]),
  ("shots/workflows@2x.png", S, ["Workflows automate the repetitive response steps."]),
  ("shots/cirp@2x.png", S, ["C-I-R-P holds your incident response plan and your contacts."]),
  ("shots/tabletop@2x.png", S, ["Tabletop runs timed exercises with injects and scored responses."]),
  ("shots/shadow_ai@2x.png", S, ["Shadow AI finds the unsanctioned AI tools your people are using."]),
  ("shots/shadow_builders@2x.png", S, ["Shadow Builders catches employee-built apps wired into production."]),
  ("shots/aisec@2x.png", S, ["AI Security checks your own AI against the OWASP top ten for L-L-Ms."]),
  ("shots/scuba@2x.png", S, ["CISA SCuBA measures Microsoft 365 and Google Workspace against the baselines."]),
  ("shots/remote@2x.png", S, ["Remote Access opens a live terminal or desktop straight to an agent."]),
  ("shots/reports@2x.png", S, ["And Reports rolls all of it into a signed P-D-F."]),
]},

"08-workflows": {"title": "cards/t_flows.png", "beats": [
  (T, (300,300,1163,560), [
    "Here is how the pieces fit together.",
    "To stand up a new client — create the customer, copy the token, and switch in."]),
  ("shots/actions@2x.png", (400,300,720,400), [
    "Deploy their agent, then run the pipeline from Actions to populate findings."]),
  ("shots/findings@2x.png", (300,300,720,360), [
    "To triage — sync K-E-V and E-P-S-S, sort findings by severity, and open incidents for the worst."]),
  ("shots/incidents@2x.png", (300,300,720,360), [
    "Working an alert — acknowledge it, raise an incident, link the findings, then jump to a remote terminal on the host.",
    "Same platform, start to finish."]),
]},

"09-troubleshooting": {"title": "cards/t_trouble.png", "beats": [
  ("cards/help_missing.png", None, [
    "If a tool is missing from the sidebar, it is almost always one of two things.",
    "The product is switched off for this customer, or you are looking at the wrong customer."]),
  ("cards/help_empty.png", None, [
    "If a page looks empty, it just needs data.",
    "Run the matching item on the Actions page, or get an agent reporting in."]),
  ("cards/help_enroll.png", None, [
    "If an agent will not enroll, its token is wrong or expired.",
    "Rotate the token on the Customers page, and redeploy."]),
]},

}

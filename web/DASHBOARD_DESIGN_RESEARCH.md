# ZDS Core Dashboard Design Research
> Compiled 2026-03-21 — Concrete patterns from real cybersecurity products

---

## 1. Real Product Color Palettes (Dark Mode)

### CrowdStrike Falcon (from their open-source design tokens)
```
Background:      #000000 (base), #161618 (surface-1), #1d1c20 (surface-2), #2c2c30 (surface-3)
Text:            #f7f7f8 (primary), #b8b7bd (secondary), #5d5b65 (disabled)
Borders:         #2c2c30 (light), #3b3a40 (medium), #5d5b65 (bold)
Primary accent:  #44ACC6 (teal button), #7FD4E7 (teal links)
Focus ring:      #567ff9

Severity:
  Critical:      #ef3e40 (red)
  High:          #f6753d (orange)
  Medium:        #fcb58f (peach/warm yellow)
  Low:           #77e8ab (green)
  Info:          #8cb0fd (blue)

Semantic:
  Success:       #34d79e
  Warning:       #fcb58f
  Danger:        #ef3e40
  Neutral:       #b8b7bd
```

### SentinelOne
- Uses "Rich and Pointed Purple" as brand identity
- Palette divided into: Primary, Secondary, Neutrals, Semantic, Data Visualization
- All text colors verified accessible (WCAG)
- Light/Dark mode toggle built in
- Purple rationale: blue (calm) + red (fierce energy) = purple (security)

### Microsoft Sentinel
- Dark workbook themes available
- Severity table rows: red = critical, yellow = medium, green = low
- Widgets surface data from: incidents, data connectors, automation, TI, analytics
- Regional attack heatmaps with color intensity

### Splunk
- Dark theme via user preferences (Settings > Preferences > Theme)
- Per-user theme settings
- Dark backgrounds with high-contrast data visualization

### Wazuh / OpenSearch
- Blue as primary brand color
- Dark mode via `theme:darkMode` toggle in Advanced Settings
- Based on OpenSearch Dashboards (refreshed theme in 2.10+)

---

## 2. Dark Mode Surface Elevation System

### Material Design Overlay Formula
Higher elevation = lighter surface. Use white overlay on base dark color.

```
Elevation  Overlay Opacity
0dp        0%
1dp        5%
2dp        7%
3dp        8%
4dp        9%
6dp        11%
8dp        12%
12dp       14%
16dp       15%
24dp       16%
```

Formula: `opacity = (4.5 * log(elevation + 1) + 2) / 100`

### Practical Tailwind Mapping for ZDS
```
Page background:     bg-[#0f0f12]     (near-black, NOT pure black)
Sidebar:             bg-[#161618]     (1dp — barely lighter)
Card surface:        bg-[#1d1c20]     (2dp — clearly separated)
Elevated card/modal: bg-[#2c2c30]     (4dp — popover, dropdown)
Hover state:         bg-[#3b3a40]     (interacted surface)
Active/selected:     bg-[#44ACC6]/10  (tinted with primary accent)
```

### Why NOT Pure Black (#000000)
- Pure black on OLED creates a "hole" effect
- Dark gray (#0f0f12 to #121212) reduces eye strain in long SOC shifts
- Google Material Design recommends #121212 as base

---

## 3. Severity Color System (Adapted from CrowdStrike Tokens)

### Recommended Palette for ZDS
```css
/* Severity — desaturated enough to not overwhelm on dark backgrounds */
--severity-critical:  #ef3e40;  /* Tailwind: text-[#ef3e40] */
--severity-high:      #f6753d;  /* Tailwind: text-[#f6753d] */
--severity-medium:    #f5a623;  /* Tailwind: text-[#f5a623] — amber, not peach */
--severity-low:       #77e8ab;  /* Tailwind: text-[#77e8ab] */
--severity-info:      #8cb0fd;  /* Tailwind: text-[#8cb0fd] */

/* Background tints for severity cards (10% opacity of severity color) */
--severity-critical-bg: rgba(239, 62, 64, 0.10);
--severity-high-bg:     rgba(246, 117, 61, 0.10);
--severity-medium-bg:   rgba(245, 166, 35, 0.10);
--severity-low-bg:      rgba(119, 232, 171, 0.10);
--severity-info-bg:     rgba(140, 176, 253, 0.10);

/* Border tints (20% opacity) */
--severity-critical-border: rgba(239, 62, 64, 0.20);
--severity-high-border:     rgba(246, 117, 61, 0.20);
--severity-medium-border:   rgba(245, 166, 35, 0.20);
--severity-low-border:      rgba(119, 232, 171, 0.20);
--severity-info-border:     rgba(140, 176, 253, 0.20);
```

### Rules for Severity Colors
- NEVER use severity colors for decoration — only for actual severity data
- Always pair color with text label (accessibility — color-blind users)
- Use 10% opacity backgrounds, 20% opacity borders — prevents "Christmas tree"
- Current ZDS uses Tailwind's built-in red/orange/yellow/blue — switch to custom hex for consistency

---

## 4. Typography Hierarchy

### Font Stack
```css
font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif;
font-family: 'JetBrains Mono', 'SF Mono', 'Cascadia Code', 'Fira Code', monospace; /* code/data */
```

Inter is the standard for security dashboards — used by most modern SaaS products. Load from Google Fonts or self-host.

### Size Scale (Tailwind Classes)
```
Page title:      text-2xl font-semibold tracking-tight    (24px)
Section header:  text-lg font-semibold                    (18px)
Card title:      text-sm font-medium uppercase tracking-wider text-[#b8b7bd]  (14px, muted)
Card value:      text-3xl font-bold tabular-nums          (30px, monospaced numbers)
Body text:       text-sm                                  (14px)
Table header:    text-xs font-medium uppercase tracking-wider (12px)
Caption/meta:    text-xs text-[#5d5b65]                   (12px, disabled color)
Monospace data:  text-sm font-mono                        (14px, IP addresses, hashes, CVE IDs)
```

### Key Typography Rules
- `tabular-nums` on all numeric displays (keeps columns aligned)
- `tracking-tight` on large headings (tightens letter spacing)
- `tracking-wider` + `uppercase` on small labels (card titles, table headers)
- Monospace for: IPs, CVE IDs, hashes, timestamps, port numbers
- NEVER use font-bold on body text — reserve bold for headings and key values

---

## 5. Card Design Patterns

### Current ZDS Problem
All cards are the same: `bg-gray-800 border border-gray-700 rounded-lg p-4`. Uniform sizing, no visual hierarchy, no personality. This is textbook "AI slop."

### Professional Card Hierarchy

**Stat Cards (KPI / Metric)**
```html
<div class="bg-[#1d1c20] border border-[#2c2c30] rounded-xl p-5">
    <p class="text-xs font-medium uppercase tracking-wider text-[#b8b7bd] mb-1">Open Findings</p>
    <p class="text-3xl font-bold tabular-nums text-[#f7f7f8]">1,247</p>
    <p class="text-xs text-[#5d5b65] mt-2">+12 since yesterday</p>
</div>
```

**Severity Stat Cards (with left border accent)**
```html
<div class="bg-[#ef3e40]/[0.06] border border-[#ef3e40]/20 border-l-[3px] border-l-[#ef3e40] rounded-xl p-5">
    <p class="text-xs font-medium uppercase tracking-wider text-[#b8b7bd] mb-1">Critical</p>
    <p class="text-3xl font-bold tabular-nums text-[#ef3e40]">23</p>
</div>
```
Note: left border accent creates hierarchy — eye tracks the colored edge.

**Data Table Cards (wider, spans grid)**
```html
<div class="bg-[#1d1c20] border border-[#2c2c30] rounded-xl overflow-hidden col-span-2">
    <div class="px-5 py-4 border-b border-[#2c2c30]">
        <h3 class="text-sm font-semibold text-[#f7f7f8]">Top Assets by Risk</h3>
    </div>
    <div class="overflow-x-auto">
        <table>...</table>
    </div>
</div>
```

**Alert/Status Cards (with icon + glass effect)**
```html
<div class="bg-[#1d1c20]/80 backdrop-blur-sm border border-[#2c2c30] rounded-xl p-5">
    <div class="flex items-center gap-3">
        <div class="w-2 h-2 rounded-full bg-[#34d79e] animate-pulse"></div>
        <span class="text-sm text-[#b8b7bd]">All systems operational</span>
    </div>
</div>
```

---

## 6. What Makes Dashboards Look Like "AI Slop"

### The Tell-Tale Signs
1. **Uniform card grid** — Every card same size, same padding, same border radius. No visual hierarchy.
2. **No left-weighted layout** — Professional dashboards put the most important thing in the upper-left (biggest, boldest). AI-generated ones spread everything evenly.
3. **Color overuse** — Every card has a different color. Nothing stands out because everything "stands out."
4. **Generic icons** — Shield icons, lock icons everywhere. No meaning behind them.
5. **No data density variation** — Every card shows one number. No sparklines, no context, no comparison.
6. **Identical component repetition** — Same card template copy-pasted 8 times. No variation in component types.
7. **Missing micro-interactions** — No hover states, no transitions, no loading skeletons.
8. **Decorative gradients** — Purple-to-blue gradients on everything. Looks like a template, not a product.

### How to Fix It
1. **Vary card sizes** — Use `col-span-2` for important items. Let some cards be tall, some wide.
2. **Create a focal point** — One big number or chart dominates the page. Everything else is secondary.
3. **Use white space aggressively** — Don't fill every pixel. Let sections breathe.
4. **Add context to numbers** — "+12 since yesterday", "4 overdue", trend arrows.
5. **Mix component types** — Stat cards + tables + inline charts + status indicators on one page.
6. **Subtle, purposeful color** — 90% neutral, 10% color. Color means something (severity, status, trend).

---

## 7. Layout Patterns from Real Products

### Three-Column Priority Layout (CrowdStrike / Sentinel)
```
+------------------+------------------+------------------+
|  CRITICAL KPI    |  CRITICAL KPI    |  CRITICAL KPI    |
|  (large number)  |  (large number)  |  (large number)  |
+------------------+------------------+------------------+
+-----------------------------+--------------------------+
|  PRIMARY DATA TABLE         |  SIDEBAR WIDGET          |
|  (2/3 width, detailed)     |  (1/3 width, summary)    |
|                             |                          |
+-----------------------------+--------------------------+
+-----------------------------+--------------------------+
|  TREND / CHART              |  RECENT ACTIVITY         |
|  (2/3 width)                |  (1/3 width, feed)       |
+-----------------------------+--------------------------+
```

### SOC Dashboard Layout (Splunk style)
```
+------+------+------+------+
| CRIT | HIGH | MED  | LOW  |   ← Severity ribbon (narrow, dense)
+------+------+------+------+
+----------------------------+
| MAIN VISUALIZATION         |   ← Takes 60% of viewport
| (threat map, timeline,     |
|  or attack matrix)         |
+----------------------------+
+-------------+--------------+
| RECENT      | TOP ASSETS   |   ← Supporting tables
| INCIDENTS   | BY RISK      |
+-------------+--------------+
```

### Tailwind Grid Implementation
```html
<!-- 12-column grid for flexible layouts -->
<div class="grid grid-cols-12 gap-4">
    <!-- Severity ribbon -->
    <div class="col-span-3"><!-- Critical --></div>
    <div class="col-span-3"><!-- High --></div>
    <div class="col-span-3"><!-- Medium --></div>
    <div class="col-span-3"><!-- Low --></div>

    <!-- Main content area -->
    <div class="col-span-8"><!-- Primary table or chart --></div>
    <div class="col-span-4"><!-- Sidebar widget --></div>

    <!-- Secondary row -->
    <div class="col-span-6"><!-- Table A --></div>
    <div class="col-span-6"><!-- Table B --></div>
</div>
```

---

## 8. Glassmorphism: When and How

### 2026 Trend: Dark Glassmorphism
Apple's "Liquid Glass" in 2025 pushed this mainstream. For security dashboards, use it SPARINGLY:

**Good uses:**
- Modals/dialogs overlaying dashboard
- Toast notifications
- Dropdown menus
- Floating status bar

**Bad uses:**
- Main data cards (hurts readability of numbers)
- Tables (blur behind table rows = unreadable)
- Anything with dense text

### Tailwind Implementation
```html
<!-- Subtle glass card (for modals/overlays only) -->
<div class="bg-[#1d1c20]/80 backdrop-blur-lg border border-white/10 rounded-2xl p-6 shadow-xl">
    <!-- content -->
</div>

<!-- Status bar glass effect -->
<div class="bg-[#0f0f12]/60 backdrop-blur-md border-b border-white/5 px-4 py-2">
    <span class="text-xs text-[#b8b7bd]">Last scan: 2 minutes ago</span>
</div>
```

### Key Values
```
Background:     bg-[#1d1c20]/80 or bg-slate-900/50
Blur:           backdrop-blur-lg (16px) or backdrop-blur-md (12px)
Border:         border-white/10 (10% white)
Ring (subtle):  ring-1 ring-white/5
Shadow:         shadow-xl (for floating elements)
```

---

## 9. Data Visualization Without JavaScript

### CSS-Only Bar Charts (Severity Distribution)
```html
<div class="space-y-3">
    <!-- Critical bar -->
    <div class="flex items-center gap-3">
        <span class="text-xs w-16 text-right text-[#b8b7bd]">Critical</span>
        <div class="flex-1 bg-[#2c2c30] rounded-full h-2 overflow-hidden">
            <div class="bg-[#ef3e40] h-full rounded-full" style="width: 23%"></div>
        </div>
        <span class="text-xs tabular-nums w-8 text-[#f7f7f8]">23</span>
    </div>
    <!-- High bar -->
    <div class="flex items-center gap-3">
        <span class="text-xs w-16 text-right text-[#b8b7bd]">High</span>
        <div class="flex-1 bg-[#2c2c30] rounded-full h-2 overflow-hidden">
            <div class="bg-[#f6753d] h-full rounded-full" style="width: 45%"></div>
        </div>
        <span class="text-xs tabular-nums w-8 text-[#f7f7f8]">45</span>
    </div>
</div>
```

### Server-Rendered SVG Sparklines (Go Template)
Generate `<svg>` directly in Go templates. No JavaScript needed.

```html
<!-- Inline SVG sparkline — Go template generates the path data -->
<svg viewBox="0 0 {{.PointCount}} {{.MaxValue}}" preserveAspectRatio="none"
     class="w-24 h-8 inline-block">
    <!-- Area fill -->
    <path d="{{.AreaPath}}" fill="currentColor" opacity="0.1"/>
    <!-- Line -->
    <path d="{{.LinePath}}" stroke="currentColor" fill="none"
          stroke-width="2" vector-effect="non-scaling-stroke"/>
</svg>
```

Go helper to generate sparkline paths:
```go
func SparklinePaths(values []int) (linePath, areaPath string) {
    if len(values) == 0 {
        return "", ""
    }
    maxVal := 0
    for _, v := range values {
        if v > maxVal { maxVal = v }
    }
    if maxVal == 0 { maxVal = 1 }

    var line, area strings.Builder
    n := len(values) - 1
    for i, v := range values {
        y := maxVal - v // invert Y axis
        if i == 0 {
            fmt.Fprintf(&line, "M %d %d", i, y)
            fmt.Fprintf(&area, "M %d %d", i, y)
        } else {
            fmt.Fprintf(&line, " L %d %d", i, y)
            fmt.Fprintf(&area, " L %d %d", i, y)
        }
    }
    // Close area path along bottom
    fmt.Fprintf(&area, " L %d %d L 0 %d Z", n, maxVal, maxVal)
    return line.String(), area.String()
}
```

### CSS Heatmap (ATT&CK Matrix Coverage)
Pure CSS using CSS custom properties for intensity:

```html
<!-- ATT&CK technique cell -->
<div class="w-8 h-8 rounded text-[10px] flex items-center justify-center cursor-pointer
            transition-colors hover:ring-1 hover:ring-white/20"
     style="--intensity: {{.Coverage}};
            background-color: rgba(68, 172, 198, calc(var(--intensity) * 0.8));
            color: {{if gt .Coverage 0.5}}#0f0f12{{else}}#b8b7bd{{end}}">
    {{.TechniqueID}}
</div>
```

For a full ATT&CK matrix, use CSS Grid:
```html
<div class="grid gap-1" style="grid-template-columns: repeat({{.TacticCount}}, minmax(0, 1fr))">
    <!-- Column headers (tactics) -->
    {{range .Tactics}}
    <div class="text-[10px] font-medium text-[#b8b7bd] text-center py-1 border-b border-[#2c2c30]">
        {{.Name}}
    </div>
    {{end}}
    <!-- Technique cells rendered per column -->
</div>
```

### Donut Chart (CSS `conic-gradient`)
```html
<div class="relative w-32 h-32">
    <div class="w-full h-full rounded-full"
         style="background: conic-gradient(
             #ef3e40 0% {{.CriticalPct}}%,
             #f6753d {{.CriticalPct}}% {{.HighPct}}%,
             #f5a623 {{.HighPct}}% {{.MediumPct}}%,
             #77e8ab {{.MediumPct}}% {{.LowPct}}%,
             #8cb0fd {{.LowPct}}% 100%
         )">
    </div>
    <!-- Center cutout -->
    <div class="absolute inset-3 rounded-full bg-[#1d1c20] flex items-center justify-center">
        <span class="text-xl font-bold tabular-nums text-[#f7f7f8]">{{.Total}}</span>
    </div>
</div>
```

---

## 10. Navigation Patterns

### Sidebar Design (Professional Security Products)
- **Grouped sections** with small uppercase headers ("MONITORING", "RESPONSE", "SETTINGS")
- **Icons + text** (not just text like current ZDS)
- **Collapsible to icon-only** on small screens (w-16 collapsed, w-64 expanded)
- **Active state**: left border accent + tinted background, not just bg color swap
- **Badge counts** on nav items (e.g., "Incidents" with red badge showing unresolved count)

### Recommended Sidebar Structure for ZDS
```
OVERVIEW
  Dashboard

DETECTION
  Findings
  EDR
  EDR Shield
  Identity Threats

ASSETS
  Assets
  Attack Surface (EASM)
  Patches

THREAT INTEL
  Threat Intel
  Red Team

RESPONSE
  Incidents
  Workflows
  CIRP
  Tabletop

COMPLIANCE
  Scans
  AD Results
  Reports
  Integrations
  Audit Log
```

### Active Nav Item (improved)
```html
<!-- Active -->
<a class="flex items-center gap-3 px-4 py-2.5 rounded-lg mx-2
          bg-[#44ACC6]/10 text-[#7FD4E7] border-l-2 border-[#44ACC6]">
    <svg class="w-4 h-4">...</svg>
    <span class="text-sm font-medium">Dashboard</span>
</a>

<!-- Inactive -->
<a class="flex items-center gap-3 px-4 py-2.5 rounded-lg mx-2
          text-[#b8b7bd] hover:bg-[#1d1c20] hover:text-[#f7f7f8] transition-colors">
    <svg class="w-4 h-4">...</svg>
    <span class="text-sm">Findings</span>
</a>
```

---

## 11. HTMX-Specific Patterns

### Loading States
```html
<!-- HTMX loading indicator -->
<div id="content" hx-get="/api/dashboard" hx-trigger="load" hx-indicator="#spinner">
    <div id="spinner" class="htmx-indicator">
        <div class="animate-pulse space-y-4">
            <div class="h-20 bg-[#2c2c30] rounded-xl"></div>
            <div class="h-20 bg-[#2c2c30] rounded-xl"></div>
        </div>
    </div>
</div>
```

### Partial Updates (no full page reload)
```html
<!-- Auto-refresh severity counts every 30s -->
<div hx-get="/partials/severity-counts" hx-trigger="every 30s" hx-swap="innerHTML">
    <!-- severity cards rendered here -->
</div>

<!-- Click to expand details -->
<tr hx-get="/partials/finding/{{.ID}}" hx-target="next tr" hx-swap="afterend"
    class="cursor-pointer hover:bg-[#1d1c20] transition-colors">
    ...
</tr>
```

### Real-World HTMX + Tailwind Projects
- FastAPI + HTMX + TailwindCSS + DaisyUI IoT dashboard (github.com/volfpeter)
- Django + HTMX + Tailwind production patterns
- Key techniques: `hx-trigger="revealed"` for lazy loading, `hx-swap-oob` for multi-element updates

---

## 12. Concrete Recommendations for ZDS Core

### Immediate Changes (High Impact, Low Effort)

1. **Swap background from `bg-gray-900` to `bg-[#0f0f12]`** — deeper, more professional
2. **Swap sidebar from `bg-gray-800` to `bg-[#161618]`** — subtle elevation separation
3. **Swap card backgrounds from `bg-gray-800` to `bg-[#1d1c20]`** — proper elevation level
4. **Add Inter font** — `<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap">`
5. **Add `tabular-nums` to all numeric displays**
6. **Switch severity cards to left-border accent pattern** (see Section 5)
7. **Add section group headers to sidebar** (see Section 10)

### Medium-Term (Design System)

8. **Define CSS custom properties** in a `<style>` block in layout.html:
```html
<style>
    :root {
        --surface-0: #0f0f12;
        --surface-1: #161618;
        --surface-2: #1d1c20;
        --surface-3: #2c2c30;
        --surface-4: #3b3a40;
        --text-primary: #f7f7f8;
        --text-secondary: #b8b7bd;
        --text-disabled: #5d5b65;
        --border-light: #2c2c30;
        --border-medium: #3b3a40;
        --accent-primary: #44ACC6;
        --accent-link: #7FD4E7;
        --severity-critical: #ef3e40;
        --severity-high: #f6753d;
        --severity-medium: #f5a623;
        --severity-low: #77e8ab;
        --severity-info: #8cb0fd;
        --success: #34d79e;
        --danger: #ef3e40;
    }
</style>
```

9. **Build sparkline helper in Go** — generate inline SVGs server-side
10. **Add CSS-only severity distribution bars** to dashboard
11. **Build ATT&CK coverage heatmap** with CSS Grid + custom properties

### Long-Term (Polish)

12. **Collapsible sidebar** with icon-only mode
13. **HTMX partial loading** for dashboard sections (auto-refresh, lazy load)
14. **CSS donut chart** for severity breakdown
15. **Skeleton loading states** for all HTMX-loaded content

---

## Sources

- [CrowdStrike Falcon Styles (GitHub)](https://github.com/CrowdStrike/falcon-styles)
- [CrowdStrike Brand Colors](https://www.brandcolorcode.com/crowdstrike)
- [SentinelOne Singularity Theme](https://sentinelone-tech.medium.com/singularity-theme-why-did-we-change-the-colors-of-our-console-4304b6f7c06a)
- [Microsoft Sentinel Overview Dashboard](https://techcommunity.microsoft.com/blog/microsoftsentinelblog/deep-dive-into-microsoft-sentinel%E2%80%99s-new-overview-dashboard/3860688)
- [Cybersecurity Dashboard UI/UX Design Guide](https://www.aufaitux.com/blog/cybersecurity-dashboard-ui-ux-design/)
- [Pure CSS Heatmaps](https://expensive.toys/blog/pure-CSS-heatmap)
- [Easy SVG Sparklines](https://alexplescan.com/posts/2023/07/08/easy-svg-sparklines/)
- [Go SVG Sparkline Server](https://github.com/kentilini/go-svg-server)
- [Dark Glassmorphism UI Trend 2026](https://medium.com/@developer_89726/dark-glassmorphism-the-aesthetic-that-will-define-ui-in-2026-93aa4153088f)
- [Glassmorphism with Tailwind CSS](https://www.epicweb.dev/tips/creating-glassmorphism-effects-with-tailwind-css)
- [Glassmorphism + Tailwind (FlyonUI)](https://flyonui.com/blog/glassmorphism-with-tailwind-css/)
- [Material Design Dark Theme Elevation](https://m2.material.io/design/environment/elevation.html)
- [Dark Mode Color Palette Principles](https://webheadsunited.com/guide-to-dark-mode-color-palette-principles/)
- [WCAG Dark Mode Accessibility](https://dubbot.com/dubblog/2023/dark-mode-a11y.html)
- [CSS Charts and Graphs (31 Examples)](https://freefrontend.com/css-charts-and-graphs/)
- [AI-Generated UI Problems (NN/g)](https://www.nngroup.com/articles/vague-prototyping/)
- [How to Make Designs Look Less AI-Generated](https://joulyan.com/en/blog/how-to-make-designs-look-less-ai-generated-in-2026-without)
- [2025 UI Design Trends for SaaS](https://exalt-studio.com/blog/ultimate-2025-ui-design-trends-guide-saas-ai-products)
- [Glassmorphism & Liquid Design 2026](https://medium.com/design-bootcamp/ui-design-trend-2026-2-glassmorphism-and-liquid-design-make-a-comeback-50edb60ca81e)
- [10 Cybersecurity Dashboard Design Examples](https://www.designmonks.co/blog/10-cybersecurity-dashboard-design-examples-for-design-inspiration)
- [Tailwind CSS Admin Dashboard Templates](https://adminlte.io/blog/tailwind-css-admin-and-dashboard-templates/)
- [TailAdmin Dashboard Template](https://tailadmin.com/)
- [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
- [Wazuh Dashboard Settings](https://documentation.wazuh.com/current/user-manual/wazuh-dashboard/settings.html)
- [Cortex XSOAR Interface Guide](https://www.paloaltonetworks.com/resources/guides/cortex-xsoar-user-interface-guide)

/**
 * Tailwind config for ZDS Core — Apple × Tesla × Starlink × Ferrari Luxury Cockpit.
 * Regenerate after template/theme changes:
 *
 *   npx -y tailwindcss@3.4.17 -c web/tailwind.config.js -i web/tailwind.input.css \
 *       -o web/static/tailwind.css --minify
 */
module.exports = {
  content: ['./templates/**/*.html', './static/*.js'],
  theme: {
    extend: {
      fontFamily: {
        sans: ['-apple-system', 'BlinkMacSystemFont', '"SF Pro Display"', '"SF Pro Text"', '"IBM Plex Sans"', '"Helvetica Neue"', 'system-ui', 'sans-serif'],
        display: ['-apple-system', 'BlinkMacSystemFont', '"SF Pro Display"', '"Chakra Petch"', '"IBM Plex Sans"', 'sans-serif'],
        mono: ['"SF Mono"', '"IBM Plex Mono"', 'ui-monospace', 'Menlo', 'Monaco', 'monospace'],
      },
      colors: {
        // Stepped matte carbon-obsidian & brushed titanium ramp
        surface: {
          0: '#050608',
          1: '#0b0d12',
          2: '#12151c',
          3: '#1a1e28',
          4: '#262c3a',
        },
        zds: {
          text: '#f5f5f7',
          muted: '#b4bac6',
          dim: '#949ba8',       // WCAG AA > 6.0:1 on surface-0/1/2
          accent: '#f5f5f7',    // Brushed titanium primary
          link: '#e2e8f0',
          focus: '#7dd3fc',     // Ice-cyan focus ring
          rosso: '#e6192e',     // Ferrari Rosso Corsa
        },
        sev: {
          critical: '#ff4d5a',
          high: '#fb923c',
          medium: '#fbbf24',
          low: '#4ade80',
          info: '#7dd3fc',
        },
        status: {
          success: '#22c55e',
          warning: '#f59e0b',
          danger: '#e6192e',
        },
      },
    },
  },
  safelist: [
    'translate-x-0',
    'translate-x-full',
    '-translate-x-full',
    'hidden',
    'open',
    'armed',
    'done',
    'active',
  ],
}

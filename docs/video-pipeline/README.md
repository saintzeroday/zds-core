# How-To Video Pipeline

Scripts that generate the narrated dashboard how-to videos (see
`docs/dashboard-guide.md` for the written manual). Fully local — no paid TTS.

Outputs (MP4s, voice models, screenshots) are intentionally **not** committed —
they're large binaries. This is just the reproducible pipeline.

## What it produces
One narrated MP4 per manual section: static dashboard slides with soft fades, a
moving mouse pointer, and live subtitles of the narration (synced per sentence).

## Prerequisites (host tools)
- **ffmpeg** and **ImageMagick** (`magick`)
- **Piper TTS** (`~/piper-tts/piper`) + a voice model. We use a stock Piper voice
  (`en_US-ryan-medium`) at `length_scale 0.90` — download from
  https://huggingface.co/rhasspy/piper-voices and point `MODEL` in
  `build_section.py` at it.
- **Google Chrome via flatpak** (`com.google.Chrome`) for headless screenshots.
  Flatpak sandboxes `/tmp` — capture into a `--filesystem`-granted dir.

## Workflow
1. Run a seeded dashboard locally for capture:
   `zds-core --db demo.db serve --no-auth --port 8899` (then seed via the API).
2. `capture.sh` — headless screenshots of each page (2× for crisp framing).
   **Capture slowly** (sleep between pages): the server rate-limits ~60 req/sec
   and a fast burst returns a white `{"error":"rate limit exceeded"}` page.
3. `gen_cards.sh` — title / terminal / help cards (ImageMagick, app theme).
4. `specs.py` — the content: one entry per section, each a list of beats
   `(image, cursor (x0,y0,x1,y1) | None, [sentences])`.
5. `build_section.py <name>` (or `all`) — renders each section: per-sentence Piper
   audio (exact sync), static slides + fades, moving cursor overlay, burned
   subtitles, `loudnorm`'d audio.

## Gotchas (baked into the scripts)
- ffmpeg in a `while read` loop eats stdin → always `-nostdin`.
- An unbounded `-loop 1` overlay input hangs ffmpeg → bound with `-t` + `overlay=…:shortest=1`.
- `zoompan` (Ken Burns) jitters → use static slides.
- Piper peaks at 0 dB (clips) → `loudnorm` in the mux.

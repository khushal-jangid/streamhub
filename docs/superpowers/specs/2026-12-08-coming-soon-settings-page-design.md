# StreamHub — Settings "Coming Soon" Roadmap Page (Short Design)

**Date:** 2026-12-08
**Status:** Approved
**Size:** Small change

## Intent & Why
Add a dedicated **Coming Soon** subpage inside StreamHub **Settings** (`settingsModalOverlay`) so users can preview upcoming features, and the developer can easily add or update planned features by editing a single JSON file (`dist/coming_soon.json`) on GitHub without shipping a new APK build each time.

## Goals, Non-Goals & Anti-Goals
- **Goals:**
  - Add a **Coming Soon** menu item inside Settings (`System` group) that opens a `comingSoonPageModal` subpage (`SH_FULL_PAGES`) using the existing Apple Grouped Glass UI and zero Home-flash transitions.
  - Serve upcoming features from `GET /api/coming_soon`, fetching `dist/coming_soon.json` from GitHub with a built-in fallback list in `app.py` and a manual **Refresh** button (`?force=1`).
  - Pre-populate `dist/coming_soon.json` and fallback data with the upcoming features discussed for `v3.1.0+` (Pinch-to-Zoom, Hold-for-2x Speed, Next Episode Silent Pre-Loading, MKV Chapters & Seekbar Markers, Android TV / Firestick D-Pad Mode, Cinema Screen Filter Presets, Online Subtitles Search, Picture-in-Picture Mode).
  - Sync `app.py` to `StreamHubAndroid/app/src/main/python/streamhub_app.py` and add unit tests in `tests_fast_playback.py`.
- **Non-Goals:**
  - No Firebase/Firestore collection or `firestore.rules` changes.
  - No in-app write/admin form on end-user devices.
  - No changes to Home screen rails or mobile bottom dock tabs.
- **Anti-Goals:**
  - Opening Settings or Coming Soon must never block or error out if the device is offline or GitHub is slow/unreachable.
  - Must not violate `AppleGlassUiTests` rendering constraints (no `background-attachment: fixed`, no per-card `backdrop-filter: blur(16px)` / `blur(26px)`).

## Constraints
- Single-file Python server + HTML/CSS/JS shell in `app.py` (mirrored in `StreamHubAndroid/app/src/main/python/streamhub_app.py`).
- Must keep `SH_FULL_PAGES` z-index stacking (`z-index: 140 !important`) and `openSettingsSubPage` / `closeSubPage` animations intact.
- GitHub Pages (`docs/`) and `dist/version.json` OTA update pipeline (`publish_release.ps1`) must remain unaffected.

## Approaches Considered
1. **Option 1 (Chosen): GitHub JSON Feed (`dist/coming_soon.json`) + Built-in Fallback + Settings Subpage**
   - *Tradeoffs:* Editing features requires updating `dist/coming_soon.json` and pushing to GitHub `main` (takes ~1–5 min to propagate on raw CDN, bypassed by Refresh/cache-bust), no in-app editing UI.
   - *Why chosen:* Reaches all existing & new users automatically without an APK rebuild, matches StreamHub's existing GitHub manifest architecture (`dist/version.json`), and stays completely safe offline via embedded fallback.
2. **Option 2: In-App "+ Add Feature" saved to `streamhub_config.json`**
   - *Tradeoffs:* Quick local edits on one device, but features don't reach other users' phones.
3. **Option 3: PC Admin Panel (`vip_admin.py`) + Firestore**
   - *Tradeoffs:* GUI management from PC, but requires editing and deploying `firestore.rules` and adding Firestore client reads.

## How It Works
- **Feed File (`dist/coming_soon.json`):**
  ```json
  {
    "updated_at": "2026-12-08",
    "features": [
      {
        "id": "pinch-zoom",
        "title": "Pinch-to-Zoom Player",
        "description": "Two-finger pinch to switch smoothly between Best Fit and Fill Screen.",
        "category": "Player",
        "status": "in_progress",
        "target_version": "v3.1.0"
      }
    ]
  }
  ```
- **Backend (`app.py`):**
  - `_build_coming_soon_feed_candidates()` derives raw GitHub URLs from `_get_effective_update_url()` (default `https://raw.githubusercontent.com/khushal-jangid/streamhub/main/dist/coming_soon.json`).
  - `get_coming_soon_features(force_refresh=False)` caches valid remote payloads in memory (5 min TTL), falls back cleanly to `_DEFAULT_COMING_SOON_FEATURES` on error/invalid schema, and normalizes items (`id`, `title`, `description`, `category`, `status`, `target_version`).
  - Route `GET /api/coming_soon` (supports `?refresh=1`) returns JSON `{ success, source: "remote"|"cache"|"builtin", updated_at, features }`.
- **Frontend (`app.py`):**
  - Settings `System` group gets a **Coming Soon** row (`id="settingsComingSoonItem"`, badge pill `id="settingsComingSoonBadge"`) calling `openComingSoonPage()`.
  - `comingSoonPageModal` (added to `SH_FULL_PAGES` and `#comingSoonPageModal` CSS `z-index: 140`) renders immediately from cached/state items or fetches `/api/coming_soon`, displaying Apple Glass cards with status badges (`In Progress`, `Testing`, `Planned`), category label, target version pill, and a **Refresh** button in the header/body.

## Left to the Builder
- Exact SVG icon selection, badge colors, copy polish, and unit tests covering `get_coming_soon_features` (remote success, malformed payload fallback, offline fallback, force refresh) and UI DOM/stack assertions in `tests_fast_playback.py`.

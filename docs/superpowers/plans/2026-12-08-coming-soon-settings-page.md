# Coming Soon Settings Page Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an Apple Grouped Glass **Coming Soon** roadmap subpage inside StreamHub Settings backed by `dist/coming_soon.json` on GitHub with an offline built-in fallback and full Python test + Android python sync.

**Architecture:** `app.py` exposes `GET /api/coming_soon` (using `_build_coming_soon_feed_candidates()` + `get_coming_soon_features()` with a 5-minute TTL cache and embedded `_DEFAULT_COMING_SOON_FEATURES` fallback), while `settingsModalOverlay` adds a **Coming Soon** row under **System** that pushes `comingSoonPageModal` onto `SH_FULL_PAGES` (`z-index: 140`) without flashing Home. `StreamHubAndroid/app/src/main/python/streamhub_app.py` is synced directly from `app.py` to match StreamHub's OTA release pipeline.

**Tech Stack:** Python 3 (`http.server`, `urllib.request`, `unittest`), vanilla HTML/CSS/JS inside `app.py`, JSON feed (`dist/coming_soon.json`).

**Spec:** [docs/superpowers/specs/2026-12-08-coming-soon-settings-page-design.md](file:///C:/Users/choya/OneDrive/Desktop/all%20movies%20app/all%20movies%20app/StreamHub/StreamHub/docs/superpowers/specs/2026-12-08-coming-soon-settings-page-design.md)

## Global Constraints
- Single-file Python server + HTML/CSS/JS shell in `app.py` (mirrored byte-for-byte in `StreamHubAndroid/app/src/main/python/streamhub_app.py`).
- No Firebase/Firestore collection or `firestore.rules` changes.
- Must keep `SH_FULL_PAGES` z-index stacking (`z-index: 140 !important`) and `openSettingsSubPage` / `closeSubPage` transitions free of Home-screen flashes.
- Opening Settings or Coming Soon must never block or error when offline or when GitHub is slow/unreachable.
- Must pass `AppleGlassUiTests` rendering constraints (no `background-attachment: fixed`, no `backdrop-filter: blur(16px)` or `backdrop-filter: blur(26px)`).
- GitHub Pages (`docs/`) and `dist/version.json` OTA update pipeline (`publish_release.ps1`) must remain unaffected.

## Review Focus
1. **Remote JSON unreachable / timeout / HTTP error:** `_fetch_coming_soon_remote` fails -> `get_coming_soon_features()` must return `success=True`, `source="builtin"`, and non-empty `_DEFAULT_COMING_SOON_FEATURES` without raising. (Pinned in Task 1, `test_coming_soon_falls_back_to_builtin_when_remote_unreachable`)
2. **Malformed or empty remote JSON payload:** Remote returns invalid JSON, missing `features`, non-list `features`, or items without `title` -> invalid items are dropped and if zero valid features remain, `get_coming_soon_features()` falls back cleanly to `_DEFAULT_COMING_SOON_FEATURES` (`source="builtin"`). (Pinned in Task 1, `test_coming_soon_rejects_malformed_or_empty_payload`)
3. **Unknown status values & HTML/XSS strings in feed fields:** Remote items with unrecognized `status` (e.g. `"beta"`) normalize to `"planned"` (only `"in_progress"`, `"testing"`, `"planned"` allowed), and UI card rendering escapes `title`, `description`, `category`, and `target_version` via `esc()`. (Pinned in Task 1 `test_coming_soon_normalizes_fields_and_status` & Task 2 `test_coming_soon_ui_structure_stacking_and_escaping`)
4. **In-memory cache TTL vs manual refresh (`?refresh=1`):** Cached valid responses return `source="cache"` inside the 300s TTL without re-fetching, whereas `force_refresh=True` (`GET /api/coming_soon?refresh=1`) bypasses TTL and queries remote with `Cache-Control: no-cache` (keeping last good cached features if remote temporarily fails during refresh). (Pinned in Task 1, `test_coming_soon_cache_ttl_and_force_refresh` & `test_coming_soon_http_endpoint`)
5. **Settings subpage navigation, dock visibility, & Android Python sync:** `comingSoonPageModal` sits in `SH_FULL_PAGES` + `z-index: 140 !important`, Back/Close buttons use `closeSubPage('comingSoonPageModal')` / `closeAllSettingsPages()`, and `StreamHubAndroid/app/src/main/python/streamhub_app.py` matches `app.py` exactly. (Pinned in Task 2, `test_coming_soon_ui_structure_stacking_and_escaping` & `test_android_python_synced_with_app_py`)

---

### Task 1: Feed Manifest (`dist/coming_soon.json`) & Backend Roadmap Service (`app.py`)

**Files:**
- Create: `dist/coming_soon.json`
- Modify: `app.py` (near update feed helpers ~lines 4230–4315 & `do_GET` `/api/settings` ~line 17090)
- Test: `tests_fast_playback.py` (`ComingSoonTests`)

**Interfaces:**
- Produces:
  - `app._DEFAULT_COMING_SOON_FEATURES` (`list[dict]`) — 8 pre-filled upcoming features (`Pinch-to-Zoom Player`, `Hold-for-2x Speed`, `Next Episode Silent Pre-Load`, `MKV Chapters & Seekbar Markers`, `Android TV & Firestick Mode`, `Cinema Screen Filter Presets`, `Online Subtitles Search`, `Picture-in-Picture Mode`) with exact schema `id, title, description, category, status, target_version`.
  - `app._build_coming_soon_feed_candidates() -> list[str]`
  - `app.get_coming_soon_features(force_refresh: bool = False) -> dict` returning `{"success": True, "source": "remote"|"cache"|"builtin", "updated_at": str, "feed_url": str, "features": list[dict]}`
  - HTTP `GET /api/coming_soon` (checks `qp.get('refresh', [''])[0] in ('1', 'true', 'yes')`)

- [ ] **Step 1: Write the failing backend & endpoint tests in `tests_fast_playback.py`**

Add `ComingSoonTests(unittest.TestCase)` covering:
- `test_dist_coming_soon_json_valid_and_populated`: reads `dist/coming_soon.json`, asserts `updated_at` and `>= 8` valid feature items with `id`, `title`, `description`, `category`, `status`, `target_version`.
- `test_coming_soon_falls_back_to_builtin_when_remote_unreachable`: resets `_COMING_SOON_CACHE`, mocks `urllib.request.urlopen` raising `OSError("offline")`, calls `app.get_coming_soon_features()`, asserts `res["success"] is True`, `res["source"] == "builtin"`, and `len(res["features"]) >= 8`.
- `test_coming_soon_rejects_malformed_or_empty_payload`: mocks remote returning `b'{"bad": 123}'` and `b'{"features": [{"title": ""}]}'`, asserts fallback `res["source"] == "builtin"` and `len(res["features"]) >= 8`.
- `test_coming_soon_normalizes_fields_and_status`: mocks remote returning a feature with `status: "experimental"` and missing `category`/`target_version`, asserts normalized `status == "planned"`, non-empty `category`, and clean string truncation.
- `test_coming_soon_cache_ttl_and_force_refresh`: mocks remote returning 1 feature on first call (`source == "remote"`), calls again immediately -> asserts `urlopen` called once (`source == "cache"`), then calls `get_coming_soon_features(force_refresh=True)` -> asserts `urlopen` called twice (`source == "remote"`).
- `test_coming_soon_http_endpoint`: starts `http.server.ThreadingHTTPServer(("127.0.0.1", 0), app.RequestHandler)` on a background thread, requests `GET /api/coming_soon?refresh=1` with mocked `get_coming_soon_features`, asserts HTTP 200 JSON payload and `force_refresh=True` passed.

- [ ] **Step 2: Run new tests to verify they fail**

Run: `python -m unittest tests_fast_playback.ComingSoonTests -v`
Expected: FAIL (`AttributeError: module 'app' has no attribute 'get_coming_soon_features'` / missing `dist/coming_soon.json`).

- [ ] **Step 3: Create `dist/coming_soon.json`**

Populate `dist/coming_soon.json` with `updated_at: "2026-12-08"` and 8 curated upcoming StreamHub features matching the design image (`Pinch-to-Zoom Player`, `Hold-for-2x Speed`, `Next Episode Silent Pre-Load`, `MKV Chapters & Seekbar Markers`, `Android TV & Firestick Mode`, `Cinema Screen Filter Presets`, `Online Subtitles Search`, `Picture-in-Picture Mode`).

- [ ] **Step 4: Implement `_DEFAULT_COMING_SOON_FEATURES`, `_build_coming_soon_feed_candidates()`, `get_coming_soon_features(force_refresh=False)`, and `GET /api/coming_soon` in `app.py`**

Derive raw URL from `_get_effective_update_url()` (matching `khushal-jangid/streamhub` -> `https://raw.githubusercontent.com/{repo}/main/dist/coming_soon.json`, or sibling `coming_soon.json` when a custom `version.json` URL is set). Use a 300s TTL `_COMING_SOON_CACHE` protected by `_COMING_SOON_LOCK`, validate/normalize every feature entry (`status` in `("in_progress", "testing", "planned")`), and fall back to last valid remote cache (on refresh failure) or `_DEFAULT_COMING_SOON_FEATURES`.

- [ ] **Step 5: Run `ComingSoonTests` to verify they pass**

Run: `python -m unittest tests_fast_playback.ComingSoonTests -v`
Expected: PASS (all 6 tests OK).

---

### Task 2: Settings Entry, Apple Glass Coming Soon Subpage & Android Sync (`app.py` + `streamhub_app.py`)

**Files:**
- Modify: `app.py` (CSS around line 8282 & 8368; HTML Settings `System` group ~line 9195 & `comingSoonPageModal` after `toolsPageModal` ~line 9443; JS `SH_FULL_PAGES`, `initSettingsAndDownloads`, `openComingSoonPage`, `refreshComingSoonPage`, `filterComingSoon`, `renderComingSoonUi`)
- Modify: `StreamHubAndroid/app/src/main/python/streamhub_app.py` (synced byte-for-byte copy of `app.py`)
- Test: `tests_fast_playback.py` (`ComingSoonTests` UI/sync assertions + `AppleGlassUiTests`)

**Interfaces:**
- Consumes: `GET /api/coming_soon` and `GET /api/coming_soon?refresh=1` from Task 1, plus existing `esc()`, `openSettingsSubPage()`, `closeSubPage()`, `closeAllSettingsPages()`, `showToast()`, and `SH_FULL_PAGES` in `app.py`.
- Produces:
  - Settings button `id="settingsComingSoonItem"` and pill `id="settingsComingSoonBadge"`
  - Modal `id="comingSoonPageModal"` registered in `SH_FULL_PAGES` and CSS `#comingSoonPageModal { z-index: 140 !important; }`
  - JS functions `openComingSoonPage()`, `refreshComingSoonPage()`, `filterComingSoon(filterKey)`

- [ ] **Step 1: Write the failing UI, XSS-escaping, and Android-sync tests in `tests_fast_playback.py`**

Add tests to `ComingSoonTests`:
- `test_coming_soon_ui_structure_stacking_and_escaping`: asserts `settingsComingSoonItem`, `settingsComingSoonBadge`, `comingSoonPageModal`, `openComingSoonPage(`, `refreshComingSoonPage(`, `filterComingSoon(`, `#comingSoonPageModal`, `closeSubPage('comingSoonPageModal')`, `closeAllSettingsPages()` exist in `app.HTML_PAGE`, `comingSoonPageModal` is inside `SH_FULL_PAGES`, and rendered titles/descriptions use `esc(`.
- `test_android_python_synced_with_app_py`: compares contents of `app.py` and `../StreamHubAndroid/app/src/main/python/streamhub_app.py` (when Android folder exists), asserting exact match.

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m unittest tests_fast_playback.ComingSoonTests -v`
Expected: FAIL (`'comingSoonPageModal' not found in HTML_PAGE`).

- [ ] **Step 3: Add Apple Grouped Glass CSS, Settings row, `comingSoonPageModal`, and JS logic to `app.py`**

- Add `#comingSoonPageModal` to the `z-index: 140 !important;` rule (~line 8283) and add compact `.sh-cs-*` card/chip/status-pill styles (using Apple Glass tokens, no `background-attachment: fixed`, no forbidden `backdrop-filter: blur(16px|26px)`).
- Add the **Coming Soon** button row (`id="settingsComingSoonItem"`) inside Settings **System** group (right below `App Updates`), with sparkle SVG icon and `id="settingsComingSoonBadge"` pill (`8 Planned`).
- Add `comingSoonPageModal` subpage markup matching `toolsPageModal` / `updateModalOverlay` (`Back` button calling `closeSubPage('comingSoonPageModal')`, `Refresh` button calling `refreshComingSoonPage()`, `Close` button calling `closeAllSettingsPages()`), roadmap banner (`comingSoonSourcePill`), filter chips (`All`, `In Progress`, `Planned`), feature list (`comingSoonList`), and `dist/coming_soon.json` source footer.
- Register `'comingSoonPageModal'` in `SH_FULL_PAGES` (~line 13445), wire `openComingSoonPage()`, `refreshComingSoonPage()`, `filterComingSoon()`, and trigger silent background preload in `initSettingsAndDownloads()` to update `settingsComingSoonBadge`.

- [ ] **Step 4: Sync `app.py` -> `StreamHubAndroid/app/src/main/python/streamhub_app.py`**

Run PowerShell `Copy-Item` from `StreamHub/app.py` to `StreamHubAndroid/app/src/main/python/streamhub_app.py`.

- [ ] **Step 5: Run full Python test suite (`tests_fast_playback.py`)**

Run: `python tests_fast_playback.py`
Expected: PASS (all tests including `AppleGlassUiTests` and `ComingSoonTests`, 0 failures/skips).

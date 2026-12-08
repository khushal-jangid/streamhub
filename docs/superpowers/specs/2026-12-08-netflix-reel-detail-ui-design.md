# StreamHub — Netflix Reel-Style Movie & Series Detail UI Design

**Date:** 2026-12-08
**Status:** Approved
**Size:** Project

## Intent & Why
Redesign StreamHub's mobile/Android movie and web-series detail view (`movieDetailPageModal` in `app.py`, synced to `StreamHubAndroid/app/src/main/python/streamhub_app.py`) to match the modern two-stage Netflix iOS show-page concept: an immersive full-screen Reel Hero on entry followed by a swipe-up blurred details sheet with a compact mini-player, single-row thumb controls, consolidated info/credits card, 3-tab section (`Episodes`, `More Like This`, `Trailers & More`), and a horizontal swipeable episode carousel with download buttons and watch-progress bars.

## Goals, Non-Goals & Anti-Goals
- **Goals:**
  - Open `movieDetailPageModal` on Stage 1 (Full-Screen Reel Hero) for every movie and series on Android (`isAndroidApp()`) and mobile web (`isMobileDevice()`).
  - Support Stage 1 -> Stage 2 swipe-up / tap transition where the details sheet slides over the darkened, blurred Reel backdrop while keeping the trailer playing (or backdrop preview visible) inside a compact top-left mini-player.
  - Enrich `_extract_hdhub4u_post_meta()` (shared by HDHub4u and 4KHDHub detail parsers) to extract `cast`, `creator`, `year`, `languages`, and `youtube_id` alongside existing `imdb_rating`, `imdb_url`, `imdb_id`, `trailer_url`, `poster`, `storyline`, and `screenshots`.
  - Render single-row white `Play` pill + circular `Download` + circular `+ My List` controls, consolidated rounded Story/Starring/Created-by card, top-right `Share` button, `Quality & Audio` chips for movies, 3 tabs (`Episodes`, `More Like This`, `Trailers & More`), and horizontal swipeable episode cards with per-card Download buttons and red watch-progress bars.
  - Preserve existing DOM hooks (`id="movieDetailPageModal"`, `id="detailMoreGrid"`), VIP/4K/Download gates, `detailNavStack` multi-title back stack, and PC Desktop `loadMovieDetails()` VLC workflow.
  - **Playback Routing (Android APK Primary + Safe Mobile Web Fallback):** On Android APK (`isAndroidApp()`), `Play` / episode selection continues launching native `PlayerActivity` directly via `launchAndroidDirectStream` / `pickSeriesLink` / `playZipEpisodeDirect`. On mobile browser (`!isAndroidApp() && isMobileDevice()`), `playFromDetailPage()` / `pickSeriesLink()` resolves the best unlocked link from `currentDetailsQualities` when `Auto` (`selectedDetailQualityIdx === -1`) is active (never reading an empty `#qualitySelect`) and calls `_closeFullPageAnimated('movieDetailPageModal')` before rendering `#resultsCard` so browser/Phone-VLC/mirror controls are never trapped underneath the `z-index: 140` modal.
- **Non-Goals:**
  - Do not modify native Kotlin player (`PlayerActivity.kt`) or Android `MainActivity.kt` unless needed; keep all UI changes in `app.py` / `streamhub_app.py` so OTA delivery works cleanly.
  - Do not alter Home screen rails, 4K Vault catalog, Downloads modal, or Coming Soon / Settings pages.
  - Do not add user rating/thumbs-up persistence (the concept deliberately removes the old Rate icon).
- **Anti-Goals:**
  - Never block detail opening or playback when a title lacks a YouTube `trailer_url` or `cast`/`creator` metadata.
  - Never introduce `background-attachment: fixed`, `backdrop-filter: blur(16px)`, `backdrop-filter: blur(26px)`, or `filter: brightness(0.76)` (forbidden by `AppleGlassUiTests`), nor horizontal page overflow (`scrollWidth > viewportWidth`).
  - Never break `episodesList` on the desktop `qualitiesCard` panel when updating `#detailEpisodesList` to horizontal cards.

## Constraints
- Single-file Python server + HTML/CSS/JS shell in `app.py`, mirrored byte-for-byte in `StreamHubAndroid/app/src/main/python/streamhub_app.py`.
- `movieDetailPageModal` stays inside `SH_FULL_PAGES` (`z-index: 140 !important`, `#downloadPickerModal` and `#trailerModalOverlay` remain above it at `z-index: 170 !important`).
- Mobile Android WebView (`MainActivity.kt`) intercepts hardware Back via `handleAndroidBackPressed()` / `modals` stack; `closeMovieDetailPage()` must cleanly handle `detailNavStack` and YouTube iframe cleanup (`src = ''`) on exit.
- Many HDHub4u and 4KHDHub posts do not provide a YouTube trailer link or separate per-episode thumbnails; the UI must look complete and polished using `poster` and `meta.screenshots` fallbacks.
- **Release & Artifact Sync (`v3.1.0`):** Bump `APP_VERSION` to `"3.1.0"`, sync `streamhub_app.py`, bump `StreamHubAndroid/app/build.gradle.kts` (`versionCode = 39`, `versionName = "3.1.0"`), rebuild `StreamHub.apk`, update `dist/version.json` (keeping `min_apk_version_code = 37` so `v3.0.9`/`v3.0.10` devices can receive the Python-only UI update via Instant OTA), update `docs/index.html`, `README.md`, and `tests_fast_playback.py` (`APP_VERSION == "3.1.0"`). All commits stay local on `main` until the user approves pushing/publishing to GitHub.

## Approaches Considered
1. **Option A (Chosen): Always Reel-First (`Stage 1 -> Stage 2` across all titles)**
   - *How:* Every tap on a movie/series card opens Stage 1 Full-Screen Reel Hero (`trailer_url` muted autoplay YouTube embed if available, otherwise animated HD backdrop + screenshots reel), with `Play` / `Download` / `+` under the thumb and `^ Swipe up for episodes and more`. Swiping up or tapping the prompt slides Stage 2 Blurred Sheet up, shrinking the active media into the top-left mini-player.
   - *Tradeoffs:* Adds one swipe/tap to reach episode cards or quality chips when a user specifically wants a non-default episode/quality, mitigated by putting `Play S# E#` / `Resume` directly on Stage 1 and keeping swipe-up fast and touch-responsive.
   - *Why chosen:* Matches the user's explicit choice (`"a"` — exact match to the Netflix concept video).
2. **Option B: Smart Hybrid (Reel-First only when `trailer_url` exists; Sheet-First otherwise)**
   - *Tradeoffs:* Saves a tap on trailer-less posts, but creates inconsistent navigation behavior across titles and was declined by the user.

## Architecture & Detailed Design

### 1. Backend Metadata Enrichment (`app.py`)
Extend `_extract_hdhub4u_post_meta(body)` (used by both `parse_movie_details()` and `parse_4khdhub_movie()`):
- Keep existing fields: `imdb_rating`, `imdb_url`, `imdb_id`, `trailer_url`, `poster`, `storyline`, `screenshots`.
- Add:
  - `youtube_id` (`str`): Extracted 8–15 char YouTube video ID when `trailer_url` matches; format `trailer_url` cleanly or provide embed params (`autoplay=1&mute=1&playsinline=1&enablejsapi=1&rel=0&controls=0&loop=1&playlist=<id>`) for Stage 1 autoplay without forcing full-chrome YouTube UI.
  - `cast` (`str`, max 160 chars): Parsed from post plain text matching `Stars|Starring|Cast\s*:\s*(...)`, stripped of trailing labels (`Director`, `Language`, `Genre`, `Download`).
  - `creator` (`str`, max 100 chars): Parsed from `Director|Created\s*by|Creator\s*:\s*(...)`.
  - `languages` (`str`, max 64 chars): Parsed from `Language\s*:\s*(...)` when present.
  - `year` (`str`, 4-digit year): Parsed from `Release\s*(?:Year|Date)` or title `(YYYY)` fallback if not supplied by card metadata.
- Ensure `_FAST_DETAILS_CACHE` and `_DETAILS_CACHE` remain backward-compatible dictionaries (`meta` keys default to `""` / `[]`).

### 2. Stage 1 — Full-Screen Reel Hero (`#detailReelStage`)
Inside `#movieDetailPageModal > .settings-dialog.sh-detail-shell`:
- **Media Backdrop Layer (`#detailReelMediaWrap`):**
  - Base poster/backdrop image (`#detailHeroBg`) covering `100%` height (`min-height: 100dvh` on mobile, centered shell max `540px` or responsive layout on wider screens) with subtle slow Ken Burns CSS motion + screenshot crossfade class when no YouTube trailer is present.
  - Trailer embed slot (`#detailReelIframe`): mounted only when `meta.trailer_url` exists (`mute=1` autoplay). When Stage 2 sheet opens, either the same iframe container morphs/re-parents smoothly or Stage 2 mounts its mini-player (`#detailMiniIframe`) while pausing/muting Stage 1 so audio never duplicates!
  - Top/bottom gradient scrim (`#detailReelScrim`) ensuring crisp text contrast.
- **Top Overlay Controls:**
  - Thin top progress bar (`#detailReelProgressFill`) showing subtle playback/reel progress.
  - Top-left circular translucent **Close (`X`)** button (`onclick="closeMovieDetailPage()"`).
  - Top-right circular translucent **Mute / Unmute** button (`#btnDetailReelMute`, `onclick="toggleDetailReelMute()"`), using YouTube IFrame `postMessage` (`{"event":"command","func":"mute"|"unMute","args":""}`) when trailer is active, or toggling subtle ambient visual state when in backdrop mode.
- **Lower Overlay & Thumb Controls:**
  - Kicker label (`#detailReelKicker`): e.g. `StreamHub Series` / `StreamHub Movie` / `4K Cinema`.
  - Large bold white title (`#detailReelTitle`).
  - Pill badges row (`#detailPageBadges`): e.g. `IMDb 8.4`, `HD` / `4K`, `Audio`, `Subtitles`.
  - 2-line summary (`#detailReelSummary`, CSS `-webkit-line-clamp: 2`).
  - Primary Thumb Action Row:
    - Wide **pure white pill** (`#btnReelPlay`, `#ffffff` background, `#0b0b0f` text + dark play triangle): label dynamically mirrors `_refreshDetailPlayCta()` (`Play S1 E1`, `Resume Ep 2 (12m)`, `Play Movie`).
    - Circular dark glass **Download** button (`#btnReelDownload`).
    - Circular dark glass **`+` / `✓` My List** button (`#btnReelFav`, calls `toggleActiveFavorite()`).
  - Bottom Center Swipe Prompt (`#btnSwipeUpDetails`): **`^ Swipe up for episodes and more`** (for series) or **`^ Swipe up for qualities and more`** (for movies). Clicking/tapping it OR swiping up >= `42px` on Stage 1 opens Stage 2!

### 3. Stage 2 — Swipe-Up Blurred Details Sheet (`#detailSheetOverlay`)
- **Transition & Blur:**
  - Adding `.is-sheet-open` on `#movieDetailPageModal` translates `#detailSheetOverlay` smoothly up over Stage 1 (`cubic-bezier(0.32, 0.72, 0, 1)`), and applies a dark translucent glass backdrop (`rgba(8, 10, 16, 0.80)` + `backdrop-filter: blur(14px)` — strictly avoiding forbidden `blur(16px)` and `blur(26px)`!) so Stage 1's backdrop/trailer blurs cleanly behind the sheet.
  - Top drag-pill / pull-down gesture when sheet scrollTop `<= 2` (dragging down >= `56px` collapses Stage 2 back to Stage 1 Reel Hero) plus tapping the mini-player also returns to Stage 1 Reel Hero.
- **Sheet Top Bar:**
  - Top-left: Circular **`X`** button (`onclick="closeMovieDetailPage()"`).
  - Top-right: Circular **Share** button (`#btnDetailShare`, `onclick="shareActiveDetailTitle()"` — uses `navigator.share({ title, text, url })` when supported, falling back cleanly to `copyTextFallback` with toast `"Title details copied"`).
- **Mini-Player & Title Header:**
  - Left (`88px` × `76px` rounded-14px container `#detailMiniPlayer`, clickable to return to Stage 1 Reel): shows live mini trailer preview or crisp poster thumbnail, with subtle bottom progress hairline.
  - Right: Animated red equalizer status line (`Trailer playing` when trailer active, else `Preview ready` / `IMDb` rating), bold title (`#detailPageTitle`), and compact pills (`#detailSheetBadges`, `#detailHeroImdbBadge`, `#detailResumeHint`).
- **Single-Row Action Bar (`#detailActionBar`):**
  - Wide **pure white pill** `Play` button (`#btnDetailPlay`, containing `#btnDetailPlayLabel`).
  - Compact `Start Over` circular/pill button (`#btnDetailStartOver`, visible only when resume exists).
  - Circular dark glass **Download** button (`#btnDetailDownload`).
  - Circular dark glass **`+` / `✓` My List** button (`#btnDetailFav`).
- **Consolidated Story & Credits Info Card (`#detailInfoCard`):**
  - Single dark rounded card (`rgba(255,255,255,0.06)`, border `1px solid rgba(255,255,255,0.12)`, `border-radius: 16px`, `padding: 13px 14px`) holding:
    - Expandable/clamped storyline (`#detailPageStory`, tap `"more"` to expand if longer than 3 lines).
    - 2-column credits row: **Starring** (`#detailCastText` -> `meta.cast` or `"See full details"`) on left, **Created by** (`#detailCreatorText` -> `meta.creator` or `movie.source` / `meta.year`) on right.
- **Quality & Audio Selector (`#detailQualityWrap`):**
  - Preserved cleanly for movies (or single-link items) inside Stage 2 (`#detailQualityChips`), styled to match the sleek dark pills so users can pick `Auto (Fastest)`, `480p`, `720p`, `1080p`, or `4K` (preserving 4K VIP lock checks).
- **3-Tab Switcher (`#detailTabBar`):**
  - Tabs: **Episodes** (`data-tab="episodes"`, visible when `is_series` or `activeSeriesData`), **More Like This** (`data-tab="more"`), **Trailers & More** (`data-tab="trailers"`).
  - Active tab shows crisp white text + `2.5px` Netflix-red bottom underline; inactive tabs show muted slate text.
  - Default active tab: `"episodes"` for series, `"more"` for standalone movies.
- **Tab Panels:**
  - **Episodes Panel (`#detailSeriesSection`):**
    - Header row: `"Episodes"` title + `#detailSeriesCount` on left, styled `"Season N ▾"` pill dropdown (`#detailSeasonSelect`) on right.
    - Horizontal Swipeable Carousel (`#detailEpisodesList` using `.sh-ep-carousel`: `display: flex; overflow-x: auto; scroll-snap-type: x mandatory; gap: 12px;`):
      - Each `.sh-ep-card` (`flex: 0 0 212px; scroll-snap-align: start;`):
        - `16:9` thumbnail box (maps `meta.screenshots[idx % len]` -> `poster` fallback) with subtle bottom gradient + top-right circular **Download** button (`openDownloadPickerForEpisode` / `openDownloadPickerForZipEp`) + bottom **red progress bar** (width `100%` if `isWatched`, `Math.round(pr.pct)%` if in-progress via `getProgressForKey`, else `0%`).
        - Card footer: Episode title (`Common People` / `Ep 1`) + subline (`Episode 1 • Size` or `HD / 4K`), plus `4K 6M+` or `Offline` badge when applicable.
        - Clicking the card (excluding the Download button) plays that episode (`pickSeriesLink` / `playZipEpisodeDirect`).
      - Season Packs (`val === 'packs'`) render horizontal `.sh-ep-card` pack cards with `Open Pack` CTA.
      - Desktop `qualitiesCard` (`#episodesList`) stays vertical (`ep-row`) untouched.
  - **More Like This Panel (`#detailMoreSection`):**
    - Preserves `id="detailMoreGrid"` (`renderDetailMoreMovies(movie)`) inside the `More Like This` tab.
  - **Trailers & More Panel (`#detailTrailersSection`):**
    - Shows playable Trailer card (`openTrailerModal()` / expand Reel) if `meta.trailer_url` exists, plus `meta.screenshots` visual stills strip (`#detailPageShots`).

## Left to the Builder
- Exact CSS class names, transitions, touch-swipe delta thresholds, responsive desktop modal centering (`max-width: 520px` sheet inside `movieDetailPageModal`), SVG icons, and unit tests in `tests_fast_playback.py` (testing metadata parser additions, Stage 1/Stage 2 markup & JS functions, tab switching, horizontal episode carousel rendering, XSS escaping, and `AppleGlassUiTests` compliance).

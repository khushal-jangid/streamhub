# Netflix Reel-Style Movie & Series Detail UI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Redesign `movieDetailPageModal` into a 2-stage Netflix Reel-Style experience (Full-Screen Reel Hero -> Swipe-Up Blurred Details Sheet with Mini-Player, single-row thumb controls, consolidated info/credits card, 3-tab switcher, and horizontal swipeable episode carousel), enrich backend post metadata (`cast`, `creator`, `languages`, `year`, `youtube_id`), and sync release `v3.1.0` locally across Android & tests.

**Architecture:** `_extract_hdhub4u_post_meta()` in `app.py` (shared by HDHub4u and 4KHDHub parsers) extracts optional `cast`, `creator`, `languages`, `year`, and `youtube_id` alongside existing metadata while keeping backward compatibility. Inside `app.py`'s `HTML_PAGE`, `#movieDetailPageModal` houses `#detailReelStage` (Stage 1) and `#detailSheetOverlay` (Stage 2) toggled via `.is-sheet-open`, touch swipe gestures, and tab helpers while keeping `#detailMoreGrid`, `#episodesList` (desktop), VIP/4K locks, and `detailNavStack` intact.

**Tech Stack:** Python 3 (`re`, `html`, `unittest`), vanilla HTML/CSS/JS inside `app.py`, Android Gradle / Chaquopy (`StreamHubAndroid`).

**Spec:** [docs/superpowers/specs/2026-12-08-netflix-reel-detail-ui-design.md](file:///C:/Users/choya/OneDrive/Desktop/all%20movies%20app/all%20movies%20app/StreamHub/StreamHub/docs/superpowers/specs/2026-12-08-netflix-reel-detail-ui-design.md)

## Global Constraints
- Single-file Python server + HTML/CSS/JS shell in `app.py`, mirrored byte-for-byte in `StreamHubAndroid/app/src/main/python/streamhub_app.py`.
- Do not modify `PlayerActivity.kt` or `MainActivity.kt` so OTA delivery remains compatible.
- `movieDetailPageModal` stays inside `SH_FULL_PAGES` (`z-index: 140 !important`) with `#downloadPickerModal` and `#trailerModalOverlay` at `z-index: 170 !important`.
- Never introduce `background-attachment: fixed`, `backdrop-filter: blur(16px)`, `backdrop-filter: blur(26px)`, or `filter: brightness(0.76)` (forbidden by `AppleGlassUiTests`), nor horizontal page overflow (`scrollWidth > viewportWidth`).
- Never block opening or playback when `trailer_url`, `cast`, `creator`, or per-episode screenshots are missing.
- Keep desktop `#episodesList` vertical inside `qualitiesCard` untouched when upgrading `#detailEpisodesList` to horizontal `.sh-ep-card` carousel.
- Local `v3.1.0` sync (`APP_VERSION = "3.1.0"`, `versionCode = 39`, `min_apk_version_code = 37`, signed `StreamHub.apk`, `dist/version.json`, `docs/index.html`, `README.md`) without pushing/publishing to GitHub until user approves.

## Review Focus
1. **Titles missing YouTube `trailer_url`, `cast`, `creator`, or `screenshots`:** `_extract_hdhub4u_post_meta()` returns clean defaults (`""` / `[]`), Stage 1 falls back to animated poster/backdrop reel without mounting an empty iframe, Stage 2 shows `"Preview ready"` + clean credit fallbacks (`—` / source/year), and episode cards fall back to movie `poster`. (Pinned in Task 1 `test_extract_post_meta_handles_missing_optional_fields` & Task 3 `test_reel_detail_js_fallbacks_and_navigation`)
2. **HTML/XSS injection or truncated label bleed in `cast`/`creator`/`storyline`:** Parser strips trailing download/site boilerplate and caps lengths; UI renders `cast`, `creator`, `storyline`, `title`, and episode metadata via `esc()` or `.textContent`. (Pinned in Task 1 `test_extract_post_meta_extracts_cast_creator_languages_year_and_youtube` & Task 3 `test_reel_detail_ui_escaping_and_tokens`)
3. **YouTube iframe cleanup & double-audio prevention:** Switching between Stage 1 and Stage 2 never leaves both `#detailReelIframe` and `#detailMiniIframe` playing unmuted simultaneously, and `closeMovieDetailPage()` clears iframe `src` to `""` on close or stack pop. (Pinned in Task 3 `test_reel_detail_js_fallbacks_and_navigation`)
4. **Mobile Browser (`!isAndroidApp()`) playback routing with `Auto (Fastest)` (`selectedDetailQualityIdx === -1`):** `playFromDetailPage()` and `pickSeriesLink()` resolve the first unlocked quality from `currentDetailsQualities` (never calling `useSelectedQuality()` on empty `#qualitySelect`) and close `movieDetailPageModal` cleanly so `#resultsCard` is visible. (Pinned in Task 3 `test_reel_detail_mobile_web_playback_routing`)
5. **Android vs Desktop isolation, `AppleGlassUiTests` rules & `v3.1.0` artifact sync:** `episodesList` desktop layout stays intact, `id="movieDetailPageModal"` and `id="detailMoreGrid"` remain present, zero forbidden CSS blur/fixed rules appear, and `app.py` == `streamhub_app.py` + `dist/version.json` (`min_apk_version_code: 37`) + `StreamHub.apk` pass `tests_fast_playback.py` & `gradlew.bat assembleRelease test`. (Pinned in Task 2 & Task 4)

---

### Task 1: Backend Post Metadata Enrichment (`_extract_hdhub4u_post_meta` in `app.py`)

**Files:**
- Modify: `app.py:5086-5136`
- Test: `tests_fast_playback.py` (`NetflixReelDetailTests`)

**Interfaces:**
- Produces: `_extract_hdhub4u_post_meta(body: str) -> dict` returning existing keys (`imdb_rating`, `imdb_url`, `imdb_id`, `trailer_url`, `poster`, `storyline`, `screenshots`) plus `youtube_id` (`str`), `cast` (`str`, max 160), `creator` (`str`, max 100), `languages` (`str`, max 64), `year` (`str`, 4-digit or `""`), with `trailer_url` including `mute=1&playsinline=1&enablejsapi=1&rel=0`.

- [ ] **Step 1: Write failing backend metadata tests in `tests_fast_playback.py`**

Add `NetflixReelDetailTests(unittest.TestCase)` with:
- `test_extract_post_meta_extracts_cast_creator_languages_year_and_youtube`: feeds realistic HDHub4u post HTML containing IMDb link, `https://www.youtube.com/watch?v=dQw4w9WgXcQ`, TMDB poster, `catimages.org` screenshots, `Release Year: 2025`, `Language: Hindi + English`, `Stars: Awkwafina, Peter Capaldi`, `Director: Charlie Brooker`, `Storyline: Dystopian anthology series. Download 1080p`, and asserts every extracted field (`youtube_id == "dQw4w9WgXcQ"`, `mute=1` and `enablejsapi=1` in `trailer_url`, `cast`, `creator`, `languages`, `year == "2025"`, clean `storyline` without `"Download 1080p"`).
- `test_extract_post_meta_handles_missing_optional_fields`: feeds minimal HTML with no YouTube/cast/director/year/screenshots and asserts `youtube_id == ""`, `trailer_url == ""`, `cast == ""`, `creator == ""`, `languages == ""`, `year == ""`, `screenshots == []`.

- [ ] **Step 2: Run new metadata tests to verify they fail**

Run: `python -m unittest tests_fast_playback.NetflixReelDetailTests -v`
Expected: FAIL (`AssertionError` / `KeyError` on `youtube_id`, `cast`, `creator`, `languages`, `year`).

- [ ] **Step 3: Enhance `_extract_hdhub4u_post_meta(body)` in `app.py`**

Extract `youtube_id`, `cast` (`Stars|Starring|Cast`), `creator` (`Director|Created by|Creator`), `languages` (`Language|Audio`), and `year` (`Release Year|Year` or `(YYYY)` fallback), trimming trailing section markers (`Genre`, `Language`, `Director`, `Storyline`, `Download`) cleanly and adding `mute=1&playsinline=1&enablejsapi=1` on `trailer_url`.

- [ ] **Step 4: Run `NetflixReelDetailTests` to verify they pass**

Run: `python -m unittest tests_fast_playback.NetflixReelDetailTests -v`
Expected: PASS (2/2 OK).

---

### Task 2: 2-Stage Reel Hero + Blurred Details Sheet CSS & HTML (`app.py`)

**Files:**
- Modify: `app.py:7619-7725` (`.sh-detail-*` CSS) & `app.py:8689-8698` (animations) & `app.py:9883-9960` (`#movieDetailPageModal` HTML)
- Test: `tests_fast_playback.py` (`NetflixReelDetailTests` + `AppleGlassUiTests`)

**Interfaces:**
- Consumes: Existing `#movieDetailPageModal` (`SH_FULL_PAGES`, `z-index: 140`), `closeMovieDetailPage()`, `toggleActiveFavorite()`, `playFromDetailPage()`, `openDownloadPickerFromDetails()`, `onDetailSeasonChange()`, `detailMoreGrid`.
- Produces DOM IDs:
  - Stage 1: `#detailReelStage`, `#detailReelMediaWrap`, `#detailHeroBg`, `#detailReelIframe`, `#detailReelProgressFill`, `#btnDetailReelMute`, `#detailReelKicker`, `#detailReelTitle`, `#detailPageBadges`, `#detailReelSummary`, `#btnReelPlay`, `#btnReelPlayLabel`, `#btnReelDownload`, `#btnReelFav`, `#btnSwipeUpDetails`
  - Stage 2: `#detailSheetOverlay`, `#detailSheetGrabber`, `#btnDetailShare`, `#detailMiniPlayer`, `#detailMiniImg`, `#detailMiniIframe`, `#detailMiniStatus`, `#detailPageTitle`, `#detailSheetBadges`, `#detailHeroImdbBadge`, `#detailResumeHint`, `#detailActionBar`, `#btnDetailPlay`, `#btnDetailPlayLabel`, `#btnDetailStartOver`, `#btnDetailDownload`, `#btnDetailFav`, `#detailInfoCard`, `#detailPageStory`, `#detailStoryToggle`, `#detailCastText`, `#detailCreatorText`, `#detailQualityWrap`, `#detailQualityChips`, `#detailTabBar`, `#detailSeriesSection`, `#detailSeasonSelect`, `#detailSeriesCount`, `#detailEpisodesList`, `#detailMoreSection`, `#detailMoreGrid`, `#detailTrailersSection`, `#detailTrailerCard`, `#detailPageShots`

- [ ] **Step 1: Write failing UI structure & CSS constraint tests in `tests_fast_playback.py`**

Add `test_reel_detail_ui_structure_and_css_compliance` asserting:
- All Stage 1 & Stage 2 DOM IDs and `.sh-ep-carousel` / `.sh-ep-card` / `.is-sheet-open` classes exist in `app.HTML_PAGE`.
- `id="movieDetailPageModal"` and `id="detailMoreGrid"` still exist.
- `backdrop-filter: blur(16px)`, `backdrop-filter: blur(26px)`, `background-attachment: fixed;`, and `filter: brightness(0.76)` remain absent from `app.HTML_PAGE`.

- [ ] **Step 2: Run tests to verify failure**

Run: `python -m unittest tests_fast_playback.NetflixReelDetailTests tests_fast_playback.AppleGlassUiTests -v`
Expected: FAIL (`Missing token: detailReelStage`).

- [ ] **Step 3: Implement Stage 1 + Stage 2 CSS and `#movieDetailPageModal` HTML in `app.py`**

Replace `#movieDetailPageModal` CSS (`7619-7725`) and HTML (`9883-9960`) with the 2-stage Netflix Reel Hero + Blurred Sheet design (`blur(14px)` scrim, pure white pill `Play` CTAs, circular `Download` / `+` / `Share` / `Mute` / `X` glass controls, mini-player + red equalizer, single rounded Info/Credits card, 3-tab bar, and horizontal `.sh-ep-carousel` episode cards with top-right download button and bottom red progress bar).

- [ ] **Step 4: Run UI structure & `AppleGlassUiTests` to verify they pass**

Run: `python -m unittest tests_fast_playback.NetflixReelDetailTests tests_fast_playback.AppleGlassUiTests -v`
Expected: PASS.

---

### Task 3: Stage Transitions, Horizontal Episodes, Trailer/Share/Fallback & Mobile Web Routing JS (`app.py`)

**Files:**
- Modify: `app.py` (`updateFavActiveButton`, `openTrailerModal`, `renderSeriesPanel`, `renderSeriesEpisodes`, `_refreshDetailPlayCta`, `openMovieDetailPage`, `closeMovieDetailPage`, `playFromDetailPage`, `openTitleNetflixStyle`, `pickSeriesLink`)
- Test: `tests_fast_playback.py` (`NetflixReelDetailTests`)

**Interfaces:**
- Consumes: Task 1 `meta` (`youtube_id`, `cast`, `creator`, `languages`, `year`, `trailer_url`, `screenshots`, `storyline`, `imdb_rating`) & Task 2 DOM IDs.
- Produces JS functions:
  - `openDetailSheet()`, `collapseDetailSheet()`, `toggleDetailReelMute()`, `switchDetailTab(tabName)`, `shareActiveDetailTitle()`, `toggleDetailStoryExpand()`
  - Updated `openMovieDetailPage(movie, opts)`, `closeMovieDetailPage()`, `renderSeriesEpisodes()`, `_refreshDetailPlayCta()`, `updateFavActiveButton()`, `playFromDetailPage(startZero)`, `pickSeriesLink(encodedLink, sIdx, epIdx)`, `openTitleNetflixStyle(movie)`

- [ ] **Step 1: Write failing JS behavior, escaping & mobile-web routing tests in `tests_fast_playback.py`**

Add tests:
- `test_reel_detail_js_fallbacks_and_navigation`: checks `openDetailSheet(`, `collapseDetailSheet(`, `toggleDetailReelMute(`, `switchDetailTab(`, `shareActiveDetailTitle(`, `toggleDetailStoryExpand(`, `openDetailSheet()` clearing Stage 1 iframe/muting cleanly, `closeMovieDetailPage()` clearing `#detailReelIframe` and `#detailMiniIframe` `src`, `updateFavActiveButton()` updating both `btnDetailFav` and `btnReelFav`, and `renderSeriesEpisodes()` generating `.sh-ep-card` horizontal cards with watch-progress bar (`sh-ep-prog-fill`) for `#detailEpisodesList` while keeping `#episodesList` vertical (`ep-row`).
- `test_reel_detail_ui_escaping_and_tokens`: checks `esc(` usage around `ep.title`, `ep.ep_label`, `ep.size`, `p.title` in `renderSeriesEpisodes()` and safe `.textContent` / `esc()` for `cast`, `creator`, `storyline`, `title`.
- `test_reel_detail_mobile_web_playback_routing`: checks `openTitleNetflixStyle()` calls `openMovieDetailPage(movie)` for `isAndroidApp() || isMobileDevice()`, `playFromDetailPage()` handles `!isAndroidApp()` when `selectedDetailQualityIdx === -1` using `currentDetailsQualities` + closes `movieDetailPageModal`, and `pickSeriesLink()` closes `movieDetailPageModal` when `!isAndroidApp()` before `resolveLink()`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m unittest tests_fast_playback.NetflixReelDetailTests -v`
Expected: FAIL (`openDetailSheet(` not found in `HTML_PAGE`).

- [ ] **Step 3: Implement Stage 1/2 JS controller, touch swipe handlers, horizontal episode card renderer, and safe mobile web playback routing in `app.py`**

Implement:
- Touch `touchstart`/`touchend` swipe-up (`dy <= -42px` on Stage 1 -> `openDetailSheet()`) and pull-down (`dy >= 56px` at `scrollTop <= 2` on Stage 2 -> `collapseDetailSheet()`).
- Safe iframe lifecycle (`openMovieDetailPage` mounts `#detailReelIframe` only if `meta.trailer_url`; switching to Stage 2 swaps/syncs mini-player without duplicate audio; `closeMovieDetailPage` clears both iframe `src`).
- `renderSeriesEpisodes()` builds `.sh-ep-card` horizontal cards inside `#detailEpisodesList` (using `screenshots`, `poster` fallback, `getProgressForKey` + `isWatched` red progress bar, top-right download button with `event.stopPropagation()`) while keeping `#episodesList` `.ep-row` intact for desktop.
- Fix `playFromDetailPage()` and `pickSeriesLink()` for `!isAndroidApp()` (`Auto` selects first unlocked entry in `currentDetailsQualities`, closes `movieDetailPageModal` before `resolveLink()`).
- `openTitleNetflixStyle(movie)` opens `openMovieDetailPage(movie)` for `isAndroidApp() || isMobileDevice()`.

- [ ] **Step 4: Run `NetflixReelDetailTests` & `AppleGlassUiTests` to verify they pass**

Run: `python -m unittest tests_fast_playback.NetflixReelDetailTests tests_fast_playback.AppleGlassUiTests -v`
Expected: PASS.

---

### Task 4: Live Chrome UI Verification & Local `v3.1.0` Release Sync

**Files:**
- Modify: `app.py` (`APP_VERSION = "3.1.0"`), `StreamHubAndroid/app/src/main/python/streamhub_app.py`, `StreamHubAndroid/app/build.gradle.kts` (`versionCode = 39`, `versionName = "3.1.0"`), `dist/version.json` (`3.1.0`, `min_apk_version_code: 37`), `docs/index.html`, `README.md`, `tests_fast_playback.py` (`APP_VERSION == "3.1.0"`)
- Build (local): `StreamHub.apk`

**Interfaces:**
- Consumes: Completed `app.py` from Tasks 1–3.
- Produces: Synchronized `v3.1.0` Android Python, signed `StreamHub.apk`, manifests, docs, and passing full test suites (`python tests_fast_playback.py` + `gradlew.bat assembleRelease test`).

- [ ] **Step 1: Update `APP_VERSION` (`3.1.0`), `build.gradle.kts` (`versionCode = 39`), and `tests_fast_playback.py` (`"3.1.0"`), sync `streamhub_app.py`, and build signed APK**

Run: `.\gradlew.bat assembleRelease test` inside `StreamHubAndroid` and copy `app-release.apk` -> `StreamHub/StreamHub.apk`.
Expected: `BUILD SUCCESSFUL` and exit code `0`.

- [ ] **Step 2: Update `dist/version.json`, `docs/index.html`, and `README.md` with verified `v3.1.0` APK & Python SHA-256 (`min_apk_version_code: 37`)**

Compute SHA-256 of `StreamHub.apk` and `app.py`, write `dist/version.json`, `docs/index.html`, and `README.md`.

- [ ] **Step 3: Live headless Chrome verification (`412x915`) of Stage 1 Reel Hero, Stage 2 Blurred Sheet, tabs, and horizontal episodes**

Verify zero console errors, `scrollWidth <= 412`, Stage 1 -> Stage 2 transition, horizontal `.sh-ep-card` carousel, and clean Back/Close behavior.

- [ ] **Step 4: Run full Python test suite**

Run: `python tests_fast_playback.py`
Expected: PASS (all tests including `NetflixReelDetailTests`, `ComingSoonTests`, `AppleGlassUiTests`, and `StrictVipLockAndEmailTests` OK, 0 failures/skips).

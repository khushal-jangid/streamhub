# StreamHub Android Netflix-Style Player UI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace `PlayerActivity.kt`'s Apple Liquid Glass player HUD and dialogs with a complete Netflix-style mobile Android player UI (matching `ui image/01-streamhub-netflix-player-hud.png`), add interactive brightness and unified 2-column Audio & Subtitles controls, pass all unit tests, and build a local `v3.2.1` release `StreamHub.apk`.

**Architecture:** Extract pure UI formatting, clamping, and mid-stream track-handoff matching helpers into `PlayerUiRules` so every rule is unit-tested first in `PlayerUiStateTest.kt`. Then replace the Compose HUD, overlays, and picker sheets inside `PlayerActivity.kt` with cohesive Netflix Dark (`#141414`) + Netflix Red (`#E50914`) components while leaving ExoPlayer Media3, libVLC fallback, decoder ladder, mirror retry, and progress-saving untouched.

**Tech Stack:** Kotlin, Jetpack Compose (Material 3, Canvas, PointerInput), Media3 ExoPlayer `1.11.1`, libVLC `3.7.8`, Gradle (`assembleRelease`, `testDebugUnitTest`), JUnit4.

**Spec:** `C:\Users\choya\Music\bussines\all movies app\all movies app\StreamHub\StreamHub\docs\superpowers\specs\2026-12-17-netflix-player-ui-design.md`

## Global Constraints
- Single Android Compose activity file: `StreamHubAndroid/app/src/main/kotlin/com/streamhub/app/PlayerActivity.kt`.
- Keep all existing `PlayerUiRules` signatures and `PlayerUiStateTest.kt` tests intact and passing.
- Minimum touch target size `>= 44.dp` on all interactive player controls (back arrow, transport buttons, bottom action items, close buttons).
- Preserve all existing capabilities: `AudioBoostBar` (100–200%), `SubtitleSyncBar` (-15s..+15s), multi-language quality switching, 4K VIP lock gate, Hold-for-2x speed, Pinch-to-Zoom, Double-tap ±10s, Horizontal scrub, Left/Right vertical swipe gestures, and Back button dismissal.
- Keep `NetflixAudioSubSheet` open on track selection (updating `#E50914` checkmark immediately) until dismissed via `✕`, backdrop tap, or Back; tapping `"Change Language Version"` jumps to `showQualitySheet`.
- Keep GitHub commits/releases local (`StreamHub.apk` built locally for `v3.2.1`, `versionCode = 43`) until the user verifies and confirms publishing.

## Review Focus
1. **Live or zero-duration stream (`totalDurationMs <= 0L`):** `formatNetflixTimeReadout(currentMs, totalMs, showRemaining)` must never show negative remaining time; when `totalMs <= 0L`, return elapsed time (`formatDurationClock(currentMs)`).
2. **ExoPlayer -> libVLC handoff via `SubtitleSyncBar` while `NetflixAudioSubSheet` is open:** Switching subtitle delay from `0L` on `EXO_MEDIA3` triggers `handoffToLibVlc()`. Active audio track label and subtitle track selection (`-1` Off vs label) must be preserved across the handoff instead of being reset by `applyInitialTrackPreferences()`.
3. **Interactive left `NetflixBrightnessBar` drag vs full-screen vertical swipe conflict:** Dragging on `NetflixBrightnessBar` (inside the overlay above the gesture layer) must consume pointer events, update `brightnessLevel` + `window.attributes.screenBrightness` (`0.02f..1.0f`), reset `hideControlsJob`, and not trigger the background `activeGestureType` side HUD.
4. **Episode title duplication (`formatPlayerTitleLine`):** When `epLabel` is blank or already contained inside `titleState`, do not append a duplicate ` · $epLabel` or trailing separator.
5. **Modal interaction with `Hold 2x` and `isLocked`:** `showAudioSubSheet`, `showQualitySheet`, and `showSpeedSheet` must cancel auto-hide while open, block `tryStartHold2x()`, dismiss on Back press, and clear cleanly if `isLocked` becomes `true`.

---

### Task 1: Pure `PlayerUiRules` Helpers & Mid-Stream Track Handoff Preservation (TDD)

**Files:**
- Modify: `C:\Users\choya\Music\bussines\all movies app\all movies app\StreamHub\StreamHubAndroid\app\src\test\kotlin\com\streamhub\app\PlayerUiStateTest.kt`
- Modify: `C:\Users\choya\Music\bussines\all movies app\all movies app\StreamHub\StreamHubAndroid\app\src\main\kotlin\com\streamhub\app\PlayerActivity.kt` (`PlayerUiRules`, `handoffToLibVlc`, `MediaPlayer.Event.Playing`)

**Interfaces:**
- Produces in `PlayerUiRules`:
  - `fun clampBrightnessFraction(fraction: Float): Float`
  - `fun formatDurationClock(ms: Long): String`
  - `fun formatNetflixTimeReadout(currentMs: Long, totalMs: Long, showRemaining: Boolean): String`
  - `fun formatPlayerTitleLine(title: String, epLabel: String): String`
  - `fun netflixBottomActionIds(hasNextEp: Boolean): List<String>`
  - `fun matchTrackIdByHint(tracks: List<TrackItem>, hintLabel: String?, fallbackIndex: Int, wasDisabled: Boolean): Int?`

- [ ] **Step 1: Write failing tests in `PlayerUiStateTest.kt`**

Add unit tests covering:
- `netflixTimeReadoutAndTitleFormattingHandleRemainingZeroDurationAndDuplicates`
- `brightnessClampAndBottomActionOrderFollowNetflixRules`
- `handoffTrackMatchingPreservesAudioSubtitlesAndOffState`

- [ ] **Step 2: Run tests to verify they fail (RED)**

Run in `StreamHubAndroid`: `cmd /c "gradlew.bat testDebugUnitTest"`
Expected: Compilation/test failure because the new `PlayerUiRules` methods do not exist yet.

- [ ] **Step 3: Implement minimal pure functions in `PlayerUiRules` and wire track preservation in `handoffToLibVlc` + `MediaPlayer.Event.Playing` (`PlayerActivity.kt`)**

- Implement the 6 pure functions in `PlayerUiRules`, reusing `formatDurationClock` inside `fmtTime()`.
- Add `preserveAudioHintOnHandoff: String?`, `preserveAudioIdxOnHandoff: Int`, `preserveSubHintOnHandoff: String?`, `preserveSubOffOnHandoff: Boolean`, and `preserveSubIdxOnHandoff: Int` fields on `PlayerActivity`.
- Populate them in `handoffToLibVlc()` from current `audioTracksList` / `subTracksList` / `selectedAudioId` / `selectedSubId` before stopping `exoPlayer`.
- Inside `MediaPlayer.Event.Playing` (after `applyInitialTrackPreferences(mp)`), if handoff preservation hints exist, apply `matchTrackIdByHint(...)` onto `mp.setAudioTrack` / `mp.setSpuTrack` and update `selectedAudioId` / `selectedSubId`, then clear the handoff fields.

- [ ] **Step 4: Run tests to verify they pass (GREEN)**

Run in `StreamHubAndroid`: `cmd /c "gradlew.bat testDebugUnitTest"`
Expected: PASS (0 failures).

---

### Task 2: Replace Player Chrome with Netflix HUD (`CinemaPlayerScreen` & Core Overlays)

**Files:**
- Modify: `C:\Users\choya\Music\bussines\all movies app\all movies app\StreamHub\StreamHubAndroid\app\src\main\kotlin\com\streamhub\app\PlayerActivity.kt`

**Interfaces:**
- Consumes from Task 1: `PlayerUiRules.clampBrightnessFraction`, `PlayerUiRules.formatDurationClock`, `PlayerUiRules.formatNetflixTimeReadout`, `PlayerUiRules.formatPlayerTitleLine`, `PlayerUiRules.netflixBottomActionIds`.
- Produces state/callbacks: `showAudioSubSheet`, `setBrightnessFraction(fraction: Float)` helper, `NetflixTopBar`, `NetflixBrightnessBar`, `NetflixCenterTransport`, `NetflixSeekBar`, `NetflixBottomBar`, `NetflixActionVectorIcon`, restyled `FloatingEpisodePrompts`, `NetflixVerticalGestureHud`, `NetflixLoadingOverlay`, `NetflixLockOverlay`, `NetflixErrorDialog`.

- [ ] **Step 1: Replace `showAudioSheet` / `showSubSheet` state with `showAudioSubSheet` and default `showRemainingTime = true`**

Update `onBackPressedDispatcher`, `tryStartHold2x()`, `anyModalOpen`, and `sheetOpen` to reference `showAudioSubSheet || showQualitySheet || showSpeedSheet`. Add `setBrightnessFraction(fraction: Float)` reusing `PlayerUiRules.clampBrightnessFraction` cleanly for both `adjustBrightness` and `NetflixBrightnessBar`.

- [ ] **Step 2: Build Netflix HUD composables in `PlayerActivity.kt`**

Implement:
- `NetflixTopBar`: Back arrow (`44.dp` clickable), centered `formatPlayerTitleLine(titleState, epLabel)` + compact quality badge (`4K HDR` if `is4kStream || activeQualityLabel.contains("4k", true)`, else `activeQualityLabel`) over subtle top scrim (`0xB3000000 -> Transparent`).
- `NetflixBrightnessBar`: Left-edge interactive vertical slider (`sun` icon + draggable/tappable track consuming drags, calling `setBrightnessFraction` and resetting `hideControlsJob`).
- `NetflixCenterTransport`: Flat white `Skip10Icon(false, 38)` (`56.dp` target), crisp `NetflixPlayPauseGlyph(isPlaying, 42)` (`64.dp` target), `Skip10Icon(true, 38)` (`56.dp` target) without glass circles.
- `NetflixSeekBar`: `#E50914` filled track + solid red thumb (`7.dp` / `10.dp` on drag + soft `#40E50914` halo), floating `#141414` time tooltip during drag, and right-aligned tabular `formatNetflixTimeReadout` clickable to toggle `showRemainingTime`.
- `NetflixBottomBar` + `NetflixActionVectorIcon`: Flat pure-white outline icons (`20.dp`) + `11.5.sp` labels driven by `PlayerUiRules.netflixBottomActionIds(hasNextEp)` (`Speed (1x)`, `Lock`, `Quality`, `Audio & Subtitles`, `Fit / Fill`, and conditional `Next Ep`).
- Restyle `FloatingEpisodePrompts` (`Skip Intro` rectangular `4.dp` button + Netflix dark `Up Next` card with white CTA), `NetflixVerticalGestureHud`, `#E50914` loading spinner, `2.0x Speed` dark pill, double-tap `10s` badge, horizontal scrub preview, scale mode pill, `Screen Locked • Tap to Unlock` dark pill, and `NetflixErrorDialog`.

- [ ] **Step 3: Compile & run unit tests**

Run in `StreamHubAndroid`: `cmd /c "gradlew.bat testDebugUnitTest compileReleaseKotlin"`
Expected: PASS / Exit 0 with no errors.

---

### Task 3: Unified 2-Column `NetflixAudioSubSheet` & Netflix `NetflixPickerSheet` (Quality / Speed)

**Files:**
- Modify: `C:\Users\choya\Music\bussines\all movies app\all movies app\StreamHub\StreamHubAndroid\app\src\main\kotlin\com\streamhub\app\PlayerActivity.kt`

**Interfaces:**
- Consumes from Task 2: `showAudioSubSheet`, `showQualitySheet`, `showSpeedSheet`.

- [ ] **Step 1: Implement `NetflixAudioSubSheet` and Netflix-styled `AudioBoostBar` / `SubtitleSyncBar`**

- Centered dark card (`Color(0xF2141414)`, `12.dp` radius, `maxWidth 780.dp`, `1.dp` border `Color(0x22FFFFFF)`) over `Color(0x88000000)` dismissible backdrop.
- Header: `"Audio & Subtitles"` + `44.dp` `✕` close button.
- Left column (`Audio`): `AudioBoostBar` (`#E50914` active pill) + `LazyColumn` of `audioTracksList` (plus `"Change Language Version (${qualityOptionsList.size} Streams) ->"` item jumping to `showQualitySheet`). Track tap selects audio on `exoPlayer` or `mediaPlayer` and updates `selectedAudioId` immediately WITHOUT closing `showAudioSubSheet`.
- Right column (`Subtitles`): `SubtitleSyncBar` (`#E50914` active offset pill) + `LazyColumn` starting with `"Off"` (`id = -1`) + `subTracksList.filter { it.id >= 0 }`. Track tap applies subtitle selection on `exoPlayer` or `mediaPlayer` and updates `selectedSubId` immediately WITHOUT closing `showAudioSubSheet`.
- Checkmark icon (`NetflixCheckIcon`) uses `#E50914` red accent.

- [ ] **Step 2: Implement `NetflixPickerSheet` for `Quality` and `Playback Speed` & remove dead Apple Glass helpers**

- Restyle `Quality` and `Speed` pickers using `NetflixPickerSheet` (dark `#141414` container, `12.dp` radius, `44.dp` close target, `#E50914` selected check, preserving 4K VIP lock checks and `Auto` adaptive toggle).
- Remove unused Apple Glass composables (`GlassPillBox`, `LiquidGlassSeekBar`, `VerticalGestureSliderHud`, `ApplePearlPlayPauseButton`, `LiquidGlassCircleButton`, `GlassActionItem`, `CheckCircleIcon`, `PickerDialog`) so zero dead UI code remains.

- [ ] **Step 3: Compile & run unit tests**

Run in `StreamHubAndroid`: `cmd /c "gradlew.bat testDebugUnitTest compileReleaseKotlin"`
Expected: PASS / Exit 0.

---

### Task 4: Bump `v3.2.1` Version, Sync `streamhub_app.py`, Update Manifest/Docs, Build Local `StreamHub.apk`, & Final Verification

**Files:**
- Modify: `C:\Users\choya\Music\bussines\all movies app\all movies app\StreamHub\StreamHubAndroid\app\build.gradle.kts` (`versionCode = 43`, `versionName = "3.2.1"`)
- Modify: `C:\Users\choya\Music\bussines\all movies app\all movies app\StreamHub\StreamHub\app.py` (`APP_VERSION = "3.2.1"`)
- Modify (copy): `C:\Users\choya\Music\bussines\all movies app\all movies app\StreamHub\StreamHubAndroid\app\src\main\python\streamhub_app.py`
- Modify: `C:\Users\choya\Music\bussines\all movies app\all movies app\StreamHub\StreamHub\dist\version.json` (`version`/`apk_version` = `"3.2.1"`, `min_apk_version_code` = `43`, `apk_download_url`/`apk_sha256`/`apk_size_bytes`, `py_download_url`/`py_sha256`, preserving `v3.2.0` Windows EXE fields)
- Modify: `C:\Users\choya\Music\bussines\all movies app\all movies app\StreamHub\StreamHub\docs\index.html` & `README.md` (Android APK version `v3.2.1`, download URL, and SHA-256)
- Modify: `C:\Users\choya\Music\bussines\all movies app\all movies app\StreamHub\StreamHub\tests_fast_playback.py` (`self.assertEqual(app.APP_VERSION, "3.2.1")` at L1774)
- Output artifact: `C:\Users\choya\Music\bussines\all movies app\all movies app\StreamHub\StreamHub\StreamHub.apk`

- [ ] **Step 1: Bump version to `3.2.1` (`versionCode = 43`) in `build.gradle.kts` & `app.py`, sync `streamhub_app.py`, and build signed Release APK**

Run `StreamHubAndroid\gradlew.bat assembleRelease` and copy `app-release.apk` -> `StreamHub\StreamHub\StreamHub.apk`.

- [ ] **Step 2: Compute SHA-256 checksums and sync `dist/version.json`, `docs/index.html`, `README.md`, and `tests_fast_playback.py`**

Update `dist/version.json` (preserving `exe_version = "3.2.0"` and EXE checksums/URL), `docs/index.html`, `README.md`, and `tests_fast_playback.py` L1774.

- [ ] **Step 3: Run full Android test suite + full Python test suite**

Run:
1. `StreamHubAndroid\gradlew.bat testDebugUnitTest`
2. `python -m unittest tests_fast_playback.py` in `StreamHub\StreamHub`

Expected: All Android & Python unit tests PASS with 0 failures, and `StreamHub.apk` exists cleanly on disk. Keep git commits local on `main` (or ready for user confirmation) — do NOT push to GitHub or publish `gh release` until user explicitly says to publish.

---

## Self-Review
- **Spec coverage:** Top bar, left interactive brightness slider, flat center transport, Skip Intro + Up Next, Netflix Red seekbar + clickable time readout, 6-item bottom action row, unified 2-column `Audio & Subtitles` sheet staying open on tap, mid-stream handoff track preservation, Netflix dark Quality/Speed/Lock/Loading/Error overlays, `PlayerUiRules` helpers + unit tests, `v3.2.1` local APK build — every spec section maps to Tasks 1–4.
- **Step scan:** Every step specifies exact files, signatures, behaviors, and verification commands.
- **Type consistency:** `PlayerUiRules` helper names and `showAudioSubSheet` state match across Tasks 1, 2, and 3.
- **Review Focus:** All 5 failure modes have explicit unit tests or verification coverage in Tasks 1–3.

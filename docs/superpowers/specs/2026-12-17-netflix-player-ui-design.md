# StreamHub Android — Netflix-Style Player UI Redesign

**Date:** 2026-12-17
**Status:** Draft (Pending User Approval)
**Size:** Project (Native Android Kotlin/Compose UI Redesign)
**Reference Mockup:** `ui image/01-streamhub-netflix-player-hud.png`

## Intent & Why
Replace StreamHub Android's Apple Liquid Glass video player chrome in `StreamHubAndroid/app/src/main/kotlin/com/streamhub/app/PlayerActivity.kt` with a crisp, flat **Netflix-style Mobile Android Video Player UI** matching the approved mockup (`01-streamhub-netflix-player-hud.png`), while keeping 100% of StreamHub's ExoPlayer Media3 + libVLC hybrid playback, mirror failover, 4K VIP checks, gesture shortcuts, audio boost, subtitle sync, and progress saving intact.

## Goals, Non-Goals & Anti-Goals
- **Goals:**
  - Replace all Apple Liquid Glass player HUD components (`GlassPillBox`, `ApplePearlPlayPauseButton`, `LiquidGlassCircleButton`, white `LiquidGlassSeekBar`, `#0A84FF` active indicators, and glass side-drawer `PickerDialog`s) with clean flat Netflix dark (`#141414` / `rgba(0,0,0,0.75)` gradients), pure-white icons/typography, and signature Netflix Red (`#E50914`) accents.
  - Match the approved HUD layout:
    1. **Top Bar:** Clean white `←` Back button (`44dp` target), centered single-line Title (`titleState` + `epLabel` joined with ` · ` when `epLabel` is non-blank) + compact quality badge (`4K HDR` when `is4kStream || activeQualityLabel.contains("4k", true)`, else `activeQualityLabel`), over a top dark gradient scrim (`0xB3000000 -> Transparent`). Remove `Next Episode` and `Lock` pills from the top bar.
    2. **Interactive Left Vertical Brightness Bar:** Displayed on the left edge whenever `showControls && !isLocked` (sun icon above track, translucent white track with bright white filled bottom segment and circular white thumb). Dragging or tapping along the track updates `brightnessLevel` and `window.attributes.screenBrightness` (`0.02f..1.0f`) smoothly and resets `hideControlsJob`.
    3. **Center Transport Controls (`shouldShowCenterTransport`):** Flat pure-white icons without circular glass backgrounds — Rewind 10s (`56dp` touch target, `40dp` icon), large Play/Pause (`64dp` touch target, `42dp` crisp pause bars / play triangle), Forward 10s (`56dp` touch target, `40dp` icon).
    4. **Floating Prompts (`FloatingEpisodePrompts`):**
       - `Skip Intro`: Sharp Netflix rectangular pill (`4.dp` radius, `Color(0xCC141414)` fill, `1.dp` border `Color(0x66FFFFFF)`, crisp white `"Skip Intro"` text) positioned bottom-right above the seekbar.
       - `Up Next` countdown card (`countdownSecs > 0`): `Color(0xEB141414)` card (`8.dp` radius, `1.dp` border `Color(0x2BFFFFFF)`), `"Up Next · $nextEpTitle"`, `"Cancel"` outlined button, and solid `#FFFFFF` primary CTA `"Next Episode (${countdownSecs}s) ▶"` with `#0B0B0F` bold text.
    5. **Netflix Red Seekbar Row (`NetflixSeekBar`) + Smart Live Frame Preview:** Full-width horizontal seekbar with `Color(0x4DFFFFFF)` unfilled track (`3.dp` normal / `5.dp` dragging), `#E50914` filled track, solid `#E50914` circular thumb (`7.dp` normal / `10.dp` dragging with soft `#40E50914` drag halo), floating drag preview above thumb (shows a 16:9 `148.dp x 84.dp` keyframe thumbnail card via `MediaMetadataRetriever` with `5s` bucket LRU cache and debounced decode — `90ms` offline / `320ms` online MP4/MKV — falling back cleanly to the dark timestamp pill on HLS or unsupported streams), and tabular time readout on the right (defaults to remaining time `fmtTime(max(0L, totalDurationMs - activePosMs))`, e.g., `34:18`; tapping toggles to elapsed/total `21:05 / 55:23`).
    6. **Bottom Action Row (`NetflixBottomActionItem`):** Flat white outline icons (`20dp`) with crisp `11.5sp` labels underneath, evenly spaced across the bottom without a glass box:
       - `Speed (1x)` (dynamically `"Speed (${if (currentSpeed == 1.0f) "1x" else "${currentSpeed}x"})"`) -> opens `showSpeedSheet`
       - `Lock` -> sets `isLocked = true; showControls = false`
       - `Quality` -> opens `showQualitySheet`
       - `Audio & Subtitles` -> opens unified 2-column `showAudioSubSheet`
       - `Fit / Fill` -> cycles `scaleIdx` and updates video scale + feedback pill
       - `Next Ep` (shown only when `hasNextEp == true`) -> calls `triggerNextEpisode()`
  - Implement a unified **Netflix 2-Column `Audio & Subtitles` Overlay (`NetflixAudioSubSheet`):**
    - Replaces separate `showAudioSheet` and `showSubSheet` state with `showAudioSubSheet` (and keeps `showQualitySheet`, `showSpeedSheet` updated in `onBackPressedDispatcher` and `sheetOpen` / `tryStartHold2x` checks).
    - Dark full-bleed / centered overlay card (`Color(0xF0141414)`, `12.dp` radius, `maxWidth 780.dp`, `1.dp` border `Color(0x22FFFFFF)`) with `"Audio & Subtitles"` header + `✕` close button.
    - **Builder Call — Stay Open Until Dismissed:** Tapping an Audio or Subtitle track row applies the track immediately and updates the `#E50914` check indicator in-place while keeping `NetflixAudioSubSheet` open (matching Netflix mobile UX so users can choose both Audio and Subtitles or adjust Boost/Sync in one visit); dismissing happens via `✕`, backdrop tap, or Android Back. Tapping `"Change Language Version (${qualityOptionsList.size} Streams) ->"` closes `NetflixAudioSubSheet` and opens `showQualitySheet`.
    - Left column (**Audio**): `AudioBoostBar` (`100%..200%` chips with `#E50914` selected fill) + scrollable `audioTracksList` (plus `"Change Language Version (${qualityOptionsList.size} Streams) ->"` link to `showQualitySheet` when applicable). Active row uses bold white text + `#E50914` check circle.
    - Right column (**Subtitles**): `SubtitleSyncBar` (`-0.5s`, current delay badge, `+0.5s`) + scrollable list (`"Off"` `id = -1` + `subTracksList.filter { it.id >= 0 }`). Active row uses bold white text + `#E50914` check circle.
    - **Handoff Track Preservation:** When `SubtitleSyncBar` triggers `applySubtitleDelay()` -> `handoffToLibVlc()` on `EXO_MEDIA3`, capture the currently selected ExoPlayer audio track label and subtitle state (`selectedSubId == -1` vs track label) and apply matching libVLC track IDs once `MediaPlayer.Event.Playing` fires so the user's in-sheet track selection is never reset by `applyInitialTrackPreferences()`.
  - Restyle secondary overlays (`NetflixPickerSheet` for Quality & Speed, `Screen Locked • Tap to Unlock` pill, `#E50914` buffering/resolving `CircularProgressIndicator`, `2.0x Speed` hold pill, double-tap `10s` badge, horizontal scrub preview HUD, scale mode feedback pill, vertical swipe gesture HUDs, and `Error Overlay`) in cohesive Netflix dark (`#141414`) + `#E50914` styling.
  - Add pure helper functions to `PlayerUiRules` and unit tests in `PlayerUiStateTest.kt`; verify with `gradlew.bat testDebugUnitTest` and local release APK build.
- **Non-Goals:**
  - Do NOT alter ExoPlayer Media3 / libVLC initialization, adaptive buffering, decoder fallback ladder, mirror retry, HLS slicing, or `app.py` / `streamhub_app.py` UI (except preserving user-selected audio/sub track labels across the `SubtitleSyncBar` ExoPlayer-to-libVLC handoff noted above).
  - Do NOT implement unrelated features (PiP `enterPictureInPictureMode`, online subtitle search UI, sleep timer, or screen color filters).
  - Do NOT push commits or publish to GitHub until the user approves after local APK verification.
- **Anti-Goals:**
  - Never lose existing player functionality: `AudioBoostBar` (100–200%), `SubtitleSyncBar` (-15s..+15s), multi-language quality switching, 4K VIP plan lock gate, Hold-for-2x speed, Pinch-to-Zoom (`Best Fit`/`Fill`), Double-tap ±10s skip, Horizontal scrub, Left/Right vertical brightness/volume swipes, and `onBackPressedDispatcher` modal/lock dismissal must all continue working.
  - Never break any existing unit tests in `PlayerUiStateTest.kt`.

## Constraints
- Single Android Compose activity file: `StreamHubAndroid/app/src/main/kotlin/com/streamhub/app/PlayerActivity.kt`.
- Existing public/internal test contract in `PlayerUiRules` and `PlayerUiStateTest.kt` must remain intact and pass.
- Minimum touch target size `>= 44.dp` on interactive controls (back arrow, center transport, lock, bottom items, close buttons).
- System bars stay hidden (`hideSystemBars()`), and interactive brightness slider drag must not conflict with full-screen vertical brightness/volume swipe gestures (`Modifier.pointerInput` layering: controls overlay sits above the full-screen gesture layer and consumes drags on the brightness bar and seekbar).
- Local build & version sync: bump `StreamHubAndroid/app/build.gradle.kts` (`versionCode = 43`, `versionName = "3.2.1"`) and `StreamHub/app.py` (`APP_VERSION = "3.2.1"` + sync `streamhub_app.py`) ONLY if user asks for versioned release build, or keep local test APK cleanly buildable. (User decision on release push vs local build confirmed before pushing.)

## Approaches Considered
1. **Option 1 (Chosen): Complete Netflix Player UI + Unified 2-Column Audio & Subtitles Sheet**
   - *How:* Re-theme the entire `PlayerActivity.kt` Compose UI (`CinemaPlayerScreen` and all helper composables) to Netflix Dark + `#E50914` Red, combine Audio and Subtitles into a Netflix-style 2-column overlay keeping `AudioBoostBar` and `SubtitleSyncBar`, add the interactive left Brightness slider when controls are visible, and restyle Quality/Speed/Lock/Loading/Error overlays to match.
   - *Tradeoffs:* Modifies ~1,500 lines of UI composables inside `PlayerActivity.kt`, so thorough Compose UI review and unit tests are needed, but avoids any visual mismatch.
2. **Option 2 (Declined): HUD-Only Skin**
   - *How:* Change only the top bar, center buttons, red seekbar, and bottom row while keeping the existing Apple Glass `PickerDialog` side drawers and `#0A84FF` highlights.
   - *Tradeoffs:* Smaller edit, but breaks the mockup's unified `Audio & Subtitles` button and leaves blue glass popups over a Netflix player.

## Architecture & Component Mapping (`PlayerActivity.kt`)
1. **Pure Logic Helpers (`PlayerUiRules`):**
   - `clampBrightnessFraction(fraction: Float): Float = fraction.coerceIn(0.02f, 1.0f)`
   - `formatNetflixTimeReadout(currentMs: Long, totalMs: Long, showRemaining: Boolean): String` (returns `remaining` `"MM:SS"` / `"H:MM:SS"` when `showRemaining && totalMs > 0L`, else `elapsed / total` `"MM:SS / MM:SS"`).
   - `formatPlayerTitleLine(title: String, epLabel: String): String` (returns `"$title · $epLabel"` when `epLabel` is non-blank and not already contained in `title`, else `title`).
   - `netflixBottomActionIds(hasNextEp: Boolean): List<String>` (returns `["speed", "lock", "quality", "audio_sub", "scale"]` + `"next_ep"` when `hasNextEp`).
   - Keep all existing `PlayerUiRules` functions and signatures untouched.
2. **State Updates in `PlayerActivity`:**
   - Replace `showAudioSheet` and `showSubSheet` with `showAudioSubSheet by mutableStateOf(false)`.
   - Default `showRemainingTime by mutableStateOf(true)` so the seekbar displays remaining time by default as shown in the mockup, while tapping toggles to elapsed/total.
   - Update `onBackPressedDispatcher`, `tryStartHold2x()`, and `sheetOpen` to check `showAudioSubSheet || showQualitySheet || showSpeedSheet`.
3. **Composable Structure:**
   - `NetflixTopBar`: Back arrow, centered `formatPlayerTitleLine(titleState, epLabel)` + compact quality pill (`4K HDR` or `activeQualityLabel`).
   - `NetflixBrightnessBar`: Left-edge interactive vertical brightness slider (`sun` icon + `pointerInput` vertical drag & tap updating `brightnessLevel` + `window.attributes.screenBrightness` via direct `setBrightnessFraction()`).
   - `NetflixCenterTransport`: Flat white `Skip10Icon(false)` + crisp `NetflixPlayPauseGlyph` + `Skip10Icon(true)`.
   - `NetflixSeekBar`: `#E50914` progress track + thumb + drag tooltip + clickable time readout.
   - `NetflixBottomBar`: `Speed`, `Lock`, `Quality`, `Audio & Subtitles`, `Fit / Fill`, and conditional `Next Ep`.
   - `NetflixAudioSubSheet`: 2-column Audio + Subtitles modal preserving `AudioBoostBar`, `SubtitleSyncBar`, multi-language Quality jump, and ExoPlayer/libVLC track switching.
   - `NetflixPickerSheet`: Shared dark Netflix sheet for `Quality` and `Playback Speed`.
   - Restyled `FloatingEpisodePrompts`, `NetflixVerticalGestureHud`, `NetflixLoadingOverlay`, `NetflixErrorDialog`, and `NetflixLockOverlay`.

## Left to the Builder
- Exact Compose spacing/dp measurements, vector icon stroke refinements, `PlayerUiStateTest.kt` test additions, running `gradlew.bat testDebugUnitTest` + `gradlew.bat assembleRelease`, and coordinating version bump/GitHub release once confirmed by the user.

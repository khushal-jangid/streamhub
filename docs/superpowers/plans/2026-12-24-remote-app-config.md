# Feature #10 — Remote App Notice & Force Update Control Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans (or subagent-driven-development) to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give the StreamHub administrator live remote control over Maintenance Mode, Force Update Gate, Home Announcement Banner, and Support/Telegram Link via Firestore `app_config/streamhub` managed in `StreamHubVIPAdmin` (local-only APK v1.4.0) and consumed safely by `StreamHub` (`v3.2.4` Android APK + OTA).

**Architecture:** `StreamHubVIPAdmin` authenticates via encrypted Service Account RS256 OAuth2 to `GET` and `PATCH`-upsert `app_config/streamhub` in Firebase Firestore (`streamhub-vip`). `StreamHub/app.py` (synced to `StreamHubAndroid/.../streamhub_app.py`) reads `app_config/streamhub` via Anonymous Auth + 60s cache with strict fail-open defaults on `403`/`404`/timeout, serving `/api/remote_config` to drive the maintenance overlay, force-update gate, dismissible announcement banner, and dynamic support/Telegram controls.

**Tech Stack:** Kotlin, Jetpack Compose, Material 3, HttpURLConnection, JUnit4 (in `StreamHubVIPAdmin`); Python 3.13, Vanilla JS/CSS/HTML, unittest, Gradle/Chaquopy (in `StreamHub` & `StreamHubAndroid`); Firebase Firestore Security Rules (`firestore.rules`).

**Spec:** [2026-12-24-remote-app-config-design.md](../specs/2026-12-24-remote-app-config-design.md)

## Global Constraints
- `StreamHubVIPAdmin` APK (`v1.4.0`, `versionCode = 5`) MUST remain strictly local — NEVER commit, push, or upload `StreamHubVIPAdmin` or its APK online.
- Do NOT modify, rebuild, or bump `StreamHub.exe` (`exe_version` remains `"3.2.0"`).
- `StreamHub/firestore.rules` MUST only be edited via the mandatory `firestore-rules-author` subagent, preserving all `vip_keys` (`max_devices <= 100000` + `isValidDeviceListAppend()`) rules.
- `StreamHub` client must fail open (`maintenance_enabled=False`, `force_update=False`, `banner_enabled=False`, `support_email="streamhub842@gmail.com"`) on `403`/`404`/timeout/malformed doc.
- Keep `StreamHubVIPAdmin` 4-tab bottom navigation (`Create`, `Keys`, `Reply`, `Vault`) intact; host App Control inside `Vault & Settings`.
- Reject unsafe URL schemes (allow `https://` / `http://` only for URLs; valid email for `support_email`).

## Review Focus
1. **Unpublished `firestore.rules` (`403 PERMISSION_DENIED`) or uninitialized doc (`404`):** Client `get_remote_app_config()` must fall back silently to defaults with no broken Home UI or modal lock.
2. **Unsafe URL schemes (`javascript:`, `file:`, `intent:`):** Both Kotlin validation (`RemoteAppConfigLogic`) and Python sanitization (`_sanitize_remote_http_url`) must strip/reject non-`http(s)` URLs before rendering or opening links.
3. **Force Update misfire on up-to-date users or empty target:** `force_update = true` must NOT lock users who already meet `min_apk_version_code` / `min_version`, nor lock anyone when both version floors are blank/zero.
4. **First-time write when `app_config/streamhub` does not exist:** `FirebaseAdminClient.saveRemoteAppConfig` must use Firestore REST `PATCH` upsert cleanly, and `getRemoteAppConfig` must treat `404` as clean defaults.
5. **PIN lock / vault wipe RAM hygiene:** `AdminViewModel.clearTransientSessionState` must wipe `remoteAppConfig` and loading/saving flags on lock/wipe.

---

### Task 1: Update Firestore Security Rules (`app_config/streamhub`)

**Files:**
- Modify: `C:\Users\choya\Music\bussines\all movies app\all movies app\StreamHub\StreamHub\firestore.rules`

**Interfaces:**
- Produces: `match /app_config/{docId}` (`allow get: if isAuthenticated() && docId == 'streamhub'; allow list, create, update, delete: if false;`) alongside existing `vip_keys/{keyCode}` rules.

- [ ] **Step 1:** Delegate authoring `StreamHub/firestore.rules` to `firestore-rules-author` subagent, preserving all existing `vip_keys` (`1..100000` + `isValidDeviceListAppend()`) rules and adding read-only `get` access on `app_config/streamhub` for authenticated clients.
- [ ] **Step 2:** Verify the resulting `firestore.rules` diff manually (`vip_keys` untouched, `app_config` only allows `get` when `isAuthenticated() && docId == 'streamhub'`).

---

### Task 2: `StreamHubVIPAdmin` Data Model, Validation, Encoding & Firestore Client

**Files:**
- Modify: `StreamHubVIPAdmin/app/src/main/kotlin/com/streamhub/vipadmin/model/VipModels.kt`
- Create: `StreamHubVIPAdmin/app/src/main/kotlin/com/streamhub/vipadmin/domain/RemoteAppConfigLogic.kt`
- Modify: `StreamHubVIPAdmin/app/src/main/kotlin/com/streamhub/vipadmin/data/FirestoreEncoding.kt`
- Modify: `StreamHubVIPAdmin/app/src/main/kotlin/com/streamhub/vipadmin/data/FirebaseAdminClient.kt`
- Modify: `StreamHubVIPAdmin/app/src/main/kotlin/com/streamhub/vipadmin/data/AuditLogStorage.kt`
- Test: `StreamHubVIPAdmin/app/src/test/kotlin/com/streamhub/vipadmin/FirebaseAdminClientTest.kt`

**Interfaces:**
- Produces: `RemoteAppConfig` data class, `RemoteAppConfigLogic.validateAndNormalize(RemoteAppConfig): Result<RemoteAppConfig>`, `FirestoreEncoding.decodeRemoteAppConfig(JSONObject)`, `FirestoreEncoding.buildRemoteAppConfigFields(RemoteAppConfig, String)`, `VipAdminRepository.getRemoteAppConfig(ServiceAccount): RemoteAppConfig`, `VipAdminRepository.saveRemoteAppConfig(ServiceAccount, RemoteAppConfig): RemoteAppConfig`, `AuditAction.UPDATE_APP_CONFIG`.

- [ ] **Step 1:** Add failing tests in `FirebaseAdminClientTest.kt` for `decodeRemoteAppConfig` / `buildRemoteAppConfigFields`, `RemoteAppConfigLogic` URL/email validation (`javascript:` rejection, `minApkVersionCode >= 0`), and `FirebaseAdminClient.getRemoteAppConfig` (200 & 404 default) + `saveRemoteAppConfig` (`PATCH` with `updateMask.fieldPaths`).
- [ ] **Step 2:** Run `gradlew.bat testDebugUnitTest --tests com.streamhub.vipadmin.FirebaseAdminClientTest` and confirm failure.
- [ ] **Step 3:** Implement `RemoteAppConfig`, `RemoteAppConfigLogic`, `FirestoreEncoding` helpers, `FirebaseAdminClient` methods, and `AuditAction.UPDATE_APP_CONFIG`.
- [ ] **Step 4:** Run `FirebaseAdminClientTest` and confirm PASS.

---

### Task 3: `StreamHubVIPAdmin` ViewModel, App Control UI & Local v1.4.0 APK

**Files:**
- Modify: `StreamHubVIPAdmin/app/src/main/kotlin/com/streamhub/vipadmin/ui/AdminViewModel.kt`
- Create: `StreamHubVIPAdmin/app/src/main/kotlin/com/streamhub/vipadmin/ui/screens/RemoteAppControlDialog.kt`
- Modify: `StreamHubVIPAdmin/app/src/main/kotlin/com/streamhub/vipadmin/ui/screens/VaultSettingsScreen.kt`
- Modify: `StreamHubVIPAdmin/app/src/main/kotlin/com/streamhub/vipadmin/MainActivity.kt`
- Modify: `StreamHubVIPAdmin/app/build.gradle.kts` (`versionCode = 5`, `versionName = "1.4.0"`)
- Test: `StreamHubVIPAdmin/app/src/test/kotlin/com/streamhub/vipadmin/AdminViewModelTest.kt`

**Interfaces:**
- Consumes: Task 2 `VipAdminRepository.getRemoteAppConfig` / `saveRemoteAppConfig`, `RemoteAppConfig`, `AuditAction.UPDATE_APP_CONFIG`.
- Produces: `AdminUiState.remoteAppConfig` / `isLoadingAppConfig` / `isSavingAppConfig`, `AdminViewModel.loadRemoteAppConfig()`, `AdminViewModel.saveRemoteAppConfig(RemoteAppConfig)`, `RemoteAppControlDialog`.

- [ ] **Step 1:** Add tests in `AdminViewModelTest.kt` (update `FakeVipAdminRepository`) covering `loadRemoteAppConfig`, `saveRemoteAppConfig` validation + Firestore save + audit log, and `clearSessionAndLock` wiping `remoteAppConfig` from RAM.
- [ ] **Step 2:** Implement `AdminViewModel` methods + `RemoteAppControlDialog` + `VaultSettingsScreen` Gold card + `MainActivity` wiring + `build.gradle.kts` version bump (`1.4.0`, `versionCode = 5`).
- [ ] **Step 3:** Run full `StreamHubVIPAdmin` `gradlew.bat testDebugUnitTest` + `gradlew.bat assembleRelease`, verify `StreamHubVIPAdmin-v1.4.0.apk` signature locally (do NOT push/upload online).

---

### Task 4: `StreamHub` Client Remote Config Reader, Overlays & Dynamic Support (`v3.2.4`)

**Files:**
- Modify: `StreamHub/app.py`
- Sync: `StreamHubAndroid/app/src/main/python/streamhub_app.py`
- Modify: `StreamHubAndroid/app/build.gradle.kts` (`versionCode = 46`, `versionName = "3.2.4"`)
- Test: `StreamHub/tests_fast_playback.py`

**Interfaces:**
- Consumes: Firestore `app_config/streamhub` schema (`maintenance_*`, `force_update`, `min_version`, `min_apk_version_code`, `banner_*`, `support_email`, `telegram_url`, `support_label`).
- Produces: `_sanitize_remote_http_url()`, `get_remote_app_config(force_refresh=False)`, `GET /api/remote_config`, `#remoteMaintenanceOverlay`, `#remoteForceUpdateOverlay`, `#remoteAnnouncementBanner`, and dynamic support/Telegram controls.

- [ ] **Step 1:** Add tests in `tests_fast_playback.py` covering `get_remote_app_config` (200 parsing, 403/404/timeout fail-open, `javascript:` URL rejection, 60s TTL cache + `force_refresh`), `GET /api/remote_config`, and presence of UI/JS hooks (`#remoteMaintenanceOverlay`, `#remoteForceUpdateOverlay`, `#remoteAnnouncementBanner`, `_applyRemoteAppConfig`).
- [ ] **Step 2:** Implement backend `get_remote_app_config()` + `/api/remote_config` + frontend overlays/banner/dynamic support bindings in `app.py`, bump `APP_VERSION = "3.2.4"`, update `test_support_email_updated_and_app_version_bumped` to `"3.2.4"`, and sync `streamhub_app.py` + `StreamHubAndroid/app/build.gradle.kts` (`versionCode = 46`, `versionName = "3.2.4"`).
- [ ] **Step 3:** Run Python tests (`tests_fast_playback.py`) to confirm PASS.

---

### Task 5: Build `StreamHub.apk` v3.2.4, Final Verification & Publish User Release

**Files:**
- Modify: `StreamHub/StreamHub.apk`, `StreamHub/dist/version.json`, `StreamHub/README.md`, `StreamHub/docs/index.html`

- [ ] **Step 1:** Run `StreamHubAndroid` `gradlew.bat testDebugUnitTest` and `gradlew.bat assembleRelease`, copy APK to `StreamHub/StreamHub.apk`, and verify signature with `apksigner`.
- [ ] **Step 2:** Update `dist/version.json` (`version = "3.2.4"`, `apk_version = "3.2.4"`, `min_apk_version_code = 44`, preserving `exe_version = "3.2.0"`), `README.md`, and `docs/index.html` with exact SHA-256 checksums and size.
- [ ] **Step 3:** Re-run `tests_fast_playback.py` verification suite (including `test_release_manifest_checksums_and_docs_match_artifacts`, `test_v311_android_apk_receives_ota_for_current_manifest`, `test_android_python_synced_with_app_py`, and all new remote config tests).
- [ ] **Step 4:** Commit & push ONLY `StreamHub` release files (`README.md`, `app.py`, `dist/version.json`, `docs/index.html`, `docs/superpowers/...`, `tests_fast_playback.py`, and confirm `StreamHubVIPAdmin` is NEVER pushed/uploaded) and publish GitHub Release `v3.2.4` (`StreamHub.apk`, `streamhub_app.py`, `version.json`, `coming_soon.json`).

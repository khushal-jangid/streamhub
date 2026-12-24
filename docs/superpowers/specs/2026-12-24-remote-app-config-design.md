# Feature #10 — Remote App Notice & Force Update Control Design

**Date:** 2026-12-24
**Projects:** `StreamHub` (`app.py`, `StreamHubAndroid`, `firestore.rules`) + `StreamHubVIPAdmin` (`com.streamhub.vipadmin`, local-only APK)
**Target Versions:**
- `StreamHub` Android App / OTA: `v3.2.4` (`versionCode = 46`, `min_apk_version_code = 44`) — published to GitHub Releases
- `StreamHubVIPAdmin`: `v1.4.0` (`versionCode = 5`) — **LOCAL BUILD ONLY (NEVER published/uploaded online)**
- `StreamHub.exe`: **Unchanged (`v3.2.0`)**

---

## 1. Intent & Why

Give the StreamHub administrator live remote control over user-facing app notices, maintenance lockouts, mandatory version gates, and support/Telegram links from the private `StreamHubVIPAdmin` phone app via Firebase Firestore (`app_config/streamhub`), without needing to ship a new client release whenever a notice, mirror alert, or support link changes.

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
- Add a remote configuration document `app_config/streamhub` in Firebase project `streamhub-vip` with 4 control groups:
  1. **Maintenance Mode:** `maintenance_enabled`, `maintenance_title`, `maintenance_message`
  2. **Force Update Gate:** `force_update`, `min_version`, `min_apk_version_code`, `force_update_message`, `update_url_override`
  3. **Home Announcement Banner:** `banner_enabled`, `banner_title`, `banner_message`, `banner_url`
  4. **Dynamic Support & Telegram Link:** `support_email`, `telegram_url`, `support_label`
- Update `StreamHub/firestore.rules` (via the mandatory `firestore-rules-author` subagent) to:
  - Preserve existing uncommitted `max_devices <= 100000` & `isValidDeviceListAppend()` rules for `vip_keys/{keyCode}`
  - Allow authenticated clients (`isAuthenticated()`) to `get` `app_config/streamhub` (`list`, `create`, `update`, `delete` strictly `false` for clients).
- Add a fail-open remote config reader (`get_remote_app_config()` + `/api/remote_config`) and UI overlays/bindings in `StreamHub/app.py` (synced to `StreamHubAndroid/.../streamhub_app.py`).
- Add a **Remote App Control** editor inside `StreamHubVIPAdmin` (`VaultSettingsScreen` -> dedicated editor sheet/dialog) keeping the existing compact 4-tab layout (`Create`, `Keys`, `Reply`, `Vault`).
- Publish **`StreamHub v3.2.4`** (Android APK + Instant OTA `streamhub_app.py` + `version.json` + `docs/index.html` + `README.md`) to `khushal-jangid/streamhub` on GitHub.
- Build **`StreamHubVIPAdmin-v1.4.0.apk`** locally ONLY.

### Non-Goals
- Do NOT rebuild or publish `StreamHub.exe`.
- Do NOT add background polling while `StreamHubVIPAdmin` is PIN-locked (`Vault` decrypts Service Account credentials in RAM only while unlocked).
- Do NOT add a 5th bottom-navigation tab in `StreamHubVIPAdmin` (per v1.3.0 design constraint: keep 4 tabs on narrow phones).

### Anti-Goals (Strict Constraints)
- **NEVER upload, commit, push, or publish `StreamHubVIPAdmin` APK or any `StreamHubVIPAdmin` release/secrets online.** `StreamHubVIPAdmin` stays strictly local on the user's PC/phone.
- **NEVER lock out StreamHub users when Firestore is unreachable or rules aren't published yet:** `403`, `404`, timeout, or invalid JSON MUST fail open silently to safe defaults (`maintenance_enabled = false`, `force_update = false`, `banner_enabled = false`, `support_email = "streamhub842@gmail.com"`).
- **NEVER allow `javascript:` or unsafe URL schemes** in `banner_url`, `telegram_url`, or `update_url_override` (validate `https://` / `http://` only, and `mailto:` or valid email for `support_email`).

---

## 3. Approaches Considered

1. **Selected — Firestore `app_config/streamhub` + Fail-Open Client Reader + `StreamHubVIPAdmin` Editor Card:**
   - Uses existing Service Account RS256 auth in `StreamHubVIPAdmin` and existing Anonymous Auth + `_firestore_request()` in `StreamHub/app.py`.
   - Changes take effect in seconds on app launch/resume without GitHub CDN cache lag (`raw.githubusercontent.com` ~5 min TTL) or manual JSON commits.
2. **Declined — GitHub `version.json`-only flags:**
   - Requires manual commit/push on desktop and cannot be toggled from `StreamHubVIPAdmin` on the phone.
3. **Declined — Adding a 5th bottom tab in `StreamHubVIPAdmin`:**
   - Previously rejected in v1.3.0 spec because 5 bottom tabs cramp narrow screens; placing a Gold-accented "Remote App Control" card at the top of `Vault & Settings` opening a full-screen editor dialog keeps navigation clean.

---

## 4. Architecture & Schema

### A. Firestore Document (`app_config/streamhub`)
| Field | Firestore Type | Default | Constraints |
| :--- | :--- | :--- | :--- |
| `maintenance_enabled` | `booleanValue` | `false` | Boolean |
| `maintenance_title` | `stringValue` | `"Scheduled Maintenance"` | Trimmed, max 120 chars |
| `maintenance_message` | `stringValue` | `""` | Trimmed, max 600 chars |
| `force_update` | `booleanValue` | `false` | Boolean |
| `min_version` | `stringValue` | `""` | Semver e.g. `"3.2.4"`, max 24 chars |
| `min_apk_version_code` | `integerValue` | `0` | `>= 0` (`0` = disabled) |
| `force_update_message` | `stringValue` | `""` | Trimmed, max 500 chars |
| `update_url_override` | `stringValue` | `""` | Optional `https://` / `http://`, max 500 chars |
| `banner_enabled` | `booleanValue` | `false` | Boolean |
| `banner_title` | `stringValue` | `""` | Trimmed, max 100 chars |
| `banner_message` | `stringValue` | `""` | Trimmed, max 300 chars |
| `banner_url` | `stringValue` | `""` | Optional `https://` / `http://`, max 500 chars |
| `support_email` | `stringValue` | `"streamhub842@gmail.com"` | Email, max 120 chars |
| `telegram_url` | `stringValue` | `""` | Optional `https://` / `http://` (e.g. `https://t.me/...`), max 300 chars |
| `support_label` | `stringValue` | `""` | Optional CTA label, max 80 chars |
| `updated_at` | `timestampValue` | server write time | RFC 3339 UTC timestamp |

### B. `StreamHub/firestore.rules`
- Match `/app_config/{docId}`:
  - `allow get: if isAuthenticated() && docId == 'streamhub';`
  - `allow list, create, update, delete: if false;`
- Retain all existing `vip_keys/{keyCode}` rules (including `max_devices <= 100000` and `isValidDeviceListAppend()`).
- Note: User must manually paste/publish the updated `firestore.rules` in Firebase Console (`streamhub-vip`) for live Firestore reads on `app_config/streamhub` and `max_devices > 5` keys to take effect. Until then, client `StreamHub` fails open cleanly.

### C. `StreamHub/app.py` + `StreamHubAndroid/.../streamhub_app.py` (`v3.2.4`)
- **Backend:**
  - `get_remote_app_config(force_refresh=False)` with 60s in-memory cache + thread lock.
  - Uses `_firebase_ensure_token()` + `_firestore_request("GET", f"{FIREBASE_FIRESTORE_BASE}/app_config/streamhub", id_token=...)` (short 4s timeout, single retry on `401` token refresh).
  - Decodes fields safely, sanitizes URLs (`_sanitize_http_url()` allowing only `http://` and `https://`), and on any error returns fail-open defaults (`source: "fallback"`).
  - Expose `GET /api/remote_config` (`?refresh=1` supported).
- **Frontend UI & JS (`DOMContentLoaded` + `__shOnAppResume`):**
  - Fetch `/api/remote_config` non-blockingly on launch and on resume (when stale > 60s).
  - **1. Maintenance Overlay (`#remoteMaintenanceOverlay`):** Shown whenever `maintenance_enabled === true`. Covers app content with title, message, dynamic support/Telegram link (`support_label || 'Telegram / Support'` when `telegram_url` is set), and "Retry" button (`/api/remote_config?refresh=1`).
  - **2. Force Update Overlay (`#remoteForceUpdateOverlay`):**
    - On **Android (`isAndroidApp()`)**: shown when `force_update === true` AND `((min_apk_version_code > 0 && cur_apk_code < min_apk_version_code) || (min_version && _compareSemver(currentVer, min_version) < 0))`.
    - On **Desktop / Python (`!isAndroidApp()`)**: since `StreamHub.exe` remains at `v3.2.0` during Android-only releases, Desktop only triggers Force Update if `force_update === true && min_version && _compareSemver(currentVer, min_version) < 0` AND either `update_url_override` is non-empty OR `pendingUpdateInfo` reports a newer Desktop EXE (`update_available && download_url`). Otherwise Desktop users are never locked out by an Android version bump.
    - **CTA Precedence (avoiding OTA infinite loop):**
      1. If `update_url_override` is non-empty (`http://`/`https://`), open `update_url_override` directly (`StreamHubAndroid.openExternalUrl` or new tab).
      2. Else on Android: if `pendingUpdateInfo` is not yet fetched, await `/api/check_update`; compute `needsApkReinstall = (min_apk_version_code > 0 && cur_apk_code < min_apk_version_code)`. If `!needsApkReinstall && pendingUpdateInfo.ota_supported && pendingUpdateInfo.py_download_url`, run `applyOtaPyUpdateNow`; else if `pendingUpdateInfo.apk_download_url`, run `applyAndroidApkUpdateNow`; else open `https://github.com/khushal-jangid/streamhub/releases/latest`.
      3. Else on Desktop: if `pendingUpdateInfo && pendingUpdateInfo.update_available && pendingUpdateInfo.download_url`, trigger `applyAppUpdateNow()`; else open `update_url_override` or GitHub releases.
  - **3. Home Announcement Banner (`#remoteAnnouncementBanner`):** Shown at top of `<main class="app-shell">` when `banner_enabled === true` and `(banner_title || banner_message)` is non-empty, unless dismissed for that exact `(banner_title + "|" + banner_message + "|" + banner_url)` signature in `localStorage`. Includes optional `Open` button if `banner_url` is valid `http(s)`.
  - **4. Dynamic Support / Telegram Link:** Updates `VIP_PURCHASE_EMAIL`, `#vipSupportMailLink`, VIP step instructions, and renders a button in the VIP modal & Maintenance/Force Update cards using `support_label || 'Telegram / Support'` when `telegram_url` is configured (and if `telegram_url` is blank while `support_label` is non-empty, uses `"${support_label} (${support_email})"` on `#vipSupportMailLink`).

### D. `StreamHubVIPAdmin` (`v1.4.0`, `versionCode = 5`, Local APK Only)
- `VipModels.kt`: `RemoteAppConfig` data class.
- `FirestoreEncoding.kt`: `decodeRemoteAppConfig(docJson)` & `buildRemoteAppConfigFields(config, updatedAtIso)`.
- `FirebaseAdminClient.kt` (`VipAdminRepository`):
  - `getRemoteAppConfig(sa)`: `GET .../app_config/streamhub` (`404` returns default `RemoteAppConfig()`; non-200/404 throws `FirebaseApiException`).
  - `saveRemoteAppConfig(sa, config)`: `PATCH .../app_config/streamhub` (Firestore REST `PATCH` upserts the document cleanly with explicit `updateMask.fieldPaths`!).
- `AuditLogStorage.kt`: add `AuditAction.UPDATE_APP_CONFIG`.
- `AdminViewModel.kt`: state fields (`remoteAppConfig`, `isLoadingAppConfig`, `isSavingAppConfig`), `loadRemoteAppConfig()`, `saveRemoteAppConfig(config)`.
- `VaultSettingsScreen.kt` + `RemoteAppControlDialog.kt`:
  - Gold-accented card near the top of `Vault & Settings`: **"Remote App Control (Notice / Force Update)"** -> opens full-screen modal dialog with:
    - Live Sync ("Reload") button
    - 4 collapsible/clean cards: Maintenance Mode, Force Update Gate, Home Announcement Banner, Support & Telegram Link
    - "Save & Publish Live" button + inline validation (URL scheme check, `min_apk_version_code >= 0`, `support_email` non-blank).

---

## 5. Verification Plan
- **Android `StreamHubVIPAdmin`:** Run `gradlew.bat testDebugUnitTest` (new tests for `FirestoreEncoding` `app_config` encode/decode, `FirebaseAdminClient` GET/404/PATCH, and `AdminViewModel` save + audit log) + `gradlew.bat assembleRelease` -> local `StreamHubVIPAdmin-v1.4.0.apk` verified with `apksigner` (`NEVER` pushed/uploaded).
- **Android `StreamHub` + Python:** Run `gradlew.bat testDebugUnitTest` + `gradlew.bat assembleRelease` (`StreamHub.apk` `v3.2.4`, `versionCode = 46`, `min_apk_version_code = 44`) + Python unit tests in `tests_fast_playback.py` (testing `get_remote_app_config` 200/403/404/timeout fail-open, URL sanitization, `/api/remote_config`, frontend UI tokens, `version.json`/`docs/index.html` checksum sync).
- **Publish Only User App:** Commit & push `StreamHub` (`main`) and publish `StreamHub v3.2.4` release to `khushal-jangid/streamhub` (verifying `StreamHubVIPAdmin` is completely excluded from any git push or GitHub release).

## 6. Left to the Builder
- Exact Compose spacing/typography polish in `RemoteAppControlDialog.kt`, exact JS modal markup/CSS matching Apple Glass tokens in `app.py`, and publishing only `StreamHub v3.2.4` online while keeping `StreamHubVIPAdmin-v1.4.0.apk` local.

# StreamHub UPI Checkout, Orders Alerts & Reinstall Auto-Restore Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver Stitch-matched in-app UPI Checkout, Family Plans (`1 | 3 | 5` devices), Remote Pricing/Offers/UPI config, `< 3 Days` Home Renewal Banner, Hybrid `ANDROID_ID` + Google Password Manager auto-restore on `StreamHub` Android, and an `Orders` tab + 15m/25s alerts + 1-tap Approve/Reject in local `StreamHubVIPAdmin`.

**Architecture:** `StreamHub/app.py` (synced to `StreamHubAndroid/.../streamhub_app.py`) hosts the Python VIP/checkout engine and localhost WebView UI, while `StreamHubAndroid` (`MainActivity.kt` + `AndroidManifest.xml`) provides `openUpiApp` and `CredentialManager` (`CreatePasswordRequest` / `GetPasswordOption`) bridges. `StreamHubVIPAdmin` reads/writes `app_config/streamhub`, `payment_requests`, `utr_claims`, and `vip_keys` via Service Account OAuth2 REST calls and monitors pending orders via `OrderAlertWorker` (15m) + optional `LiveOrderAlertService` (25s).

**Tech Stack:** Python 3.13 (`http.server`, `urllib`, `unittest`), HTML/CSS/Vanilla JS, Kotlin + Jetpack Compose + Material 3 + WorkManager + `androidx.credentials` (`1.5.0`), Firebase Firestore REST v1 (`streamhub-vip`).

**Spec:** [2026-12-24-upi-checkout-orders-passwordmgr-design.md](file:///C:/Users/choya/Music/bussines/all%20movies%20app/all%20movies%20app/StreamHub/StreamHub/docs/superpowers/specs/2026-12-24-upi-checkout-orders-passwordmgr-design.md)

## Global Constraints

- **DO NOT touch or rebuild `StreamHub.exe` (`v3.2.0`)**: Only build/publish Android APK + OTA (`publish_release.ps1 -ApkOnly`). Windows EXE binary and `exe_version`/`sha256` in `dist/version.json` stay untouched.
- **Keep `StreamHubVIPAdmin` strictly local**: Never upload/publish `StreamHubVIPAdmin` APK online. Preserve existing uncommitted `v1.4.1` (`versionCode = 6`) Remote App Control edits on `feat/vip-admin-android`.
- **No unrelated code edits**: Do not modify movie scrapers, `PlayerActivity`/LibVLC/ExoPlayer, debrid, or offline downloads.
- **`firestore.rules` authoring**: Must be delegated to `firestore-rules-author` subagent and published manually by owner in Firebase Console (`streamhub-vip`) before public `v4.0.4` release.
- **Deterministic pricing formula**: `((base_price * pct) + 50) // 100` where `pct` is `100` (1 device), `family_3_pct` (`100..500`, default `150`), or `family_5_pct` (`100..800`, default `200`).
- **4-Field order gate**: `buyer_name` (trimmed `2..80` chars), `buyer_phone` (`^[0-9]{10}$`), `buyer_email` (`5..120` chars valid email), `utr` (`^[0-9]{12}$`).

## Review Focus

- **Partial/non-digit Phone or UTR paste**: Pasting `"+91 98765-43210"` or `"UTR 4359 1284 7102"` into fields — UI strips non-digits cleanly (`10` / `12` cap) and server rejects non-exact `^[0-9]{10}$` / `^[0-9]{12}$` cleanly with HTTP `400`.
- **Double-tap Approve race in `StreamHubVIPAdmin`**: Tapping Approve twice or concurrently must only issue 1 VIP key (`actionBusyOrderId` guard + precondition `status == "pending"`).
- **Duplicate UTR submission**: Submitting the same 12-digit UTR twice across orders fails atomically via `utr_claims/{utr}` `exists=false` precondition and returns clear user-facing duplicate error.
- **Stale/revoked `device_bindings` on reinstall**: If admin revoked/expired/unbound the stored key, cold-start restore silently ignores/clears the binding without crashing or unlocking VIP.
- **`CredentialManager` cancel / missing Play Services**: User cancelling Google Password Manager sheet or running on a device without GMS must gracefully fall back to manual key entry/checkout without errors.

---

### Task 1: Author `firestore.rules` via `firestore-rules-author`

**Files:**
- Modify: `StreamHub/StreamHub/firestore.rules`

**Interfaces:**
- Produces Firestore security rules for: `vip_keys/{keyCode}`, `app_config/streamhub`, `payment_requests/{orderId}`, `utr_claims/{utr}`, and `device_bindings/{deviceId}`.

- [ ] **Step 1: Delegate rules update to `firestore-rules-author`**
  Invoke `firestore-rules-author` subagent with the exact schema and invariants from Spec Section 4 (`payment_requests`, `utr_claims`, `device_bindings` checking `vip_keys` bind + `revoked == false`, and preserving existing `vip_keys` & `app_config/streamhub` rules).
- [ ] **Step 2: Review updated `firestore.rules`**
  Verify `payment_requests` validates `status == 'pending'`, `issued_key == null`, `admin_note == null`, `buyer_phone` 10 digits, `utr` 12 digits, `max_devices in [1,3,5]`, `allow get` owner-only (`uid == request.auth.uid`), `allow list, update, delete: if false`; verify `utr_claims` is write-once (`create` only); verify `device_bindings` validates `vip_keys` membership.

---

### Task 2: `StreamHubVIPAdmin` — Extended Remote Pricing/UPI, Order Models & Repository

**Files:**
- Modify: `StreamHubVIPAdmin/app/src/main/kotlin/com/streamhub/vipadmin/model/VipModels.kt`
- Modify: `StreamHubVIPAdmin/app/src/main/kotlin/com/streamhub/vipadmin/domain/RemoteAppConfigLogic.kt`
- Create: `StreamHubVIPAdmin/app/src/main/kotlin/com/streamhub/vipadmin/domain/PaymentOrderLogic.kt`
- Modify: `StreamHubVIPAdmin/app/src/main/kotlin/com/streamhub/vipadmin/data/FirestoreEncoding.kt`
- Modify: `StreamHubVIPAdmin/app/src/main/kotlin/com/streamhub/vipadmin/data/FirebaseAdminClient.kt`
- Modify: `StreamHubVIPAdmin/app/src/main/kotlin/com/streamhub/vipadmin/data/AuditLogStorage.kt`
- Modify: `StreamHubVIPAdmin/app/src/test/kotlin/com/streamhub/vipadmin/FirebaseAdminClientTest.kt`

**Interfaces:**
- Produces in `VipModels.kt`: `OrderStatus` (`PENDING`, `APPROVED`, `REJECTED`), `PaymentOrderItem`, extended `RemoteAppConfig` (`upiId`, `upiPayeeName`, `offerEnabled`, `offerBadge`, `price15dInr`..`price1yInr`, `mrp15dInr`..`mrp1yInr`, `family3Pct`, `family5Pct`), `computeEffectivePriceInr(baseInr, maxDevices, family3Pct, family5Pct)`.
- Produces in `VipAdminRepository` / `FirebaseAdminClient`:
  - `suspend fun listPaymentOrders(sa: ServiceAccount): List<PaymentOrderItem>`
  - `suspend fun approvePaymentOrder(sa: ServiceAccount, order: PaymentOrderItem, customNote: String? = null): VipKeyItem`
  - `suspend fun rejectPaymentOrder(sa: ServiceAccount, orderId: String, utr: String, reason: String, allowRetry: Boolean)`
- Produces in `AuditAction`: `ORDER_APPROVED`, `ORDER_REJECTED`.

- [ ] **Step 1: Add failing JVM tests in `FirebaseAdminClientTest.kt`**
  Test decoding/encoding extended `RemoteAppConfig` pricing/UPI fields, `RemoteAppConfigLogic.validateAndNormalize` bounds (invalid UPI, invalid `%` multipliers), `PaymentOrderLogic` duplicate UTR detection across orders + key labels, `listPaymentOrders`, atomic `approvePaymentOrder` `:commit` (`vip_keys` create + `payment_requests` patch), and `rejectPaymentOrder` (with/without `utr_claims` delete).
- [ ] **Step 2: Run `./gradlew.bat testDebugUnitTest --tests "*.FirebaseAdminClientTest"` to verify failure**
- [ ] **Step 3: Implement models, encoding, validation, and `FirebaseAdminClient` order endpoints**
- [ ] **Step 4: Re-run `FirebaseAdminClientTest` and verify PASS**

---

### Task 3: `StreamHubVIPAdmin` — Orders Tab UI, Remote Pricing UI, 15m Worker & 25s Live Alerts

**Files:**
- Modify: `StreamHubVIPAdmin/app/src/main/AndroidManifest.xml`
- Modify: `StreamHubVIPAdmin/app/src/main/kotlin/com/streamhub/vipadmin/ui/AdminViewModel.kt`
- Modify: `StreamHubVIPAdmin/app/src/main/kotlin/com/streamhub/vipadmin/ui/components/VipComponents.kt`
- Create: `StreamHubVIPAdmin/app/src/main/kotlin/com/streamhub/vipadmin/ui/screens/OrdersScreen.kt`
- Modify: `StreamHubVIPAdmin/app/src/main/kotlin/com/streamhub/vipadmin/ui/screens/RemoteAppControlDialog.kt`
- Modify: `StreamHubVIPAdmin/app/src/main/kotlin/com/streamhub/vipadmin/ui/screens/VaultSettingsScreen.kt`
- Create: `StreamHubVIPAdmin/app/src/main/kotlin/com/streamhub/vipadmin/notifications/OrderAlertStorage.kt`
- Create: `StreamHubVIPAdmin/app/src/main/kotlin/com/streamhub/vipadmin/notifications/OrderAlertWorker.kt`
- Create: `StreamHubVIPAdmin/app/src/main/kotlin/com/streamhub/vipadmin/notifications/LiveOrderAlertService.kt`
- Modify: `StreamHubVIPAdmin/app/src/main/kotlin/com/streamhub/vipadmin/MainActivity.kt`
- Modify: `StreamHubVIPAdmin/app/src/test/kotlin/com/streamhub/vipadmin/AdminViewModelTest.kt`

**Interfaces:**
- `MainTab.ORDERS` rendered first or alongside existing tabs in `VipBottomNavBar` with live pending badge count.
- `OrdersScreen` matching Stitch `final_4.png` (App Live/Maint chip, `Pending / Today ₹ / Active Keys` metrics, filter chips, order cards with Buyer Name, `+91` Phone, Email, 12-digit UTR + `Unique UTR ✓` / `Duplicate UTR!` badge, Device ID, 1-tap `Approve & Issue Key`, `Reject` dialog with `"Allow retry"` checkbox, and `"Live Alerts (25s)"` toggle).
- `OrderAlertWorker` (15m `PeriodicWorkRequest`) & `LiveOrderAlertService` (`foregroundServiceType="dataSync"`, 25s poll) sharing `OrderAlertNotifier` helper (FIFO 500 dedupe, `BigTextStyle` showing Name, Phone, Email, UTR, Plan, ₹Amount, tap opens `MainTab.ORDERS` after PIN/Biometric unlock).

- [ ] **Step 1: Add failing tests in `AdminViewModelTest.kt`**
  Test `approveOrder` double-tap idempotency (`actionBusyOrderId` blocks second concurrent call, creates key once), `rejectOrder`, order filter tabs, `OrderAlertStorage` FIFO dedupe, and `RemoteAppControlDialog` pricing roundtrip.
- [ ] **Step 2: Run `./gradlew.bat testDebugUnitTest --tests "*.AdminViewModelTest"` to verify failure**
- [ ] **Step 3: Implement `OrdersScreen`, `RemoteAppControlDialog` pricing/UPI section, `OrderAlertWorker`, `LiveOrderAlertService`, `AdminViewModel`, and `MainActivity` wiring**
- [ ] **Step 4: Run full `StreamHubVIPAdmin` test suite (`./gradlew.bat testDebugUnitTest`) and verify all tests PASS**

---

### Task 4: `StreamHub/app.py` — Backend Checkout, Pricing, `utr_claims`, Polling & `device_bindings` Restore

**Files:**
- Modify: `StreamHub/StreamHub/app.py` (extended `app_config` decoding, checkout validation & Firestore `:commit`, order status GET, `device_bindings` upsert + startup auto-restore, HTTP routes)
- Modify: `StreamHub/StreamHub/tests_fast_playback.py` (new `VipCheckoutAndRestoreTests`)

**Interfaces:**
- Produces in `app.py`:
  - `compute_vip_plan_price_inr(base_price: int, max_devices: int, remote_cfg: dict) -> int`
  - `validate_upi_order_payload(body: dict) -> tuple[dict | None, str]`
  - `submit_vip_order(body: dict) -> dict` (exposed at `POST /api/vip/submit_order`)
  - `get_vip_order_status(order_id: str) -> dict` (exposed at `GET /api/vip/order_status?order_id=...`)
  - `restore_vip_from_device_binding() -> dict` (runs on cold boot when `vip_session` empty, also callable at `POST /api/vip/restore_device`)
  - Extended `activate_vip_key(raw_key)` upserts `device_bindings/{deviceId}` on Android/when `STREAMHUB_DEVICE_ID` present.
  - Extended `get_vip_status()` includes `pending_order`, `expires_epoch`, and computed pricing/UPI config from `get_remote_app_config()`.

- [ ] **Step 1: Write failing Python unit tests in `tests_fast_playback.py`**
  Cover: (a) 4-field validation rejecting short name, non-10-digit phone, bad email, non-12-digit UTR; (b) deterministic family pricing `150%` & `200%`; (c) atomic `:commit` duplicate UTR `409` / `ALREADY_EXISTS` friendly error; (d) `get_vip_order_status` auto-activating when order becomes `approved`; (e) `restore_vip_from_device_binding` restoring active key and safely ignoring revoked/expired key.
- [ ] **Step 2: Run `python -m unittest tests_fast_playback.VipCheckoutAndRestoreTests` to verify failure**
- [ ] **Step 3: Implement checkout, order polling, `device_bindings`, and routes in `StreamHub/app.py`**
- [ ] **Step 4: Run `VipCheckoutAndRestoreTests` and verify PASS**

---

### Task 5: `StreamHubAndroid` — UPI App Deep-Links & Google Password Manager (`CredentialManager`)

**Files:**
- Modify: `StreamHubAndroid/gradle/libs.versions.toml`
- Modify: `StreamHubAndroid/app/build.gradle.kts`
- Modify: `StreamHubAndroid/app/src/main/AndroidManifest.xml`
- Modify: `StreamHubAndroid/app/src/main/kotlin/com/streamhub/app/MainActivity.kt`

**Interfaces:**
- `AndroidBridge.openUpiApp(upiUri: String, targetPackage: String)`
- `AndroidBridge.saveVipCredential(accountLabel: String, vipKey: String)`
- `AndroidBridge.requestSavedVipCredential()` (delivers result via `window.__shOnSavedVipCredential(key)` on UI thread)

- [ ] **Step 1: Add `androidx.credentials` dependencies & UPI `<queries>` in `AndroidManifest.xml`**
  Add `androidx.credentials:credentials:1.5.0` and `androidx.credentials:credentials-play-services-auth:1.5.0` in `libs.versions.toml` + `app/build.gradle.kts`; add `upi` scheme & `com.google.android.apps.nbu.paisa.user`, `com.phonepe.app`, `net.one97.paytm` `<queries>`.
- [ ] **Step 2: Implement `openUpiApp`, `saveVipCredential`, and `requestSavedVipCredential` in `MainActivity.kt`**
  Use `lifecycleScope.launch` with `CredentialManager.create(this@MainActivity)` and handle `CreateCredentialCancellationException` / `GetCredentialCancellationException` / `NoCredentialException` / missing Play Services gracefully without crash or error spam.
- [ ] **Step 3: Run `./gradlew.bat testDebugUnitTest compileReleaseKotlin` in `StreamHubAndroid` to verify clean compilation and JVM tests**

---

### Task 6: `StreamHub/app.py` — Stitch Frontend UI (`VIP Access`, `Instant UPI Checkout`, `<3d` Renewal Banner)

**Files:**
- Modify: `StreamHub/StreamHub/app.py` (CSS, Home renewal banner HTML/JS, `#vipUnlockModal` Step 1 + Step 2 Checkout + inline QR generator + 4-field live validation counters + auto-polling + CredentialManager hooks)

- [ ] **Step 1: Add Home `< 3 Days` Expiry Renewal Banner (`final_3.png`)**
  Render `#vipExpiryBanner` above `#remoteAnnouncementBanner` when `vipState.active && 0 < remaining_sec < 259200`, showing dynamic remaining days/hours and `Renew` button opening `#vipUnlockModal`.
- [ ] **Step 2: Upgrade `#vipUnlockModal` Step 1 (`final_1.png`)**
  Add top offer badge (`offer_enabled && offer_badge`), segmented `1 Device | 3 Devices | 5 Devices` selector recalculating plan card prices and strike-through MRPs, `Pay ₹{amount} via UPI Instantly` CTA, and `Restore Saved Key` button.
- [ ] **Step 3: Implement `#vipUnlockModal` Step 2 (`v3_checkout.png`)**
  Add self-contained offline JS QR matrix SVG encoder for `upi://pay`, Copy UPI button, GPay/PhonePe/Paytm buttons calling `AndroidBridge.openUpiApp`, 4 required inputs with live `10/10 ✓` phone & `12/12 ✓` UTR badges, strict disabled submit gate, awaiting-approval 5s polling loop auto-activating key + triggering `saveVipCredential`, and boot-time CredentialManager fallback hook `window.__shOnSavedVipCredential`.
- [ ] **Step 4: Verify `app.py` syntax & HTML/JS template integrity via Python tests**

---

### Task 7: Full Verification, Local Builds & Release Gate

- [ ] **Step 1: Run full `StreamHub` Python test suite (`python tests_fast_playback.py`)**
  Expected: all tests PASS (0 errors, 0 failures).
- [ ] **Step 2: Sync `app.py` -> `streamhub_app.py`, bump `versionName = "4.0.4"` & `versionCode = 51` in `StreamHubAndroid/app/build.gradle.kts`, run `StreamHubAndroid` `./gradlew.bat testDebugUnitTest assembleRelease` and verify `apksigner`**
  Verify `StreamHub.exe` is NOT touched or rebuilt.
- [ ] **Step 3: Run `StreamHubVIPAdmin` `./gradlew.bat testDebugUnitTest assembleRelease` and verify local R8 signed APK**
  Keep `StreamHubVIPAdmin` APK strictly local (`StreamHubVIPAdmin-v1.5.0.apk`, NEVER upload/publish online).
- [ ] **Step 4: Confirm user published `firestore.rules` in Firebase Console (`streamhub-vip`) + `maintenance_enabled` is OFF, then run `publish_release.ps1 -ApkOnly` to ship `StreamHub v4.0.4` to users**

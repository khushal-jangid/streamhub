# StreamHub In-App UPI Checkout, Orders Alerts & Reinstall Auto-Restore Design

**Date:** 2026-12-24  
**Scope:** `StreamHub` Android (`app.py`, `StreamHubAndroid`), `StreamHubVIPAdmin` (local APK), and `StreamHub/firestore.rules`  
**Visual Reference:** Stitch Project `6026636357918379380` (`final_1.png`, `v3_checkout.png`, `final_3.png`, `final_4.png`)

---

## 1. Intent & Why

Currently, StreamHub Android users buy VIP passes through a `mailto:` link, and the admin manually checks email, copies details, and creates keys in `StreamHubVIPAdmin`. Deleting and reinstalling the Android APK also drops the local `vip_session` in `streamhub_config.json`, forcing users to find and re-type their key.

This design replaces manual email ordering on Android with:
1. An in-app **Family Plan selector (`1 | 3 | 5` Devices)** + **Remote Pricing/Offer/UPI Config** controlled from `StreamHubVIPAdmin`.
2. **Instant UPI Checkout** (dynamic QR + GPay/PhonePe/Paytm deep links + strict 4-field payment proof form) that automatically unlocks VIP as soon as the admin approves in `StreamHubVIPAdmin`.
3. **Admin Incoming Order Tab & Notifications** (`WorkManager` 15-min background check + optional foreground **Live Order Alerts** 25s polling toggle, `₹0` Firebase Spark plan).
4. **`< 3 Days` Expiry Renewal Banner** on StreamHub Home.
5. **Hybrid Delete/Reinstall VIP Auto-Restore** combining zero-tap `ANDROID_ID` (`device_bindings`) with 1-tap Google Password Manager (`CredentialManager`).

---

## 2. Goals, Non-Goals & Strict Constraints

### Goals
- End-to-end in-app UPI order submission -> Admin notification + 1-tap Approve/Reject -> auto-activation of issued VIP key in StreamHub Android.
- Strict client + backend + Firestore rules validation blocking submission unless all 4 buyer fields are valid.
- Duplicate 12-digit UTR protection enforced server-side (`utr_claims/{utr}`) and flagged visually in `StreamHubVIPAdmin`.
- Dynamic multi-device pricing (`1`, `3`, `5` devices), strike-through MRP offers, offer badge, and dynamic UPI ID/payee name controlled via `app_config/streamhub`.
- Automatic VIP restore on reinstall via `device_bindings/{deviceId}` (zero-tap on same device) and `CredentialManager` (1-tap cross-device/factory-reset).

### Non-Goals & Hard Constraints
- **DO NOT touch or rebuild `StreamHub.exe` (`v3.2.0`)**: Only publish Android APK + OTA (`publish_release.ps1 -ApkOnly`). Windows EXE binary and `exe_version`/`sha256` in `dist/version.json` stay untouched. (Because `publish_release.ps1 -ApkOnly` copies `StreamHub/app.py` -> `StreamHubAndroid/app/src/main/python/streamhub_app.py`, checkout/VIP edits go in `app.py` with Android-safe guards and zero Windows-breaking changes.)
- **Keep `StreamHubVIPAdmin` strictly local**: Never upload/publish `StreamHubVIPAdmin` APK to GitHub Releases or any public URL. Preserve existing uncommitted `v1.4.1` (`versionCode = 6`) Remote App Control edits on `feat/vip-admin-android`.
- **No unrelated code edits**: Do not modify movie scrapers, player engines (`PlayerActivity`, LibVLC, ExoPlayer), debrid, or offline download pipelines.
- **`firestore.rules` authoring**: Must be delegated to `firestore-rules-author` subagent and published manually by the owner in Firebase Console (`streamhub-vip`) before live testing.
- **Pre-release reminder**: Verify `app_config/streamhub.maintenance_enabled` is `false` before release QA.

---

## 3. Approaches Considered

### 3.1 Admin Order Notification Delivery
| Option | How It Works | Trade-offs | Choice |
|---|---|---|---|
| **A. Hybrid Spark Poll (`WorkManager` 15m + Optional Foreground Live Alerts 25s)** | `OrderAlertWorker` checks Firestore every 15 min when idle; optional user toggle starts a `dataSync` foreground service polling every 25s for near-instant order alerts. | Zero Blaze billing (`₹0`), works while app closed, fast mode when actively selling; requires persistent low-priority notification while Live toggle is ON. | **Picked (1A)** |
| **B. `WorkManager` 15m + App-Open Sync Only** | Polls every 15m via OS job scheduler and on app launch. | Lowest battery impact, but up to 15 min delay when user expects instant unlock after UPI payment. | Rejected |
| **C. Cloud Functions + FCM Push** | Triggers push on `payment_requests` create. | Sub-second push, but requires Firebase Blaze billing + external server code. | Ruled out |

### 3.2 Delete/Reinstall VIP Auto-Restore
| Option | How It Works | Trade-offs | Choice |
|---|---|---|---|
| **A. Hybrid (`ANDROID_ID` `device_bindings` + Google Password Manager)** | On key activation, write `device_bindings/{deviceId}` and prompt `CredentialManager` `CreatePasswordRequest(buyerId, vipKey)`. Reinstall tries `device_bindings` silently first, then offers `GetPasswordOption` 1-tap. | Zero-tap on same device + survives factory reset / new phone via Google account. | **Picked (2A)** |
| **B. `ANDROID_ID` `device_bindings` Only** | Restores solely by `STREAMHUB_DEVICE_ID` lookup. | Simpler, but fails after factory reset or switching phones. | Rejected |

---

## 4. Firestore Schema & Security Rules (`streamhub-vip`)

### 4.1 `app_config/streamhub` (Extended Fields)
Extends existing `RemoteAppConfig` (`maintenance_*`, `force_update`, `min_version`, `min_apk_version_code`, `force_update_message`, `update_url_override`, `banner_*`, `support_email`, `telegram_url`, `support_label`, `updated_at`) with optional fields (all fallback cleanly to defaults when absent):

| Field | Type | Default / Bounds | Purpose |
|---|---|---|---|
| `upi_id` | `string` | `"7303354598.wallet@phonepe"`, max 120 | Dynamic payee VPA for QR & `upi://pay` |
| `upi_payee_name` | `string` | `"StreamHub VIP"`, max 80 | Payee display name (`pn=`) in UPI URI |
| `offer_enabled` | `bool` | `false` | Toggles top offer pill & strike-through pricing |
| `offer_badge` | `string` | `""` (e.g. `"SAVE UP TO 30%"`), max 40 | Offer pill text on VIP Access screen |
| `price_15d_inr` | `int` | `29` (`1..100000`) | Active 1-device INR price for `15d` |
| `price_30d_inr` | `int` | `49` (`1..100000`) | Active 1-device INR price for `30d` |
| `price_3m_inr` | `int` | `119` (`1..100000`) | Active 1-device INR price for `3m` |
| `price_6m_inr` | `int` | `199` (`1..100000`) | Active 1-device INR price for `6m` |
| `price_1y_inr` | `int` | `349` (`1..100000`) | Active 1-device INR price for `1y` |
| `mrp_15d_inr` | `int` | `0` (`0..100000`) | Optional 1-device strike-through MRP (`0` hides) |
| `mrp_30d_inr` | `int` | `0` (`0..100000`) | Optional 1-device strike-through MRP |
| `mrp_3m_inr` | `int` | `0` (`0..100000`) | Optional 1-device strike-through MRP |
| `mrp_6m_inr` | `int` | `0` (`0..100000`) | Optional 1-device strike-through MRP |
| `mrp_1y_inr` | `int` | `0` (`0..100000`) | Optional 1-device strike-through MRP |
| `family_3_pct` | `int` | `150` (`100..500`) | 3-device multiplier % (`150` = 1.5x; e.g. `₹199` -> `₹299`) |
| `family_5_pct` | `int` | `200` (`100..800`) | 5-device multiplier % (`200` = 2.0x; e.g. `₹199` -> `₹398`) |

**Deterministic Price Formula (Client, Python, & Kotlin):**
```
effective_price(base_price, devices, family_3_pct, family_5_pct):
  pct = 100 if devices == 1 else (family_3_pct if devices == 3 else family_5_pct)
  return ((base_price * pct) + 50) // 100
```
Same formula applies to `mrp_*` when `mrp > base_price`. `StreamHub` client validates submitted `amount_inr` against fresh `get_remote_app_config(force_refresh=True)`.

### 4.2 `payment_requests/{orderId}`
Document ID format: `ORD-<epoch_ms>-<6hex>` (`12..48` chars, `[A-Za-z0-9_-]+`).

| Field | Type | Validation / Mutability |
|---|---|---|
| `order_id` | `string` | Required, equals `{orderId}`, immutable |
| `uid` | `string` | Required, equals `request.auth.uid`, immutable |
| `buyer_name` | `string` | Required, trimmed `2..80` chars |
| `buyer_phone` | `string` | Required, exact 10 ASCII digits `^[0-9]{10}$` |
| `buyer_email` | `string` | Required, `5..120` chars matching email regex |
| `utr` | `string` | Required, exact 12 ASCII digits `^[0-9]{12}$` |
| `plan_id` | `string` | Required, in `['15d','30d','3m','6m','1y']` |
| `plan_name` | `string` | Required, `1..60` chars |
| `duration_seconds` | `int` | Required, `1..315360000` |
| `max_devices` | `int` | Required, in `[1, 3, 5]` |
| `allow_4k` | `bool` | Required |
| `allow_download` | `bool` | Required |
| `amount_inr` | `int` | Required, `1..100000` |
| `upi_id` | `string` | Required, `3..120` chars |
| `device_id` | `string` | Required, `1..128` chars |
| `status` | `string` | Must be `"pending"` on create; admin transitions to `"approved"` or `"rejected"` |
| `issued_key` | `string \| null` | Must be `null` on create; admin sets generated key code on approval |
| `admin_note` | `string \| null` | Must be `null` on create; optional reason string (max 300) on reject |
| `created_at` | `timestamp` | Must equal `request.time` on create |
| `updated_at` | `timestamp` | Must equal `request.time` on create; updated by admin |

**Client Rules (`payment_requests/{orderId}`):**
- `allow create`: `isAuthenticated()` + strict field whitelist + all regex/bound checks above + `status == 'pending'`, `issued_key == null`, `admin_note == null`, `uid == request.auth.uid`, `created_at == request.time`, `updated_at == request.time`.
- `allow get`: `isAuthenticated() && resource.data.uid == request.auth.uid` (buyer polls own order status only).
- `allow list, update, delete`: `false` (Service Account Admin SDK bypasses client rules).

### 4.3 `utr_claims/{utr}` (Server-Side Duplicate UTR Guard)
Document ID: exact 12-digit `utr` (`^[0-9]{12}$`).
- Fields: `{ utr, order_id, uid, created_at }` (`created_at == request.time`, `uid == request.auth.uid`).
- Client `POST :commit` atomically writes both `utr_claims/{utr}` (`currentDocument: { exists: false }`) and `payment_requests/{orderId}`. Duplicate UTR immediately fails with `ALREADY_EXISTS` without exposing existing orders.
- **Rules:** `allow create: if isAuthenticated() && ...` (`utr == utr`, `utr.matches('^[0-9]{12}$')`); `allow get, list, update, delete: if false`.
- Admin `Reject` optionally deletes `utr_claims/{utr}` only if Admin checks "Allow buyer retry with same UTR" (default leaves claim locked if fake/spam UTR, or admin deletes claim on genuine typo rejection).

### 4.4 `device_bindings/{deviceId}` (Zero-Tap Same-Phone Reinstall Restore)
Document ID: `STREAMHUB_DEVICE_ID` (`sha256("sh_vip_" + ANDROID_ID)[:24]`, already deterministic per signing key in `StreamHubApplication.kt`).
- Fields: `{ device_id (== deviceId), vip_code (6..40 chars), uid (== request.auth.uid), updated_at (== request.time) }`.
- **Rules:**
  - `allow get`: `isAuthenticated()`
  - `allow create, update`: `isAuthenticated()`, strict schema & `updated_at == request.time`, AND verifies `get(/databases/$(database)/documents/vip_keys/$(request.resource.data.vip_code)).data.device_ids.hasAny([deviceId])` and `revoked == false` (prevents poisoning another device's binding).
  - `allow list, delete`: `false`.

---

## 5. Architecture & Component Changes

### 5.1 StreamHub Android (`app.py` + `StreamHubAndroid`)
1. **VIP Access Screen (`#vipUnlockModal` Step 1 — matches `final_1.png`):**
   - Top-right Offer Pill (visible when `offer_enabled && offer_badge`).
   - Segmented Device Selector: `1 Device` | `3 Devices (FAMILY PACK)` | `5 Devices` (updates `selectedMaxDevicesUi`, dynamically recalculates card prices & strike-through MRPs from `remoteAppConfig`).
   - 5 Plan cards (`15d`, `30d`, `3m`, `6m`, `1y`) preserving current entitlement rules (`<=1M` HD, `3M` + Offline Downloads, `6M/1Y` + 4K HDR/Vault).
   - Main CTA: `Pay ₹{amount} via UPI Instantly` -> transitions modal to Checkout Step 2.
   - Secondary actions: `Already have a VIP Key? Activate Now` + `Restore Saved Key` button (triggers Google Password Manager).
2. **Instant UPI Checkout (`#vipUnlockModal` Step 2 — matches `v3_checkout.png`):**
   - Plan summary pill: `<Plan Name> • <1|3|5> Device(s) • ₹<amount>`.
   - **Self-contained JS QR Generator** (inline minimal QR matrix SVG/Canvas encoder — works offline inside localhost WebView with zero external CDN requests) rendering `upi://pay?pa=...&pn=...&am=...&cu=INR&tn=...`.
   - Copy UPI ID pill + 3 buttons (`GPay`, `PhonePe`, `Paytm`) invoking `AndroidBridge.openUpiApp(upiUri, packageName)` (`com.google.android.apps.nbu.paisa.user`, `com.phonepe.app`, `net.one97.paytm`, with chooser fallback if missing). Add `<queries>` entries in `StreamHubAndroid/AndroidManifest.xml` for `upi://pay` and those 3 packages.
   - **4 Required Inputs with live counters:**
     - Full Name (`>= 2` chars after trim)
     - Phone Number (`+91 • Fixed 10 Digits`, numeric filter, `maxlength="10"`, `X/10` -> `10/10 ✓`)
     - Email Address (regex validated)
     - 12-Digit UTR / Ref Number (numeric filter, `maxlength="12"`, `X/12` -> `12/12 ✓`)
   - Submit button (`Submit Request & Auto-Unlock VIP`) remains disabled until all 4 pass.
   - `POST /api/vip/submit_order`: re-validates all 4 fields, validates plan/devices against `get_remote_app_config(force_refresh=True)`, runs atomic `:commit` (`utr_claims/{utr}` + `payment_requests/{orderId}`), saves `pending_vip_order` (`order_id`, `buyer_name`, `buyer_email`) in `streamhub_config.json`, switches UI into live awaiting-approval banner with 5s polling (`GET /api/vip/order_status`).
   - On `status == "approved"` + `issued_key`: auto-calls `activate_vip_key(issued_key)` -> upserts `device_bindings/{deviceId}` -> calls `AndroidBridge.saveVipCredential(buyerNameOrEmail, issued_key)` -> clears `pending_vip_order` -> unlocks VIP & shows toast. On `rejected`, displays `admin_note` and allows re-submission.
3. **`< 3 Days` Expiry Renewal Banner (Home — matches `final_3.png`):**
   - Rendered below top navbar on Home when `vipState.active && 0 < remaining_sec < 259200`.
   - Displays dynamic countdown (`VIP Expiring in 2 Days — Renew...` / `X Hours`) + `Renew` button opening `#vipUnlockModal`. Dismissible per `sessionStorage` (`sh_dismissed_renewal_<code_day>`); returns next app launch while still `< 3` days.
4. **Reinstall Auto-Restore Combo:**
   - **Layer 1 (Zero-Tap Same-Phone):** Inside `_vip_load_persisted_once()` / cold startup when `vip_session` is missing and `STREAMHUB_DEVICE_ID` is set, background thread fetches `device_bindings/{deviceId}`. If `vip_code` exists and is valid, calls `activate_vip_key(vip_code)` silently and pushes updated `/api/vip/status` to UI on boot/poll.
   - **Layer 2 (1-Tap Google Password Manager):** Add `androidx.credentials:credentials:1.5.0` and `androidx.credentials:credentials-play-services-auth:1.5.0` to `StreamHubAndroid/gradle/libs.versions.toml` + `app/build.gradle.kts`. Add `AndroidBridge.saveVipCredential(idLabel, vipKey)` and `AndroidBridge.requestSavedVipCredential()` in `MainActivity.kt` calling `window.__shOnSavedVipCredential(key)`. Note: `CreatePasswordRequest` / `GetPasswordOption` scope automatically to `com.streamhub.app` + release signing SHA-256 (`BE:A0:CD:21:...`) in Google Password Manager without requiring `assetlinks.json`. Trigger `requestSavedVipCredential()` automatically once if cold boot finds app locked after `device_bindings` check returns empty, or manually via `Restore Saved Key` button.
   - Manual `submitVipKey()` also calls `saveVipCredential("StreamHub VIP (${deviceId.take(6)})", code)` after successful activation.

### 5.2 `StreamHubVIPAdmin` (Local Android APK)
1. **Bottom Navigation (`VipBottomNavBar`):** Add `Orders` tab (`MainTab.ORDERS`) with live pending count badge alongside `Create`, `Keys`, `Reply`, `Vault`.
2. **Orders Tab (`OrdersScreen.kt` — matches `final_4.png`):**
   - Header showing live/maintenance pill + 3 summary tiles (`Pending`, `Today ₹`, `Active Keys`).
   - Filter chips: `Pending`, `Approved`, `Rejected`, `All`.
   - Order cards displaying: Plan + Family Device Count + 4K tag, `₹amount`, relative time, **Full Name**, **+91 Phone (10 digits)**, **Email**, **12-digit UTR** + `Unique UTR ✓` / `Duplicate UTR!` badge (cross-checked against all orders & key labels), and `Device ID`.
   - **1-Tap `Approve & Issue Key`**: checks order is still `"pending"`, calls `VipKeyLogic.generateCode(...)`, runs Firestore `:commit` creating `vip_keys/{code}` (with `label = "Order: ${buyerName} | UTR:${utr}"`, `max_devices = order.maxDevices`, `price_inr = order.amountInr`) AND patching `payment_requests/{orderId}` (`status="approved"`, `issued_key=code`, `updated_at=now`) atomically; logs `AuditAction.ORDER_APPROVED`.
   - **`Reject`**: opens quick reason dialog (with optional `"Allow buyer UTR retry"` checkbox deleting `utr_claims/{utr}` if checked), patches `status="rejected"` + `admin_note`, logs `AuditAction.ORDER_REJECTED`.
3. **Order Alerts (`Approach 1A`):**
   - Separate notification channel `incoming_vip_orders` (`IMPORTANCE_HIGH`).
   - `OrderAlertStateStorage` (SharedPreferences tracking `orderAlertsEnabled`, `liveAlertsEnabled`, and `notifiedOrderIds` FIFO capped at 500 so duplicate notifications aren't posted).
   - `OrderAlertWorker` (`WorkManager` 15-min periodic check with `NetworkType.CONNECTED`): decrypts `sa_vault.bin` via `VaultManager` (Keystore AES-256-GCM works in background without `setUserAuthenticationRequired`), fetches `payment_requests` (`status == "pending"`), posts expanded `BigTextStyle` notifications containing **Buyer Name, +91 Phone, Email, 12-digit UTR, Plan & ₹Amount**. Tapping opens `MainActivity` (`EXTRA_OPEN_ORDERS_TAB` + `EXTRA_ORDER_ID`), requiring normal PIN/Biometric unlock before revealing `OrdersScreen` and scrolling to that order.
   - Optional foreground **Live Order Alerts** toggle in Orders/Vault header starting `LiveOrderAlertService` (`foregroundServiceType="dataSync"`, `POST_NOTIFICATIONS` + `FOREGROUND_SERVICE` + `FOREGROUND_SERVICE_DATA_SYNC` in `StreamHubVIPAdmin/AndroidManifest.xml`), polling `payment_requests` every 25s while enabled.
4. **Remote Pricing, Offers & UPI Editor (`RemoteAppControlDialog.kt`):**
   - Extend `RemoteAppConfig`, `RemoteAppConfigLogic`, `FirestoreEncoding`, and `RemoteAppControlDialog` (preserving existing `v1.4.1` Maintenance/Force Update/Banner/Support controls) with section for **UPI ID, Payee Name, Offer Toggle/Badge, 5 Plan Prices & MRPs, and 3-Device / 5-Device Multipliers (%)**.

---

## 6. Verification Strategy

1. **StreamHub Python & Android Unit Tests:**
   - Extend `tests_fast_playback.py` (or targeted checkout unit suite) covering 4-field validation, deterministic family plan pricing math, duplicate UTR error handling, `device_bindings` lookup/restore logic, and `app_config` extended decoding.
   - Kotlin JVM tests in `StreamHubAndroid`: Gradle `:app:testDebugUnitTest`.
   - Build & sign `StreamHub.apk` via `publish_release.ps1 -ApkOnly` (after user publishes `firestore.rules` and confirms release ready), verifying `StreamHub.exe` in `dist/version.json` stays untouched at `3.2.0`.
2. **`StreamHubVIPAdmin` Local Verification:**
   - Kotlin JVM tests covering `OrdersScreen`/ViewModel approve/reject atomic `:commit`, duplicate UTR detection, `RemoteAppConfigLogic` pricing/UPI validation, `OrderAlertWorker` dedupe/notification gating, and `AuditAction` extensions (`./gradlew.bat testDebugUnitTest`).
   - Build local signed R8 release APK (`./gradlew.bat assembleRelease`), verify with `apksigner`, and keep strictly local (never uploaded/published online).
3. **End-to-End Smoke Checklist (On Device after manual `firestore.rules` publish):**
   - Edit UPI ID & `SAVE UP TO 30%` offer in `StreamHubVIPAdmin` -> reflects immediately in StreamHub `VIP Access` screen.
   - Select `3 Devices`, test 4-field gate disables submit until valid, submit UPI order -> `StreamHubVIPAdmin` notifies with Name/Phone/Email/UTR -> tap `Approve & Issue Key` -> StreamHub auto-activates key within 5s and prompts Google Password Manager save.
   - Uninstall & reinstall `StreamHub.apk` -> zero-tap restores via `device_bindings`; test `Restore Saved Key` via Google Password Manager.

# StreamHub

**Direct 4K Cinema App for Android & Windows** — Stream movies and web series in 4K UHD / 1080p / 720p with instant seeking, multi-audio track switching, private offline downloads, and built-in GitHub auto-updates.

🌐 **Download Website:** https://khushal-jangid.github.io/streamhub/  
📦 **Latest Releases:** https://github.com/khushal-jangid/streamhub/releases/latest  
📧 **Support & VIP Keys:** [streamhub842@gmail.com](mailto:streamhub842@gmail.com)

---

## 📱 App UI Screenshots

<table>
  <tr>
    <td align="center"><b>Home &amp; Trending</b></td>
    <td align="center"><b>Movie &amp; Series Details</b></td>
    <td align="center"><b>4K Cinema Vault</b></td>
  </tr>
  <tr>
    <td align="center"><img src="docs/screenshots/01-home-screen.png" width="240" alt="StreamHub Home Screen" /></td>
    <td align="center"><img src="docs/screenshots/02-movie-details.png" width="240" alt="StreamHub Movie Details" /></td>
    <td align="center"><img src="docs/screenshots/03-4k-cinema-vault.png" width="240" alt="StreamHub 4K Cinema Vault" /></td>
  </tr>
</table>

<table>
  <tr>
    <td align="center"><b>VIP Plans &amp; Access</b></td>
    <td align="center"><b>Settings &amp; Auto-Updates</b></td>
  </tr>
  <tr>
    <td align="center"><img src="docs/screenshots/04-vip-plans.png" width="240" alt="StreamHub VIP Plans" /></td>
    <td align="center"><img src="docs/screenshots/05-settings-and-updates.png" width="240" alt="StreamHub Settings and Auto-Updates" /></td>
  </tr>
</table>

---

## ✨ Key Features

- **Parallel 4K & HD Streaming:** Multi-connection range streaming (capped at 16 sockets for single-host R2 and 20 for multi-host R2) with rolling lookahead prefetch and zero byte-0 abort storms on resume.
- **7-Day Free Trial (HD) & VIP Access:** New devices automatically get a 7-day HD/1080p free trial backed by write-once Firestore rules; VIP plans unlock Offline Downloads (3M+) and 4K UHD (6M+/1Y).
- **4K Cinema Vault:** Dedicated 2160p HDR & series catalog with quality, size, and language filters.
- **Hybrid Cinema Player (ExoPlayer Media3 + libVLC Fallback):** Safe MediaCodec default queueing, zero forced display refresh-rate switches, deeper 3.5s/4.5s 4K startup buffering, sustained-stutter-only libVLC fallback, Pinch-to-Zoom, Hold-for-2x Speed, multi-audio switching, online subtitles + live sync, 100%–200% audio boost, Skip Intro, and Up Next countdown.
- **Private Offline Downloads:** Multi-connection background downloader with live notification progress, pause/resume, storage limits, and `.nomedia` isolation so your phone gallery stays clean.
- **In-App GitHub Auto-Updater & Instant OTA:** Automatically checks for new Android APK / OTA Python updates on launch and resume with SHA-256 verification before installation.

---

## 🚀 What's New in `v13`

- **Full Stitch Feature Parity (`7889375013919166202`):** Added dedicated Red Rounded **`Playback & Quality`** page (`Auto/4K/1080p/720p`, `ExoPlayer HW / LibVLC / Auto` wired to `PlayerActivity`, `Buffer Mode` scaling `Fast Start / Balanced / Smooth 4K`, `Wi-Fi Only 4K`, `Auto-switch Mirror`, `Auto-Play Next`, `Auto-Skip Intro`), **`Audio & Subtitles`** page (language chips, `Dialogue Boost`, `Night Volume Normalization`, live subtitle preview + size/style/auto-load), **`Alerts & Safety`** page (notification prefs, `Kids 4-Digit PIN`, content rating `U`–`A 18+`, Google Passwords toggle, `Clear Watch History`), and upgraded **`Updates & Diagnostics`** page (live `Run Speed Test` Mbps, real `Cache MB` + `Clear` incl. WebView cache, `Telegram Support`, `Report Playback Issue`, `Share Debug Logs`, `Copy Device ID`, `Privacy Policy`).
- **Plans & Orders Polish:** Added `Free Trial • 7 Days • ₹0` reference card (`✓/✕` list) inside VIP Plans, real **Payment History** cards (`Pending` / `Approved`) under Redeem Key, and `Lock / Sign Out` footer inside Settings.
- **Includes `v12` Fixes:** Clean Matte Black + Cinema Red Rounded UI (`#0D0D0F` / `#16161A` / `#E50914`), persisted theme migration, full tactile motion + native `HapticFeedbackConstants` + `PlayerActivity` enter/exit transitions, `android:largeHeap="true"`, and `v9`–`v10` (`55.6 Mbps`) 4K engine.

---

## ⬇️ Download

| Platform | Version | Package | Link |
| :--- | :--- | :--- | :--- |
| **Android (8.0+)** | `v13` | `StreamHub.apk` | [Download APK](https://github.com/khushal-jangid/streamhub/releases/download/v13/StreamHub.apk) |
| **Windows PC (10/11 64-bit)** | `v3.2.0` | `StreamHub.exe` | [Download EXE](https://github.com/khushal-jangid/streamhub/releases/download/v3.2.0/StreamHub.exe) |

> `v13` (`versionCode = 62`) requires installing the full **`StreamHub.apk`** for native player/buffer/cache/share hooks. Releases follow simple major numbering (`v5`–`v13`…).

---

## 🛠️ Running Locally from Source (PC)

1. Install **Python 3.8+** (with `Add Python to PATH` checked).
2. Double-click `run.bat` (or run `python app.py`) — opens `http://localhost:5050`.
3. To stop the local server, run `stop_server.bat`.

---

## 📩 Support

For help or VIP access keys, contact **[streamhub842@gmail.com](mailto:streamhub842@gmail.com)**.

## ☕ Support the Project

If you enjoy using **StreamHub**, buying me a coffee helps keep the app and servers running!

<div align="center">

<a href="https://www.buymeacoffee.com/khushaljangid"><img src="https://img.buymeacoffee.com/button-api/?text=Buy%20me%20a%20coffee&emoji=%E2%98%95&slug=khushaljangid&button_colour=FFDD00&font_colour=000000&font_family=Cookie&outline_colour=000000&coffee_colour=ffffff" alt="Buy me a coffee" /></a>

<a href="https://www.buymeacoffee.com/khushaljangid"><img src="https://img.shields.io/badge/Support%20me%20on%20Buy%20me%20a%20coffee!-5F7FFF?style=for-the-badge&logo=buy-me-a-coffee&logoColor=white" alt="Support me on Buy me a coffee!" /></a>

<a href="https://www.buymeacoffee.com/khushaljangid"><img src="docs/screenshots/bmc-qr.png" width="200" alt="Buy Me A Coffee QR code" /></a>

*Scan the QR code or click the button above.*

</div>

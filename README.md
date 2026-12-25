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

## 🚀 What's New in `v8`

- **Fixed Resume Jitter (`app.py`):** Skips launching 16–20 byte-0 R2 prefetch threads when resuming past `2s` (`&resume=1`), eliminating the 36-socket abort/reconnect storm on resume, and gently ramps initial resume prefetch.
- **Fixed Android APK Jitter (`PlayerActivity.kt`):** Removed `.forceEnableMediaCodecAsynchronousQueueing()`, disabled forced display refresh-rate switching (`VIDEO_CHANGE_FRAME_RATE_STRATEGY_OFF`), raised 4K startup buffering (`forPlaybackMs = 3.5s`, LibVLC default `4.5s` without `--drop-late-frames`), and tightened auto LibVLC handoff (`>= 30` frames or `3` bursts, `4s` post-seek grace).
- **Includes `v5`–`v7` Fixes:** 7-Day Free Trial (HD), TBOX hidden `application/x-zip` detection & slow-ZIP fallback, R2 `350 KB/s` downgrade fix, HLS HTTP/1.1 `Connection: close` & truncation guard, shutdown-only `force_abort`, and Android `_DiskRingCache` flash I/O disabled.

---

## ⬇️ Download

| Platform | Version | Package | Link |
| :--- | :--- | :--- | :--- |
| **Android (8.0+)** | `v8` | `StreamHub.apk` | [Download APK](https://github.com/khushal-jangid/streamhub/releases/download/v8/StreamHub.apk) |
| **Windows PC (10/11 64-bit)** | `v3.2.0` | `StreamHub.exe` | [Download EXE](https://github.com/khushal-jangid/streamhub/releases/download/v3.2.0/StreamHub.exe) |

> Android `v4.0.9+` users receive **Instant OTA** for engine updates, while `v8` also ships a **fresh `StreamHub.apk`** for the native player (`PlayerActivity.kt`) fixes. Releases now follow simple major numbering (`v5`, `v6`, `v7`, `v8`…).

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

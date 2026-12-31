#!/usr/bin/env python3
"""StreamHub Automated Link-Health Audit (runs via GitHub Actions every 6h or locally)."""
import json
import os
import sys
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import app  # noqa: E402


def _audit_category(label, items, limit, stats, hosts, broken):
    for m in (items or [])[:limit]:
        title = str(m.get("title") or "")[:60]
        url = str(m.get("permalink") or "")
        stats["total"] += 1
        d = app.parse_movie_details(url, decode_gm=True)
        if not d or not d.get("success"):
            err = str((d or {}).get("error") or "parse_failed")[:90]
            stats["broken"] += 1
            stats["parse_fail"] += 1
            broken.append((label, title, f"PARSE_FAIL: {err}"))
            continue
        if d.get("is_series"):
            qs = d.get("qualities") or []
            eps = [e for s in (d.get("seasons") or []) for e in (s.get("episodes") or [])]
            if not qs and not eps:
                stats["broken"] += 1
                broken.append((label, title, "NO_LINKS"))
                continue
            target = qs[0]["link"] if qs else eps[0]["link"]
        else:
            # Test the full post URL so auto-fallback across qualities is audited realistically
            target = url
        r = app.resolve_hubcloud(target)
        if r and r.get("success"):
            stats["ok"] += 1
            su = str(r.get("stream_url") or "")
            if su:
                hosts[urllib.parse.urlparse(su).netloc.lower()] += 1
        else:
            err = str((r or {}).get("error") or "resolve_failed")[:90]
            stats["broken"] += 1
            if "buzz" in err.lower() or "403" in err:
                stats["buzz_403"] += 1
            broken.append((label, title, err))


def _send_telegram(text):
    tok = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    if not tok or not chat:
        print("[Telegram] Secrets not configured — skipping Telegram alert.")
        return
    api = f"https://api.telegram.org/bot{tok}/sendMessage"
    payload = json.dumps({
        "chat_id": chat,
        "text": text[:3900],
        "disable_web_page_preview": True,
    }).encode("utf-8")
    req = urllib.request.Request(api, data=payload, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            print(f"[Telegram] Sent alert (HTTP {resp.status})")
    except Exception as ex:
        print(f"[Telegram] Send warning: {ex}")


def main():
    stats = Counter()
    hosts = Counter()
    broken = []
    categories = [
        ("Home Latest", lambda: app.get_latest_hdhub4u_movies(page=1, category=""), 6),
        ("South Movies", lambda: app.get_latest_hdhub4u_movies(page=1, category="south-hindi-movies"), 6),
        ("Web Series", lambda: app.get_latest_hdhub4u_movies(page=1, category="web-series"), 5),
        ("4K Vault", lambda: app.get_latest_4k_movies(page=1), 5),
    ]
    for label, fetcher, lim in categories:
        try:
            _audit_category(label, fetcher(), lim, stats, hosts, broken)
        except Exception as ex:
            broken.append((label, "<category>", f"FETCH_ERR: {ex}"))
            stats["broken"] += 1

    tot = stats["total"] or 1
    pct = (stats["ok"] * 100) // tot
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        f"## StreamHub Link-Health Audit ({ts})",
        f"- **Checked:** {stats['total']} | **Working:** {stats['ok']} ({pct}%) | **Broken:** {stats['broken']}",
        f"- **Top Hosts:** `{dict(hosts)}`",
    ]
    if broken:
        lines.append("\n### Broken / Expired Links")
        for cat, title, err in broken[:15]:
            lines.append(f"- **{cat}** — {title}: `{err}`")
    report_md = "\n".join(lines)
    print(report_md)

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as sf:
            sf.write(report_md + "\n")

    # Alert Telegram if broken ratio >= 20% or 3+ broken items
    if stats["broken"] >= 3 or (stats["total"] > 0 and pct < 80):
        tg_lines = [
            f"⚠️ StreamHub Link-Health Alert ({ts})",
            f"✅ Working: {stats['ok']}/{stats['total']} ({pct}%)",
            f"❌ Broken: {stats['broken']}",
        ]
        for cat, title, err in broken[:6]:
            tg_lines.append(f"• [{cat}] {title}\n  ↳ {err[:80]}")
        _send_telegram("\n".join(tg_lines))


if __name__ == "__main__":
    main()

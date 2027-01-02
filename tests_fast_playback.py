import http.server
import socketserver
import json
import os
import tempfile
import threading
import time
import unittest
from unittest import mock

import app


class _CountingRangeHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def handle(self):
        self.server.connection_count += 1
        try:
            super().handle()
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, OSError):
            pass

    def do_GET(self):
        self.server.request_count += 1
        path = self.path.split("?", 1)[0]

        if path == "/close-after-one":
            body = b"0123456789abcdef" * 1024
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            if self.server.request_count == 1:
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/bad-200":
            body = b"BAD200" * 1024
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/master.m3u8":
            pl = "\n".join([
                "#EXTM3U",
                "#EXT-X-TARGETDURATION:10",
                "#EXTINF:10.0,",
                f"http://127.0.0.1:{self.server.server_port}/seg0.ts",
                "#EXTINF:10.0,",
                f"http://127.0.0.1:{self.server.server_port}/seg1.ts",
                "#EXTINF:10.0,",
                f"http://127.0.0.1:{self.server.server_port}/seg2.ts",
                "#EXTINF:10.0,",
                f"http://127.0.0.1:{self.server.server_port}/seg3.ts",
                "#EXT-X-ENDLIST",
            ]).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/vnd.apple.mpegurl")
            self.send_header("Content-Length", str(len(pl)))
            self.end_headers()
            self.wfile.write(pl)
            return

        if path.startswith("/seg") and path.endswith(".ts"):
            body = (path.encode("utf-8") * 512)
            self.send_response(200)
            self.send_header("Content-Type", "video/MP2T")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/post-movie/":
            gm1 = f"http://127.0.0.1:{self.server.server_port}/gm-slow-1"
            hc1 = "https://hubcloud.mov/drive/fast123"
            html = (
                "<html><head><title>Fast Test Movie 2026</title></head><body><main>"
                f'<a href="{hc1}">1080p Fast Direct [1.8 GB]</a>'
                f'<a href="https://greenmotors.club/test1">720p GreenMotors [900 MB]</a>'
                "</main></body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        payload = self.server.media_bytes
        total = len(payload)
        rng = self.headers.get("Range", "")
        if rng.startswith("bytes="):
            spec = rng[6:].split(",")[0]
            s_part, e_part = spec.split("-", 1)
            start = int(s_part) if s_part else 0
            end = int(e_part) if e_part else total - 1
            end = min(end, total - 1)
            chunk = payload[start:end + 1]
            self.send_response(206)
            self.send_header("Content-Type", "video/x-matroska")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            self.send_header("Content-Length", str(len(chunk)))
            self.end_headers()
            self.wfile.write(chunk)
            return

        self.send_response(200)
        self.send_header("Content-Type", "video/x-matroska")
        self.send_header("Content-Length", str(total))
        self.end_headers()
        self.wfile.write(payload)


class _TestServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, media_bytes=b""):
        self.connection_count = 0
        self.request_count = 0
        self.media_bytes = media_bytes
        super().__init__(("127.0.0.1", 0), _CountingRangeHandler)


class FastBackendResolutionTests(unittest.TestCase):
    def test_http_pool_reuses_keepalive_connection(self):
        srv = _TestServer(media_bytes=b"A" * 65536)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            url = f"http://127.0.0.1:{srv.server_port}/video.mkv"
            for i in range(3):
                resp, st = app.open_upstream_range(url, range_hdr=f"bytes={i*16}-{i*16+15}", timeout=4)
                with resp:
                    self.assertEqual(st, 206)
                    data = resp.read()
                    self.assertEqual(len(data), 16)
            self.assertEqual(srv.request_count, 3)
            self.assertEqual(srv.connection_count, 1, "Expected keep-alive socket reuse across consecutive range requests")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_http_pool_recovers_from_closed_connection(self):
        srv = _TestServer()
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            url = f"http://127.0.0.1:{srv.server_port}/close-after-one"
            r1, st1 = app.open_upstream_range(url, timeout=4)
            with r1:
                self.assertEqual(st1, 200)
                b1 = r1.read()
                self.assertEqual(len(b1), 16384)
            r2, st2 = app.open_upstream_range(url, timeout=4)
            with r2:
                self.assertEqual(st2, 200)
                b2 = r2.read()
                self.assertEqual(len(b2), 16384)
            self.assertEqual(srv.request_count, 2)
            self.assertEqual(srv.connection_count, 2)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_post_html_cache_reused_and_lazy_greenmotors(self):
        srv = _TestServer()
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            url = f"http://127.0.0.1:{srv.server_port}/post-movie/"
            app._POST_VALID_CACHE.clear()
            with app._DETAILS_CACHE_LOCK:
                app._DETAILS_CACHE.clear()

            def _slow_gm(_u):
                time.sleep(3.0)
                return "https://hubcloud.mov/drive/gm999"

            with mock.patch.object(app, "decode_greenmotors", side_effect=_slow_gm):
                ok = app._check_post_has_links({"permalink": url})
                self.assertTrue(ok)
                t0 = time.monotonic()
                details = app.parse_movie_details(url, decode_gm=False)
                dt = time.monotonic() - t0

            self.assertTrue(details.get("success"))
            self.assertGreaterEqual(len(details.get("qualities") or []), 2)
            self.assertEqual(srv.request_count, 1, "parse_movie_details should reuse HTML cached by _check_post_has_links")
            self.assertLess(dt, 0.5, "decode_gm=False should not block on slow greenmotors decoding")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_resolve_hubcloud_returns_early_on_fast_mirror(self):
        fake_html = """
        <html><head><title>Fast Movie.mkv</title></head><body>
        <span id="size">1.5 GB</span>
        <a href="https://gpdl.hubcloud.mov/slow1">Google CDN</a>
        <a href="https://pub-fast123.r2.dev/movie.mkv">R2 Direct</a>
        </body></html>
        """

        def _fake_fetch(u, referer=None, extra_headers=None, timeout=15):
            return fake_html, u

        def _fake_gpdl(u, referer=None):
            time.sleep(3.5)
            return "https://video-downloads.googleusercontent.com/slow_file"

        def _fake_alive(u, referer=None):
            if "r2.dev" in u:
                return True
            time.sleep(3.5)
            return False

        with (
            mock.patch.object(app, "fetch_html", side_effect=_fake_fetch),
            mock.patch.object(app, "resolve_gpdl", side_effect=_fake_gpdl),
            mock.patch.object(app, "check_link_alive", side_effect=_fake_alive),
            mock.patch.object(app.StreamSession, "warm_async", return_value=None),
        ):
            t0 = time.monotonic()
            res = app.resolve_hubcloud("https://hubcloud.mov/drive/abc")
            dt = time.monotonic() - t0

        self.assertTrue(res.get("success"))
        self.assertIn("r2.dev", res.get("stream_url", ""))
        self.assertLess(dt, 1.5, f"resolve_hubcloud blocked {dt:.2f}s waiting for slow mirror")

    def test_stream_session_google_cdn_handoff_no_double_download(self):
        media = bytes((i % 251) for i in range(600_000))
        srv = _TestServer(media_bytes=media)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            url = f"http://127.0.0.1:{srv.server_port}/cdn-stream"
            with mock.patch.object(app, "is_range_capable", return_value=False):
                sess = app.StreamSession(url)
                sess.ensure_init()
                self.assertEqual(srv.request_count, 1)
                self.assertTrue(len(sess.head_buf) > 0)
                handoff_resp = sess.take_handoff_stream(len(sess.head_buf))
                self.assertIsNotNone(handoff_resp, "Expected live handoff response without opening a second upstream connection")
                with handoff_resp:
                    rest = handoff_resp.read()
                self.assertEqual(sess.head_buf + rest, media)
                self.assertEqual(srv.request_count, 1, "Non-range CDN stream should reuse initial socket without re-downloading")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_stream_session_seek_prefetch_hits_lru_cache(self):
        media = bytes((i % 251) for i in range(4 * 1024 * 1024))
        srv = _TestServer(media_bytes=media)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            url = f"http://127.0.0.1:{srv.server_port}/movie.mkv"
            sess = app.StreamSession(url)
            sess.ensure_init()
            self.assertEqual(app.HEAD_CACHE_BYTES, 256 * 1024)
            self.assertEqual(app.LRU_BLOCK_SIZE, 1024 * 1024)
            sess.prefetch_ahead(1024 * 1024, blocks=2)
            deadline = time.monotonic() + 3.0
            hit1 = None
            hit2 = None
            while time.monotonic() < deadline:
                hit1 = sess.get_lru_slice(1024 * 1024, 65536)
                hit2 = sess.get_lru_slice(2 * 1024 * 1024, 65536)
                if hit1 and hit2:
                    break
                time.sleep(0.03)
            self.assertEqual(hit1, media[1024 * 1024:1024 * 1024 + 65536])
            self.assertEqual(hit2, media[2 * 1024 * 1024:2 * 1024 * 1024 + 65536])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_open_seek_range_rejects_200_and_fails_over_fast(self):
        media = b"R" * (2 * 1024 * 1024)
        srv = _TestServer(media_bytes=media)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            bad_url = f"http://127.0.0.1:{srv.server_port}/bad-200"
            good_url = f"http://127.0.0.1:{srv.server_port}/good.mkv"
            sess = app.StreamSession(bad_url, seek_url=bad_url, backup_urls=[good_url])
            resp, st, used = sess.open_seek_range(bad_url, "bytes=1048576-1049599", cur_pos=1048576)
            with resp:
                self.assertEqual(st, 206)
                self.assertEqual(used, good_url)
                self.assertEqual(len(resp.read()), 1024)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_prewarm_movie_permalink_warms_details_and_stream(self):
        srv = _TestServer()
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            post_url = f"http://127.0.0.1:{srv.server_port}/post-movie/"
            app._POST_VALID_CACHE.clear()
            with app._DETAILS_CACHE_LOCK:
                app._DETAILS_CACHE.clear()
                app._FAST_DETAILS_CACHE.clear()
            with app._EPISODE_CACHE_LOCK:
                app._EPISODE_RESOLVE_CACHE.clear()

            resolved_calls = []

            def _fake_resolve(link):
                resolved_calls.append(link)
                return {"success": True, "stream_url": f"http://127.0.0.1:{srv.server_port}/v.mkv", "compress_method": 0}

            with mock.patch.object(app, "resolve_hubcloud", side_effect=_fake_resolve):
                app._prewarm_movie_async(post_url)
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline and not resolved_calls:
                    time.sleep(0.03)
            self.assertTrue(len(resolved_calls) >= 1, "Expected _prewarm_movie_async to resolve top movie link in background")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_hls_session_prefetches_3_segments_ahead(self):
        srv = _TestServer()
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            m3u8 = f"http://127.0.0.1:{srv.server_port}/master.m3u8"
            hs = app.HLSSession(m3u8, sid="tst1")
            hs.ensure_init()
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                with hs.seg_lock:
                    if all(i in hs.seg_cache for i in (0, 1, 2, 3)):
                        break
                time.sleep(0.03)
            with hs.seg_lock:
                self.assertEqual(sorted(hs.seg_cache.keys()), [0, 1, 2, 3])
            conns_before = srv.connection_count
            self.assertLessEqual(conns_before, 4, "Parallel HLS prefetch should pool connections")
            hs._fetch_text(m3u8)
            self.assertEqual(srv.connection_count, conns_before, "Subsequent HLS fetch should reuse pooled keep-alive socket")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_adaptive_4k_tail_and_parallel_block_wait_coalescing(self):
        media = bytes((i % 251) for i in range(6 * 1024 * 1024))
        srv = _TestServer(media_bytes=media)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            url = f"http://127.0.0.1:{srv.server_port}/remux4k.mkv"
            sess = app.StreamSession(url)
            self.assertEqual(sess.adaptive_tail_bytes(2 * 1024 * 1024 * 1024), 512 * 1024)
            self.assertGreaterEqual(sess.adaptive_tail_bytes(60 * 1024 * 1024 * 1024), 2 * 1024 * 1024)
            sess.ensure_init()
            # Trigger parallel 4-block prefetch starting at 1MB
            sess.prefetch_ahead(1024 * 1024, blocks=4)
            # Coalesced reads of blocks 1..4 must return exact bytes without failing
            for b_idx in range(1, 5):
                blk = sess.wait_or_get_block(b_idx, timeout=3.0)
                self.assertIsNotNone(blk, f"Expected prefetched/coalesced block {b_idx}")
                self.assertEqual(blk, media[b_idx * app.LRU_BLOCK_SIZE:(b_idx + 1) * app.LRU_BLOCK_SIZE])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_parallel_mirror_speed_promotion(self):
        media = b"M" * (2 * 1024 * 1024)
        srv = _TestServer(media_bytes=media)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            u_slow = f"http://127.0.0.1:{srv.server_port}/slow.mkv"
            u_fast = f"http://127.0.0.1:{srv.server_port}/fast.mkv"
            sess = app.StreamSession(u_slow, seek_url=u_slow, backup_urls=[u_fast])
            sess.record_mirror_bw(u_slow, 1_500_000)
            sess.record_mirror_bw(u_fast, 18_000_000)
            cands = sess.seek_candidates()
            self.assertEqual(cands[0], u_fast, "Faster mirror should automatically promote ahead of throttled mirror")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_prepare_play_target_returns_size_and_4k_hints_and_html_has_detail_page(self):
        self.assertIn('id="movieDetailPageModal"', app.HTML_PAGE)
        self.assertIn('id="detailMoreGrid"', app.HTML_PAGE)
        self.assertIn('id="btnDetailPlay"', app.HTML_PAGE)
        self.assertIn('id="btnDetailDownload"', app.HTML_PAGE)
        self.assertNotIn("v2.5.5 &bull; Settings", app.HTML_PAGE)

        with (
            mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)),
            mock.patch.object(app, "is_4k_unlocked", return_value=True),
            mock.patch.object(app, "get_user_settings", return_value={"download_prefs": {"stream_quality": "4k"}, "profile": {"preferred_language": "Auto"}}),
            mock.patch.object(app, "_get_movie_details_cached", return_value={
                "success": True,
                "title": "Dune Part Two (2024)",
                "qualities": [{"title": "[4K HDR] 2160p Remux [64.5 GB]", "link": "https://hubcloud.mov/drive/remux64"}]
            }),
            mock.patch.object(app, "_resolve_episode_cached", return_value={
                "success": True,
                "title": "Dune Part Two 2160p Remux",
                "size": "64.5 GB",
                "sid": "sid4k64",
                "stream_url": "https://pub-fast.r2.dev/dune64.mkv",
                "seek_url": "https://pub-fast.r2.dev/dune64.mkv",
                "compress_method": 0,
            }),
            mock.patch.object(app.StreamSession, "ensure_init", return_value=None),
            mock.patch.object(app.StreamSession, "warm_async", return_value=None),
        ):
            cfg, err = app._prepare_play_target({"movie_permalink": "https://4khdhub.one/dune-movie-1/"}, srv_port=5050)
        self.assertIsNone(err)
        self.assertTrue(cfg.get("is_4k"))
        self.assertGreaterEqual(float(cfg.get("estimated_size_gb", 0)), 60.0)

    def test_http_pool_reuses_shared_ssl_context(self):
        ctx1 = app._HTTP_POOL._ssl_context()
        ctx2 = app._HTTP_POOL._ssl_context()
        self.assertIsNotNone(ctx1)
        self.assertIs(ctx1, ctx2, "_HttpPool must reuse a cached SSLContext instead of reloading root certs per socket")
        self.assertGreaterEqual(app._HTTP_POOL._max_per_host, 20)

    def test_resolve_hubcloud_prefers_faster_r2_and_seeds_mirror_bw(self):
        fake_html = """
        <html><head><title>Fast Ranked Movie.mkv</title></head><body>
        <span id="size">3.2 GB</span>
        <a href="https://ea440757db08188919db6927408e5661.r2.cloudflarestorage.com/hub/slow.mkv">FSL Server</a>
        <a href="https://556138dca7367763ed46eecaa4284eca.r2.cloudflarestorage.com/hub3/fast.mkv">FSLv2 Server</a>
        </body></html>
        """
        slow_u = "https://ea440757db08188919db6927408e5661.r2.cloudflarestorage.com/hub/slow.mkv"
        fast_u = "https://556138dca7367763ed46eecaa4284eca.r2.cloudflarestorage.com/hub3/fast.mkv"

        def _fake_fetch(u, referer=None, extra_headers=None, timeout=15):
            return fake_html, u

        def _fake_alive(u, referer=None):
            if "ea440757" in u:
                app._record_probe_bps(u, 110_000)
                return True
            if "556138dc" in u:
                time.sleep(0.18)
                app._record_probe_bps(u, 1_800_000)
                return True
            return False

        with (
            mock.patch.object(app, "fetch_html", side_effect=_fake_fetch),
            mock.patch.object(app, "check_link_alive", side_effect=_fake_alive),
            mock.patch.object(app.StreamSession, "warm_async", return_value=None),
        ):
            res = app.resolve_hubcloud("https://hubcloud.mov/drive/rank_test")

        self.assertTrue(res.get("success"))
        self.assertEqual(res.get("stream_url"), fast_u, f"Expected faster FSLv2 mirror to beat slow FSL mirror, got {res.get('stream_url')}")
        sess = app.get_stream_session(fast_u, fast_u, backup_urls=[slow_u])
        self.assertGreater(sess._mirror_bps.get(fast_u, 0), 1_000_000)

    def test_stream_session_seek_cancels_stale_epoch_and_coalesces_tail(self):
        import urllib.parse
        import urllib.request

        media = bytes((i % 251) for i in range(12 * 1024 * 1024))
        tail_reqs = 0
        req_lock = threading.Lock()

        class _TailCoalesceHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *args):
                pass
            def do_GET(self):
                nonlocal tail_reqs
                rng = self.headers.get("Range", "")
                start, end = 0, len(media) - 1
                if rng.startswith("bytes="):
                    sp, ep = rng[6:].split("-", 1)
                    start = int(sp) if sp else 0
                    end = min(int(ep), len(media) - 1) if ep else len(media) - 1
                if start >= len(media) - 1024 * 1024:
                    with req_lock:
                        tail_reqs += 1
                    time.sleep(0.25)
                body = media[start:end + 1]
                self.send_response(206)
                self.send_header("Content-Type", "video/x-matroska")
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Range", f"bytes {start}-{end}/{len(media)}")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class _TailSrv(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        httpd = _TailSrv(("127.0.0.1", 0), _TailCoalesceHandler)
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        proxy = app.ThreadedTCPServer(("127.0.0.1", 0), app.RequestHandler)
        pth = threading.Thread(target=proxy.serve_forever, daemon=True)
        pth.start()
        try:
            with mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)):
                app._SESSIONS.clear()
                up_u = f"http://127.0.0.1:{httpd.server_port}/coalesce.mkv"
                sess = app.get_stream_session(up_u, up_u)
                ep0 = sess.note_foreground_seek(0)
                ep1 = sess.note_foreground_seek(8 * 1024 * 1024)
                self.assertGreater(ep1, ep0, "Far seek >4MB must bump seek_epoch so stale prefetch workers stop")

                sess.ensure_init()
                q_u = urllib.parse.quote(up_u, safe="")
                p_url = f"http://127.0.0.1:{proxy.server_address[1]}/api/stream?url={q_u}&seek_url={q_u}"
                tail_off = len(media) - 65536
                req = urllib.request.Request(p_url, headers={"Range": f"bytes={tail_off}-{len(media)-1}"})
                with urllib.request.urlopen(req, timeout=8) as resp:
                    got = resp.read()
                self.assertEqual(got, media[tail_off:])
                self.assertEqual(tail_reqs, 1, f"Expected proxy tail request to coalesce with ensure_init _fetch_tail, got {tail_reqs} upstream tail fetches")
        finally:
            proxy.shutdown()
            proxy.server_close()
            httpd.shutdown()
            httpd.server_close()

    def test_stream_parallel_blocks_splits_slow_1mb_foreground_block(self):
        import urllib.parse
        import urllib.request

        requested_ranges = []
        fake_total = 4 * 1024 * 1024 * 1024

        class _HalfTrackHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *args):
                pass
            def do_GET(self):
                rng = self.headers.get("Range", "")
                requested_ranges.append(rng)
                sp, ep = rng[6:].split("-", 1)
                start = int(sp)
                end = int(ep) if ep else min(start + 1024 * 1024 - 1, fake_total - 1)
                length = end - start + 1
                self.send_response(206)
                self.send_header("Content-Type", "video/x-matroska")
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Range", f"bytes {start}-{end}/{fake_total}")
                self.send_header("Content-Length", str(length))
                self.end_headers()
                self.wfile.write(b"S" * length)

        class _HalfSrv(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        httpd = _HalfSrv(("127.0.0.1", 0), _HalfTrackHandler)
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        proxy = app.ThreadedTCPServer(("127.0.0.1", 0), app.RequestHandler)
        pth = threading.Thread(target=proxy.serve_forever, daemon=True)
        pth.start()
        try:
            with mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)):
                app._SESSIONS.clear()
                up_u = f"http://127.0.0.1:{httpd.server_port}/slow_r2.mkv"
                sess = app.get_stream_session(up_u, up_u)
                sess.total_size = fake_total
                sess.head_buf = b"\x1a\x45\xdf\xa3" + b"0" * 1020
                sess.initialized = True
                sess.record_mirror_bw(up_u, 250_000)

                q_u = urllib.parse.quote(up_u, safe="")
                p_url = f"http://127.0.0.1:{proxy.server_address[1]}/api/stream?url={q_u}&seek_url={q_u}"
                req = urllib.request.Request(p_url, headers={"Range": "bytes=2097152-3145727"})
                with urllib.request.urlopen(req, timeout=8) as resp:
                    got = resp.read()
                self.assertEqual(len(got), 1048576)
                self.assertIn("bytes=2097152-2621439", requested_ranges, f"Expected first 512KB split range on slow mirror, got {requested_ranges}")
                self.assertIn("bytes=2621440-3145727", requested_ranges, f"Expected second 512KB split range in parallel on slow mirror, got {requested_ranges}")
        finally:
            proxy.shutdown()
            proxy.server_close()
            httpd.shutdown()
            httpd.server_close()

    def test_unaligned_seek_prefix_splits_parallel_on_throttled_mirror(self):
        import urllib.parse
        import urllib.request

        requested_ranges = []
        fake_total = 4 * 1024 * 1024 * 1024

        class _PrefixHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *args):
                pass
            def do_GET(self):
                rng = self.headers.get("Range", "")
                requested_ranges.append(rng)
                sp, ep = rng[6:].split("-", 1)
                start = int(sp)
                end = int(ep) if ep else min(start + 1024 * 1024 - 1, fake_total - 1)
                length = end - start + 1
                self.send_response(206)
                self.send_header("Content-Type", "video/x-matroska")
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Range", f"bytes {start}-{end}/{fake_total}")
                self.send_header("Content-Length", str(length))
                self.end_headers()
                payload = bytes([((start + i) // 4096) % 251 for i in range(length)])
                self.wfile.write(payload)

        class _PrefixSrv(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        httpd = _PrefixSrv(("127.0.0.1", 0), _PrefixHandler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        proxy = app.ThreadedTCPServer(("127.0.0.1", 0), app.RequestHandler)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        try:
            with mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)):
                app._SESSIONS.clear()
                up_u = f"http://127.0.0.1:{httpd.server_port}/throttled.mkv"
                sess = app.get_stream_session(up_u, up_u)
                sess.total_size = fake_total
                sess.head_buf = b"\x1a\x45\xdf\xa3" + b"0" * 1020
                sess.initialized = True
                sess.record_mirror_bw(up_u, 120_000)

                start_off = 10 * 1024 * 1024 + 400_000
                end_off = start_off + 2 * 1024 * 1024 - 1
                q_u = urllib.parse.quote(up_u, safe="")
                p_url = f"http://127.0.0.1:{proxy.server_address[1]}/api/stream?url={q_u}&seek_url={q_u}"
                req = urllib.request.Request(p_url, headers={"Range": f"bytes={start_off}-{end_off}"})
                with urllib.request.urlopen(req, timeout=8) as resp:
                    got = resp.read()
                self.assertEqual(len(got), 2 * 1024 * 1024)
                expected = bytes([((start_off + i) // 4096) % 251 for i in range(len(got))])
                self.assertEqual(got, expected)
                # 648576-byte prefix (10MB+400000 .. 11MB-1) should NOT be fetched as one unsplit request
                align_end = 11 * 1024 * 1024 - 1
                self.assertNotIn(f"bytes={start_off}-{align_end}", requested_ranges, f"Prefix should be split on 120KB/s mirror: {requested_ranges}")
                prefix_reqs = [r for r in requested_ranges if r.startswith(f"bytes={start_off}-")]
                self.assertTrue(prefix_reqs, f"Expected split prefix starting at {start_off}, got {requested_ranges}")
        finally:
            proxy.shutdown()
            proxy.server_close()
            httpd.shutdown()
            httpd.server_close()

    def test_prefetch_near_block_splits_on_throttled_mirror(self):
        requested_ranges = []
        fake_total = 2 * 1024 * 1024 * 1024

        class _PfHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *args):
                pass
            def do_GET(self):
                rng = self.headers.get("Range", "")
                requested_ranges.append(rng)
                sp, ep = rng[6:].split("-", 1)
                start, end = int(sp), int(ep)
                length = end - start + 1
                self.send_response(206)
                self.send_header("Content-Type", "video/x-matroska")
                self.send_header("Content-Range", f"bytes {start}-{end}/{fake_total}")
                self.send_header("Content-Length", str(length))
                self.end_headers()
                self.wfile.write(b"P" * length)

        class _PfSrv(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        httpd = _PfSrv(("127.0.0.1", 0), _PfHandler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            up_u = f"http://127.0.0.1:{httpd.server_port}/pf.mkv"
            sess = app.StreamSession(up_u, seek_url=up_u)
            sess.total_size = fake_total
            sess.initialized = True
            sess.record_mirror_bw(up_u, 110_000)
            sess.prefetch_ahead(4 * 1024 * 1024, up_u, blocks=2)
            blk = sess.wait_or_get_block(4, timeout=5.0)
            self.assertIsNotNone(blk)
            self.assertEqual(len(blk), app.LRU_BLOCK_SIZE)
            blk4_start = 4 * 1024 * 1024
            blk4_end = blk4_start + 1024 * 1024 - 1
            self.assertNotIn(f"bytes={blk4_start}-{blk4_end}", requested_ranges, f"Near lookahead block should split on 110KB/s mirror: {requested_ranges}")
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_ensure_init_expands_head_via_google_handoff_not_slow_seek_mirror(self):
        seek_requests = []
        big_stream = b"\x1a\x45\xdf\xa3" + (b"G" * (1024 * 1024))

        class _HandoffHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *args):
                pass
            def do_GET(self):
                if "google" in self.path:
                    self.send_response(200)
                    self.send_header("Content-Type", "video/x-matroska")
                    self.send_header("Content-Length", str(len(big_stream)))
                    self.end_headers()
                    self.wfile.write(big_stream)
                else:
                    seek_requests.append(self.headers.get("Range", ""))
                    self.send_response(206)
                    self.send_header("Content-Range", f"bytes 0-1023/{len(big_stream)}")
                    self.send_header("Content-Length", "1024")
                    self.end_headers()
                    self.wfile.write(big_stream[:1024])

        class _HSrv(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        httpd = _HSrv(("127.0.0.1", 0), _HandoffHandler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            g_u = f"http://127.0.0.1:{httpd.server_port}/videoplayback?id=google"
            s_u = f"http://127.0.0.1:{httpd.server_port}/slow_r2.mkv"
            sess = app.StreamSession(g_u, seek_url=s_u)
            with mock.patch.object(app, "is_range_capable", side_effect=lambda u: "videoplayback" not in (u or "")), \
                 mock.patch.object(sess, "adaptive_head_bytes", return_value=512 * 1024):
                sess.ensure_init()
            self.assertGreaterEqual(len(sess.head_buf), 512 * 1024)
            self.assertFalse(any(r.startswith("bytes=262144-") for r in seek_requests), f"Should expand via handoff instead of seek_url: {seek_requests}")
        finally:
            if getattr(sess, "_handoff_resp", None) is not None:
                try:
                    sess._handoff_resp.close()
                except Exception:
                    pass
            httpd.shutdown()
            httpd.server_close()

    def test_resolve_hubcloud_waits_for_r2_over_worker_and_rejects_slow_gcdn(self):
        fake_html = """
        <html><head><title>4K Movie.mkv</title></head><body>
        <span id="size">12 GB</span>
        <a href="https://steep-butterfly.workers.dev/hub/movie.mkv">Worker Server</a>
        <a href="https://video-downloads.googleusercontent.com/slow_cdn">Google CDN</a>
        <a href="https://1e944b5039411ad4aa3552df9a08743d.r2.cloudflarestorage.com/hub/movie.mkv">FSLv2 Server</a>
        </body></html>
        """
        r2_u = "https://1e944b5039411ad4aa3552df9a08743d.r2.cloudflarestorage.com/hub/movie.mkv"

        def _fake_alive(u, referer=None):
            if "workers.dev" in u:
                app._record_probe_bps(u, 400_000)
                return True
            if "googleusercontent.com" in u:
                time.sleep(0.15)
                app._record_probe_bps(u, 260_000)
                return True
            if "r2.cloudflarestorage.com" in u:
                time.sleep(0.75)
                app._record_probe_bps(u, 450_000)
                return True
            return False

        with (
            mock.patch.object(app, "fetch_html", return_value=(fake_html, "https://hubcloud.mov/drive/xyz")),
            mock.patch.object(app, "check_link_alive", side_effect=_fake_alive),
            mock.patch.object(app.StreamSession, "warm_async", return_value=None),
        ):
            res = app.resolve_hubcloud("https://hubcloud.mov/drive/xyz")

        self.assertTrue(res.get("success"))
        self.assertEqual(res.get("stream_url"), r2_u, f"Expected resolved stream to wait for faster R2 instead of worker/slow Google CDN, got {res.get('stream_url')} mirrors={res.get('mirrors')}")

    def test_stream_session_fetch_head_fails_over_on_403_to_backup_r2(self):
        media = b"\x1a\x45\xdf\xa3" + (b"R" * (512 * 1024))

        class _FailoverHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *args):
                pass
            def do_GET(self):
                if "/worker/" in self.path:
                    self.send_response(403)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                rng = self.headers.get("Range", "bytes=0-262143")
                sp, ep = rng[6:].split("-", 1)
                start, end = int(sp), min(int(ep), len(media) - 1)
                chunk = media[start:end + 1]
                self.send_response(206)
                self.send_header("Content-Type", "video/x-matroska")
                self.send_header("Content-Range", f"bytes {start}-{end}/{len(media)}")
                self.send_header("Content-Length", str(len(chunk)))
                self.end_headers()
                self.wfile.write(chunk)

        class _FSrv(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        httpd = _FSrv(("127.0.0.1", 0), _FailoverHandler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            bad_u = f"http://127.0.0.1:{httpd.server_port}/worker/file.mkv"
            good_u = f"http://127.0.0.1:{httpd.server_port}/r2/file.mkv"
            sess = app.StreamSession(bad_u, seek_url=bad_u, backup_urls=[good_u])
            sess.ensure_init()
            self.assertTrue(sess.head_buf.startswith(b"\x1a\x45\xdf\xa3"), "Expected _fetch_head to fail over to backup R2 on 403")
            self.assertEqual(sess.stream_url, good_u)
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_worker_mirror_avoids_subsplit_and_excessive_prefetch(self):
        worker_u = "https://fileshub.jiocloud3.workers.dev/movie.mkv"
        sess = app.StreamSession(worker_u, seek_url=worker_u)
        sess.total_size = 2 * 1024 * 1024 * 1024
        sess.initialized = True
        sess.record_mirror_bw(worker_u, 150_000)
        parts = sess.compute_parallel_parts(1048576, max_parts=4, primary_seek=worker_u)
        self.assertEqual(parts, 1, f"workers.dev should avoid parallel subsplit flooding, got {parts}")

        dispatched = []
        with mock.patch.object(app.threading, "Thread", side_effect=lambda *a, **kw: dispatched.append(kw.get("args") or a) or mock.MagicMock()):
            sess.prefetch_ahead(4 * 1024 * 1024, worker_u, blocks=9)
        self.assertLessEqual(len(dispatched), 2, f"workers.dev prefetch should stay <=2 blocks to avoid 429/503, got {len(dispatched)}")

    def test_byte0_block0_remainder_splits_parallel_on_throttled_r2(self):
        import urllib.parse
        import urllib.request

        requested_ranges = []
        fake_total = 400 * 1024 * 1024  # 400 MB

        class _B0Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *args):
                pass
            def do_GET(self):
                rng = self.headers.get("Range", "")
                requested_ranges.append(rng)
                sp, ep = rng[6:].split("-", 1)
                start = int(sp)
                end = int(ep) if ep else min(start + 1024 * 1024 - 1, fake_total - 1)
                length = end - start + 1
                self.send_response(206)
                self.send_header("Content-Type", "video/x-matroska")
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Range", f"bytes {start}-{end}/{fake_total}")
                self.send_header("Content-Length", str(length))
                self.end_headers()
                self.wfile.write(bytes([((start + i) // 4096) % 251 for i in range(length)]))

        class _B0Srv(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        httpd = _B0Srv(("127.0.0.1", 0), _B0Handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        proxy = app.ThreadedTCPServer(("127.0.0.1", 0), app.RequestHandler)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        try:
            with mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)):
                app._SESSIONS.clear()
                up_u = f"http://127.0.0.1:{httpd.server_port}/r2_480p.mkv"
                sess = app.get_stream_session(up_u, up_u)
                sess.total_size = fake_total
                sess.head_buf = bytes([((i) // 4096) % 251 for i in range(app.HEAD_CACHE_BYTES)])
                sess.initialized = True
                sess.record_mirror_bw(up_u, 115_000)

                q_u = urllib.parse.quote(up_u, safe="")
                p_url = f"http://127.0.0.1:{proxy.server_address[1]}/api/stream?url={q_u}&seek_url={q_u}"
                req = urllib.request.Request(p_url, headers={"Range": "bytes=0-2097151"})
                with urllib.request.urlopen(req, timeout=8) as resp:
                    got = resp.read()
                self.assertEqual(len(got), 2 * 1024 * 1024)
                expected = bytes([(i // 4096) % 251 for i in range(len(got))])
                self.assertEqual(got, expected)
                self.assertNotIn("bytes=262144-1048575", requested_ranges, f"Block-0 768KB remainder should split parallel on 115KB/s mirror: {requested_ranges}")
        finally:
            proxy.shutdown()
            proxy.server_close()
            httpd.shutdown()
            httpd.server_close()

    def test_4k_stream_splits_8_lookahead_blocks_for_sustained_throughput(self):
        r2_u = "https://ea440757db08188919db6927408e5661.r2.cloudflarestorage.com/hub/movie_4k.mkv"
        sess = app.StreamSession(r2_u, seek_url=r2_u)
        sess.total_size = 20 * 1024 * 1024 * 1024  # 20 GB 4K
        sess.initialized = True
        sess.record_mirror_bw(r2_u, 100_000)
        self.assertEqual(sess.lookahead_blocks(), 10)

        dispatched = []
        with mock.patch.object(app.threading, "Thread", side_effect=lambda *a, **kw: dispatched.append(kw.get("args") or a) or mock.MagicMock()):
            sess.prefetch_ahead(4 * 1024 * 1024, r2_u)

        self.assertEqual(len(dispatched), 10)
        split_cnt = sum(1 for args in dispatched if len(args) >= 7 and 2 <= args[6] <= 3)
        self.assertEqual(split_cnt, 10, f"Expected all 10 lookahead blocks to split 2-3x cleanly without storming sockets, got {split_cnt}/10: {dispatched}")

        # Normal <8GB HD also splits all 8 lookahead blocks on throttled mirror
        sess_hd = app.StreamSession(r2_u, seek_url=r2_u)
        sess_hd.total_size = 4 * 1024 * 1024 * 1024
        sess_hd.initialized = True
        sess_hd.record_mirror_bw(r2_u, 100_000)
        self.assertEqual(sess_hd.lookahead_blocks(), 8)
        dispatched_hd = []
        with mock.patch.object(app.threading, "Thread", side_effect=lambda *a, **kw: dispatched_hd.append(kw.get("args") or a) or mock.MagicMock()):
            sess_hd.prefetch_ahead(4 * 1024 * 1024, r2_u)
        self.assertEqual(sum(1 for args in dispatched_hd if len(args) >= 7 and 2 <= args[6] <= 3), 8)

    def test_fetch_tail_uses_256kb_slices_and_generous_timeout_for_4k(self):
        r2_u = "https://ea440757db08188919db6927408e5661.r2.cloudflarestorage.com/hub/holidaze_4k.mkv"
        sess = app.StreamSession(r2_u, seek_url=r2_u)
        sess.total_size = 20 * 1024 * 1024 * 1024

        calls = []

        class _FakeResp:
            def __init__(self, n):
                self.n = n
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def read(self, k=-1):
                if self.n <= 0:
                    return b""
                take = self.n if (k is None or k < 0) else min(self.n, k)
                self.n -= take
                return b"T" * take

        def _fake_open_seek(url, rng, cur_pos=0, timeout=4.5, hedges=(3, 4)):
            sp, ep = rng[6:].split("-", 1)
            sz = int(ep) - int(sp) + 1
            calls.append((sz, timeout))
            return _FakeResp(sz), 206, url

        with mock.patch.object(sess, "open_seek_range", side_effect=_fake_open_seek):
            sess._fetch_tail(r2_u)

        self.assertTrue(sess.tail_buf and len(sess.tail_buf) == app.TAIL_CACHE_BYTES_4K)
        self.assertTrue(all(sz <= 256 * 1024 for sz, _ in calls), f"4K tail slices must be <=256KB so slow R2 doesn't 5s-timeout: {calls}")
        self.assertTrue(all(to >= 8.0 for _, to in calls), f"4K tail slice timeout should be >=8s on slow R2: {calls}")

    def test_parse_4khdhub_movie_ranks_streamable_4k_webdl_before_huge_remux(self):
        html_4k = """
        <html><head><title>1917 (2019) 4K - 4KHDHub</title></head><body>
        <div class="download-item">
          <div class="download-header">1917 (2160p BluRay REMUX DV HDR HEVC) [68.09 GB]</div>
          <a href="https://hubcloud.mov/drive/remux68gb">HubCloud</a>
        </div>
        <div class="download-item">
          <div class="download-header">1917 (2160p BluRay DV HDR HEVC) [29.83 GB]</div>
          <a href="https://hubcloud.mov/drive/bluray29gb">HubCloud</a>
        </div>
        <div class="download-item">
          <div class="download-header">1917 (2160p WEB-DL SDR HEVC) [15.99 GB]</div>
          <a href="https://hubcloud.mov/drive/webdl16gb">HubCloud</a>
        </div>
        <div class="download-item">
          <div class="download-header">1917 (1080p WEB-DL x264) [4.82 GB]</div>
          <a href="https://hubcloud.mov/drive/hd1080">HubCloud</a>
        </div>
        </body></html>
        """
        with mock.patch.object(app, "_get_post_html_cached", return_value=(html_4k, "https://4khdhub.one/1917-movie-1742/")):
            parsed = app.parse_4khdhub_movie("https://4khdhub.one/1917-movie-1742/", decode_gm=False)
        quals = parsed.get("qualities") or []
        self.assertEqual(len(quals), 4)
        self.assertIn("15.99 GB", quals[0]["title"], f"Streamable 16GB 4K WEB-DL should rank #0 ahead of 68GB REMUX: {[q['title'] for q in quals]}")
        self.assertIn("68.09 GB", quals[2]["title"], f"68GB REMUX should remain in 4K tier before 1080p: {[q['title'] for q in quals]}")

    def test_healthy_seek_candidates_isolates_unmeasured_backup_and_recovers_subsplit_slice(self):
        primary_u = "https://fast-r2.example.com/movie.mkv"
        backup_u = "https://slow-unmeasured-r2.example.com/movie.mkv"
        sess = app.StreamSession(primary_u, seek_url=primary_u, backup_urls=[backup_u])
        # Healthy primary >= 80 KB/s must not stripe onto unmeasured backup mirrors
        sess.record_mirror_bw(primary_u, 135_000.0)
        self.assertEqual(sess.healthy_seek_candidates(primary_u), [primary_u])
        # Sluggish primary < 80 KB/s may still try unmeasured backups
        sess._mirror_bps[primary_u] = 40_000.0
        self.assertEqual(sess.healthy_seek_candidates(primary_u), [primary_u, backup_u])

        # Simulate 4-part subsplit where slice 1 returns empty on first attempt, then recovers cleanly
        payload = bytes((i % 251) for i in range(1024 * 1024))
        sess2 = app.StreamSession(primary_u, seek_url=primary_u)
        sess2.total_size = 2 * 1024 * 1024
        sess2.record_mirror_bw(primary_u, 135_000.0)
        seen_ranges = []

        class _SliceResp:
            def __init__(self, data):
                self._buf = data
                self._pos = 0
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def read(self, n=-1):
                if n is None or n < 0:
                    chunk = self._buf[self._pos:]
                    self._pos = len(self._buf)
                    return chunk
                chunk = self._buf[self._pos:self._pos + n]
                self._pos += len(chunk)
                return chunk
            def read1(self, n=65536):
                return self.read(n)
            def close(self):
                pass

        fail_once = {"done": False}
        lock = threading.Lock()

        def _fake_open(pref, rng, cur_pos=0, timeout=6.0, hedges=(2, 3), **kwargs):
            m = app.re.search(r"bytes=(\d+)-(\d+)", rng)
            s_b, e_b = int(m.group(1)), int(m.group(2))
            with lock:
                seen_ranges.append((s_b, e_b))
                if s_b == 256 * 1024 and not fail_once["done"]:
                    fail_once["done"] = True
                    return _SliceResp(b""), 206, primary_u
            return _SliceResp(payload[s_b:e_b + 1]), 206, primary_u

        out = bytearray()
        with mock.patch.object(sess2, "open_seek_range", side_effect=_fake_open):
            wrote = sess2._stream_subsplit_range(0, len(payload) - 1, primary_u, 4, out.extend, timeout=2.0)
        self.assertEqual(wrote, len(payload))
        self.assertEqual(bytes(out), payload, "Subsplit recovery should fill missing slice gaps without truncating the 1MB block")

    def test_rolling_conveyor_prefetch_refills_and_caps_lru(self):
        self.assertEqual(app.MAX_LRU_BLOCKS, 96)
        u = "https://fast-r2.example.com/movie_conveyor.mkv"
        sess = app.StreamSession(u, seek_url=u)
        sess.total_size = 16 * 1024 * 1024 * 1024
        sess.initialized = True
        sess.record_mirror_bw(u, 150_000)

        ep0 = sess.note_foreground_seek(0)
        sess.note_foreground_progress(3 * 1024 * 1024)
        self.assertEqual(sess.current_seek_epoch(), ep0, "note_foreground_progress must not bump seek epoch")
        self.assertEqual(sess.current_fg_pos(), 3 * 1024 * 1024)

        with sess._pf_roll_lock:
            sess._pf_roll_target = (ep0, u, None)
        slot = app._StreamBlockSlot()
        calls = []
        block_bytes = b"Z" * app.LRU_BLOCK_SIZE

        with (
            mock.patch.object(sess, "_stream_subsplit_range", side_effect=lambda s, e, p, n, emit, **kw: emit(block_bytes) or len(block_bytes)),
            mock.patch.object(sess, "prefetch_ahead", side_effect=lambda s, p, **kw: calls.append((s, kw.get("blocks")))) as pf_mock,
        ):
            sess._run_block_slot(1, 1024 * 1024, slot, u, is_foreground=True, epoch=ep0, max_split_parts=8)
        self.assertTrue(pf_mock.called, "Completing a block should automatically trigger rolling prefetch refill")
        self.assertEqual(calls[-1][0], 4 * 1024 * 1024)

    def test_http11_keepalive_and_unknown_length_connection_close(self):
        import http.client
        import urllib.parse

        class _NoLenHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *args):
                pass
            def do_GET(self):
                payload = (b"\x1a\x45\xdf\xa3" + b"N" * (380 * 1024))
                self.send_response(200)
                self.send_header("Content-Type", "video/x-matroska")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(payload)

        class _NoLenSrv(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        up = _NoLenSrv(("127.0.0.1", 0), _NoLenHandler)
        threading.Thread(target=up.serve_forever, daemon=True).start()
        proxy = app.ThreadedTCPServer(("127.0.0.1", 0), app.RequestHandler)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        try:
            app._SESSIONS.clear()
            conn = http.client.HTTPConnection("127.0.0.1", proxy.server_address[1], timeout=6)
            conn.request("GET", "/api/network_speed")
            r1 = conn.getresponse()
            self.assertEqual(r1.version, 11, "RequestHandler must speak HTTP/1.1")
            r1.read()
            self.assertFalse(r1.will_close, "Fixed-length JSON responses must keep HTTP/1.1 connection open")
            conn.close()

            up_url = f"http://127.0.0.1:{up.server_port}/nolen.mkv"
            q_u = urllib.parse.quote(up_url, safe="")
            c2 = http.client.HTTPConnection("127.0.0.1", proxy.server_address[1], timeout=6)
            with mock.patch.object(app, "is_range_capable", return_value=False), mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)):
                c2.request("GET", f"/api/stream?url={q_u}")
                r2 = c2.getresponse()
                self.assertEqual(r2.version, 11)
                self.assertTrue(r2.will_close, "Unknown-length stream must emit Connection: close")
                body = r2.read()
            c2.close()
            self.assertEqual(len(body), 4 + 380 * 1024, "Must not truncate unknown-length stream at 256KB head_buf")
        finally:
            proxy.shutdown(); proxy.server_close()
            up.shutdown(); up.server_close()

    def test_section2_uses_failover_url_after_ensure_init_and_no_416_tail_lockout(self):
        import urllib.request

        payload = bytes((i % 251) for i in range(2 * 1024 * 1024))
        bad_hits = {"count": 0}

        class _MirrorHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *args):
                pass
            def do_GET(self):
                path = self.path.split("?", 1)[0]
                if path == "/dead403.mkv":
                    bad_hits["count"] += 1
                    self.send_response(403)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                rng = self.headers.get("Range", "")
                total = len(payload)
                start, end = 0, total - 1
                if rng.startswith("bytes="):
                    sp, ep = rng[6:].split("-", 1)
                    start = int(sp) if sp else 0
                    end = min(int(ep), total - 1) if ep else total - 1
                chunk = payload[start:end + 1]
                self.send_response(206 if rng else 200)
                self.send_header("Content-Type", "video/x-matroska")
                self.send_header("Accept-Ranges", "bytes")
                if rng:
                    self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
                self.send_header("Content-Length", str(len(chunk)))
                self.end_headers()
                self.wfile.write(chunk)

        class _MSrv(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        srv = _MSrv(("127.0.0.1", 0), _MirrorHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        proxy = app.ThreadedTCPServer(("127.0.0.1", 0), app.RequestHandler)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        try:
            with mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)):
                app._SESSIONS.clear()
                bad_u = f"http://127.0.0.1:{srv.server_port}/dead403.mkv"
                good_u = f"http://127.0.0.1:{srv.server_port}/good.mkv"
                sid = app.register_short_stream(bad_u, good_u, title="Failover4K", backup_urls=[good_u])
                p_url = f"http://127.0.0.1:{proxy.server_address[1]}/s/{sid}.mkv"
                req = urllib.request.Request(p_url, headers={"Range": "bytes=0-"})
                with urllib.request.urlopen(req, timeout=8) as resp:
                    got = resp.read()
                self.assertEqual(got, payload)
                self.assertEqual(bad_hits["count"], 1, "Section 2 must switch to sess.stream_url instead of retrying dead raw_target")

                sess = app.get_stream_session(good_u, good_u, backup_urls=[good_u])
                sess.tail_buf = b""
                sess.tail_failed_at = time.time()
                tail_req = urllib.request.Request(p_url, headers={"Range": f"bytes={len(payload) - 65536}-{len(payload) - 1}"})
                with urllib.request.urlopen(tail_req, timeout=8) as tr:
                    self.assertEqual(tr.status, 206)
                    t_bytes = tr.read()
                self.assertEqual(t_bytes, payload[-65536:])
        finally:
            proxy.shutdown(); proxy.server_close()
            srv.shutdown(); srv.server_close()

    def test_4k_parallel_thresholds_and_capped_prefetch_concurrency(self):
        r2_u = "https://ea440757db08188919db6927408e5661.r2.cloudflarestorage.com/hub/fast4k.mkv"
        sess = app.StreamSession(r2_u, seek_url=r2_u)
        sess.total_size = 20 * 1024 * 1024 * 1024
        sess.initialized = True
        sess.record_mirror_bw(r2_u, 2_500_000.0)
        parts = sess.compute_parallel_parts(1024 * 1024, max_parts=4, primary_seek=r2_u)
        self.assertGreaterEqual(parts, 2, "4K streams at 2.5 MB/s per socket must keep >= 2 parallel connections")
        self.assertLessEqual(sess.lookahead_blocks(), 10, "Lookahead window must be capped <= 10 blocks to prevent mobile storm")

        sess.record_mirror_bw(r2_u, 150_000.0)
        dispatched = []
        with mock.patch.object(app.threading, "Thread", side_effect=lambda *a, **kw: dispatched.append(kw.get("args") or a) or mock.MagicMock()):
            sess.prefetch_ahead(4 * 1024 * 1024, r2_u)
        self.assertLessEqual(len(dispatched), 10)
        self.assertTrue(all(len(args) >= 7 and args[6] <= 3 for args in dispatched), f"Prefetch near_split must stay <= 3, got {dispatched}")

    def test_short_seek_bumps_epoch_and_aborts_subsplit_threads(self):
        u = "https://fast-r2.example.com/abort4k.mkv"
        sess = app.StreamSession(u, seek_url=u)
        sess.total_size = 10 * 1024 * 1024 * 1024
        ep0 = sess.note_foreground_seek(2 * 1024 * 1024)
        ep1 = sess.note_foreground_seek(512 * 1024)
        self.assertGreater(ep1, ep0, "Backward seek > 256KB must bump seek epoch")
        ep2 = sess.note_foreground_seek(2 * 1024 * 1024)
        self.assertGreater(ep2, ep1, "Forward seek > 1MB must bump seek epoch")

        aborted = {"flag": False}
        chunks_read_after_abort = {"count": 0}

        class _SlowSubResp:
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def read(self, n=-1):
                if aborted["flag"]:
                    chunks_read_after_abort["count"] += 1
                time.sleep(0.02)
                return b"X" * 32768
            def read1(self, n=65536):
                return self.read(n)
            def close(self):
                pass

        with mock.patch.object(sess, "open_seek_range", return_value=(_SlowSubResp(), 206, u)):
            t = threading.Timer(0.05, lambda: aborted.__setitem__("flag", True))
            t.start()
            out = bytearray()
            wrote = sess._stream_subsplit_range(0, 1024 * 1024 - 1, u, 4, out.extend, timeout=2.0, check_abort=lambda: aborted["flag"])
            t.cancel()
        self.assertLess(wrote, 1024 * 1024)
        self.assertLessEqual(chunks_read_after_abort["count"], 4, "All sub-split worker threads must stop promptly on check_abort")

    def test_stream_status_reports_upstream_error_kind(self):
        import urllib.request

        proxy = app.ThreadedTCPServer(("127.0.0.1", 0), app.RequestHandler)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        try:
            u = "https://mirror-down.example.com/4k.mkv"
            sid = app.register_short_stream(u, u, title="4K Test")
            sess = app.get_stream_session(u, u)
            sess.record_error("upstream", 503, "Mirror 503")
            with urllib.request.urlopen(f"http://127.0.0.1:{proxy.server_address[1]}/api/stream_status?sid={sid}", timeout=4) as r:
                data = json.loads(r.read().decode("utf-8"))
            self.assertTrue(data["success"])
            self.assertEqual(data["error_kind"], "upstream")
            self.assertEqual(data["status"], 503)
        finally:
            proxy.shutdown(); proxy.server_close()

    def test_score_quality_explicit_4k_always_beats_1080p_even_for_remux(self):
        remux_s = app._score_quality_candidate("1917 (2160p BluRay REMUX DV HDR HEVC) [68.09 GB]", pref_quality="4k")
        webdl_s = app._score_quality_candidate("1917 (2160p WEB-DL HEVC) [15.99 GB]", pref_quality="4k")
        hd_s = app._score_quality_candidate("1917 (1080p WEB-DL x264) [3.2 GB]", pref_quality="4k")
        self.assertGreater(remux_s, hd_s, "Explicit 4k preference must rank even 68GB 4K Remux above 1080p")
        self.assertGreater(webdl_s, remux_s, "Within 4K tier, streamable 16GB WEB-DL should rank above 68GB Remux")

    def test_4k_cinema_auto_picks_streamable_4k_but_avoids_remux_on_auto(self):
        with (
            mock.patch.object(app, "is_4k_unlocked", return_value=True),
            mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)),
            mock.patch.object(app, "_resolve_episode_cached", side_effect=lambda lnk: {
                "success": True,
                "title": "Demo 4K",
                "size": "16 GB" if "webdl" in lnk else ("68 GB" if "remux" in lnk else "4.8 GB"),
                "stream_url": f"https://cdn.example.com/{lnk.rsplit('/', 1)[-1]}.mkv",
                "seek_url": f"https://cdn.example.com/{lnk.rsplit('/', 1)[-1]}.mkv",
                "sid": "sid123",
                "mirrors": [{"url": f"https://cdn.example.com/{lnk.rsplit('/', 1)[-1]}.mkv", "alive": True, "type": "r2"}],
            }),
            mock.patch.object(app.StreamSession, "warm_async", return_value=None),
        ):
            cfg_streamable, err1 = app._prepare_play_target({
                "movie_permalink": "https://4khdhub.one/demo-movie-1/",
                "preferred_quality": "auto",
                "quality_options": [
                    {"title": "[4K HDR] Demo (2160p REMUX) [68.0 GB]", "link": "https://hubcloud.mov/drive/remux68"},
                    {"title": "[4K HDR] Demo (2160p WEB-DL) [15.9 GB]", "link": "https://hubcloud.mov/drive/webdl16"},
                    {"title": "[HD Stream] Demo (1080p WEB-DL) [4.8 GB]", "link": "https://hubcloud.mov/drive/hd1080"},
                ],
            }, srv_port=5050)
            self.assertIsNone(err1)
            self.assertEqual(cfg_streamable["hdhub_link"], "https://hubcloud.mov/drive/webdl16")
            self.assertTrue(cfg_streamable.get("is_4k_cinema"))

            cfg_remux_only, err2 = app._prepare_play_target({
                "movie_permalink": "https://4khdhub.one/demo-movie-2/",
                "preferred_quality": "auto",
                "quality_options": [
                    {"title": "[4K HDR] Demo (2160p REMUX) [68.0 GB]", "link": "https://hubcloud.mov/drive/remux68"},
                    {"title": "[HD Stream] Demo (1080p WEB-DL) [4.8 GB]", "link": "https://hubcloud.mov/drive/hd1080"},
                ],
            }, srv_port=5050)
            self.assertIsNone(err2)
            self.assertEqual(cfg_remux_only["hdhub_link"], "https://hubcloud.mov/drive/hd1080")

    def test_4k_cinema_series_defaults_and_prewarms_4k_episode_when_unlocked(self):
        series_html = """
        <html><head><title>Fallout S01 4K - 4KHDHub</title></head><body>
        <div id="episodes">
          <div class="episode-header">
            <div class="episode-number">S01</div>
            <h3 class="episode-title">Season 1 480p</h3>
            <div class="episode-download-item"><span class="badge-psa">EP-01</span><span class="badge-size">400 MB</span><div class="episode-file-title">Episode 1</div><a href="https://hubcloud.mov/drive/s1e1_480">480p</a></div>
          </div>
          <div class="episode-header">
            <div class="episode-number">S01</div>
            <h3 class="episode-title">Season 1 1080p</h3>
            <div class="episode-download-item"><span class="badge-psa">EP-01</span><span class="badge-size">1.1 GB</span><div class="episode-file-title">Episode 1</div><a href="https://hubcloud.mov/drive/s1e1_1080">1080p</a></div>
          </div>
          <div class="episode-header">
            <div class="episode-number">S01</div>
            <h3 class="episode-title">Season 1 2160p 4K HDR</h3>
            <div class="episode-download-item"><span class="badge-psa">EP-01</span><span class="badge-size">2.4 GB</span><div class="episode-file-title">Episode 1</div><a href="https://hubcloud.mov/drive/s1e1_4k">4K</a></div>
          </div>
        </div>
        </body></html>
        """
        url = "https://4khdhub.one/fallout-series-99/"
        with (
            mock.patch.object(app, "_get_post_html_cached", return_value=(series_html, url)),
            mock.patch.object(app, "is_4k_unlocked", return_value=True),
        ):
            parsed = app.parse_4khdhub_movie(url, decode_gm=False)
        seasons = parsed.get("seasons") or []
        self.assertTrue(seasons, f"Expected parsed seasons, got {parsed}")
        self.assertIn("2160p", seasons[0]["title"], f"4K Cinema series should put 4K season first when unlocked, got {[s['title'] for s in seasons]}")

        prewarmed_links = []
        with (
            mock.patch.object(app, "_is_stream_io_active", return_value=False),
            mock.patch.object(app, "is_4k_unlocked", return_value=True),
            mock.patch.object(app, "_get_movie_details_cached", return_value=parsed),
            mock.patch.object(app, "get_user_settings", return_value={"download_prefs": {"stream_quality": "auto"}, "profile": {"preferred_language": "Auto"}}),
            mock.patch.object(app, "_prewarm_episode_async", side_effect=lambda lnk: prewarmed_links.append(lnk)),
            mock.patch.object(app.threading, "Thread", side_effect=lambda target, daemon=True: mock.MagicMock(start=target)),
        ):
            app._MOVIE_PREWARM_TS.clear()
            app._MOVIE_PREWARM_EVENTS.clear()
            app._prewarm_movie_async(url)
        self.assertIn("https://hubcloud.mov/drive/s1e1_4k", prewarmed_links)

    def test_prepare_play_exclude_urls_falls_back_to_google_cdn_and_marks_unseekable(self):
        r2_u = "https://fast-r2.example.com/movie4k.mkv"
        gcdn_u = "https://video-downloads.googleusercontent.com/movie4k_fallback"
        with (
            mock.patch.object(app, "is_4k_unlocked", return_value=True),
            mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)),
            mock.patch.object(app, "_resolve_episode_cached", return_value={
                "success": True,
                "title": "Dune 2160p 4K HDR",
                "size": "18 GB",
                "stream_url": r2_u,
                "seek_url": r2_u,
                "sid": "sid4k",
                "mirrors": [
                    {"url": r2_u, "alive": True, "type": "r2", "bps": 5_000_000.0},
                    {"url": gcdn_u, "alive": True, "type": "google_cdn", "bps": 3_000_000.0},
                ],
            }),
            mock.patch.object(app.StreamSession, "warm_async", return_value=None),
        ):
            cfg, err = app._prepare_play_target({
                "movie_permalink": "https://4khdhub.one/dune-movie-4k/",
                "hdhub_link": "https://hubcloud.mov/drive/dune4k",
                "preferred_quality": "4K UHD",
                "exclude_urls": [r2_u],
            }, srv_port=5050)
        self.assertIsNone(err)
        self.assertEqual(cfg.get("active_stream_url"), gcdn_u)
        self.assertIn("video-downloads.googleusercontent.com", cfg.get("target", ""))
        self.assertFalse(cfg.get("seekable"), "Falling back to google_cdn only must set seekable=False dynamically")
        self.assertTrue(cfg.get("is_4k"))

    def test_http11_error_responses_and_truncated_stream_do_not_corrupt_keepalive(self):
        import http.client
        import urllib.parse

        srv = app.ThreadedTCPServer(("127.0.0.1", 0), app.RequestHandler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=6)
        try:
            with mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)):
                # 1) 404 /s/nonexistent followed on same keep-alive socket by /api/stream_status
                conn.request("GET", "/s/doesnotexist")
                r1 = conn.getresponse()
                b1 = r1.read()
                self.assertEqual(r1.status, 404)
                self.assertEqual(int(r1.getheader("Content-Length") or len(b1)), len(b1))

                conn.request("GET", "/api/stream?url=")
                r2 = conn.getresponse()
                b2 = r2.read()
                self.assertEqual(r2.status, 400)
                self.assertEqual(int(r2.getheader("Content-Length") or len(b2)), len(b2))

                conn.request("GET", "/api/stream_status?sid=doesnotexist")
                r3 = conn.getresponse()
                j3 = json.loads(r3.read().decode("utf-8"))
                self.assertEqual(r3.status, 200)
                self.assertEqual(j3.get("error_kind"), "none")

                # 2) Section 3 lru_hit with not seek_upstream and open-ended GET must not promise full file length
                app._SESSIONS.clear()
                g_url = "https://video-downloads.googleusercontent.com/openended"
                sess = app.get_stream_session(g_url, "")
                sess.total_size = 50 * 1024 * 1024
                sess.head_buf = b"\x1a\x45\xdf\xa3" + b"H" * 1020
                sess.put_lru_bytes(1024 * 1024, b"L" * (1024 * 1024))
                sess.initialized = True
                q_g = urllib.parse.quote(g_url, safe="")
                conn.request("GET", f"/api/stream?url={q_g}", headers={"Range": "bytes=1048576-"})
                r4 = conn.getresponse()
                b4 = r4.read()
                self.assertEqual(len(b4), int(r4.getheader("Content-Length")), "Sequential LRU hit without seek_upstream must cap Content-Length to written LRU bytes")
                self.assertEqual(len(b4), 1024 * 1024)
        finally:
            conn.close()
            srv.shutdown()
            srv.server_close()

    def test_multi_mirror_failover_registers_fresh_sid_and_stream_status_supports_url_lookup(self):
        import urllib.request

        r2_u = "https://fast-r2.example.com/m1.mkv"
        w_u = "https://worker2.workers.dev/m2.mkv"
        with (
            mock.patch.object(app, "is_4k_unlocked", return_value=True),
            mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)),
            mock.patch.object(app, "_resolve_episode_cached", return_value={
                "success": True,
                "title": "Dune 2160p 4K",
                "size": "16 GB",
                "stream_url": r2_u,
                "seek_url": r2_u,
                "sid": "origsid1",
                "mirrors": [
                    {"url": r2_u, "alive": True, "type": "r2"},
                    {"url": w_u, "alive": True, "type": "worker"},
                ],
            }),
            mock.patch.object(app.StreamSession, "warm_async", return_value=None),
        ):
            app._SHORT_STREAMS["origsid1"] = {
                "stream_url": r2_u, "seek_url": r2_u, "base_offset": 0,
                "sub_size": None, "compress_method": 0, "backup_urls": [w_u],
            }
            cfg, err = app._prepare_play_target({
                "movie_permalink": "https://4khdhub.one/dune-4k/",
                "hdhub_link": "https://hubcloud.mov/drive/dune4k",
                "preferred_quality": "4K",
                "exclude_urls": [r2_u],
            }, srv_port=5050)
        self.assertIsNone(err)
        self.assertEqual(cfg["active_stream_url"], w_u)
        self.assertNotEqual(cfg["hls_sid"], "origsid1", "Mirror switch must mint fresh sid pointing to active mirror")
        self.assertEqual(app.get_short_stream(cfg["hls_sid"])["stream_url"], w_u)

        # Backup servers exposed in single-link alt_opts must also have non-empty sid
        b_opts = [o for o in cfg.get("quality_options", []) if o.get("stream_url") == r2_u or o.get("id", 0) > 0]
        for bo in b_opts:
            self.assertTrue(bo.get("sid"), f"Backup option {bo} must carry registered sid")

        # /api/stream_status must honor url= query override even if stale sid= points elsewhere
        app._SESSIONS.clear()
        s_r2 = app.get_stream_session(r2_u, r2_u)
        s_w = app.get_stream_session(w_u, w_u, backup_urls=[r2_u])
        s_w.record_error("upstream", 503, "worker down")
        srv = app.ThreadedTCPServer(("127.0.0.1", 0), app.RequestHandler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            q_w = urllib.parse.quote(w_u, safe="")
            with urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}/api/stream_status?sid=origsid1&url={q_w}", timeout=5) as resp:
                st = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(st["error_kind"], "upstream")
            self.assertEqual(st["active_url"], w_u)
        finally:
            srv.shutdown()
            srv.server_close()

        # Zero-byte 206 response in _stream_subsplit_range must record upstream error
        s_zero = app.StreamSession("https://z.example.com/z.mkv", seek_url="https://z.example.com/z.mkv")
        empty_resp = mock.MagicMock()
        empty_resp.read.return_value = b""
        empty_resp.read1.return_value = b""
        empty_resp.__enter__.return_value = empty_resp
        empty_resp.__exit__.return_value = False
        with mock.patch.object(s_zero, "open_seek_range", return_value=(empty_resp, 206, "https://z.example.com/z.mkv")):
            em = s_zero._stream_subsplit_range(0, 1023, "https://z.example.com/z.mkv", 1, lambda b: None)
        self.assertEqual(em, 0)
        self.assertEqual(s_zero.last_error_info()["kind"], "upstream")

    def test_explicit_quality_chip_disables_auto_and_24gb_4k_beats_1080p_and_minor_fixes(self):
        # Important #9: 24.0 GB 4K WEB-DL in 4K Cinema Auto must beat 3.2 GB 1080p
        s_24 = app._score_quality_candidate("Movie 2160p WEB-DL [24.0 GB]", pref_quality="auto", is_4k_cinema=True, allow_4k=True)
        s_1080 = app._score_quality_candidate("Movie 1080p WEB-DL [3.2 GB]", pref_quality="auto", is_4k_cinema=True, allow_4k=True)
        self.assertGreater(s_24, s_1080)

        # Important #4: explicit selected_quality_id must force auto_mode=False even if preferred_quality defaults to auto
        with (
            mock.patch.object(app, "is_4k_unlocked", return_value=True),
            mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)),
            mock.patch.object(app, "_resolve_episode_cached", return_value={
                "success": True, "title": "Movie 4K", "size": "15 GB",
                "stream_url": "https://r2.example.com/m.mkv", "seek_url": "https://r2.example.com/m.mkv",
                "sid": "s4k1", "mirrors": [{"url": "https://r2.example.com/m.mkv", "alive": True, "type": "r2"}],
            }),
            mock.patch.object(app.StreamSession, "warm_async", return_value=None),
        ):
            cfg, err = app._prepare_play_target({
                "movie_permalink": "https://4khdhub.one/m/",
                "preferred_quality": "auto",
                "selected_quality_id": 0,
                "hdhub_link": "https://hubcloud.mov/drive/4kopt",
                "quality_options": [
                    {"title": "4K 2160p [15 GB]", "link": "https://hubcloud.mov/drive/4kopt"},
                    {"title": "1080p [3 GB]", "link": "https://hubcloud.mov/drive/1080opt"},
                ],
            }, srv_port=5050)
        self.assertIsNone(err)
        self.assertFalse(cfg["auto_mode"], "Explicit selected_quality_id must turn auto_mode off")
        self.assertIn("detCfg.preferred_quality = chosenQ.title", app.HTML_PAGE)

        # Minor #10: max_parts=3 respected for throttled heavy 4K
        sess3 = app.StreamSession("https://r2.example.com/big.mkv", seek_url="https://r2.example.com/big.mkv")
        sess3.total_size = 16 * 1024 * 1024 * 1024
        sess3.record_mirror_bw("https://r2.example.com/big.mkv", 500_000.0)
        self.assertEqual(sess3.compute_parallel_parts(1024 * 1024, max_parts=3, primary_seek="https://r2.example.com/big.mkv"), 3)

        # Minor #12: ensure_init must not set initialized=True when _fetch_head completely failed
        sess_bad = app.StreamSession("https://dead.example.com/d.mkv", seek_url="https://dead.example.com/d.mkv")
        with mock.patch.object(sess_bad, "open_seek_range", side_effect=OSError("down")):
            sess_bad.ensure_init()
        self.assertFalse(sess_bad.initialized)

    def test_seek_epoch_abort_skips_parallel_block_recovery(self):
        import io
        sess = app.StreamSession("https://cdn.example.com/s.mkv", seek_url="https://cdn.example.com/s.mkv")
        sess.total_size = 50 * 1024 * 1024
        stale_epoch = sess.note_foreground_seek(0)
        sess.note_foreground_seek(20 * 1024 * 1024)  # bumps seek epoch

        class _DummyHandler:
            wfile = io.BytesIO()
            close_connection = False
            _stream_parallel_blocks = app.RequestHandler._stream_parallel_blocks

        h = _DummyHandler()
        empty_slot = app._StreamBlockSlot()
        empty_slot.done = True
        with (
            mock.patch.object(sess, "_start_or_get_block_slot", return_value=(None, empty_slot)),
            mock.patch.object(sess, "prefetch_ahead", return_value=None),
            mock.patch.object(sess, "open_seek_range") as rec_mock,
        ):
            res = h._stream_parallel_blocks(sess, "https://cdn.example.com/s.mkv", 2 * 1024 * 1024, 4 * 1024 * 1024, fg_epoch=stale_epoch)
        self.assertIsNone(res)
        rec_mock.assert_not_called()


class StrictVipLockAndEmailTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig_dir = app._APP_DATA_DIR
        self._orig_cfg = app._CONFIG_FILE
        app._APP_DATA_DIR = self._tmp.name
        app._CONFIG_FILE = os.path.join(self._tmp.name, "streamhub_config.json")
        with app._VIP_LOCK:
            self._orig_runtime = dict(app._VIP_RUNTIME)
            app._VIP_RUNTIME.update({
                "loaded": False,
                "active": False,
                "code": "",
                "label": "",
                "duration_seconds": 0,
                "max_devices": 1,
                "allow_4k": False,
                "allow_download": False,
                "price_inr": None,
                "device_id": "",
                "activated_epoch": 0.0,
                "expires_epoch": 0.0,
                "unlock_until_mono": 0.0,
                "last_remote_check_mono": 0.0,
                "last_reason": "Enter a VIP Access Key to unlock StreamHub",
            })

    def tearDown(self):
        with app._VIP_LOCK:
            app._VIP_RUNTIME.clear()
            app._VIP_RUNTIME.update(self._orig_runtime)
        app._APP_DATA_DIR = self._orig_dir
        app._CONFIG_FILE = self._orig_cfg
        self._tmp.cleanup()

    def _reset_loaded(self):
        with app._VIP_LOCK:
            app._VIP_RUNTIME.update({
                "loaded": False,
                "active": False,
                "code": "",
                "label": "",
                "duration_seconds": 0,
                "allow_4k": False,
                "allow_download": False,
                "unlock_until_mono": 0.0,
                "last_remote_check_mono": 0.0,
            })

    def test_fresh_device_starts_locked_without_free_trial(self):
        with mock.patch("time.time", return_value=1_000_000.0), mock.patch("time.monotonic", return_value=500.0):
            st = app.get_vip_status(verify_remote=False)
            ok, err = app._require_vip_or_error()

        self.assertFalse(st["active"])
        self.assertFalse(st.get("is_trial", False))
        self.assertFalse(st["allow_4k"])
        self.assertFalse(st["allow_download"])
        self.assertEqual(st["remaining_sec"], 0)
        self.assertEqual(st["code"], "")
        self.assertFalse(ok)
        self.assertTrue(err.get("vip_required"))
        self.assertFalse(hasattr(app, "VIP_FREE_TRIAL_SECONDS"))

        saved = app._load_app_config()
        self.assertNotIn("vip_trial", saved)
        self.assertFalse(saved.get("vip_session"))

    def test_legacy_trial_session_is_revoked_and_locked_on_reload(self):
        app._save_app_config({
            "vip_device_id": "dev_legacy_trial",
            "vip_trial": {
                "used": True,
                "started_wall": 4_000_000.0,
                "expires_wall": 4_003_600.0,
                "duration_seconds": 3600,
            },
            "vip_session": {
                "code": "SHVIP-TRIAL-1H",
                "label": "1-Hour Free Trial",
                "duration_seconds": 3600,
                "max_devices": 1,
                "allow_4k": True,
                "allow_download": True,
                "price_inr": 0,
                "device_id": "dev_legacy_trial",
                "activated_epoch": 4_000_000.0,
                "expires_epoch": 4_003_600.0,
                "expires_wall_est": 4_003_600.0,
                "is_trial": True,
            },
        })
        with mock.patch("time.time", return_value=4_000_100.0), mock.patch("time.monotonic", return_value=100.0):
            st = app.get_vip_status(verify_remote=False)
            ok, err = app._require_vip_or_error()

        self.assertFalse(st["active"])
        self.assertFalse(st.get("is_trial", False))
        self.assertFalse(st["allow_4k"])
        self.assertFalse(st["allow_download"])
        self.assertEqual(st["code"], "")
        self.assertFalse(ok)
        self.assertTrue(err.get("vip_required"))
        saved = app._load_app_config()
        self.assertIsNone(saved.get("vip_session"))

    def test_paid_session_persists_and_deactivate_stays_locked(self):
        app._save_app_config({
            "vip_device_id": "dev_test_paid",
            "vip_session": {
                "code": "SHVIP-30D-ABCD-EFGH",
                "label": "1 Month Popular",
                "duration_seconds": 2592000,
                "max_devices": 1,
                "allow_4k": False,
                "allow_download": False,
                "price_inr": 49,
                "device_id": "dev_test_paid",
                "activated_epoch": 4_000_000.0,
                "expires_epoch": 6_592_000.0,
                "expires_wall_est": 6_592_000.0,
                "is_trial": False,
            },
        })
        with (
            mock.patch("time.time", return_value=4_000_100.0),
            mock.patch("time.monotonic", return_value=50.0),
            mock.patch.object(app, "_vip_verify_remote_sync"),
        ):
            st_paid = app.get_vip_status(verify_remote=False)
        self.assertTrue(st_paid["active"])
        self.assertFalse(st_paid.get("is_trial", False))
        self.assertEqual(st_paid["code"], "SHVIP-30D-ABCD-EFGH")

        locked = app.deactivate_vip_session()
        self.assertFalse(locked["active"])
        self._reset_loaded()
        with mock.patch("time.time", return_value=4_000_200.0), mock.patch("time.monotonic", return_value=70.0):
            after_reload = app.get_vip_status(verify_remote=False)
        self.assertFalse(after_reload["active"])

    def test_stream_and_watch_endpoints_block_without_vip_key(self):
        import urllib.error
        import urllib.parse
        import urllib.request

        sid = app.register_short_stream("https://cdn.example.com/movie.mkv", title="Locked Movie")
        srv = app.ThreadedTCPServer(("127.0.0.1", 0), app.RequestHandler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            q_u = urllib.parse.quote("https://cdn.example.com/movie.mkv", safe="")
            for path in (
                f"/s/{sid}.mkv",
                f"/api/stream?url={q_u}",
                f"/api/hls/playlist.m3u8?sid={sid}",
                f"/api/playlist.m3u8?sid={sid}",
                f"/watch?url={q_u}",
                f"/phone/{sid}",
                f"/api/offline_stream?id=demo1",
            ):
                with self.assertRaises(urllib.error.HTTPError, msg=f"GET {path} must fail with 403 when locked") as ctx:
                    urllib.request.urlopen(base + path, timeout=5)
                self.assertEqual(ctx.exception.code, 403, f"Expected 403 for GET {path}")

            for post_path, payload in (
                ("/api/resolve", {"url": "https://hubcloud.mov/drive/abc"}),
                ("/api/prepare_play", {"hdhub_link": "https://hubcloud.mov/drive/abc"}),
                ("/api/play_inbuilt", {"stream_url": "https://cdn.example.com/movie.mkv"}),
                ("/api/play_vlc", {"stream_url": "https://cdn.example.com/movie.mkv"}),
                ("/api/register_stream", {"stream_url": "https://cdn.example.com/movie.mkv"}),
            ):
                req = urllib.request.Request(
                    base + post_path,
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError, msg=f"POST {post_path} must fail with 403 when locked") as ctx:
                    urllib.request.urlopen(req, timeout=5)
                self.assertEqual(ctx.exception.code, 403, f"Expected 403 for POST {post_path}")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_ui_removes_free_trial_copy_and_gates_inline_player(self):
        # Legacy 1-hour promo trial stays removed; v14 intentionally offers 7-Day Free Trial (HD)
        for forbidden in ("1-Hour Free Trial", "1h Free Trial", "SHVIP-TRIAL-1H"):
            self.assertNotIn(forbidden, app.HTML_PAGE)
        self.assertIn("function openInlinePlayer() {\n        if (!requireVipAccess(() => openInlinePlayer())) return;", app.HTML_PAGE.replace("\r\n", "\n"))
        self.assertIn("function launchAndroidDirectStream(cfg) {\n        if (!requireVipAccess(() => launchAndroidDirectStream(cfg))) return false;", app.HTML_PAGE.replace("\r\n", "\n"))

    def test_support_email_updated_and_app_version_bumped(self):
        base_dir = os.path.dirname(os.path.abspath(app.__file__))
        with open(os.path.join(base_dir, "dist", "version.json"), "r", encoding="utf-8") as f:
            manifest = json.load(f)
        self.assertTrue(str(app.APP_VERSION).strip())
        self.assertEqual(app.APP_VERSION, manifest.get("version"))
        with open(os.path.join(base_dir, "app.py"), "r", encoding="utf-8") as f:
            py_src = f.read()
        self.assertIn("streamhub842@gmail.com", py_src)
        self.assertNotIn("keymail@hilmail.co", py_src)
        self.assertNotIn("khushalsharma4543@gmail.com", py_src)

        kt_path = os.path.join(
            os.path.dirname(base_dir),
            "StreamHubAndroid", "app", "src", "main", "kotlin", "com", "streamhub", "app", "MainActivity.kt",
        )
        if os.path.isfile(kt_path):
            with open(kt_path, "r", encoding="utf-8") as f:
                kt_src = f.read()
            self.assertIn("streamhub842@gmail.com", kt_src)
            self.assertNotIn("keymail@hilmail.co", kt_src)
            self.assertNotIn("khushalsharma4543@gmail.com", kt_src)
            self.assertIn("__shOnAppResume", kt_src)

        docs_path = os.path.join(base_dir, "docs", "index.html")
        with open(docs_path, "r", encoding="utf-8") as f:
            docs_html = f.read()
        self.assertIn("streamhub842@gmail.com", docs_html)

    def test_release_manifest_checksums_and_docs_match_artifacts(self):
        import hashlib
        import re

        base_dir = os.path.dirname(os.path.abspath(app.__file__))
        with open(os.path.join(base_dir, "dist", "version.json"), "r", encoding="utf-8") as f:
            manifest = json.load(f)

        self.assertEqual(manifest.get("version"), app.APP_VERSION)
        self.assertEqual(manifest.get("apk_version"), app.APP_VERSION)
        for field in ("apk_sha256", "py_sha256", "sha256"):
            val = str(manifest.get(field, "") or "")
            self.assertRegex(val, r"^[0-9a-f]{64}$", f"Manifest {field} must be valid 64-char lowercase SHA-256, got {val!r}")

        def _sha256_file(path):
            h = hashlib.sha256()
            with open(path, "rb") as fp:
                while True:
                    b = fp.read(65536)
                    if not b:
                        break
                    h.update(b)
            return h.hexdigest().lower()

        app_path = os.path.join(base_dir, "app.py")
        app_sha = _sha256_file(app_path)
        android_py = os.path.join(os.path.dirname(base_dir), "StreamHubAndroid", "app", "src", "main", "python", "streamhub_app.py")
        if os.path.isfile(android_py):
            self.assertEqual(_sha256_file(android_py), app_sha, "streamhub_app.py is out of sync with app.py")
        valid_py_shas = {app_sha}
        with open(app_path, "rb") as fp:
            raw_app = fp.read()
        if b"\r\n" not in raw_app:
            valid_py_shas.add(hashlib.sha256(raw_app.replace(b"\n", b"\r\n")).hexdigest().lower())
        # EXE-only releases keep apk_version/py_download_url pinned to the last Android release,
        # so py_sha256 must match app.py only when apk_version and exe_version move together.
        if manifest.get("exe_version") == manifest.get("apk_version"):
            self.assertIn(manifest["py_sha256"], valid_py_shas, "dist/version.json py_sha256 does not match app.py")

        if os.environ.get("SH_CHECK_LOCAL_ARTIFACTS") == "1":
            local_apk = os.path.join(base_dir, "StreamHub.apk")
            if os.path.isfile(local_apk):
                self.assertEqual(manifest["apk_sha256"], _sha256_file(local_apk), "dist/version.json apk_sha256 does not match StreamHub.apk")
                self.assertEqual(int(manifest["apk_size_bytes"]), os.path.getsize(local_apk))

            local_exe = os.path.join(base_dir, "dist", "StreamHub.exe")
            if os.path.isfile(local_exe):
                self.assertEqual(manifest["sha256"], _sha256_file(local_exe), "dist/version.json sha256 does not match dist/StreamHub.exe")
                self.assertEqual(int(manifest["size_bytes"]), os.path.getsize(local_exe))

        docs_html = os.path.join(base_dir, "docs", "index.html")
        with open(docs_html, "r", encoding="utf-8") as f:
            html = f.read()
        self.assertIn(manifest["apk_sha256"], html, "docs/index.html missing exact apk_sha256")
        apk_dl_url = str(manifest.get("apk_download_url", "") or "")
        self.assertTrue(apk_dl_url, "dist/version.json missing apk_download_url")
        self.assertIn(apk_dl_url, html, "docs/index.html missing exact apk_download_url")
        self.assertIn(manifest["sha256"], html, "docs/index.html missing exact EXE sha256")
        exe_dl_url = str(manifest.get("download_url", "") or "")
        self.assertTrue(exe_dl_url, "dist/version.json missing download_url")
        self.assertIn(exe_dl_url, html, "docs/index.html missing exact EXE download_url")

    def test_netflix_vip_cards_preserve_prices_and_phone_layout(self):
        expected_prices = {"15d": 29, "30d": 49, "3m": 119, "6m": 199, "1y": 349}
        actual_prices = {p["id"]: p["price_inr"] for p in app.VIP_PLANS_META}
        self.assertEqual(actual_prices, expected_prices)
        for token in (
            "Choose the plan that's right for you",
            "Most Popular",
            "vip-nf-banner",
            "vip-nf-watermark",
            "vipTierTabs",
            "btnVipBuySelectedCta",
            "scroll-snap-type: x mandatory",
        ):
            self.assertIn(token, app.HTML_PAGE)

    def test_parse_hdhub4u_series_post_adjacent_heading_episodes(self):
        html = """
        <html><head><title>Panchayat (Season 5) WEB-DL - HDHub4u</title></head><body><main>
        <h4><a href="https://hubdrive.blog/packs/mvpeigel">4K/2160p SDR WEB-DL PACK [32.2GB]</a></h4>
        <h4><span><strong>EPiSODE 1</strong></span></h4>
        <h4><span>720p – <a href="https://hubdrive.blog/file/ep1_720">Drive</a> | <a href="https://hubcdn.club/file/ep1_720i">Instant</a></span></h4>
        <h4><span>1080p – <a href="https://hubdrive.blog/file/ep1_1080">Drive</a></span></h4>
        <hr />
        <h4><span><strong>EPiSODE 2</strong></span></h4>
        <h4><span>720p – <a href="https://hubdrive.blog/file/ep2_720">Drive</a></span></h4>
        <h4><span>1080p – <a href="https://hubdrive.blog/file/ep2_1080">Drive</a></span></h4>
        </main></body></html>
        """
        parsed = app._parse_hdhub4u_series_post(
            "https://hdhub4u.cl/panchayat-season-5/",
            html,
            decode_gm=False,
        )
        self.assertIsNotNone(parsed)
        self.assertTrue(parsed.get("is_series"))
        self.assertGreaterEqual(len(parsed.get("packs") or []), 1)
        seasons = parsed.get("seasons") or []
        self.assertGreaterEqual(len(seasons), 1)
        ep0 = seasons[0]["episodes"][0]
        self.assertEqual(ep0["ep_label"], "EP-01")
        self.assertTrue(any("1080" in str(q.get("title", "")).lower() for q in (ep0.get("qualities") or [])))

    def test_prepare_play_target_preserves_tapped_4k_series_episode_over_packs(self):
        pack_details = {
            "success": True,
            "is_series": True,
            "title": "Panchayat (Season 5)",
            "seasons": [],
            "packs": [
                {"title": "4K/2160p SDR WEB-DL PACK [32.2GB]", "link": "https://hubdrive.blog/packs/mvpeigel"},
                {"title": "480p x264 [1.2GB]", "link": "https://hblinks.lol/archives/123706"},
            ],
            "qualities": [
                {"title": "4K/2160p SDR WEB-DL PACK [32.2GB]", "link": "https://hubdrive.blog/packs/mvpeigel"},
                {"title": "480p x264 [1.2GB]", "link": "https://hblinks.lol/archives/123706"},
            ],
        }
        resolved_calls = []

        def _fake_resolve(link):
            resolved_calls.append(link)
            if link == "https://hubdrive.blog/file/ep1_4k":
                return {
                    "success": True,
                    "title": "Panchayat.S05E01.4K.2160p.SDR.AMZN.WEB-DL.Hindi.DDP5.1.HEVC",
                    "size": "3.91 GB",
                    "sid": "ep14k",
                    "stream_url": "https://pub-fast.r2.dev/panchayat_s05e01_4k.mkv",
                    "seek_url": "https://pub-fast.r2.dev/panchayat_s05e01_4k.mkv",
                    "compress_method": 0,
                    "mirrors": [{"type": "r2", "alive": True, "url": "https://pub-fast.r2.dev/panchayat_s05e01_4k.mkv"}],
                }
            return {
                "success": True,
                "title": "Panchayat.S05.480p.zip",
                "compress_method": 8,
                "stream_url": "https://pub-fast.r2.dev/panchayat_480p.zip",
                "seek_url": "",
                "base_offset": 226,
                "sub_size": 164499766,
            }

        with (
            mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)),
            mock.patch.object(app, "is_4k_unlocked", return_value=True),
            mock.patch.object(app, "get_user_settings", return_value={"download_prefs": {"stream_quality": "auto"}, "profile": {"preferred_language": "Auto"}}),
            mock.patch.object(app, "_get_movie_details_cached", return_value=pack_details),
            mock.patch.object(app, "_resolve_episode_cached", side_effect=_fake_resolve),
            mock.patch.object(app.StreamSession, "ensure_init", return_value=None),
            mock.patch.object(app.StreamSession, "warm_async", return_value=None),
        ):
            cfg, err = app._prepare_play_target({
                "hdhub_link": "https://hubdrive.blog/file/ep1_4k",
                "movie_permalink": "https://hdhub4u.cl/panchayat-season-5/",
                "title": "Panchayat",
                "ep_label": "EP-01",
                "preferred_quality": "auto",
            }, srv_port=5050)

        self.assertIsNone(err)
        self.assertEqual(resolved_calls, ["https://hubdrive.blog/file/ep1_4k"])
        self.assertTrue(cfg.get("seekable"))
        self.assertTrue(cfg.get("is_4k"))
        self.assertEqual(cfg.get("active_quality_label"), "4K UHD")

    def test_stream_handler_sends_503_instead_of_empty_206_when_seek_mirror_fails(self):
        import urllib.parse
        import urllib.request

        app._SESSIONS.clear()
        fake_upstream = "http://127.0.0.1:1/dead.mkv"
        sess = app.get_stream_session(fake_upstream, fake_upstream)
        sess.total_size = 50 * 1024 * 1024
        sess.head_buf = b"\x1a\x45\xdf\xa3" + b"0" * 1020
        sess.initialized = True

        with mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)):
            srv = app.ThreadedTCPServer(("127.0.0.1", 0), app.RequestHandler)
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                q_u = urllib.parse.quote(fake_upstream, safe="")
                url = f"http://127.0.0.1:{srv.server_address[1]}/api/stream?url={q_u}&seek_url={q_u}"
                req = urllib.request.Request(url, headers={"Range": "bytes=10485760-14680063"})
                with mock.patch.object(sess, "open_seek_range", side_effect=RuntimeError("503 upstream down")):
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        r = urllib.request.urlopen(req, timeout=8)
                        r.read()
                self.assertEqual(ctx.exception.code, 503)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_stream_session_4k_expands_head_and_avoids_20s_tail_lockout(self):
        big_media = b"\x1a\x45\xdf\xa3" + (b"X" * (600 * 1024))
        srv = _TestServer(media_bytes=big_media)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            u = f"http://127.0.0.1:{srv.server_port}/remux4k.mkv"
            sess = app.StreamSession(u, seek_url=u)
            with mock.patch.object(sess, "adaptive_head_bytes", return_value=app.HEAD_CACHE_BYTES_4K):
                sess.ensure_init()
            self.assertGreaterEqual(len(sess.head_buf), app.HEAD_CACHE_BYTES_4K)
            self.assertLessEqual(app.TAIL_FAIL_COOLDOWN_SEC, 3.0)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_progressive_seek_dispatches_headers_and_first_chunk_before_full_block(self):
        import urllib.parse
        import urllib.request

        class _SlowBlockHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *args):
                pass
            def do_GET(self):
                total = 4 * 1024 * 1024
                rng = self.headers.get("Range", "")
                start, end = 0, total - 1
                if rng.startswith("bytes="):
                    sp, ep = rng[6:].split("-", 1)
                    start = int(sp) if sp else 0
                    end = min(int(ep), total - 1) if ep else total - 1
                length = end - start + 1
                self.send_response(206)
                self.send_header("Content-Type", "video/x-matroska")
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
                self.send_header("Content-Length", str(length))
                self.end_headers()
                first = min(65536, length)
                self.wfile.write(b"A" * first)
                self.wfile.flush()
                rem = length - first
                if rem > 0:
                    # Simulate a 1MB block taking >1.5s after first chunk (must NOT block TTFB!)
                    if start >= 1048576 and length >= 524288:
                        time.sleep(1.5)
                    self.wfile.write(b"B" * rem)
                    self.wfile.flush()

        class _SlowSrv(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True
        httpd = _SlowSrv(("127.0.0.1", 0), _SlowBlockHandler)
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        proxy = app.ThreadedTCPServer(("127.0.0.1", 0), app.RequestHandler)
        pth = threading.Thread(target=proxy.serve_forever, daemon=True)
        pth.start()
        try:
            with mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)):
                app._SESSIONS.clear()
                up_url = f"http://127.0.0.1:{httpd.server_port}/slow4k.mkv"
                q_u = urllib.parse.quote(up_url, safe="")
                p_url = f"http://127.0.0.1:{proxy.server_address[1]}/api/stream?url={q_u}&seek_url={q_u}"
                req = urllib.request.Request(p_url, headers={"Range": "bytes=1048576-3145727"})
                t0 = time.monotonic()
                with urllib.request.urlopen(req, timeout=12) as resp:
                    first_chunk = resp.read(16384)
                    ttfb = time.monotonic() - t0
                    rest = resp.read()
                self.assertLess(ttfb, 0.75, f"Seek TTFB waited for full 1MB block ({ttfb:.2f}s)")
                self.assertEqual(len(first_chunk) + len(rest), 2 * 1048576)
        finally:
            proxy.shutdown()
            proxy.server_close()
            httpd.shutdown()
            httpd.server_close()

    def test_4k_ensure_init_skips_second_head_fetch_when_tracks_already_parsed(self):
        import struct

        def _ebml_vint_size(val):
            if val < 127:
                return bytes([0x80 | val])
            return bytes([0x40 | (val >> 8), val & 0xFF])

        def _el(eid_bytes, payload):
            return eid_bytes + _ebml_vint_size(len(payload)) + payload

        info_el = _el(b"\x15\x49\xA9\x66", _el(b"\x2A\xD7\xB1", b"\x0f\x42\x40") + _el(b"\x44\x89", struct.pack(">d", 3600.0)))
        trk_entry = _el(b"\xAE", _el(b"\x83", b"\x02") + _el(b"\x86", b"A_AAC") + _el(b"\x22\xB5\x9C", b"hin"))
        tracks_el = _el(b"\x16\x54\xAE\x6B", trk_entry)
        seg_el = b"\x18\x53\x80\x67\x01\xFF\xFF\xFF\xFF\xFF\xFF\xFF" + info_el + tracks_el
        ebml_hdr = b"\x1A\x45\xDF\xA3\x84\x42\x86\x81\x01"
        mkv_bytes = (ebml_hdr + seg_el).ljust(600 * 1024, b"\x00")

        srv = _TestServer(media_bytes=mkv_bytes)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            u = f"http://127.0.0.1:{srv.server_port}/parsed4k.mkv"
            sess = app.StreamSession(u, seek_url=u)
            with (
                mock.patch.object(sess, "adaptive_head_bytes", return_value=app.HEAD_CACHE_BYTES_4K),
                mock.patch.object(sess, "_maybe_start_tail_async", return_value=None),
            ):
                sess.ensure_init()
            self.assertEqual(srv.request_count, 1, "Expected 1 head request when MKV duration & audio tracks fit in 256KB")
            self.assertEqual(len(sess.head_buf), app.HEAD_CACHE_BYTES)
            self.assertGreater(sess.media_info.get("duration_sec", 0), 0)
            self.assertTrue(sess.media_info.get("audio_tracks"))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_byte0_3gb_stream_does_not_redownload_block0_prefix(self):
        import urllib.parse
        import urllib.request

        requested_ranges = []
        fake_total = 4 * 1024 * 1024 * 1024  # 4 GB

        class _RangeTrackHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *args):
                pass
            def do_GET(self):
                rng = self.headers.get("Range", "")
                requested_ranges.append(rng)
                sp, ep = rng[6:].split("-", 1)
                start = int(sp)
                end = int(ep) if ep else min(start + 2 * 1024 * 1024 - 1, fake_total - 1)
                length = end - start + 1
                self.send_response(206)
                self.send_header("Content-Type", "video/x-matroska")
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Range", f"bytes {start}-{end}/{fake_total}")
                self.send_header("Content-Length", str(length))
                self.end_headers()
                self.wfile.write(b"Z" * length)

        class _TrackSrv(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        httpd = _TrackSrv(("127.0.0.1", 0), _RangeTrackHandler)
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        proxy = app.ThreadedTCPServer(("127.0.0.1", 0), app.RequestHandler)
        pth = threading.Thread(target=proxy.serve_forever, daemon=True)
        pth.start()
        try:
            with mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)):
                app._SESSIONS.clear()
                up_url = f"http://127.0.0.1:{httpd.server_port}/huge4k.mkv"
                q_u = urllib.parse.quote(up_url, safe="")
                p_url = f"http://127.0.0.1:{proxy.server_address[1]}/api/stream?url={q_u}&seek_url={q_u}"
                req = urllib.request.Request(p_url, headers={"Range": "bytes=0-1572863"})
                with urllib.request.urlopen(req, timeout=8) as resp:
                    data = resp.read()
                self.assertEqual(len(data), 1572864)
                # Initial head request is bytes=0-262143; continuation must NOT re-request bytes=0-1048575
                self.assertNotIn("bytes=0-1048575", requested_ranges)
                self.assertTrue(any(r.startswith("bytes=262144-") for r in requested_ranges), f"Expected continuation at 262144, got {requested_ranges}")
        finally:
            proxy.shutdown()
            proxy.server_close()
            httpd.shutdown()
            httpd.server_close()

    def test_prepare_play_target_skips_prewarm_wait_when_link_explicit_and_skips_prewarm_during_stream(self):
        ev = threading.Event()
        with app._MOVIE_PREWARM_LOCK:
            app._MOVIE_PREWARM_EVENTS["https://hdhub4u.cl/movie-fast/"] = ev
        try:
            with (
                mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)),
                mock.patch.object(app, "is_4k_unlocked", return_value=True),
                mock.patch.object(app, "get_user_settings", return_value={"download_prefs": {"stream_quality": "auto"}, "profile": {"preferred_language": "Auto"}}),
                mock.patch.object(app, "_get_movie_details_cached", return_value={"success": True, "title": "Fast", "qualities": [{"title": "720p [1 GB]", "link": "https://hubcloud.mov/drive/fast1"}]}),
                mock.patch.object(app, "_resolve_episode_cached", return_value={"success": True, "title": "Fast 720p", "size": "1 GB", "sid": "f1", "stream_url": "https://pub-fast.r2.dev/f.mkv", "seek_url": "https://pub-fast.r2.dev/f.mkv", "compress_method": 0, "mirrors": [{"type": "r2", "alive": True, "url": "https://pub-fast.r2.dev/f.mkv"}]}),
                mock.patch.object(app.StreamSession, "ensure_init", return_value=None),
                mock.patch.object(app.StreamSession, "warm_async", return_value=None),
            ):
                t0 = time.monotonic()
                cfg, err = app._prepare_play_target({
                    "hdhub_link": "https://hubcloud.mov/drive/fast1",
                    "movie_permalink": "https://hdhub4u.cl/movie-fast/",
                    "title": "Fast",
                }, srv_port=5050)
                dt = time.monotonic() - t0
            self.assertIsNone(err)
            self.assertTrue(cfg.get("target"))
            self.assertLess(dt, 0.5, f"_prepare_play_target blocked {dt:.2f}s on movie prewarm event when hdhub_link was already known")

            # Active stream protection pauses background prewarming
            app._stream_io_enter()
            try:
                with mock.patch.object(app, "resolve_hubcloud") as res_mock:
                    app._prewarm_episode_async("https://hubcloud.mov/drive/should_skip_during_stream")
                    time.sleep(0.08)
                res_mock.assert_not_called()
            finally:
                app._stream_io_exit()
        finally:
            ev.set()
            with app._MOVIE_PREWARM_LOCK:
                app._MOVIE_PREWARM_EVENTS.pop("https://hdhub4u.cl/movie-fast/", None)

    def test_update_popup_deferral_resume_and_manifest_fallback(self):
        self.assertEqual(
            app._normalize_update_source("https://github.com/khushal-jangid/streamhub/releases/latest"),
            "https://api.github.com/repos/khushal-jangid/streamhub/releases/latest",
        )
        for token in (
            "deferredUpdatePopupData",
            "_hasBlockingModalOpen",
            "_flushDeferredUpdatePopup",
            "_scheduleBgUpdateRetry",
            "window.__shOnAppResume",
        ):
            self.assertIn(token, app.HTML_PAGE)

        manifest_payload = {
            "version": "3.0.0",
            "apk_version": "3.0.0",
            "exe_version": "2.6.4",
            "apk_download_url": "https://github.com/khushal-jangid/streamhub/releases/download/v3.0.0/StreamHub.apk",
            "apk_sha256": "a" * 64,
            "py_download_url": "https://github.com/khushal-jangid/streamhub/releases/download/v3.0.0/streamhub_app.py",
            "py_sha256": "b" * 64,
            "min_apk_version_code": 28,
            "notes": "v3.0.0 release",
        }

        class _FakeResp:
            def __init__(self, body_bytes):
                self._b = body_bytes
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def read(self):
                return self._b

        def _fake_urlopen(req, timeout=8):
            u = getattr(req, "full_url", str(req))
            if "releases/latest/download/version.json" in u:
                raise OSError("Simulated ISP block on primary asset URL")
            if "raw.githubusercontent.com" in u:
                return _FakeResp(json.dumps(manifest_payload).encode("utf-8"))
            raise AssertionError(f"Unexpected URL: {u}")

        with (
            mock.patch.object(app, "APP_VERSION", "2.6.13"),
            mock.patch.dict(app.os.environ, {"STREAMHUB_APK_VERSION_CODE": "27"}),
            mock.patch.object(app, "_get_effective_update_url", return_value=("https://api.github.com/repos/khushal-jangid/streamhub/releases/latest", "khushal-jangid/streamhub")),
            mock.patch.object(app.urllib.request, "urlopen", side_effect=_fake_urlopen),
        ):
            res_android = app.check_app_update()

        self.assertTrue(res_android["success"])
        self.assertTrue(res_android["update_available"])
        self.assertEqual(res_android["latest_version"], "3.0.0")
        self.assertFalse(res_android["ota_supported"])

        with (
            mock.patch.object(app, "APP_VERSION", "2.6.4"),
            mock.patch.dict(app.os.environ, {"STREAMHUB_APK_VERSION_CODE": "0"}),
            mock.patch.object(app, "_get_effective_update_url", return_value=("https://api.github.com/repos/khushal-jangid/streamhub/releases/latest", "khushal-jangid/streamhub")),
            mock.patch.object(app.urllib.request, "urlopen", side_effect=_fake_urlopen),
        ):
            res_exe = app.check_app_update()

        self.assertTrue(res_exe["success"])
        self.assertFalse(res_exe["update_available"])
        self.assertEqual(res_exe["latest_version"], "2.6.4")


class AppleGlassUiTests(unittest.TestCase):
    def test_glass_theme_is_default_and_supported(self):
        self.assertIn("glass", app._VALID_THEMES)
        with tempfile.TemporaryDirectory() as td:
            fake_cfg = os.path.join(td, "streamhub_config.json")
            with mock.patch.object(app, "_CONFIG_FILE", fake_cfg):
                cfg = app.get_user_settings()
                self.assertEqual(cfg.get("theme"), "netflix")

                updated = app.save_user_settings({"theme": "not_a_real_theme"})
                self.assertEqual(updated.get("theme"), "netflix")

                amoled = app.save_user_settings({"theme": "amoled"})
                self.assertEqual(amoled.get("theme"), "amoled")

    def test_html_page_has_apple_glass_ui_tokens_and_structure(self):
        html = app.HTML_PAGE
        # Deep midnight slate & cyan/indigo ambient bokeh palette
        self.assertIn("--bg: #060911;", html)
        self.assertIn("rgba(56, 189, 248", html)
        self.assertIn("backdrop-filter: blur(", html)

        # Collapsible glass topbar search toggle + floating pill dock search tab
        self.assertIn('id="btnTopSearchToggle"', html)
        self.assertIn('id="dockBtnSearch"', html)
        self.assertIn('id="mobileSearchBar"', html)

        # Rounded frosted hero with primary Watch Now pill & circular glass actions
        self.assertIn('id="btnHeroPlay"', html)
        self.assertIn('id="btnHeroFav"', html)
        self.assertIn('id="btnHeroDownload"', html)

        # Landscape Continue Watching card layout & floating capsule mobile dock
        self.assertIn(".cw-glass-card", html)
        self.assertIn(".mobile-dock-grid", html)
        self.assertIn("dockBtnDownloads", html)
        self.assertIn("dockBtnRemote", html)
        self.assertIn("dockBtnReels", html)
        self.assertIn("btnTopSettings", html)
        self.assertIn("dockSettingsDot", html)

        # Preserve existing core modals and detail views
        for req_id in (
            'id="movieDetailPageModal"',
            'id="detailMoreGrid"',
            'id="vipUnlockModal"',
            'id="settingsModalOverlay"',
            'id="downloadsModalOverlay"',
            'id="hub4kPageModal"',
        ):
            self.assertIn(req_id, html)

    def test_mobile_dock_navigation_smooth_rendering_and_3_simple_rails(self):
        html = app.HTML_PAGE
        # Zero-lag scrolling: no fixed-attachment body repaint or per-card blur/filter passes
        self.assertNotIn("background-attachment: fixed;", html)
        self.assertNotIn("backdrop-filter: blur(16px)", html)
        self.assertNotIn("backdrop-filter: blur(26px)", html)
        self.assertNotIn("filter: brightness(0.76)", html)

        # Dock switching & full-page stack fix
        self.assertIn("nav.mobile-dock.sh-view-hidden", html)
        self.assertIn("function closeAllDockViews(", html)
        self.assertIn("function _markModalOpened(", html)
        self.assertIn("function goHomeDock(", html)

        # Simplified 3-rail home screen and wider thumbnails
        self.assertIn("title: 'Trending Now'", html)
        self.assertIn("title: 'Popular Movies'", html)
        self.assertIn("title: 'Top Web Series'", html)
        for clutter in (
            "Netflix Hits on HDHub4u",
            "Amazon Prime Video Picks",
            "JioHotstar & Bollywood Specials",
            "Hollywood Blockbusters",
        ):
            self.assertNotIn(clutter, html)
        self.assertIn("flex: 0 0 172px !important;", html)
        self.assertIn("aspect-ratio: 5 / 6 !important;", html)

        # Bottom dock stays visible across 4K, Saved/Downloads, Settings tabs + Apple animations
        self.assertIn("SH_DOCK_KEEP_BAR_PAGES", html)
        self.assertIn("-webkit-tap-highlight-color: transparent;", html)
        self.assertIn("id=\"dockSlider\"", html)
        self.assertIn("function _closeFullPageAnimated(", html)
        self.assertIn("@keyframes shAppleSheetIn", html)
        self.assertIn("@keyframes shAppleSheetOut", html)
        self.assertIn("@keyframes shAppleDialogIn", html)
        self.assertIn("@keyframes shAppleDialogOut", html)
        self.assertIn("@keyframes shApplePosterIn", html)
        self.assertIn("@keyframes shAppleTabPop", html)

        # Apple Grouped Settings UI + Zero Home-screen flash on stacked transitions
        self.assertIn("sh-settings-group", html)
        self.assertIn("sh-settings-vip-card", html)
        self.assertIn('id="settingsVipTitle"', html)
        self.assertIn("shAppleTabFadeIn", html)
        self.assertNotIn("closeSettingsModal(); openVipUnlockModal()", html)
        self.assertNotIn('id="smartFilterStrip"', html)


class BugfixRegressionTests(unittest.TestCase):
    def test_hls_run_fetch_slot_succeeds_without_stream_session_prefetch_crash(self):
        import io
        payload = b"TSSEG" * 1024

        class _FakeHlsResp:
            headers = {"Content-Type": "video/mp2t"}

            def __init__(self, data):
                self._buf = io.BytesIO(data)

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def read1(self, n=-1):
                return self._buf.read(n)

            def read(self, n=-1):
                return self._buf.read(n)

        sess = app.HLSSession("https://cdn.example/master.m3u8")
        sess.segments = [{"idx": 0, "url": "https://cdn.example/seg0.ts", "dur": 4.0, "disc": False, "key_info": None, "map_url": None, "start_sec": 0.0}]
        slot = app._HlsSegSlot()
        sess.in_flight[0] = slot
        with mock.patch.object(app._HTTP_POOL, "open", return_value=_FakeHlsResp(payload)):
            sess._run_fetch_slot(0, slot)

        self.assertTrue(slot.done)
        self.assertIsNone(slot.err, f"Unexpected HLS slot error: {slot.err!r}")
        self.assertEqual(b"".join(slot.chunks), payload)
        self.assertIn(0, sess.seg_cache)

    def test_fetch_update_manifest_ignores_faster_stale_raw_cdn_cache(self):
        import io
        import json

        class _FakeJsonResp:
            def __init__(self, body_dict):
                self._buf = io.BytesIO(json.dumps(body_dict).encode("utf-8"))

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def read(self):
                return self._buf.read()

        def _fake_urlopen(req, timeout=8):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if "raw.githubusercontent.com" in url:
                return _FakeJsonResp({"version": "3.0.6"})
            if "releases/latest/download/version.json" in url:
                time.sleep(0.08)
                return _FakeJsonResp({"version": "3.0.7"})
            raise AssertionError(f"Unexpected fallback call to {url}")

        cands = app._build_update_feed_candidates("https://api.github.com/repos/khushal-jangid/streamhub/releases/latest")
        with mock.patch.object(app.urllib.request, "urlopen", side_effect=_fake_urlopen):
            manifest, err = app._fetch_update_manifest(cands, {"User-Agent": "StreamHub/3.0.6"})

        self.assertIsNone(err)
        self.assertIsNotNone(manifest)
        self.assertEqual(manifest.get("version"), "3.0.7")

    def test_resolve_hubcloud_handles_linkshub_and_gdflix_fastcdn_and_busycdn(self):
        self.assertTrue(app._is_playable_resolved_host("https://links.linkshub.fun/view/8GnybPNfQx"))
        self.assertTrue(app._is_playable_resolved_host("https://gdflix.vip/file/Z5V8IDRqezX0ewG"))

        linkshub_html = '''
        <html><head><title>Mookuthi Amman</title></head><body>
        <a href="https://new3.drivehub.dad/file/5222652">DriveHub</a>
        <a href="https://gdflix.vip/file/Z5V8IDRqezX0ewG">GDFlix</a>
        </body></html>
        '''
        gdflix_html = '''
        <html><head><title>Mookuthi.Amman.2022.1080p.mkv - GDFlix</title></head><body>
        <span id="size">2.82 GB</span>
        <a href="https://busycdn.instadl.rest/token123">Instant DL [10GBPS]</a>
        <a href="https://fastcdn-dl.pages.dev/?url=https%3A%2F%2Fpub-79fd5535.r2.dev%2Fmovie.mkv%3Ftoken%3D1">CLOUD DOWNLOAD [R2]</a>
        </body></html>
        '''

        class _FakeBusyResp:
            url = "https://fastdl-one.pages.dev/?url=https://video-downloads.googleusercontent.com/ADGPM2Fast"
            def __enter__(self):
                return self
            def __exit__(self, exc_type, exc, tb):
                return False
            def read(self):
                return b""

        def _fake_fetch(url, referer=None, timeout=8):
            if "linkshub.fun" in url:
                return linkshub_html, url
            if "gdflix." in url:
                return gdflix_html, "https://new10.gdflix.io/file/Z5V8IDRqezX0ewG"
            return "", url

        with (
            mock.patch.object(app, "fetch_html", side_effect=_fake_fetch),
            mock.patch.object(app._HTTP_POOL, "open", return_value=_FakeBusyResp()),
            mock.patch.object(app, "check_link_alive", return_value=True),
            mock.patch.object(app, "_get_probe_bps", return_value=3_500_000.0),
            mock.patch.object(app.StreamSession, "warm_async", return_value=None),
        ):
            app._HOP_HTML_CACHE.clear()
            res = app.resolve_hubcloud("https://links.linkshub.fun/view/8GnybPNfQx")

        self.assertTrue(res.get("success"), f"Expected linkshub -> gdflix to resolve cleanly, got {res}")
        urls = [m.get("url", "") for m in (res.get("mirrors") or [])]
        self.assertTrue(any("pub-79fd5535.r2.dev/movie.mkv?token=1" in u for u in urls), f"Missing unwrapped R2 URL in {urls}")
        self.assertTrue(any("video-downloads.googleusercontent.com/ADGPM2Fast" in u for u in urls), f"Missing unwrapped busycdn Google URL in {urls}")

    def test_parse_4khdhub_movie_preserves_fallback_links_and_prepare_play_target_fails_over(self):
        html_4k = """
        <html><head><title>Ranma 1/2 (2024) - 4KHDHub</title></head><body>
        <div class="download-item">
          <div class="download-header">Ranma.1.2.1080p.WEB-DL.mkv <code>HEVC</code></div>
          <span class="badge">1080p</span>
          <a href="https://hubcloud.mov/drive/dead404">HubCloud</a>
          <a href="https://hubdrive.space/file/alive_backup">HubDrive</a>
          1.4 GB
        </div>
        </body></html>
        """
        with mock.patch.object(app, "_get_post_html_cached", return_value=(html_4k, "https://4khdhub.one/ranma-1-2/")):
            parsed = app.parse_4khdhub_movie("https://4khdhub.one/ranma-1-2/", decode_gm=False)

        quals = parsed.get("qualities") or []
        self.assertEqual(len(quals), 1)
        self.assertIn("https://hubdrive.space/file/alive_backup", quals[0].get("fallback_links") or [])

        called_links = []

        def _fake_resolve(lnk):
            called_links.append(lnk)
            if "dead404" in lnk:
                return {"success": False, "error": "404 Not Found"}
            return {
                "success": True,
                "title": "Ranma 1/2 1080p",
                "size": "1.4 GB",
                "sid": "ok1",
                "stream_url": "https://pub-ok.r2.dev/ranma.mkv",
                "seek_url": "https://pub-ok.r2.dev/ranma.mkv",
                "compress_method": 0,
                "mirrors": [{"type": "r2_dev", "alive": True, "url": "https://pub-ok.r2.dev/ranma.mkv"}],
            }

        with (
            mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)),
            mock.patch.object(app, "is_4k_unlocked", return_value=True),
            mock.patch.object(app, "get_user_settings", return_value={"download_prefs": {"stream_quality": "1080p"}, "profile": {"preferred_language": "Auto"}}),
            mock.patch.object(app, "_get_movie_details_cached", return_value=parsed),
            mock.patch.object(app, "_resolve_episode_cached", side_effect=_fake_resolve),
            mock.patch.object(app.StreamSession, "ensure_init", return_value=None),
        ):
            cfg, err = app._prepare_play_target({
                "movie_permalink": "https://4khdhub.one/ranma-1-2/",
                "hdhub_link": "https://hubcloud.mov/drive/dead404",
            }, srv_port=5050)

        self.assertIsNone(err, f"Expected fallback_links failover to succeed, got err={err}")
        self.assertTrue(cfg and cfg.get("target"))
        self.assertEqual(called_links, ["https://hubcloud.mov/drive/dead404", "https://hubdrive.space/file/alive_backup"])

    def test_resolve_hubcloud_does_not_cut_off_second_r2_mirror_early(self):
        slow_r2 = "https://fsl.r2.cloudflarestorage.com/slow.mkv"
        fast_r2 = "https://pub-fast123.r2.dev/fast.mkv"
        fake_html = f"""
        <html><head><title>CutOff Test.mkv</title></head><body>
        <span id="size">8.0 GB</span>
        <a href="{slow_r2}">FSL</a>
        <a href="{fast_r2}">FSLv2</a>
        </body></html>
        """

        def _fake_alive(url):
            if url == fast_r2:
                time.sleep(0.55)
            else:
                time.sleep(0.02)
            return True

        def _fake_bps(url):
            return 300_000.0 if url == slow_r2 else 5_000_000.0

        with (
            mock.patch.object(app, "fetch_html", return_value=(fake_html, "https://hubcloud.mov/drive/cutoff_r2")),
            mock.patch.object(app, "check_link_alive", side_effect=_fake_alive),
            mock.patch.object(app, "_get_probe_bps", side_effect=_fake_bps),
            mock.patch.object(app.StreamSession, "warm_async", return_value=None),
        ):
            app._HOP_HTML_CACHE.clear()
            res = app.resolve_hubcloud("https://hubcloud.mov/drive/cutoff_r2")

        self.assertTrue(res.get("success"))
        self.assertEqual(res.get("stream_url"), fast_r2, f"Expected resolve_hubcloud to wait for second R2 mirror, got {res.get('stream_url')}")

    def test_resolve_hubcloud_rejects_all_dead_mirrors_instead_of_returning_success(self):
        fake_html = """
        <html><head><title>Dead Movie.mkv</title></head><body>
        <span id="size">2.1 GB</span>
        <a href="https://pub-dead999.r2.dev/dead.mkv">FSL</a>
        </body></html>
        """
        with (
            mock.patch.object(app, "fetch_html", return_value=(fake_html, "https://hubcloud.mov/drive/dead_all")),
            mock.patch.object(app, "check_link_alive", return_value=False),
            mock.patch.object(app.StreamSession, "warm_async", return_value=None),
        ):
            app._HOP_HTML_CACHE.clear()
            res = app.resolve_hubcloud("https://hubcloud.mov/drive/dead_all")

        self.assertFalse(res.get("success"), f"Expected dead mirrors to return success=False, got {res}")

    def test_v401_resolve_hubcloud_box_and_token_skips_dummy_negn6f(self):
        hd_html = '<html><body><a href="https://hubcloud.mov/box/box123">Download Box</a></body></html>'
        box_html = '<html><body><a href="?t=deadbeef01">Get Links</a></body></html>'
        tok_html = """
        <html><head><title>Box Movie 2026.mkv</title></head><body>
        <span id="size">3.4 GB</span>
        <a id="pxl-1" href="https://pixeldrain.dev/u/negn6f">Dummy</a>
        <script>var pxl = "https://pixeldrain.dev/u/JpeLzEm8"; document.getElementById("pxl-1").href = pxl;</script>
        <a href="https://cdn-east.r2.dev/boxmovie.mkv">Cloudflare R2</a>
        </body></html>
        """

        def _fake_fetch(url, referer=None, timeout=8):
            if "hubdrive" in url:
                return hd_html, url
            if "t=deadbeef01" in url:
                return tok_html, url
            return box_html, url

        with (
            mock.patch.object(app, "fetch_html", side_effect=_fake_fetch),
            mock.patch.object(app, "check_link_alive", return_value=True),
            mock.patch.object(app, "_get_probe_bps", return_value=4_000_000.0),
            mock.patch.object(app.StreamSession, "warm_async", return_value=None),
        ):
            app._HOP_HTML_CACHE.clear()
            res = app.resolve_hubcloud("https://hubdrive.blog/file/hd999")

        self.assertTrue(res.get("success"), f"Expected /box/?t= resolution to succeed, got {res}")
        mirror_urls = [m.get("url", "") for m in (res.get("mirrors") or [])]
        self.assertFalse(any("negn6f" in u.lower() for u in mirror_urls), f"Dummy PixelDrain ID negn6f must be skipped: {mirror_urls}")
        self.assertTrue(any("JpeLzEm8" in u for u in mirror_urls), f"Expected real PixelDrain link in {mirror_urls}")
        self.assertTrue(any("cdn-east.r2.dev" in u for u in mirror_urls), f"Expected R2 link in {mirror_urls}")

    def test_v401_extract_hblinks_options_handles_non_heading_buttons(self):
        html_no_headings = """
        <div class="entry-content">
          <p>1080p Hindi [2.1 GB] | <a href="https://hubdrive.blog/file/abc123">HubDrive</a></p>
          <p>720p Dual Audio | <a href="https://hubcloud.mov/box/xyz999">HubCloud</a></p>
          <div class="sharedaddy"><a href="https://t.me/channel">Telegram</a></div>
        </div>
        """
        opts = app._extract_hblinks_options(html_no_headings)
        self.assertEqual(len(opts), 2, f"Expected 2 non-heading links from HBLInks entry-content, got {opts}")
        links = [o["link"] for o in opts]
        self.assertIn("https://hubdrive.blog/file/abc123", links)
        self.assertIn("https://hubcloud.mov/box/xyz999", links)
        self.assertIn("1080p", opts[0]["title"])

    def test_v401_resolve_hubcloud_rejects_502_hdstream4u_hls_allowing_fallback(self):
        err_502 = app.urllib.error.HTTPError("https://cdn.hdstream4u.com/502.m3u8", 502, "Bad Gateway", {}, None)
        with (
            mock.patch.object(app, "resolve_hdstream4u", return_value="https://cdn.hdstream4u.com/502.m3u8"),
            mock.patch.object(app.urllib.request, "urlopen", side_effect=err_502),
        ):
            app._HOP_HTML_CACHE.clear()
            dead_res = app.resolve_hubcloud("https://hdstream4u.com/file/dangal_502")
        self.assertFalse(dead_res.get("success"), f"Dead 502 HLS should fail resolution so fallback runs: {dead_res}")

        r2_ok = "https://pub-dangal.r2.dev/dangal_1080p.mkv"
        with (
            mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)),
            mock.patch.object(app, "is_4k_unlocked", return_value=True),
            mock.patch.object(app, "get_user_settings", return_value={"download_prefs": {"stream_quality": "auto"}, "profile": {"preferred_language": "Auto"}}),
            mock.patch.object(app, "_get_movie_details_cached", return_value={
                "success": True,
                "title": "Dangal (2016)",
                "qualities": [
                    {"title": "HDStream4u HLS", "link": "https://hdstream4u.com/file/dangal_502"},
                    {"title": "1080p [2.5 GB]", "link": "https://hubcloud.mov/drive/dangal_r2"},
                ],
            }),
            mock.patch.object(app, "_resolve_episode_cached", side_effect=lambda u: (
                {"success": False, "error": "HDStream4u offline"} if "hdstream4u" in u else {
                    "success": True, "title": "Dangal 1080p", "size": "2.5 GB", "sid": "d1",
                    "stream_url": r2_ok, "seek_url": r2_ok, "compress_method": 0,
                    "mirrors": [{"type": "r2_dev", "alive": True, "url": r2_ok, "bps": 3_000_000.0}],
                }
            )),
            mock.patch.object(app, "get_short_stream", return_value={"stream_url": r2_ok, "backup_urls": []}),
            mock.patch.object(app.StreamSession, "warm_async", return_value=None),
        ):
            cfg, err = app._prepare_play_target({"movie_permalink": "https://hdhub4u.gs/dangal-2016/"}, srv_port=5050)
        self.assertIsNone(err)
        self.assertIn("dangal_1080p.mkv", cfg.get("target", ""))

    def test_v401_resolve_gofile_url_uses_active_salt_and_dynamic_fallback(self):
        app._GOFILE_TOKEN_STATE.clear()
        seen_wts = []
        tok = "tok_dyn"
        tw = int(time.time() // 14400)
        expected_dyn = app.hashlib.sha256(f"{app.USER_AGENT}::en-US::{tok}::{tw}::abc123deadbeef99".encode("utf-8")).hexdigest()
        js_body = b'var _s = ["\\x61\\x62\\x63\\x31\\x32\\x33\\x64\\x65\\x61\\x64\\x62\\x65\\x65\\x66\\x39\\x39"];'
        gf_ok = json.dumps({
            "status": "ok",
            "data": {"children": {"f1": {"type": "file", "name": "movie.4k.mkv", "mimetype": "video/x-matroska", "size": 9000000000, "link": "https://store5.gofile.io/movie.4k.mkv"}}},
        }).encode("utf-8")

        def _fake_open(method, url, headers=None, timeout=5):
            if "wt.obf.js" in url:
                r = mock.MagicMock()
                r.read.return_value = js_body
                r.__enter__ = lambda s: s
                r.__exit__ = lambda s, *a: False
                return r
            wt = (headers or {}).get("X-Website-Token", "")
            seen_wts.append(wt)
            if wt == expected_dyn:
                r = mock.MagicMock()
                r.read.return_value = gf_ok
                r.__enter__ = lambda s: s
                r.__exit__ = lambda s, *a: False
                return r
            raise app.urllib.error.HTTPError(url, 401, "Unauthorized", {}, None)

        with (
            mock.patch.object(app, "_get_gofile_account_token", return_value=tok),
            mock.patch.object(app._HTTP_POOL, "open", side_effect=_fake_open),
        ):
            got = app._resolve_gofile_url("https://gofile.io/d/dyn123")
        self.assertEqual(got, "https://store5.gofile.io/movie.4k.mkv")
        first_expected = app.hashlib.sha256(f"{app.USER_AGENT}::en-US::{tok}::{tw}::12af056dacea0b".encode("utf-8")).hexdigest()
        self.assertEqual(seen_wts[0], first_expected)

    def test_v401_prepare_play_unwraps_packs_and_recovers_stale_404_permalink(self):
        ep1_url = "https://pub-pack.r2.dev/substitute_ep1.mkv"
        seen_links = []

        def _fake_details(url, decode_gm=False):
            if "old-404" in url:
                return {"success": False, "error": "HTTP Error 404: Not Found", "qualities": []}
            return {
                "success": True,
                "title": "The Substitute Season 1",
                "qualities": [{"title": "1080p Pack", "link": "https://hubdrive.blog/packs/sub1080"}],
            }

        def _fake_resolve(lnk):
            seen_links.append(lnk)
            if "/packs/" in lnk:
                return {
                    "success": True,
                    "is_series": True,
                    "pack_title": "The Substitute",
                    "seasons": [{"season": "Episodes", "episodes": [{"ep_label": "EP-01", "link": "https://hubdrive.blog/file/ep1_direct"}]}],
                }
            return {
                "success": True, "title": "The Substitute EP01", "size": "1.2 GB", "sid": "sub1",
                "stream_url": ep1_url, "seek_url": ep1_url, "compress_method": 0,
                "mirrors": [{"type": "r2_dev", "alive": True, "url": ep1_url, "bps": 4_000_000.0}],
            }

        with (
            mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)),
            mock.patch.object(app, "is_4k_unlocked", return_value=True),
            mock.patch.object(app, "get_user_settings", return_value={"download_prefs": {"stream_quality": "auto"}, "profile": {"preferred_language": "Auto"}}),
            mock.patch.object(app, "_get_movie_details_cached", side_effect=_fake_details),
            mock.patch.object(app, "search_hdhub4u", return_value=[{"title": "The Substitute (Season 1)", "permalink": "https://hdhub4u.gs/the-substitute-season-1-fixed/"}]),
            mock.patch.object(app, "_resolve_episode_cached", side_effect=_fake_resolve),
            mock.patch.object(app, "get_short_stream", return_value={"stream_url": ep1_url, "backup_urls": []}),
            mock.patch.object(app.StreamSession, "warm_async", return_value=None),
        ):
            cfg, err = app._prepare_play_target({"movie_permalink": "https://hdhub4u.gs/old-404/", "title": "The Substitute (Season 1)"}, srv_port=5050)
        self.assertIsNone(err, f"Expected 404 + /packs/ recovery to succeed, got err={err}")
        self.assertIn("https://hubdrive.blog/file/ep1_direct", seen_links)
        self.assertIn("substitute_ep1.mkv", cfg.get("target", ""))

    def test_v401_parse_movie_details_sets_title_trims_related_and_preserves_hero_idx(self):
        fake_post = """
        <html><head><title>Real Movie (2026) Dual Audio 1080p - HDHub4u</title></head><body><main>
        <h1>Real Movie (2026)</h1>
        <div class="entry-content">
          <h3><a href="https://hubcloud.mov/drive/real_ok">1080p [2.1 GB]</a></h3>
        </div>
        <div class="yarpp-related">
          <h3><a href="https://hubcloud.mov/drive/decoy_related">1080p [1.9 GB]</a></h3>
        </div>
        </main></body></html>
        """
        with mock.patch.object(app, "_get_post_html_cached", return_value=(fake_post, "https://hdhub4u.gs/real-movie-2026/")):
            app._MOVIE_DETAILS_CACHE.clear()
            det = app.parse_movie_details("https://hdhub4u.gs/real-movie-2026/")
        self.assertTrue(det.get("success"))
        self.assertIn("Real Movie", det.get("title", ""))
        q_links = [q.get("link", "") for q in (det.get("qualities") or [])]
        self.assertIn("https://hubcloud.mov/drive/real_ok", q_links)
        self.assertNotIn("https://hubcloud.mov/drive/decoy_related", q_links)
        self.assertIn("prevHeroKey", app.HTML_PAGE)

    def test_v402_resolve_hubcloud_detects_mkv_zip_when_title_omits_zip(self):
        fake_hc = """
        <html><head><title>Rocky.2026.2160p.x265</title></head><body>
        <span id="size">19.15 GB</span>
        <a href="https://ddl2.cloudserver.workers.dev/abc/Rocky.2026.2160p.mkv.zip">Download Worker</a>
        </body></html>
        """
        fake_entries = (20567349755, [{
            "fname": "Rocky.2026.2160p.mkv",
            "short_name": "Rocky.2026.2160p.mkv",
            "method": 8,
            "usize": 20564211257,
            "csize": 20567349107,
            "lhoff": 0,
            "data_start": 249,
        }])
        with (
            mock.patch.object(app, "fetch_html", return_value=(fake_hc, "https://gamerxyt.com/hubcloud.php?id=r4k")),
            mock.patch.object(app, "check_link_alive", return_value=True),
            mock.patch.object(app, "_get_probe_bps", return_value=2_000_000.0),
            mock.patch.object(app, "parse_remote_zip", return_value=fake_entries),
            mock.patch.object(app.StreamSession, "warm_async", return_value=None),
        ):
            app._HOP_HTML_CACHE.clear()
            res = app.resolve_hubcloud("https://hubcloud.mov/drive/r4k")
        self.assertTrue(res.get("success"))
        self.assertTrue(res.get("is_zip"), f"Expected .mkv.zip mirror URL to trigger is_zip=True: {res}")
        self.assertEqual(res.get("compress_method"), 8)
        self.assertEqual(res.get("base_offset"), 249)

    def test_v402_prepare_play_auto_prefers_direct_mkv_over_cm8_zip(self):
        direct_r2 = "https://b8ad4dc0.r2.cloudflarestorage.com/movie1080.mkv"
        zip_w = "https://ddl2.cloudserver.workers.dev/movie4k.mkv.zip"
        with (
            mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)),
            mock.patch.object(app, "is_4k_unlocked", return_value=True),
            mock.patch.object(app, "get_user_settings", return_value={"download_prefs": {"stream_quality": "auto"}, "profile": {"preferred_language": "Auto"}}),
            mock.patch.object(app, "_get_movie_details_cached", return_value={
                "success": True,
                "title": "Test Zip Skip",
                "qualities": [
                    {"title": "720p Compressed", "link": "https://hubcloud.mov/drive/cm8opt"},
                    {"title": "1080p Direct", "link": "https://hubcloud.mov/drive/directopt"},
                ],
            }),
            mock.patch.object(app, "_resolve_episode_cached", side_effect=lambda lnk: (
                {
                    "success": True, "is_zip": True, "title": "movie720.mkv", "size": "1.2 GB", "sid": "z8",
                    "stream_url": zip_w, "seek_url": "", "base_offset": 249, "sub_size": 1200000000, "compress_method": 8,
                    "mirrors": [{"type": "worker", "alive": True, "url": zip_w, "bps": 1_000_000.0}],
                } if "cm8opt" in lnk else {
                    "success": True, "title": "movie1080.mkv", "size": "2.4 GB", "sid": "d0",
                    "stream_url": direct_r2, "seek_url": direct_r2, "compress_method": 0,
                    "mirrors": [{"type": "r2", "alive": True, "url": direct_r2, "bps": 1_200_000.0}],
                }
            )),
            mock.patch.object(app, "get_short_stream", return_value={"stream_url": direct_r2, "backup_urls": []}),
            mock.patch.object(app.StreamSession, "warm_async", return_value=None),
        ):
            cfg, err = app._prepare_play_target({"movie_permalink": "https://hdhub4u.gs/ztest/"}, srv_port=5050)
        self.assertIsNone(err)
        self.assertIn("movie1080.mkv", cfg.get("target", ""))
        self.assertTrue(cfg.get("seekable"))

    def test_v402_parse_details_skips_empty_cache_and_prefetch_caps_constrained_links(self):
        empty_html = "<html><body><main><h1>Temp Down</h1></main></body></html>"
        valid_html = '<html><head><title>Working Movie (2026) - HDHub4u</title></head><body><main><h3><a href="https://hubcloud.mov/drive/ok1">1080p</a></h3></main></body></html>'
        with mock.patch.object(app, "_get_post_html_cached", side_effect=[(empty_html, "https://hdhub4u.gs/m/"), (valid_html, "https://hdhub4u.gs/m/")]):
            app._MOVIE_DETAILS_CACHE.clear()
            d1 = app.parse_movie_details("https://hdhub4u.gs/m/")
            self.assertEqual(d1.get("qualities"), [])
            d2 = app.parse_movie_details("https://hdhub4u.gs/m/")
            self.assertEqual(len(d2.get("qualities") or []), 1)

        r2_u = "https://c534fe.r2.cloudflarestorage.com/hub/slow1080.mkv"
        sess = app.StreamSession(r2_u, seek_url=r2_u)
        sess.total_size = 5 * 1024 * 1024 * 1024
        sess.record_mirror_bw(r2_u, 340_000.0)
        self.assertEqual(sess._prefetch_slots_limit(), 8)
        self.assertEqual(sess.lookahead_blocks(), 10)

    def test_v402_pk_zip_magic_marked_and_slow_pool_socket_not_reused(self):
        pk_url = "https://edge-cdn.example.com/dl/hidden_zip_blob"
        fake_resp = mock.MagicMock()
        fake_resp.status = 206
        fake_resp.url = pk_url
        fake_resp.read1 = mock.MagicMock(side_effect=[b"PK\x03\x04\x14\x00\x00\x00\x08\x00demo", b""])
        fake_resp.read = fake_resp.read1
        fake_resp.__enter__ = lambda s: s
        fake_resp.__exit__ = lambda s, *a: False
        with mock.patch.object(app._HTTP_POOL, "open", return_value=fake_resp):
            self.assertTrue(app.check_link_alive(pk_url))
        self.assertTrue(app._is_known_zip_url(pk_url))

    def test_stream_subsplit_range_preserves_partial_slice_bytes_instead_of_restarting_from_zero(self):
        u = "https://pub-r2.example.com/partial.mkv"
        sess = app.StreamSession(u, seek_url=u)
        sess.total_size = 2 * 1024 * 1024 * 1024
        sess.initialized = True
        payload = bytes((i % 251) for i in range(524288))
        recover_starts = []

        class _PartialResp:
            def __init__(self, chunks, fail_after=False):
                self._chunks = list(chunks)
                self._fail_after = fail_after
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def read(self, n=-1):
                if self._chunks:
                    return self._chunks.pop(0)
                if self._fail_after:
                    raise ConnectionResetError("mid-slice reset")
                return b""
            def read1(self, n=65536):
                return self.read(n)
            def close(self):
                pass

        def _fake_open(pref, rng, cur_pos=0, timeout=6.0, hedges=(2, 3), **kwargs):
            if rng == "bytes=0-262143":
                return _PartialResp([payload[0:262144]]), 206, u
            if rng == "bytes=262144-524287":
                # Delivers 196608 bytes then drops TCP connection before completing the last 64KB
                return _PartialResp([payload[262144:262144 + 65536], payload[262144 + 65536:262144 + 131072], payload[262144 + 131072:262144 + 196608]], fail_after=True), 206, u
            sp, ep = rng[6:].split("-", 1)
            s_i, e_i = int(sp), int(ep)
            recover_starts.append(s_i)
            return _PartialResp([payload[s_i:e_i + 1]]), 206, u

        out = bytearray()
        with mock.patch.object(sess, "open_seek_range", side_effect=_fake_open):
            wrote = sess._stream_subsplit_range(0, 524287, u, 2, out.extend, timeout=2.0)

        self.assertEqual(wrote, len(payload))
        self.assertEqual(bytes(out), payload)
        self.assertEqual(recover_starts, [262144 + 196608], f"Should recover only trailing gap, got starts={recover_starts}")

    def test_http_pool_uses_fifo_and_drops_throttled_slow_socket(self):
        pool = app._HttpPool()
        c1 = mock.MagicMock()
        c1.sock = mock.MagicMock()
        c2 = mock.MagicMock()
        c2.sock = mock.MagicMock()
        key = ("https", "pub-fifo.r2.dev", 443)
        pool._release(key, c1)
        pool._release(key, c2)

        got_conn, _, reused = pool._acquire("https", "pub-fifo.r2.dev", 443, 5.0)
        self.assertTrue(reused)
        self.assertIs(got_conn, c1, "Pool should rotate connections FIFO instead of pinning LIFO slow socket")

        # Slow throttled response (<80 KB/s across >=64KB read over >0.35s) must close instead of re-pooling
        slow_resp = mock.MagicMock()
        slow_resp.status = 206
        slow_resp.reason = "Partial Content"
        slow_resp.headers = {}
        slow_resp.will_close = False
        slow_resp.isclosed.return_value = True
        slow_resp.read1.return_value = b"A" * 65536
        slow_resp.read.return_value = b"A" * 65536
        slow_conn = mock.MagicMock()
        slow_conn.sock = mock.MagicMock()
        wrapped = app._PooledHTTPResponse(pool, ("https", "slow.r2.dev", 443), slow_conn, slow_resp, "https://slow.r2.dev/x.mkv")
        wrapped._rx_t0 = time.monotonic() - 1.2  # simulate 65KB taking 1.2s (~54 KB/s)
        wrapped.read(65536)
        wrapped.close()
        self.assertNotIn(("https", "slow.r2.dev", 443), pool._idle, "Throttled slow socket must be retired, not re-pooled")

    def test_stream_parallel_blocks_retries_block_recovery_without_downgrading_on_transient_failure(self):
        import io
        u = "https://pub-retry.r2.dev/movie.mkv"
        sess = app.StreamSession(u, seek_url=u)
        sess.total_size = 5 * 1024 * 1024
        sess.initialized = True
        blk_sz = app.LRU_BLOCK_SIZE
        blk1_data = b"B" * blk_sz
        blk2_data = b"C" * blk_sz
        sess.put_lru_bytes(2 * blk_sz, blk2_data)

        class _DummyH:
            close_connection = False
            def __init__(self):
                self.wfile = io.BytesIO()
            _stream_parallel_blocks = app.RequestHandler._stream_parallel_blocks

        h = _DummyH()
        empty_slot = app._StreamBlockSlot()
        empty_slot.done = True
        empty_slot.err = RuntimeError("transient hiccup")
        recovery_attempts = {"n": 0}

        def _fake_start(blk_idx, *a, **kw):
            if blk_idx == 1:
                return None, empty_slot
            return sess.lru.get(blk_idx), None

        class _RecResp:
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def read(self, n=-1):
                if self._pos >= len(blk1_data):
                    return b""
                chunk = blk1_data[self._pos:self._pos + n]
                self._pos += len(chunk)
                return chunk
            def __init__(self):
                self._pos = 0
            read1 = read
            def close(self):
                pass

        def _fake_open_seek(*a, **kw):
            recovery_attempts["n"] += 1
            if recovery_attempts["n"] == 1:
                raise TimeoutError("transient timeout")
            return _RecResp(), 206, u

        with (
            mock.patch.object(sess, "_start_or_get_block_slot", side_effect=_fake_start),
            mock.patch.object(sess, "prefetch_ahead", return_value=None),
            mock.patch.object(sess, "open_seek_range", side_effect=_fake_open_seek),
        ):
            nxt = h._stream_parallel_blocks(sess, u, blk_sz, 3 * blk_sz - 1)

        self.assertGreaterEqual(recovery_attempts["n"], 2)
        self.assertEqual(nxt, 3 * blk_sz, f"Transient block 1 failure must recover and continue parallel block 2, got nxt={nxt}")
        self.assertEqual(h.wfile.getvalue(), blk1_data + blk2_data)

    def test_4k_throttled_foreground_uses_6_parallel_parts_when_allowed(self):
        u = "https://pub-4k-slow.r2.dev/4k.mkv"
        sess = app.StreamSession(u, seek_url=u)
        sess.total_size = 15 * 1024 * 1024 * 1024
        sess.initialized = True
        sess.record_mirror_bw(u, 200_000.0)
        slot = app._StreamBlockSlot()
        seen_parts = []
        with (
            mock.patch.object(sess, "_stream_subsplit_range", side_effect=lambda s, e, p, n, emit, **kw: seen_parts.append(n) or emit(b"X" * (e - s + 1)) or (e - s + 1)),
            mock.patch.object(sess, "prefetch_ahead", return_value=None),
        ):
            sess._run_block_slot(1, app.LRU_BLOCK_SIZE, slot, u, is_foreground=True)

        self.assertEqual(seen_parts, [6], f"Expected 6 foreground parallel sockets on throttled 4K mirror, got {seen_parts}")

    def test_start_android_server_updates_offline_paths_and_migrates_legacy_downloads(self):
        import shutil
        with tempfile.TemporaryDirectory() as td:
            files_dir = os.path.join(td, "files")
            ota_dir = os.path.join(files_dir, "ota")
            ota_movies = os.path.join(ota_dir, "offline_movies")
            asset_dir = os.path.join(files_dir, "chaquopy", "AssetFinder", "app")
            asset_movies = os.path.join(asset_dir, "offline_movies")
            os.makedirs(ota_movies, exist_ok=True)
            os.makedirs(asset_movies, exist_ok=True)

            with open(os.path.join(asset_movies, "m_old.mkv"), "wb") as f:
                f.write(b"LEGACY_BUNDLED_MKV")
            with open(os.path.join(asset_dir, "offline_downloads.json"), "w", encoding="utf-8") as f:
                json.dump([{"id": "m_old", "title": "Bundled", "file_name": "m_old.mkv", "status": "completed", "downloaded_bytes": 18, "total_bytes": 18}], f)

            with open(os.path.join(ota_movies, "m_ota.mp4"), "wb") as f:
                f.write(b"LEGACY_OTA_MP4")
            with open(os.path.join(ota_dir, "offline_downloads.json"), "w", encoding="utf-8") as f:
                json.dump([{"id": "m_ota", "title": "OTA", "file_name": "m_ota.mp4", "status": "completed", "downloaded_bytes": 14, "total_bytes": 14}], f)

            old_state = (
                app._APP_DATA_DIR, app._PROGRESS_FILE, app._CONFIG_FILE,
                app._OFFLINE_DIR, app._OFFLINE_META_FILE, app._OFFLINE_RECONCILED,
                app._ACTIVE_PORT, app._SERVER_REF, app._DESKTOP_MODE,
            )
            srv_ref = None
            try:
                app._SERVER_REF = None
                bound = app.start_android_server(data_dir=files_dir, port=0)
                srv_ref = app._SERVER_REF
                self.assertGreater(bound, 0)
                self.assertEqual(os.path.realpath(app._OFFLINE_DIR), os.path.realpath(os.path.join(files_dir, "offline_movies")))
                self.assertEqual(os.path.realpath(app._OFFLINE_META_FILE), os.path.realpath(os.path.join(files_dir, "offline_downloads.json")))

                # Simulate subsequent APK upgrade deleting ota/ and Chaquopy wiping AssetFinder/app/
                shutil.rmtree(ota_dir, ignore_errors=True)
                shutil.rmtree(asset_dir, ignore_errors=True)

                res = app.list_offline_downloads()
                self.assertTrue(res.get("success"))
                by_id = {it["id"]: it for it in res.get("items", [])}
                self.assertEqual(set(by_id.keys()), {"m_old", "m_ota"})
                self.assertTrue(os.path.isfile(os.path.join(files_dir, "offline_movies", "m_old.mkv")))
                self.assertTrue(os.path.isfile(os.path.join(files_dir, "offline_movies", "m_ota.mp4")))
            finally:
                if srv_ref is not None:
                    try:
                        srv_ref.shutdown()
                        srv_ref.server_close()
                    except Exception:
                        pass
                (
                    app._APP_DATA_DIR, app._PROGRESS_FILE, app._CONFIG_FILE,
                    app._OFFLINE_DIR, app._OFFLINE_META_FILE, app._OFFLINE_RECONCILED,
                    app._ACTIVE_PORT, app._SERVER_REF, app._DESKTOP_MODE,
                ) = old_state

    def test_android_application_migrates_before_python_start_and_sets_data_dir(self):
        base_dir = os.path.dirname(os.path.abspath(app.__file__))
        app_kt = os.path.join(
            os.path.dirname(base_dir),
            "StreamHubAndroid", "app", "src", "main", "kotlin", "com", "streamhub", "app", "StreamHubApplication.kt",
        )
        if not os.path.isfile(app_kt):
            self.skipTest("Sibling StreamHubAndroid directory not present")
        with open(app_kt, "r", encoding="utf-8") as f:
            kt_src = f.read()
        mig_idx = kt_src.find("OfflineStorageMigration.migrateLegacyDownloads(filesDir)")
        py_start_idx = kt_src.find("Python.start(AndroidPlatform")
        ota_del_idx = kt_src.find("otaDir.deleteRecursively()")
        self.assertGreater(mig_idx, 0)
        self.assertGreater(py_start_idx, mig_idx, "Offline migration must run BEFORE Chaquopy Python.start() can rmtree AssetFinder/app")
        self.assertGreater(ota_del_idx, mig_idx, "Offline migration must run BEFORE otaDir.deleteRecursively()")
        self.assertIn("STREAMHUB_DATA_DIR", kt_src)


    def test_remote_app_config_decodes_and_sanitizes_urls_and_emails(self):
        doc = {
            "name": "projects/streamhub-vip/databases/(default)/documents/app_config/streamhub",
            "updateTime": "2026-12-24T08:00:00Z",
            "fields": {
                "maintenance_enabled": {"booleanValue": True},
                "maintenance_title": {"stringValue": "  Server Mirror Shift  "},
                "maintenance_message": {"stringValue": "Back online in 15 mins"},
                "force_update": {"booleanValue": True},
                "min_version": {"stringValue": "3.2.5"},
                "min_apk_version_code": {"integerValue": "48"},
                "force_update_message": {"stringValue": "Please install v3.2.5"},
                "update_url_override": {"stringValue": "javascript:alert(1)"},
                "banner_enabled": {"booleanValue": True},
                "banner_title": {"stringValue": "4K Drop Tonight"},
                "banner_message": {"stringValue": "New releases added"},
                "banner_url": {"stringValue": "https://t.me/streamhub_news"},
                "support_email": {"stringValue": "vip@streamhub.in"},
                "telegram_url": {"stringValue": "intent://evil/#Intent;end"},
                "support_label": {"stringValue": "Telegram VIP Desk"},
            },
        }
        with app._REMOTE_CFG_LOCK:
            app._REMOTE_CFG_CACHE["data"] = None
            app._REMOTE_CFG_CACHE["fetched_at"] = 0.0
        try:
            with (
                mock.patch.object(app, "_firebase_ensure_token", return_value=("tok-1", "uid-1", "")),
                mock.patch.object(app, "_firestore_request", return_value=(200, doc, 1700000000.0)),
            ):
                cfg = app.get_remote_app_config(force_refresh=True)
            self.assertEqual(cfg["source"], "firestore")
            self.assertTrue(cfg["maintenance_enabled"])
            self.assertEqual(cfg["maintenance_title"], "Server Mirror Shift")
            self.assertTrue(cfg["force_update"])
            self.assertEqual(cfg["min_version"], "3.2.5")
            self.assertEqual(cfg["min_apk_version_code"], 48)
            self.assertEqual(cfg["update_url_override"], "")
            self.assertTrue(cfg["banner_enabled"])
            self.assertEqual(cfg["banner_url"], "https://t.me/streamhub_news")
            self.assertEqual(cfg["support_email"], "vip@streamhub.in")
            self.assertEqual(cfg["telegram_url"], "")
            self.assertEqual(cfg["support_label"], "Telegram VIP Desk")
        finally:
            with app._REMOTE_CFG_LOCK:
                app._REMOTE_CFG_CACHE["data"] = None
                app._REMOTE_CFG_CACHE["fetched_at"] = 0.0

    def test_remote_app_config_fails_open_on_403_404_and_exception(self):
        with app._REMOTE_CFG_LOCK:
            app._REMOTE_CFG_CACHE["data"] = None
            app._REMOTE_CFG_CACHE["fetched_at"] = 0.0
        try:
            for outcome in (
                (403, {"error": {"message": "PERMISSION_DENIED"}}, 0.0),
                (404, {"error": {"message": "NOT_FOUND"}}, 0.0),
                TimeoutError("timed out"),
            ):
                with mock.patch.object(app, "_firebase_ensure_token", return_value=("tok-1", "uid-1", "")):
                    if isinstance(outcome, Exception):
                        cm = mock.patch.object(app, "_firestore_request", side_effect=outcome)
                    else:
                        cm = mock.patch.object(app, "_firestore_request", return_value=outcome)
                    with cm:
                        cfg = app.get_remote_app_config(force_refresh=True)
                self.assertEqual(cfg["source"], "fallback")
                self.assertFalse(cfg["maintenance_enabled"])
                self.assertFalse(cfg["force_update"])
                self.assertFalse(cfg["banner_enabled"])
                self.assertEqual(cfg["support_email"], app.DEFAULT_SUPPORT_EMAIL)
        finally:
            with app._REMOTE_CFG_LOCK:
                app._REMOTE_CFG_CACHE["data"] = None
                app._REMOTE_CFG_CACHE["fetched_at"] = 0.0

    def test_remote_app_config_60s_cache_and_http_endpoint(self):
        import http.server
        import threading
        import urllib.request

        doc = {
            "fields": {
                "banner_enabled": {"booleanValue": True},
                "banner_title": {"stringValue": "Live Alert"},
                "telegram_url": {"stringValue": "https://t.me/streamhub_support"},
            }
        }
        calls = {"n": 0}

        def _fake_req(method, url, payload=None, id_token=None):
            calls["n"] += 1
            return (200, doc, 1700000000.0)

        with app._REMOTE_CFG_LOCK:
            app._REMOTE_CFG_CACHE["data"] = None
            app._REMOTE_CFG_CACHE["fetched_at"] = 0.0
        try:
            with (
                mock.patch.object(app, "_firebase_ensure_token", return_value=("tok-1", "uid-1", "")),
                mock.patch.object(app, "_firestore_request", side_effect=_fake_req),
            ):
                c1 = app.get_remote_app_config(force_refresh=False)
                c2 = app.get_remote_app_config(force_refresh=False)
                self.assertEqual(calls["n"], 1)
                self.assertTrue(c1["banner_enabled"])
                self.assertTrue(c2["banner_enabled"])

                srv = http.server.HTTPServer(("127.0.0.1", 0), app.RequestHandler)
                port = srv.server_address[1]
                t = threading.Thread(target=srv.handle_request, daemon=True)
                t.start()
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/remote_config?refresh=1", timeout=5) as r:
                        payload = json.loads(r.read().decode("utf-8"))
                finally:
                    t.join(timeout=2)
                    srv.server_close()

                self.assertEqual(calls["n"], 2)
                self.assertEqual(payload.get("telegram_url"), "https://t.me/streamhub_support")
                self.assertEqual(payload.get("app_version"), app.APP_VERSION)
        finally:
            with app._REMOTE_CFG_LOCK:
                app._REMOTE_CFG_CACHE["data"] = None
                app._REMOTE_CFG_CACHE["fetched_at"] = 0.0

    def test_remote_app_config_ui_and_force_update_guards_present(self):
        with open(os.path.join(os.path.dirname(app.__file__), "app.py"), "r", encoding="utf-8") as fh:
            src = fh.read()
        for token in (
            'id="remoteAnnouncementBanner"',
            'id="remoteMaintenanceOverlay"',
            'id="remoteForceUpdateOverlay"',
            'id="vipTelegramSupportBtn"',
            'function _safeRemoteHttpUrl(',
            'function _applyRemoteAppConfig(',
            'function loadRemoteAppConfig(',
            'const needsApkReinstall = (minApkCode > 0 && curApkCode < minApkCode);',
            'const hasDesktopPkg = Boolean(deskUpd && deskUpd.update_available && _safeRemoteHttpUrl(deskUpd.download_url));',
            "'remoteMaintenanceOverlay', 'remoteForceUpdateOverlay'",
        ):
            self.assertIn(token, src, f"Missing expected remote config token: {token}")


class ComingSoonTests(unittest.TestCase):
    def setUp(self):
        if hasattr(app, "_COMING_SOON_CACHE") and isinstance(app._COMING_SOON_CACHE, dict):
            app._COMING_SOON_CACHE.clear()
            app._COMING_SOON_CACHE.update({"ts": 0.0, "payload": None})

    def _fake_http_resp(self, raw_bytes):
        class _FakeResp:
            def __init__(self, b):
                self._b = b
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def read(self):
                return self._b
        return _FakeResp(raw_bytes)

    def test_dist_coming_soon_json_valid_and_populated(self):
        feed_path = os.path.join(os.path.dirname(os.path.abspath(app.__file__)), "dist", "coming_soon.json")
        self.assertTrue(os.path.isfile(feed_path), f"Missing {feed_path}")
        with open(feed_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        self.assertIsInstance(data, dict)
        self.assertTrue(str(data.get("updated_at") or "").strip())
        features = data.get("features")
        self.assertIsInstance(features, list)
        self.assertGreaterEqual(len(features), 8)
        for item in features:
            for key in ("id", "title", "description", "category", "target_version"):
                self.assertTrue(str(item.get(key) or "").strip(), f"Missing {key} in {item}")
            self.assertIn(item.get("status"), ("in_progress", "testing", "planned"))

    def test_coming_soon_falls_back_to_builtin_when_remote_unreachable(self):
        with mock.patch.object(app.urllib.request, "urlopen", side_effect=OSError("Network unreachable")):
            res = app.get_coming_soon_features()
        self.assertTrue(res["success"])
        self.assertEqual(res["source"], "builtin")
        self.assertGreaterEqual(len(res["features"]), 8)
        for item in res["features"]:
            self.assertIn(item["status"], ("in_progress", "testing", "planned"))
            self.assertTrue(item["title"])

    def test_coming_soon_rejects_malformed_or_empty_payload(self):
        for bad_bytes in (b'{"bad": 123}', b'{"features": [{"title": ""}]}', b'not-json'):
            app._COMING_SOON_CACHE.update({"ts": 0.0, "payload": None})
            with mock.patch.object(app.urllib.request, "urlopen", return_value=self._fake_http_resp(bad_bytes)):
                res = app.get_coming_soon_features(force_refresh=True)
            self.assertTrue(res["success"])
            self.assertEqual(res["source"], "builtin")
            self.assertGreaterEqual(len(res["features"]), 8)

    def test_coming_soon_normalizes_fields_and_status(self):
        payload = json.dumps({
            "updated_at": "2026-12-08",
            "features": [{
                "id": "x1",
                "title": "  New Feature  ",
                "description": "  Fast buffer mode  ",
                "status": "experimental",
                "category": "",
                "target_version": "",
            }],
        }).encode("utf-8")
        with mock.patch.object(app.urllib.request, "urlopen", return_value=self._fake_http_resp(payload)):
            res = app.get_coming_soon_features(force_refresh=True)
        self.assertEqual(res["source"], "remote")
        self.assertEqual(len(res["features"]), 1)
        feat = res["features"][0]
        self.assertEqual(feat["title"], "New Feature")
        self.assertEqual(feat["description"], "Fast buffer mode")
        self.assertEqual(feat["status"], "planned")
        self.assertEqual(feat["category"], "General")
        self.assertEqual(feat["target_version"], "Upcoming")

    def test_coming_soon_cache_ttl_and_force_refresh(self):
        payload = json.dumps({
            "updated_at": "2026-12-08",
            "features": [{
                "id": "f1",
                "title": "Pinch-to-Zoom",
                "description": "Zoom player",
                "category": "Player",
                "status": "in_progress",
                "target_version": "v3.1.0",
            }],
        }).encode("utf-8")
        calls = {"n": 0}
        def _fake_open(req, timeout=6):
            calls["n"] += 1
            return self._fake_http_resp(payload)

        with mock.patch.object(app.urllib.request, "urlopen", side_effect=_fake_open):
            first = app.get_coming_soon_features()
            second = app.get_coming_soon_features()
            third = app.get_coming_soon_features(force_refresh=True)

        self.assertEqual(calls["n"], 2)
        self.assertEqual(first["source"], "remote")
        self.assertEqual(second["source"], "cache")
        self.assertEqual(third["source"], "remote")

    def test_coming_soon_refresh_failure_preserves_cache_and_marks_stale(self):
        payload = json.dumps({
            "updated_at": "2026-12-08",
            "features": [{
                "id": "cached-1",
                "title": "Cached Feature",
                "description": "Kept across failed refresh",
                "category": "Player",
                "status": "in_progress",
                "target_version": "v3.1.0",
            }],
        }).encode("utf-8")
        seen_reqs = []
        def _open_ok(req, timeout=6):
            seen_reqs.append(req)
            return self._fake_http_resp(payload)

        with mock.patch.object(app.urllib.request, "urlopen", side_effect=_open_ok):
            primed = app.get_coming_soon_features(force_refresh=True)
        self.assertEqual(primed["source"], "remote")
        self.assertFalse(primed.get("stale", False))
        self.assertIn("_ts=", seen_reqs[0].full_url)
        self.assertEqual(seen_reqs[0].get_header("Cache-control"), "no-cache")

        with mock.patch.object(app.urllib.request, "urlopen", side_effect=OSError("offline")):
            stale_res = app.get_coming_soon_features(force_refresh=True)
        self.assertEqual(stale_res["source"], "cache")
        self.assertTrue(stale_res.get("stale"))
        self.assertEqual(stale_res["features"][0]["id"], "cached-1")
        self.assertIn("data.stale", app.HTML_PAGE)

    def test_coming_soon_filters_partial_invalid_entries_and_non_list(self):
        non_list_bytes = json.dumps({"updated_at": "2026-12-08", "features": "bad"}).encode("utf-8")
        with mock.patch.object(app.urllib.request, "urlopen", return_value=self._fake_http_resp(non_list_bytes)):
            res_bad = app.get_coming_soon_features(force_refresh=True)
        self.assertEqual(res_bad["source"], "builtin")
        self.assertGreaterEqual(len(res_bad["features"]), 8)

        mixed_bytes = json.dumps({
            "updated_at": "2026-12-08",
            "features": [
                "not-a-dict",
                {"id": "empty", "title": "   "},
                {"id": "ok1", "title": "Valid One", "status": "testing", "category": "Player", "target_version": "v3.1.0"},
            ],
        }).encode("utf-8")
        with mock.patch.object(app.urllib.request, "urlopen", return_value=self._fake_http_resp(mixed_bytes)):
            res_mix = app.get_coming_soon_features(force_refresh=True)
        self.assertEqual(res_mix["source"], "remote")
        self.assertEqual(len(res_mix["features"]), 1)
        self.assertEqual(res_mix["features"][0]["id"], "ok1")
        self.assertEqual(res_mix["features"][0]["status"], "testing")

    def test_coming_soon_manifest_version_and_min_apk_valid(self):
        base_dir = os.path.dirname(os.path.abspath(app.__file__))
        with open(os.path.join(base_dir, "dist", "version.json"), "r", encoding="utf-8") as f:
            manifest = json.load(f)
        self.assertGreaterEqual(
            tuple(int(x) for x in manifest.get("version", "0.0.0").split(".")[:3]),
            (3, 1, 1),
        )
        self.assertGreaterEqual(int(manifest.get("min_apk_version_code", 0)), 40)

    def test_coming_soon_http_endpoint(self):
        import urllib.request
        fake_res = {
            "success": True,
            "source": "remote",
            "updated_at": "2026-12-08",
            "feed_url": "https://example.test/coming_soon.json",
            "features": [{
                "id": "pinch-zoom",
                "title": "Pinch-to-Zoom Player",
                "description": "Zoom",
                "category": "Player",
                "status": "in_progress",
                "target_version": "v3.1.0",
            }],
        }
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), app.RequestHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with mock.patch.object(app, "get_coming_soon_features", return_value=fake_res) as m_fn:
                with urllib.request.urlopen(f"http://127.0.0.1:{srv.server_port}/api/coming_soon?refresh=1", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    body = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(body, fake_res)
            m_fn.assert_called_once_with(force_refresh=True)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_coming_soon_ui_structure_stacking_and_escaping(self):
        html = app.HTML_PAGE
        for token in (
            'onclick="openComingSoonPage()"',
            'id="settingsComingSoonBadge"',
            'id="comingSoonPageModal"',
            'id="comingSoonList"',
            'id="comingSoonSourcePill"',
            'id="comingSoonChips"',
            "closeSubPage('comingSoonPageModal')",
            "closeAllSettingsPages()",
            "function openComingSoonPage(",
            "function refreshComingSoonPage(",
            "function filterComingSoon(",
            "#comingSoonPageModal",
            "loadComingSoonRoadmap(",
        ):
            self.assertIn(token, html, f"Missing UI/JS token: {token}")
        sh_pages_idx = html.index("const SH_FULL_PAGES = [")
        sh_pages_end = html.index("];", sh_pages_idx)
        self.assertIn("'comingSoonPageModal'", html[sh_pages_idx:sh_pages_end])
        render_idx = html.index("function renderComingSoonUi(")
        render_end = html.index("async function loadComingSoonRoadmap(", render_idx)
        render_slice = html[render_idx:render_end]
        self.assertIn("esc(feat.title", render_slice)
        self.assertIn("esc(feat.description", render_slice)
        self.assertIn("esc(feat.category", render_slice)
        self.assertIn("esc(feat.target_version", render_slice)

    def test_android_python_synced_with_app_py(self):
        app_path = os.path.abspath(app.__file__)
        android_py = os.path.join(
            os.path.dirname(os.path.dirname(app_path)),
            "StreamHubAndroid", "app", "src", "main", "python", "streamhub_app.py",
        )
        if not os.path.isfile(android_py):
            self.skipTest("Sibling StreamHubAndroid directory not present")
        with open(app_path, "rb") as f1, open(android_py, "rb") as f2:
            self.assertEqual(f1.read(), f2.read(), "streamhub_app.py is out of sync with app.py")


class NetflixReelDetailTests(unittest.TestCase):
    def test_extract_post_meta_extracts_cast_creator_languages_year_and_youtube(self):
        sample_html = """
        <main>
          <h1>Black Mirror (Season 7) 2025 WEB-DL</h1>
          <p><a href="https://www.imdb.com/title/tt2085059/">8.7/10</a></p>
          <p>Release Year: 2025</p>
          <p>Language: Hindi + English (Dual Audio)</p>
          <p>Stars: Awkwafina, Peter Capaldi, Rashida Jones Download 1080p Links</p>
          <p>Director: Charlie Brooker StreamHub Exclusive</p>
          <p>Storyline: Dystopian anthology tales exploring technology. Download 1080p Links</p>
          <img src="https://image.tmdb.org/t/p/w500/blackmirror.jpg" />
          <img src="https://catimages.org/images/2025/04/10/shot1.jpg" />
          <iframe src="https://www.youtube.com/watch?v=dQw4w9WgXcQ"></iframe>
        </main>
        """
        meta = app._extract_hdhub4u_post_meta(sample_html)
        self.assertEqual(meta.get("imdb_rating"), "8.7/10")
        self.assertEqual(meta.get("youtube_id"), "dQw4w9WgXcQ")
        self.assertIn("youtube.com/embed/dQw4w9WgXcQ", meta.get("trailer_url", ""))
        self.assertIn("enablejsapi=1", meta.get("trailer_url", ""))
        self.assertNotIn("mute=1", meta.get("trailer_url", ""))
        self.assertNotIn("controls=0", meta.get("trailer_url", ""))
        self.assertIn("Awkwafina", meta.get("cast", ""))
        self.assertNotIn("Download", meta.get("cast", ""))
        self.assertEqual(meta.get("creator"), "Charlie Brooker")
        self.assertIn("Hindi", meta.get("languages", ""))
        self.assertEqual(meta.get("year"), "2025")
        self.assertNotIn("Download", meta.get("storyline", ""))

    def test_extract_post_meta_handles_missing_optional_fields(self):
        minimal_html = "<div><p>Plain post with no trailer or credits</p></div>"
        meta = app._extract_hdhub4u_post_meta(minimal_html)
        self.assertEqual(meta.get("youtube_id"), "")
        self.assertEqual(meta.get("trailer_url"), "")
        self.assertEqual(meta.get("cast"), "")
        self.assertEqual(meta.get("creator"), "")
        self.assertEqual(meta.get("languages"), "")
        self.assertEqual(meta.get("year"), "")
        self.assertEqual(meta.get("screenshots"), [])

    def test_reel_detail_ui_structure_and_css_compliance(self):
        html = app.HTML_PAGE
        for req_token in (
            'id="movieDetailPageModal"',
            'id="detailMoreGrid"',
            'id="detailReelStage"',
            'id="detailReelMediaWrap"',
            'id="detailHeroBg"',
            'id="detailReelIframe"',
            'id="detailReelProgressFill"',
            'id="btnDetailReelMute"',
            'id="detailReelKicker"',
            'id="detailReelTitle"',
            'id="detailPageBadges"',
            'id="detailReelSummary"',
            'id="btnReelPlay"',
            'id="btnReelPlayLabel"',
            'id="btnReelDownload"',
            'id="btnReelFav"',
            'id="btnSwipeUpDetails"',
            'id="detailSheetOverlay"',
            'id="detailSheetGrabber"',
            'id="btnDetailShare"',
            'id="detailMiniPlayer"',
            'id="detailMiniImg"',
            'id="detailMiniIframe"',
            'id="detailMiniStatus"',
            'id="detailPageTitle"',
            'id="detailSheetBadges"',
            'id="detailHeroImdbBadge"',
            'id="detailResumeHint"',
            'id="detailActionBar"',
            'id="btnDetailPlay"',
            'id="btnDetailPlayLabel"',
            'id="btnDetailStartOver"',
            'id="btnDetailDownload"',
            'id="btnDetailFav"',
            'id="detailInfoCard"',
            'id="detailPageStory"',
            'id="detailStoryToggle"',
            'id="detailCastText"',
            'id="detailCreatorText"',
            'id="detailQualityWrap"',
            'id="detailQualityChips"',
            'id="detailTabBar"',
            'id="detailSeriesSection"',
            'id="detailSeasonSelect"',
            'id="detailSeriesCount"',
            'id="detailEpisodesList"',
            'id="detailMoreSection"',
            'id="detailTrailersSection"',
            'id="detailTrailerCard"',
            'id="detailPageShots"',
            ".sh-ep-carousel",
            ".sh-ep-card",
            ".is-sheet-open",
        ):
            self.assertTrue(req_token in html, f"Missing UI/CSS token: {req_token}")
        for forbidden in (
            "background-attachment: fixed;",
            "backdrop-filter: blur(16px)",
            "backdrop-filter: blur(26px)",
            "filter: brightness(0.76)",
        ):
            self.assertNotIn(forbidden, html)

    def test_reel_detail_js_fallbacks_and_navigation(self):
        html = app.HTML_PAGE
        for fn in (
            "function openDetailSheet(",
            "function collapseDetailSheet(",
            "function toggleDetailReelMute(",
            "function switchDetailTab(",
            "function shareActiveDetailTitle(",
            "function toggleDetailStoryExpand(",
        ):
            self.assertIn(fn, html, f"Missing JS function: {fn}")

        # Desktop vertical ep-row preserved alongside horizontal .sh-ep-card carousel
        r_ep_idx = html.index("function renderSeriesEpisodes(")
        r_ep_end = html.index("function _isLikelySeriesItem(", r_ep_idx)
        ep_slice = html[r_ep_idx:r_ep_end]
        self.assertIn("ep-row", ep_slice)
        self.assertIn("sh-ep-card", ep_slice)
        self.assertIn("sh-ep-prog-fill", ep_slice)

        # Both Reel + Sheet Favorite buttons updated cleanly
        fav_idx = html.index("function updateFavActiveButton(")
        fav_end = html.index("function markWatched(", fav_idx)
        fav_slice = html[fav_idx:fav_end]
        self.assertIn("btnDetailFav", fav_slice)
        self.assertIn("btnReelFav", fav_slice)

        # Iframe cleanup helper, mute/controls split, stage transitions, and modal close paths
        for req_js in (
            "function _clearDetailIframes(",
            "function _buildDetailReelEmbedUrl(",
            "function _episodeProgressKey(",
            "function _syncDetailMediaLayers(",
        ):
            self.assertIn(req_js, html, f"Missing JS helper: {req_js}")

        cl_idx = html.index("function closeMovieDetailPage(")
        cl_end = html.index("function playFromDetailPage(", cl_idx)
        cl_slice = html[cl_idx:cl_end]
        self.assertIn("_clearDetailIframes(", cl_slice)
        self.assertIn("lastBrowseScrollY", cl_slice)

        sync_idx = html.index("function _syncDetailMediaLayers(")
        sync_end = html.index("function toggleDetailReelMute(", sync_idx)
        sync_slice = html[sync_idx:sync_end]
        # v21 Design 14 keeps poster crisp in detail sheet; clears inline/mini iframes
        self.assertIn("detailReelIframe", sync_slice)
        self.assertIn("detailSheetHeroImg", sync_slice)

        # No 100% progress bar on mere tap; ZIP progress key read for carousel cards
        self.assertNotIn("watchedBool ? 100 : 0", ep_slice)
        self.assertIn("::zip::", ep_slice)
        self.assertIn("_episodeProgressKey(", ep_slice)

        # Swipe gesture guards horizontal carousel & vertical dominance
        sw_idx = html.index("function _bindDetailSwipeGestures(")
        sw_end = html.index("async function openMovieDetailPage(", sw_idx)
        sw_slice = html[sw_idx:sw_end]
        self.assertIn(".sh-ep-carousel", sw_slice)
        self.assertIn("touchcancel", sw_slice)
        self.assertIn("Math.abs(dy)", sw_slice)

        # Stale request token guard in unpackSeriesPackInline + closes detail modal before fallback resolve
        up_idx = html.index("async function unpackSeriesPackInline(")
        up_end = html.index("function _default4kSeasonIdx(", up_idx)
        up_slice = html[up_idx:up_end]
        self.assertIn("_detailReqToken", up_slice)
        self.assertIn("_closeFullPageAnimated('movieDetailPageModal')", up_slice)

        # Full-screen trailer modal pauses ambient reel/mini iframes and Android/zip launch clears iframes
        tr_idx = html.index("function openTrailerModal(")
        tr_end = html.index("function _upgradeBackdropUrl(", tr_idx)
        tr_slice = html[tr_idx:tr_end]
        self.assertIn("_clearDetailIframes(", tr_slice)

        zp_idx = html.index("function playZipEntry(")
        zp_end = html.index("function downloadSeasonPlaylist(", zp_idx)
        zp_slice = html[zp_idx:zp_end]
        self.assertIn("_closeFullPageAnimated('movieDetailPageModal')", zp_slice)

    def test_reel_detail_ui_escaping_and_tokens(self):
        html = app.HTML_PAGE
        r_ep_idx = html.index("function renderSeriesEpisodes(")
        r_ep_end = html.index("function _isLikelySeriesItem(", r_ep_idx)
        ep_slice = html[r_ep_idx:r_ep_end]
        self.assertIn("esc(ep.title)", ep_slice)
        self.assertIn("esc(ep.ep_label)", ep_slice)
        self.assertIn("esc(ep.size", ep_slice)
        self.assertIn("esc(cleanDisplayTitle(p.title))", ep_slice)
        self.assertNotIn("pickSeriesLink('${encodeURIComponent(ep.link)}'", ep_slice)

    def test_reel_detail_mobile_web_playback_routing(self):
        html = app.HTML_PAGE
        nt_idx = html.index("function openTitleNetflixStyle(")
        nt_end = html.index("async function quickOpenMovieDownload(", nt_idx)
        nt_slice = html[nt_idx:nt_end]
        self.assertIn("isAndroidApp() || isMobileDevice()", nt_slice)

        pl_idx = html.index("function playFromDetailPage(")
        pl_end = html.index("function openTitleNetflixStyle(", pl_idx)
        pl_slice = html[pl_idx:pl_end]
        self.assertIn("_closeFullPageAnimated('movieDetailPageModal')", pl_slice)
        self.assertNotIn("useSelectedQuality();", pl_slice)

        base_dir = os.path.dirname(os.path.abspath(app.__file__))
        with open(os.path.join(base_dir, "dist", "version.json"), "r", encoding="utf-8") as f:
            manifest = json.load(f)
        self.assertEqual(manifest.get("version"), app.APP_VERSION)
        self.assertGreaterEqual(int(manifest.get("min_apk_version_code", 0)), 40)


class AppleHigPolishTests(unittest.TestCase):
    def test_mobile_touch_targets_and_placeholder_contrast(self):
        html = app.HTML_PAGE
        gc_slice = html[html.index(".sh-glass-circle {"):html.index(".sh-glass-circle:active")]
        self.assertIn("width: 44px; height: 44px;", gc_slice)

        dl_slice = html[html.index(".sh-ep-dl-btn {"):html.index(".sh-ep-prog-track {")]
        self.assertIn("width: 36px; height: 36px;", dl_slice)

        del_slice = html[html.index(".shelf-del {"):html.index(".shelf-del:hover")]
        self.assertIn("width: 32px; height: 32px;", del_slice)

        fav_slice = html[html.index(".fav-btn {"):html.index(".fav-btn.faved")]
        self.assertIn("width: 36px; height: 36px;", fav_slice)

        self.assertNotIn(".input-group input::placeholder { color: #64748b; }", html)
        self.assertIn(".input-group input::placeholder { color: #94a3b8; }", html)

    def test_type_floor_single_blur_and_accessibility_media_queries(self):
        html = app.HTML_PAGE
        for sub_11px in (
            "font-size: 0.64rem !important;",
            "font-size: 0.66rem;",
            "font-size: 0.67rem;",
            "font-size: 0.69rem; color: #94a3b8;",
        ):
            self.assertNotIn(sub_11px, html, f"Sub-11px HIG floor violation found: {sub_11px}")

        self.assertNotIn("filter: blur(14px) brightness(0.42);", html)
        self.assertIn("filter: brightness(0.42);", html)
        self.assertIn("prefers-reduced-transparency: reduce", html)
        self.assertIn("prefers-contrast: more", html)
        self.assertIn("function _prefersReducedMotion(", html)


class PlaybackReliabilityAndSeekFixTests(unittest.TestCase):
    def test_bounded_metadata_probe_does_not_abort_active_byte0_stream(self):
        import urllib.parse
        import urllib.request

        total = 10 * 1024 * 1024  # 10 MB
        payload = bytes((i % 251) for i in range(65536)) * (total // 65536)

        class _RangeProbeSrv(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *args):
                pass
            def do_GET(self):
                rng = self.headers.get("Range", "")
                start, end = 0, total - 1
                if rng.startswith("bytes="):
                    sp, ep = rng[6:].split("-", 1)
                    start = int(sp) if sp else 0
                    end = min(int(ep), total - 1) if ep else total - 1
                length = end - start + 1
                self.send_response(206)
                self.send_header("Content-Type", "video/x-matroska")
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
                self.send_header("Content-Length", str(length))
                self.end_headers()
                pos = 0
                while pos < length:
                    chunk = payload[start + pos:start + pos + min(65536, length - pos)]
                    if start == 0 and length > 1048576 and pos >= 262144:
                        time.sleep(0.015)
                    self.wfile.write(chunk)
                    pos += len(chunk)

        class _Srv(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        httpd = _Srv(("127.0.0.1", 0), _RangeProbeSrv)
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        proxy = app.ThreadedTCPServer(("127.0.0.1", 0), app.RequestHandler)
        pth = threading.Thread(target=proxy.serve_forever, daemon=True)
        pth.start()
        try:
            with mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)):
                app._SESSIONS.clear()
                up_url = f"http://127.0.0.1:{httpd.server_port}/probe.mkv"
                q_u = urllib.parse.quote(up_url, safe="")
                p_url = f"http://127.0.0.1:{proxy.server_address[1]}/api/stream?url={q_u}&seek_url={q_u}"

                main_req = urllib.request.Request(p_url, headers={"Range": "bytes=0-"})
                with urllib.request.urlopen(main_req, timeout=15) as main_resp:
                    got_main = bytearray(main_resp.read(1048576))
                    # Concurrent bounded metadata probe mid-file (>1MB ahead and >4MB from EOF)
                    probe_req = urllib.request.Request(p_url, headers={"Range": "bytes=5242880-5308415"})
                    with urllib.request.urlopen(probe_req, timeout=10) as p_resp:
                        probe_data = p_resp.read()
                    self.assertEqual(probe_data, payload[5242880:5308416])
                    while True:
                        blk = main_resp.read(262144)
                        if not blk:
                            break
                        got_main.extend(blk)
                self.assertEqual(len(got_main), total, "Metadata probe aborted active byte-0 playback stream!")
        finally:
            proxy.shutdown()
            proxy.server_close()
            httpd.shutdown()
            httpd.server_close()

    def test_foreground_seek_does_not_stall_behind_semaphored_prefetch_slot(self):
        class _FastSrv(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *args):
                pass
            def do_GET(self):
                total = 16 * 1024 * 1024
                rng = self.headers.get("Range", "")
                sp, ep = rng[6:].split("-", 1)
                start = int(sp)
                end = min(int(ep), total - 1) if ep else total - 1
                length = end - start + 1
                self.send_response(206)
                self.send_header("Content-Type", "video/x-matroska")
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
                self.send_header("Content-Length", str(length))
                self.end_headers()
                self.wfile.write(b"F" * length)

        class _Srv(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        httpd = _Srv(("127.0.0.1", 0), _FastSrv)
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        try:
            u = f"http://127.0.0.1:{httpd.server_port}/sem.mkv"
            sess = app.StreamSession(u, seek_url=u)
            sess.total_size = 16 * 1024 * 1024
            sess.initialized = True
            # Exhaust all background prefetch semaphore permits to simulate slow background blocks
            acquired_cnt = 0
            while sess._prefetch_sem.acquire(blocking=False):
                acquired_cnt += 1
            try:
                # Queue block 5 as background prefetch stuck waiting on _prefetch_sem
                sess.prefetch_ahead(5 * app.LRU_BLOCK_SIZE, u, blocks=1)
                time.sleep(0.05)

                t0 = time.monotonic()
                cached, slot = sess._start_or_get_block_slot(5, primary_seek=u, is_foreground=True)
                if cached is None and slot is not None:
                    with slot.cond:
                        while not slot.done and (time.monotonic() - t0) < 2.0:
                            slot.cond.wait(timeout=0.1)
                dt = time.monotonic() - t0
                self.assertLess(dt, 1.5, f"Foreground seek stalled {dt:.2f}s behind semaphored background prefetch slot!")
                self.assertTrue(cached is not None or (slot is not None and slot.total_len == app.LRU_BLOCK_SIZE))
            finally:
                for _ in range(acquired_cnt):
                    sess._prefetch_sem.release()
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_start_or_get_block_slot_does_not_reuse_stale_epoch_slot(self):
        u = "https://pub-epoch.r2.dev/movie.mkv"
        sess = app.StreamSession(u, seek_url=u)
        sess.total_size = 20 * 1024 * 1024
        sess.initialized = True
        sess._seek_epoch = 1

        stale_slot = app._StreamBlockSlot()
        with sess.lru_lock:
            sess._active_slots[4] = stale_slot

        with mock.patch.object(sess, "_run_block_slot", return_value=None):
            _, got_slot = sess._start_or_get_block_slot(4, primary_seek=u, is_foreground=True, epoch=1)
        self.assertIsNot(got_slot, stale_slot, "Must not return stale/dying slot from an earlier epoch")

    def test_pipe_and_cache_recovers_beyond_5_drops_and_unknown_end_byte(self):
        import io
        u = "https://pub-drop.r2.dev/drop.mkv"
        sess = app.StreamSession(u, seek_url=u)
        sess.total_size = 700_000
        sess.initialized = True
        full_payload = bytes((i % 251) for i in range(700_000))

        class _ChunkResp:
            def __init__(self, data, url=u):
                self._data = data
                self._pos = 0
                self.status = 206
                self.headers = {}
                self.url = url
            def read(self, amt=65536):
                if self._pos >= len(self._data):
                    return b""
                c = self._data[self._pos:self._pos + (amt or 65536)]
                self._pos += len(c)
                return c
            read1 = read
            def close(self):
                pass

        class _DummyH:
            close_connection = False
            def __init__(self):
                self.wfile = io.BytesIO()
            _pipe_and_cache = app.RequestHandler._pipe_and_cache

        def _fake_open_seek(pref, rng, cur_pos=0, timeout=12, **kwargs):
            # Deliver only 100KB per connection -> requires 7 resumes (>5 limit!)
            end_s = min(len(full_payload), cur_pos + 100_000)
            return _ChunkResp(full_payload[cur_pos:end_s]), 206, u

        h = _DummyH()
        with mock.patch.object(sess, "open_seek_range", side_effect=_fake_open_seek):
            ok = h._pipe_and_cache(sess, u, _ChunkResp(full_payload[:100_000]), 0, len(full_payload) - 1)
        self.assertTrue(ok, "Expected _pipe_and_cache to recover past 5 transient drops when progress is made")
        self.assertEqual(h.wfile.getvalue(), full_payload)

        # Also test unknown end_byte (None) with total_size known: 1 drop must still resume!
        h2 = _DummyH()
        with mock.patch.object(sess, "open_seek_range", side_effect=_fake_open_seek):
            ok2 = h2._pipe_and_cache(sess, u, _ChunkResp(full_payload[:100_000]), 0, None)
        self.assertTrue(ok2, "Expected _pipe_and_cache to resume when end_byte is None and total_size is known")
        self.assertEqual(h2.wfile.getvalue(), full_payload)

    def test_google_cdn_handoff_reused_when_seek_url_exists(self):
        import urllib.parse
        import urllib.request

        app._SESSIONS.clear()
        gcdn_url = "https://video-downloads.googleusercontent.com/fast_movie"
        slow_seek_requests = []

        class _SlowSeekHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *args):
                pass
            def do_GET(self):
                slow_seek_requests.append(self.headers.get("Range", ""))
                self.send_response(503)
                self.send_header("Content-Length", "0")
                self.end_headers()

        class _Srv(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        httpd = _Srv(("127.0.0.1", 0), _SlowSeekHandler)
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        proxy = app.ThreadedTCPServer(("127.0.0.1", 0), app.RequestHandler)
        pth = threading.Thread(target=proxy.serve_forever, daemon=True)
        pth.start()
        try:
            seek_u = f"http://127.0.0.1:{httpd.server_port}/slow_r2.mkv"
            sess = app.get_stream_session(gcdn_url, seek_u)
            sess.total_size = 20 * 1024 * 1024
            sess.head_buf = b"H" * app.HEAD_CACHE_BYTES
            sess.initialized = True
            tail_bytes = b"G" * (1024 * 1024 - app.HEAD_CACHE_BYTES)

            class _FakeHandoffResp:
                def __init__(self, data):
                    self._data = data
                    self._pos = 0
                def read(self, amt=65536):
                    if self._pos >= len(self._data):
                        return b""
                    c = self._data[self._pos:self._pos + (amt or 65536)]
                    self._pos += len(c)
                    return c
                read1 = read
                def close(self):
                    pass

            sess._handoff_resp = _FakeHandoffResp(tail_bytes)
            sess._handoff_pos = app.HEAD_CACHE_BYTES
            sess._handoff_ts = time.monotonic()

            with mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)):
                p_url = (
                    f"http://127.0.0.1:{proxy.server_address[1]}/api/stream"
                    f"?url={urllib.parse.quote(gcdn_url, safe='')}&seek_url={urllib.parse.quote(seek_u, safe='')}"
                )
                req = urllib.request.Request(p_url, headers={"Range": "bytes=0-1048575"})
                with urllib.request.urlopen(req, timeout=8) as resp:
                    got = resp.read()
                self.assertEqual(got, sess.head_buf + tail_bytes)
                self.assertEqual(slow_seek_requests, [], "Should reuse live Google CDN handoff instead of hitting seek_url")
        finally:
            proxy.shutdown()
            proxy.server_close()
            httpd.shutdown()
            httpd.server_close()

    def test_hls_fetch_slot_does_not_cache_truncated_segment_and_retries(self):
        full_seg = b"T" * 131072
        calls = {"n": 0}

        class _TruncResp:
            def __init__(self, fail_mid):
                self._fail_mid = fail_mid
                self._step = 0
                self.headers = {"Content-Type": "video/MP2T", "Content-Length": str(len(full_seg))}
                self.status = 200
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def read(self, amt=32768):
                if self._fail_mid:
                    if self._step == 0:
                        self._step += 1
                        return full_seg[:32768]
                    raise ConnectionResetError("mid-segment drop")
                if self._step >= len(full_seg):
                    return b""
                c = full_seg[self._step:self._step + (amt or 32768)]
                self._step += len(c)
                return c
            read1 = read

        def _fake_open(*a, **kw):
            calls["n"] += 1
            return _TruncResp(fail_mid=(calls["n"] == 1))

        hsess = app.HLSSession("https://cdn.example.com/master.m3u8", sid="hlstrunc")
        hsess.segments = [{"idx": 0, "start_sec": 0.0, "dur": 10.0, "url": "https://cdn.example.com/seg0.ts", "disc": False, "map_url": None, "key_info": None}]
        hsess.initialized = True
        slot = app._HlsSegSlot()
        with mock.patch.object(app._HTTP_POOL, "open", side_effect=_fake_open):
            hsess._run_fetch_slot(0, slot)

        self.assertGreaterEqual(calls["n"], 2, "Must retry when mid-segment drop occurs after partial bytes")
        self.assertIn(0, hsess.seg_cache)
        self.assertEqual(len(hsess.seg_cache[0][1]), len(full_seg), "Cached segment must not be truncated")

    def test_http_pool_strips_referer_on_redirect_and_rejects_zip_offset_200(self):
        seen_headers = []

        class _RedirSrv(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *args):
                pass
            def do_GET(self):
                seen_headers.append((self.path, dict(self.headers)))
                if self.path == "/hop":
                    self.send_response(302)
                    self.send_header("Location", f"http://localhost:{self.server.server_port}/file.mkv")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = b"OK"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class _Srv(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        httpd = _Srv(("127.0.0.1", 0), _RedirSrv)
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        try:
            pool = app._HttpPool()
            u = f"http://127.0.0.1:{httpd.server_port}/hop"
            with pool.open("GET", u, headers={"Referer": "https://gamerxyt.com/hubcloud.php"}) as r:
                self.assertEqual(r.read(), b"OK")
            self.assertEqual(len(seen_headers), 2)
            self.assertNotIn("Referer", seen_headers[1][1])
            self.assertNotIn("referer", seen_headers[1][1])
        finally:
            httpd.shutdown()
            httpd.server_close()

        # ZIP stored sub-entry (base_offset > 0) at cur_pos=0 must reject HTTP 200 full-archive fallback
        zip_u = "https://pub-zip.r2.dev/season.zip"
        sess = app.StreamSession(zip_u, seek_url=zip_u, base_offset=4096, sub_size=1024 * 1024)
        fake_200 = mock.MagicMock()
        with mock.patch.object(app, "open_upstream_range", return_value=(fake_200, 200)):
            with self.assertRaises(RuntimeError):
                sess.open_seek_range(zip_u, sess.upstream_range(0, 1023), cur_pos=0)

    def test_inbuilt_player_watchdog_threshold_avoids_premature_reseek(self):
        import inspect
        src = inspect.getsource(app._run_inbuilt_player)
        self.assertNotIn('>= 5.5 and player_state["stall_retries"] < 2', src)

    def test_v311_android_apk_receives_ota_for_current_manifest(self):
        base_dir = os.path.dirname(os.path.abspath(app.__file__))
        with open(os.path.join(base_dir, "dist", "version.json"), "rb") as f:
            manifest_bytes = f.read()

        class _ManifestResp:
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def read(self):
                return manifest_bytes

        with (
            mock.patch.object(app, "APP_VERSION", "3.2.1"),
            mock.patch.dict(app.os.environ, {"STREAMHUB_APK_VERSION_CODE": "50"}),
            mock.patch.object(app, "_get_effective_update_url", return_value=("https://api.github.com/repos/khushal-jangid/streamhub/releases/latest", "khushal-jangid/streamhub")),
            mock.patch.object(app.urllib.request, "urlopen", return_value=_ManifestResp()),
        ):
            res_old_apk = app.check_app_update()

        self.assertTrue(res_old_apk.get("success"))
        self.assertTrue(res_old_apk.get("update_available"))
        self.assertFalse(res_old_apk.get("ota_supported"), "Pre-v4.0.4 APK (<51) must prompt full APK upgrade to receive UPI Checkout & CredentialManager native bridges")

        with (
            mock.patch.object(app, "APP_VERSION", "3.2.1"),
            mock.patch.dict(app.os.environ, {"STREAMHUB_APK_VERSION_CODE": "51"}),
            mock.patch.object(app, "_get_effective_update_url", return_value=("https://api.github.com/repos/khushal-jangid/streamhub/releases/latest", "khushal-jangid/streamhub")),
            mock.patch.object(app.urllib.request, "urlopen", return_value=_ManifestResp()),
        ):
            res = app.check_app_update()

        self.assertTrue(res.get("success"))
        self.assertTrue(res.get("update_available"))
        self.assertTrue(res.get("ota_supported"))
        self.assertEqual(res.get("latest_version"), app.APP_VERSION)
        self.assertIn(f"/v{app.APP_VERSION}/streamhub_app.py", res.get("py_download_url", ""))

    def test_pipe_and_cache_resumes_upstream_connection_reset_without_aborting_client(self):
        import io
        payload = bytes((i % 251) for i in range(512 * 1024))
        u = "https://pub-rst.r2.dev/movie.mkv"
        sess = app.StreamSession(u, seek_url=u)
        sess.total_size = len(payload)
        sess.initialized = True

        class _UpResp:
            def __init__(self, start, chunks_len, raise_rst=False):
                self._buf = payload[start:start + chunks_len]
                self._pos = 0
                self._raise_rst = raise_rst
            def read(self, amt=65536):
                if self._pos < len(self._buf):
                    take = self._buf[self._pos:self._pos + (amt or 65536)]
                    self._pos += len(take)
                    return take
                if self._raise_rst:
                    raise ConnectionResetError("upstream peer reset")
                return b""
            read1 = read
            def close(self):
                pass

        resp1 = _UpResp(0, 128 * 1024, raise_rst=True)
        resp2 = _UpResp(128 * 1024, 384 * 1024, raise_rst=False)

        class _H:
            wfile = io.BytesIO()
            close_connection = False
            _pipe_and_cache = app.RequestHandler._pipe_and_cache

        h = _H()
        abort_evt = threading.Event()
        with mock.patch.object(sess, "open_seek_range", return_value=(resp2, 206, u)) as rec_mock:
            ok = h._pipe_and_cache(sess, u, resp1, 0, len(payload) - 1, client_abort_evt=abort_evt)

        self.assertTrue(ok, "Upstream ConnectionResetError must resume seamlessly instead of aborting")
        self.assertFalse(abort_evt.is_set(), "Upstream reset must NOT set client_abort_evt")
        self.assertFalse(h.close_connection)
        self.assertEqual(h.wfile.getvalue(), payload)
        rec_mock.assert_called_once()

    def test_block_recovery_resumes_upstream_connection_reset_without_aborting_client(self):
        import io
        blk = bytes((i % 251) for i in range(app.LRU_BLOCK_SIZE))
        u = "https://pub-blk.r2.dev/movie.mkv"
        sess = app.StreamSession(u, seek_url=u)
        sess.total_size = 4 * app.LRU_BLOCK_SIZE
        sess.initialized = True

        empty_slot = app._StreamBlockSlot()
        empty_slot.done = True
        calls = {"n": 0}

        class _RstResp:
            def __init__(self, start, length, rst):
                self._data = blk[start:start + length]
                self._pos = 0
                self._rst = rst
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def read(self, amt=65536):
                if self._pos < len(self._data):
                    c = self._data[self._pos:self._pos + (amt or 65536)]
                    self._pos += len(c)
                    return c
                if self._rst:
                    raise ConnectionResetError("upstream block recovery rst")
                return b""
            read1 = read
            def close(self):
                pass

        def _fake_rec(primary, rng, cur_pos=0, timeout=5.0, hedges=(3, 4), **kwargs):
            calls["n"] += 1
            if calls["n"] == 1:
                return _RstResp(0, 262144, rst=True), 206, u
            return _RstResp(262144, app.LRU_BLOCK_SIZE - 262144, rst=False), 206, u

        class _H:
            wfile = io.BytesIO()
            close_connection = False
            _stream_parallel_blocks = app.RequestHandler._stream_parallel_blocks

        h = _H()
        abort_evt = threading.Event()
        with (
            mock.patch.object(sess, "_start_or_get_block_slot", return_value=(None, empty_slot)),
            mock.patch.object(sess, "prefetch_ahead", return_value=None),
            mock.patch.object(sess, "open_seek_range", side_effect=_fake_rec),
        ):
            nxt = h._stream_parallel_blocks(sess, u, 0, app.LRU_BLOCK_SIZE - 1, client_abort_evt=abort_evt)

        self.assertEqual(nxt, app.LRU_BLOCK_SIZE)
        self.assertFalse(abort_evt.is_set(), "Upstream reset during block recovery must not set client_abort_evt")
        self.assertEqual(h.wfile.getvalue(), blk)

    def test_open_upstream_range_retries_429_with_backoff_and_does_not_blacklist_solo_mirror(self):
        r2_u = "https://546c8.r2.cloudflarestorage.com/hub/movie.mkv"
        ok_resp = mock.MagicMock()
        ok_resp.status = 206
        err_429 = app.urllib.error.HTTPError(r2_u, 429, "Too Many Requests", {"Retry-After": "0"}, None)
        attempts = {"n": 0}

        def _fake_pool_open(*a, **kw):
            attempts["n"] += 1
            if attempts["n"] <= 2:
                raise err_429
            return ok_resp

        with (
            mock.patch.object(app._HTTP_POOL, "open", side_effect=_fake_pool_open),
            mock.patch("time.sleep") as sleep_mock,
        ):
            resp, st = app.open_upstream_range(r2_u, range_hdr="bytes=0-65535", timeout=5, retries=2)

        self.assertEqual(st, 206)
        self.assertIs(resp, ok_resp)
        self.assertEqual(attempts["n"], 3)
        self.assertGreaterEqual(sleep_mock.call_count, 2, "HTTP 429 retries must back off before hammering R2 again")

        # Solo mirror hitting permanent 429 in open_seek_range must mark rate limit without purging its solo bandwidth/blacklist
        sess = app.StreamSession(r2_u, seek_url=r2_u)
        sess.record_mirror_bw(r2_u, 900_000.0)
        with mock.patch.object(app, "open_upstream_range", side_effect=app.urllib.error.HTTPError(r2_u, 429, "Too Many Requests", {}, None)):
            with self.assertRaises(app.urllib.error.HTTPError):
                sess.open_seek_range(r2_u, "bytes=0-65535", cur_pos=0)
        self.assertEqual(sess._mirror_bps.get(r2_u), 900_000.0, "Solo mirror 429 must not wipe measured bps to 0")

    def test_serve_direct_stream_recovers_block0_remainder_instead_of_truncating_at_262kb(self):
        import urllib.parse
        import urllib.request

        payload = bytes((i % 251) for i in range(20 * 1024 * 1024))
        total_sz = len(payload)

        class _B0FailSrv(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *args):
                pass
            def do_GET(self):
                path = self.path.split("?", 1)[0]
                rng = self.headers.get("Range", "")
                sp, ep = rng[6:].split("-", 1)
                start = int(sp) if sp else 0
                end = min(int(ep), total_sz - 1) if ep else total_sz - 1
                if path == "/flaky.mkv" and start >= 262144:
                    self.send_response(503)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if path == "/solo429.mkv" and start >= 262144:
                    solo_hits["n"] += 1
                    if solo_hits["n"] <= 2:
                        self.send_response(429)
                        self.send_header("Retry-After", "0")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                chunk = payload[start:end + 1]
                self.send_response(206)
                self.send_header("Content-Type", "video/x-matroska")
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Range", f"bytes {start}-{end}/{total_sz}")
                self.send_header("Content-Length", str(len(chunk)))
                self.end_headers()
                self.wfile.write(chunk)

        solo_hits = {"n": 0}

        class _Srv(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        httpd = _Srv(("127.0.0.1", 0), _B0FailSrv)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        proxy = app.ThreadedTCPServer(("127.0.0.1", 0), app.RequestHandler)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        try:
            with mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)):
                app._SESSIONS.clear()
                flaky_u = f"http://127.0.0.1:{httpd.server_port}/flaky.mkv"
                good_u = f"http://127.0.0.1:{httpd.server_port}/good.mkv"
                # backup good_u sits behind flaky_u, simulating primary failing at 262KB right after head_buf
                sess = app.get_stream_session(flaky_u, flaky_u, backup_urls=[good_u])
                sess.head_buf = payload[:app.HEAD_CACHE_BYTES]
                sess.total_size = total_sz
                sess.initialized = True
                sess.record_mirror_bw(flaky_u, 3_000_000.0)

                q_f = urllib.parse.quote(flaky_u, safe="")
                p_url = f"http://127.0.0.1:{proxy.server_address[1]}/api/stream?url={q_f}&seek_url={q_f}"
                req = urllib.request.Request(p_url, headers={"Range": "bytes=0-2097151"})
                with urllib.request.urlopen(req, timeout=8) as r:
                    got = r.read()
                self.assertEqual(len(got), 2 * 1024 * 1024)
                self.assertEqual(got, payload[:2 * 1024 * 1024])

                # Also verify solo R2 mirror hitting 429 twice right at 262KB recovers cleanly without failing
                solo_u = f"http://127.0.0.1:{httpd.server_port}/solo429.mkv"
                sess2 = app.get_stream_session(solo_u, solo_u)
                sess2.head_buf = payload[:app.HEAD_CACHE_BYTES]
                sess2.total_size = total_sz
                sess2.initialized = True
                sess2.record_mirror_bw(solo_u, 3_000_000.0)
                q_s = urllib.parse.quote(solo_u, safe="")
                p_url2 = f"http://127.0.0.1:{proxy.server_address[1]}/api/stream?url={q_s}&seek_url={q_s}"
                req2 = urllib.request.Request(p_url2, headers={"Range": "bytes=0-2097151"})
                with urllib.request.urlopen(req2, timeout=10) as r2:
                    got2 = r2.read()
                self.assertEqual(got2, payload[:2 * 1024 * 1024])
        finally:
            proxy.shutdown(); proxy.server_close()
            httpd.shutdown(); httpd.server_close()

    def test_open_seek_range_uses_hedges_on_workers_dev_and_prepare_play_verifies_worker_past_262kb(self):
        worker_u = "https://rot-worker.example.workers.dev/movie.mkv"
        r2_u = "https://pub-good.r2.dev/movie.mkv"
        seen_hedges = []

        def _fake_up(u, range_hdr=None, referer=None, hedges=(3, 6, 8), timeout=12, retries=2, **kwargs):
            seen_hedges.append(tuple(hedges))
            r = mock.MagicMock()
            return r, 206

        sess = app.StreamSession(worker_u, seek_url=worker_u)
        with mock.patch.object(app, "open_upstream_range", side_effect=_fake_up):
            sess.open_seek_range(worker_u, "bytes=262144-1048575", cur_pos=262144, hedges=(3, 4))
        self.assertGreater(max(seen_hedges[0]), 1, f"workers.dev seek must use hedged rotation (>1), got {seen_hedges}")

        # _prepare_play_target with workers.dev-only cand 0 that 403s past 262KB must fail over to working cand 1
        with (
            mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)),
            mock.patch.object(app, "is_4k_unlocked", return_value=True),
            mock.patch.object(app, "get_user_settings", return_value={"download_prefs": {"stream_quality": "auto"}, "profile": {"preferred_language": "Auto"}}),
            mock.patch.object(app, "_get_movie_details_cached", return_value={
                "success": True,
                "title": "Old Movie",
                "qualities": [
                    {"title": "480p [400 MB]", "link": "https://hubcloud.mov/drive/w403"},
                    {"title": "720p [1.2 GB]", "link": "https://hubcloud.mov/drive/r2ok"},
                ],
            }),
            mock.patch.object(app, "_resolve_episode_cached", side_effect=lambda lnk: (
                {
                    "success": True, "title": "Old 480p", "size": "400 MB", "sid": "w1",
                    "stream_url": worker_u, "seek_url": worker_u, "compress_method": 0,
                    "mirrors": [{"type": "worker", "alive": True, "url": worker_u}],
                } if "w403" in lnk else {
                    "success": True, "title": "Old 720p", "size": "1.2 GB", "sid": "r1",
                    "stream_url": r2_u, "seek_url": r2_u, "compress_method": 0,
                    "mirrors": [{"type": "r2_dev", "alive": True, "url": r2_u}],
                }
            )),
            mock.patch.object(app.StreamSession, "warm_async", return_value=None),
            mock.patch.object(app.StreamSession, "ensure_init", return_value=None),
            mock.patch.object(app, "open_upstream_range", side_effect=lambda u, range_hdr=None, **kw: (
                (_ for _ in ()).throw(app.urllib.error.HTTPError(u, 403, "Quota exceeded", {}, None))
                if u == worker_u else (mock.MagicMock(status=206, headers={}), 206)
            )),
        ):
            cfg, err = app._prepare_play_target({"movie_permalink": "https://hdhub4u.cl/old-movie/"}, srv_port=5050)
        self.assertIsNone(err)
        self.assertEqual(cfg.get("active_stream_url"), r2_u, f"Expected failover away from 403 worker, got {cfg}")

    def test_pick_mirror_for_resolved_does_not_promote_dead_worker_over_alive_google_cdn(self):
        dead_worker = "https://dead-worker.example.workers.dev/movie.mkv"
        gcdn_u = "https://video-downloads.googleusercontent.com/live_movie_stream"
        sid = app.register_short_stream(gcdn_u, "", title="Dune", backup_urls=[dead_worker])
        with (
            mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)),
            mock.patch.object(app, "is_4k_unlocked", return_value=True),
            mock.patch.object(app, "get_user_settings", return_value={"download_prefs": {"stream_quality": "auto"}, "profile": {"preferred_language": "Auto"}}),
            mock.patch.object(app, "_get_movie_details_cached", return_value={
                "success": True, "title": "Dune",
                "qualities": [{"title": "1080p [8.19 GB]", "link": "https://hubcloud.mov/drive/dune_mix"}],
            }),
            mock.patch.object(app, "_resolve_episode_cached", return_value={
                "success": True, "title": "Dune 1080p", "size": "8.19 GB", "sid": sid,
                "stream_url": gcdn_u, "seek_url": "", "compress_method": 0,
                "mirrors": [
                    {"type": "google_cdn", "alive": True, "url": gcdn_u},
                    {"type": "worker", "alive": False, "url": dead_worker},
                ],
            }),
            mock.patch.object(app.StreamSession, "warm_async", return_value=None),
        ):
            cfg, err = app._prepare_play_target({"movie_permalink": "https://4khdhub.one/dune-movie-195/"}, srv_port=5050)
        self.assertIsNone(err)
        self.assertEqual(cfg.get("active_stream_url"), gcdn_u, f"Dead worker from s_backups must not replace alive google_cdn: {cfg}")

    def test_rate_limited_r2_drops_parallel_parts_to_1_and_shares_host_cooldown(self):
        r2_u = "https://546c8.r2.cloudflarestorage.com/hub/fall2.mkv"
        r2_other = "https://546c8.r2.cloudflarestorage.com/hub/fall2_alt.mkv"
        app._HOST_RATE_LIMIT_UNTIL.clear() if hasattr(app, "_HOST_RATE_LIMIT_UNTIL") else None

        err_429 = app.urllib.error.HTTPError(r2_u, 429, "Too Many Requests", {"Retry-After": "4"}, None)
        ok_resp = mock.MagicMock()
        ok_resp.status = 206
        calls = {"n": 0}

        def _fake_open(*a, **kw):
            calls["n"] += 1
            if calls["n"] == 1:
                raise err_429
            return ok_resp

        with (
            mock.patch.object(app._HTTP_POOL, "open", side_effect=_fake_open),
            mock.patch("time.sleep"),
        ):
            _, st = app.open_upstream_range(r2_u, range_hdr="bytes=0-65535", timeout=5, retries=2)
        self.assertEqual(st, 206)

        sess = app.StreamSession(r2_other, seek_url=r2_other)
        sess.total_size = 10 * 1024 * 1024 * 1024
        sess.record_mirror_bw(r2_other, 350_000.0)
        self.assertTrue(sess.is_rate_limited(r2_other), "Sibling session on same R2 host must observe global 429 cooldown")
        parts = sess.compute_parallel_parts(1024 * 1024, max_parts=4, primary_seek=r2_other)
        self.assertEqual(parts, 1, f"Rate-limited R2 must drop to 1 connection instead of bursting, got {parts}")

    def test_worker_block0_403_falls_back_to_non_range_google_cdn_instead_of_truncating_at_262kb(self):
        import io
        import urllib.parse
        import urllib.request

        payload = bytes(((i // 1024) % 251) for i in range(2 * 1024 * 1024))
        worker_u = "https://fileserver.example.workers.dev/pushpa2_480p.mkv"
        gcdn_u = "https://video-downloads.googleusercontent.com/pushpa2_480p_gcdn"

        class _FakeGcdnResp:
            def __init__(self, data):
                self._buf = io.BytesIO(data)
                self.status = 200
                self.headers = {"Content-Type": "video/x-matroska", "Content-Length": str(len(data))}
            def read(self, n=-1):
                return self._buf.read(n)
            read1 = read
            def close(self):
                pass
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        def _fake_up(u, range_hdr=None, **kw):
            if u == worker_u:
                raise app.urllib.error.HTTPError(u, 403, "Quota exceeded", {}, None)
            if u == gcdn_u:
                return _FakeGcdnResp(payload), 200
            raise AssertionError(f"Unexpected URL {u}")

        proxy = app.ThreadedTCPServer(("127.0.0.1", 0), app.RequestHandler)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        try:
            with (
                mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)),
                mock.patch.object(app, "open_upstream_range", side_effect=_fake_up),
            ):
                app._SESSIONS.clear()
                sess = app.get_stream_session(worker_u, worker_u, backup_urls=[gcdn_u])
                sess.head_buf = payload[:app.HEAD_CACHE_BYTES]
                sess.total_size = len(payload)
                sess.initialized = True
                self.assertIn(gcdn_u, sess.non_range_backups(), "StreamSession must retain non-range backup URLs")

                q_w = urllib.parse.quote(worker_u, safe="")
                p_url = f"http://127.0.0.1:{proxy.server_address[1]}/api/stream?url={q_w}&seek_url={q_w}"
                req = urllib.request.Request(p_url, headers={"Range": f"bytes=0-{len(payload) - 1}"})
                with urllib.request.urlopen(req, timeout=8) as resp:
                    got = resp.read()
                self.assertEqual(len(got), len(payload), f"Stream truncated at {len(got)} instead of failing over to google_cdn")
                self.assertEqual(got, payload)
        finally:
            proxy.shutdown()
            proxy.server_close()

    def test_prepare_play_prefers_seekable_candidate_over_slow_unseekable_google_cdn(self):
        slow_gcdn = "https://video-downloads.googleusercontent.com/slow_24gb_4k"
        dead_worker = "https://nf-cdn.example.workers.dev/slow_24gb_4k.mkv"
        hls_m3u8 = "https://cdn.example.com/hls/master.m3u8"
        app._record_probe_bps(slow_gcdn, 110_000.0)
        with (
            mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)),
            mock.patch.object(app, "is_4k_unlocked", return_value=True),
            mock.patch.object(app, "get_user_settings", return_value={"download_prefs": {"stream_quality": "auto"}, "profile": {"preferred_language": "Auto"}}),
            mock.patch.object(app, "_get_movie_details_cached", return_value={
                "success": True,
                "title": "Pushpa 2",
                "qualities": [
                    {"title": "480p [830MB]", "link": "https://hubcloud.mov/drive/gcdn_only"},
                    {"title": "⚡ [HLS Fast Stream] HDStream4u", "link": "https://hdstream4u.com/file/hls_ok"},
                ],
            }),
            mock.patch.object(app, "_resolve_episode_cached", side_effect=lambda lnk: (
                {
                    "success": True, "title": "Pushpa 2 480p", "size": "830 MB", "sid": "g1",
                    "stream_url": slow_gcdn, "seek_url": "", "compress_method": 0,
                    "mirrors": [
                        {"type": "google_cdn", "alive": True, "url": slow_gcdn, "bps": 110_000.0},
                        {"type": "worker", "alive": False, "url": dead_worker, "bps": 0.0},
                    ],
                } if "gcdn_only" in lnk else {
                    "success": True, "title": "HDStream4u HLS Stream", "size": "Adaptive HLS", "sid": "h1",
                    "is_hls": True, "compress_method": -1, "stream_url": hls_m3u8, "seek_url": "",
                    "mirrors": [{"type": "hls", "alive": True, "url": hls_m3u8}],
                }
            )),
            mock.patch.object(app.StreamSession, "warm_async", return_value=None),
            mock.patch.object(app.HLSSession, "slice_for_ms", return_value={"success": True, "playlist_url": "http://127.0.0.1:5050/api/hls/playlist.m3u8?sid=h1&t_ms=0", "seg_start_ms": 0, "intra_sec": 0.0, "total_ms": 600000}),
        ):
            cfg, err = app._prepare_play_target({"movie_permalink": "https://hdhub4u.cl/pushpa-2/"}, srv_port=5050)
        self.assertIsNone(err)
        self.assertTrue(cfg.get("is_hls"), f"Expected seekable HLS candidate instead of slow unseekable Google CDN, got {cfg}")
        self.assertTrue(cfg.get("seekable"))

    def test_hls_fetch_slot_accelerates_large_range_segments_in_parallel_and_preserves_order(self):
        full_seg = bytes(((i // 512) % 251) for i in range(1024 * 1024))
        seen_ranges = []

        class _HlsRangeSrv(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *args):
                pass
            def do_GET(self):
                rng = self.headers.get("Range", "")
                seen_ranges.append(rng)
                if rng.startswith("bytes="):
                    sp, ep = rng[6:].split("-", 1)
                    s = int(sp)
                    e = min(int(ep), len(full_seg) - 1) if ep else len(full_seg) - 1
                    body = full_seg[s:e + 1]
                    self.send_response(206)
                    self.send_header("Content-Type", "video/MP2T")
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Range", f"bytes {s}-{e}/{len(full_seg)}")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "video/MP2T")
                    self.send_header("Content-Length", str(len(full_seg)))
                    self.end_headers()
                    self.wfile.write(full_seg)

        class _Srv(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        httpd = _Srv(("127.0.0.1", 0), _HlsRangeSrv)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            hsess = app.HLSSession(f"http://127.0.0.1:{httpd.server_port}/master.m3u8", sid="hlsfast")
            hsess.segments = [{"idx": 0, "start_sec": 0.0, "dur": 10.0, "url": f"http://127.0.0.1:{httpd.server_port}/seg0.ts", "disc": False, "map_url": None, "key_info": None}]
            hsess.initialized = True
            slot = app._HlsSegSlot()
            hsess._run_fetch_slot(0, slot)

            self.assertIsNone(slot.err)
            self.assertIn(0, hsess.seg_cache)
            self.assertEqual(hsess.seg_cache[0][1], full_seg)
            self.assertGreaterEqual(len(seen_ranges), 3, f"Expected parallel Range slice fetches for 1MB HLS segment, got {seen_ranges}")
            self.assertTrue(hsess._range_supported)
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_hls_prefetch_schedules_5_segments_ahead(self):
        hsess = app.HLSSession("https://cdn.example.com/master.m3u8", sid="hlspf5")
        hsess.segments = [
            {"idx": i, "start_sec": float(i * 10), "dur": 10.0, "url": f"https://cdn.example.com/seg{i}.ts", "disc": False, "map_url": None, "key_info": None}
            for i in range(8)
        ]
        hsess.total_sec = 80.0
        hsess.total_ms = 80000
        hsess.initialized = True
        scheduled = []
        with mock.patch.object(hsess, "_schedule_prefetch", side_effect=lambda idx: scheduled.append(idx)):
            hsess.slice_for_ms(0, sid_override="hlspf5", origin="http://127.0.0.1:5050")
        for nxt in (1, 2, 3, 4, 5):
            self.assertIn(nxt, scheduled, f"HLS must prefetch segment {nxt} (5 ahead), got {scheduled}")

    def test_fetch_tail_on_workers_dev_uses_single_gentle_hedge_without_burst(self):
        worker_u = "https://fileserver.example.workers.dev/movie.mkv"
        sess = app.StreamSession(worker_u, seek_url=worker_u)
        sess.total_size = 500 * 1024 * 1024
        seen_calls = []

        def _fake_seek_range(primary, rng, cur_pos=0, timeout=4.5, hedges=(3, 4)):
            seen_calls.append((rng, tuple(hedges)))
            r = mock.MagicMock()
            r.headers = {"Content-Range": f"bytes {cur_pos}-{sess.total_size - 1}/{sess.total_size}"}
            r.read.side_effect = [b"X" * 1024, b""]
            r.__enter__ = lambda s: s
            r.__exit__ = lambda s, *a: False
            return r, 206, worker_u

        with mock.patch.object(sess, "open_seek_range", side_effect=_fake_seek_range):
            sess._fetch_tail(worker_u)
        self.assertEqual(len(seen_calls), 1, f"workers.dev _fetch_tail should issue 1 single tail read, got {seen_calls}")
        self.assertEqual(max(seen_calls[0][1]), 1, f"workers.dev _fetch_tail must use gentle hedges=(1,), got {seen_calls}")

    def test_v320_4k_parallel_scaling_and_epoch_force_abort(self):
        r2_u = "https://546c8ffd.r2.cloudflarestorage.com/hub/movie_4k.mkv"
        sess = app.StreamSession(r2_u, seek_url=r2_u)
        sess.total_size = 20 * 1024 * 1024 * 1024  # 20 GB 4K
        sess.initialized = True
        # Cold-start (0 B/s) and 1.8 MB/s must both keep 6 foreground splits instead of dropping to 2
        self.assertEqual(sess.compute_parallel_parts(app.LRU_BLOCK_SIZE, max_parts=6, primary_seek=r2_u), 6)
        sess.record_mirror_bw(r2_u, 1_800_000.0)
        self.assertEqual(sess.compute_parallel_parts(app.LRU_BLOCK_SIZE, max_parts=6, primary_seek=r2_u), 6)
        self.assertEqual(sess._prefetch_sem._value, 5)

        # Verify stale epoch connections are force-aborted on seek
        closed_flags = []
        class _DummyConn:
            def force_abort(self):
                closed_flags.append("aborted")
        ep0 = sess.note_foreground_seek(0)
        sess._register_epoch_conn(ep0, _DummyConn())
        ep1 = sess.note_foreground_seek(50 * 1024 * 1024)
        self.assertGreater(ep1, ep0)
        deadline = time.monotonic() + 1.0
        while not closed_flags and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(closed_flags, ["aborted"], "Seek epoch increment must force-abort stale sockets immediately")

    def test_v320_resolve_hubcloud_extracts_t3_ovh_s3_and_auto_hls_scores_fast(self):
        ovh_u = "https://adorable.s3.us-west-or.io.cloud.ovh.us/hub/movie4k.mkv"
        fake_html = """
        <html><head><title>Fall 2 4K.mkv</title></head><body>
        <span id="size">19.4 GB</span>
        <a href="https://hubcloud.mov/drive/t3dl.php?id=abc123">Download [T3 Server]</a>
        </body></html>
        """
        with (
            mock.patch.object(app, "fetch_html", return_value=(fake_html, "https://gamerxyt.com/hubcloud.php?id=abc123")),
            mock.patch.object(app, "_resolve_t3dl_url", return_value=ovh_u),
            mock.patch.object(app, "check_link_alive", side_effect=lambda u, referer=None: u == ovh_u),
            mock.patch.object(app, "_get_probe_bps", return_value=1_500_000.0),
            mock.patch.object(app.StreamSession, "warm_async", return_value=None),
        ):
            res = app.resolve_hubcloud("https://hubcloud.mov/drive/abc123")
        self.assertTrue(res.get("success"))
        self.assertEqual(res.get("stream_url"), ovh_u)
        self.assertTrue(res.get("seekable"))

        # Adaptive HLS scores competitively in default auto mode without overriding explicit 4K
        hls_auto = app._score_quality_candidate("HDStream4u HLS", pref_quality="auto", link="https://hdstream4u.com/file/xyz", is_4k_cinema=False)
        hd1080_auto = app._score_quality_candidate("Movie 1080p [3.2 GB]", pref_quality="auto", link="https://hubcloud.mov/drive/1080", is_4k_cinema=False)
        self.assertGreater(hls_auto, hd1080_auto)

    def test_v320_buzzheavier_and_gofile_resolvers_extract_direct_cdn_links(self):
        fake_resp = mock.MagicMock()
        fake_resp.getheader.side_effect = lambda name: "https://cdn99.buzzheavier.com/dl/video.mkv" if name.lower() == "hx-redirect" else ""
        fake_conn = mock.MagicMock()
        fake_conn.getresponse.return_value = fake_resp
        with mock.patch.object(app.http.client, "HTTPSConnection", return_value=fake_conn):
            got_bh = app._resolve_buzzheavier_url("https://buzzheavier.com/xyz999")
        self.assertEqual(got_bh, "https://cdn99.buzzheavier.com/dl/video.mkv")

        gf_json = json.dumps({
            "status": "ok",
            "data": {
                "children": {
                    "c1": {"type": "file", "name": "sample.txt", "mimetype": "text/plain", "size": 100, "link": "https://store1.gofile.io/s.txt"},
                    "c2": {"type": "file", "name": "movie.4k.mkv", "mimetype": "video/x-matroska", "size": 2000000000, "link": "https://store1.gofile.io/movie.4k.mkv"},
                }
            }
        }).encode("utf-8")
        gf_resp = mock.MagicMock()
        gf_resp.read.return_value = gf_json
        gf_resp.__enter__ = lambda s: s
        gf_resp.__exit__ = lambda s, *a: False
        with (
            mock.patch.object(app, "_get_gofile_account_token", return_value="tok_test"),
            mock.patch.object(app._HTTP_POOL, "open", return_value=gf_resp),
        ):
            got_gf = app._resolve_gofile_url("https://gofile.io/d/demo12")
        self.assertEqual(got_gf, "https://store1.gofile.io/movie.4k.mkv")

    def test_serve_direct_stream_probe_param_does_not_bump_seek_epoch_or_abort_playback(self):
        sess = app.StreamSession("https://cdn.example.com/movie.mkv", "https://cdn.example.com/movie.mkv")
        sess.initialized = True
        sess.total_size = 50_000_000
        sess.content_type = "video/x-matroska"
        sess.head_buf = b"\x1a\x45\xdf\xa3" + b"\x00" * 1020
        sess.note_foreground_seek(2_000_000, is_probe=False)
        initial_epoch = sess.current_seek_epoch()

        fake_resp = mock.MagicMock()
        fake_resp.status = 206
        fake_resp.headers = {"Content-Range": "bytes 25000000-49999999/50000000"}
        fake_resp.read1 = mock.MagicMock(side_effect=[b"x" * 65536, b""])
        fake_resp.read = fake_resp.read1

        handler = object.__new__(app.RequestHandler)
        handler.path = "/api/stream?url=https%3A%2F%2Fcdn.example.com%2Fmovie.mkv&probe=1"
        handler.headers = {"Range": "bytes=25000000-"}
        handler.connection = mock.MagicMock()
        handler.wfile = mock.MagicMock()
        handler.close_connection = False
        handler._resp_status = 200
        handler._resp_has_cl = False
        handler._resp_has_te = False
        handler._resp_has_conn = False
        handler.send_response = mock.MagicMock()
        handler.send_header = mock.MagicMock()
        handler.end_headers = mock.MagicMock()

        parsed = app.urllib.parse.urlparse(handler.path)
        qp = app.urllib.parse.parse_qs(parsed.query)
        _, stream_params = handler._resolve_stream_request(parsed.path, qp)

        with (
            mock.patch.object(app, "get_stream_session", return_value=sess),
            mock.patch.object(sess, "prefetch_ahead") as pf_mock,
            mock.patch.object(sess, "_stream_subsplit_range") as sub_mock,
            mock.patch.object(sess, "open_seek_range", return_value=(fake_resp, 206, sess.stream_url)),
            mock.patch.object(handler, "_stream_parallel_blocks", return_value=None),
        ):
            handler._serve_direct_stream(stream_params)

        self.assertEqual(sess.current_seek_epoch(), initial_epoch)
        self.assertEqual(sess.current_fg_pos(), 2_000_000)
        pf_mock.assert_not_called()
        sub_mock.assert_not_called()

    def test_r2_dev_host_limits_parallel_concurrency_and_respects_cooldown(self):
        r2_dev_url = "https://pub-157aa9e83fc845aea480bba2bcdf55e2.r2.dev/9ae77ab27fbc247864c0bdbcbb684854"
        sess = app.StreamSession(r2_dev_url, r2_dev_url)
        sess.total_size = 2_000_000_000
        # Cloudflare pub-*.r2.dev rate-limits aggressive burst concurrency -> cap subsplit to 1 socket
        self.assertEqual(sess.compute_parallel_parts(1_048_576, max_parts=6, primary_seek=r2_dev_url), 1)
        self.assertTrue(sess._is_rate_limited_host_only(r2_dev_url))

        # Verify open_upstream_range waits out short active cooldown before firing a 429 burst
        app._record_host_rate_limit(r2_dev_url, 0.25)
        fake_r = mock.MagicMock()
        fake_r.status = 206
        with (
            mock.patch.object(app._HTTP_POOL, "open", return_value=fake_r),
            mock.patch.object(app.time, "sleep") as sleep_mock,
        ):
            resp, st = app.open_upstream_range(r2_dev_url, range_hdr="bytes=0-1023", timeout=5)
        self.assertEqual(st, 206)
        sleep_mock.assert_called()

    def test_heavy_4k_parallel_pipeline_scales_without_subsplit_thrash(self):
        r2_url = "https://c534fe7bae27c24e257b5f60fcaab3a1.r2.cloudflarestorage.com/hub/movie66gb.mkv"
        sess = app.StreamSession(r2_url, r2_url)
        sess.total_size = 66 * 1024 * 1024 * 1024
        sess.record_mirror_bw(r2_url, 1_100_000.0) # ~1.1 MB/s per socket -> must scale lookahead wide instead of micro-splitting!
        sess._refresh_4k_concurrency()
        self.assertGreaterEqual(sess.lookahead_blocks(), 16)
        self.assertGreaterEqual(sess._prefetch_slots_limit(), 12)
        # Background lookahead should keep 1 socket per 1MB block (no 170KB subsplit stalls per block)
        self.assertEqual(sess._background_split_parts(r2_url, idx_in_batch=0), 1)


class ExeUpdaterAndManifestTests(unittest.TestCase):
    def test_check_app_update_blocks_stale_exe_tag_loop_on_pc(self):
        stale_manifest = json.dumps({
            "version": "3.2.0",
            "apk_version": "3.2.0",
            "download_url": "https://github.com/khushal-jangid/streamhub/releases/download/v2.6.4/StreamHub.exe",
            "sha256": "d" * 64,
        }).encode("utf-8")

        class _Resp:
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def read(self):
                return stale_manifest

        with (
            mock.patch.object(app, "APP_VERSION", "2.6.4"),
            mock.patch.dict(app.os.environ, {"STREAMHUB_APK_VERSION_CODE": "0"}),
            mock.patch.object(app, "_get_effective_update_url", return_value=("https://api.github.com/repos/khushal-jangid/streamhub/releases/latest", "khushal-jangid/streamhub")),
            mock.patch.object(app.urllib.request, "urlopen", return_value=_Resp()),
        ):
            res = app.check_app_update()

        self.assertTrue(res.get("success"))
        self.assertFalse(res.get("update_available"), "PC must not loop downloading an older EXE tag <= APP_VERSION")
        self.assertEqual(res.get("download_url"), "")

    def test_build_exe_write_release_manifest_preserves_apk_fields_and_repo(self):
        import hashlib
        import importlib
        import build_exe

        importlib.reload(build_exe)
        with tempfile.TemporaryDirectory() as td:
            dist_dir = os.path.join(td, "dist")
            os.makedirs(dist_dir, exist_ok=True)
            exe_dist = os.path.join(dist_dir, "StreamHub.exe")
            payload = b"MZ" + b"\x00" * 1024
            with open(exe_dist, "wb") as f:
                f.write(payload)
            expected_sha = hashlib.sha256(payload).hexdigest().lower()

            existing = {
                "version": "3.2.0",
                "apk_version": "3.2.0",
                "exe_version": "2.6.4",
                "download_url": "https://github.com/khushal-jangid/streamhub/releases/download/v2.6.4/StreamHub.exe",
                "sha256": "0" * 64,
                "size_bytes": 123,
                "apk_download_url": "https://github.com/khushal-jangid/streamhub/releases/download/v3.2.0/StreamHub.apk",
                "apk_sha256": "a" * 64,
                "apk_size_bytes": 999,
                "py_download_url": "https://github.com/khushal-jangid/streamhub/releases/download/v3.2.0/streamhub_app.py",
                "py_sha256": "b" * 64,
                "min_apk_version_code": 42,
                "notes": "Keep release notes",
            }
            mf_path = os.path.join(dist_dir, "version.json")
            with open(mf_path, "w", encoding="utf-8") as f:
                json.dump(existing, f)

            with (
                mock.patch.object(build_exe, "BASE_DIR", td),
                mock.patch.object(build_exe, "DIST_DIR", dist_dir),
            ):
                build_exe.write_release_manifest()

            with open(mf_path, "r", encoding="utf-8") as f:
                out = json.load(f)

            self.assertEqual(out["apk_version"], "3.2.0")
            self.assertEqual(out["apk_sha256"], "a" * 64)
            self.assertEqual(out["py_sha256"], "b" * 64)
            self.assertEqual(out["min_apk_version_code"], 42)
            self.assertEqual(out["exe_version"], getattr(app, "EXE_VERSION", app.APP_VERSION))
            self.assertEqual(out["sha256"], expected_sha)
            self.assertEqual(out["size_bytes"], len(payload))
            self.assertIn("khushal-jangid/streamhub", out["download_url"])
            self.assertNotIn("YOUR_USERNAME", out["download_url"])
            self.assertTrue(os.path.isfile(os.path.join(td, "StreamHub.exe")))

    def test_startup_update_no_race_and_frozen_ps_script_has_copy_fallback(self):
        self.assertIn("openUpdateModal(false, updSnapshot)", app.HTML_PAGE)
        self.assertIn("const updateBusy = Boolean(updatePollTimer);", app.HTML_PAGE)

        with open(app.__file__, "r", encoding="utf-8") as f:
            src = f.read()
        self.assertIn("Copy-Item -LiteralPath $src -Destination $dst -Force -ErrorAction Stop", src)
        self.assertIn("Start-Process -FilePath $dst -WorkingDirectory $wd", src)
        self.assertIn("Update replace failed:", src)
        self.assertIn("def _hard_exit():", src)

    @staticmethod
    def _make_fake_libvlc(new_delay=0.0, stop_delay=0.0):
        events = []

        class _Fn:
            def __init__(self, name, ret=0, hook=None):
                self.name = name
                self.ret = ret
                self.hook = hook
                self.argtypes = None
                self.restype = None

            def __call__(self, *args):
                events.append((self.name, threading.get_ident(), time.monotonic()))
                if self.hook:
                    return self.hook(*args)
                return self.ret

        def _on_new(_argc, _argv):
            if new_delay > 0:
                time.sleep(new_delay)
            events.append(("libvlc_new_done", threading.get_ident(), time.monotonic()))
            return 101

        def _on_stop(_mp):
            if stop_delay > 0:
                time.sleep(stop_delay)
            return 0

        class _FakeLib:
            libvlc_new = _Fn("libvlc_new", hook=_on_new)
            libvlc_release = _Fn("libvlc_release", 0)
            libvlc_media_new_location = _Fn("libvlc_media_new_location", 202)
            libvlc_media_add_option = _Fn("libvlc_media_add_option", 0)
            libvlc_media_release = _Fn("libvlc_media_release", 0)
            libvlc_media_player_new_from_media = _Fn("libvlc_media_player_new_from_media", 303)
            libvlc_media_player_set_media = _Fn("libvlc_media_player_set_media", 0)
            libvlc_media_player_set_hwnd = _Fn("libvlc_media_player_set_hwnd", 0)
            libvlc_media_player_play = _Fn("libvlc_media_player_play", 0)
            libvlc_media_player_set_pause = _Fn("libvlc_media_player_set_pause", 0)
            libvlc_media_player_stop = _Fn("libvlc_media_player_stop", hook=_on_stop)
            libvlc_media_player_release = _Fn("libvlc_media_player_release", 0)
            libvlc_media_player_get_state = _Fn("libvlc_media_player_get_state", 3)
            libvlc_media_player_get_length = _Fn("libvlc_media_player_get_length", 120000)
            libvlc_media_player_get_time = _Fn("libvlc_media_player_get_time", 5000)
            libvlc_media_player_set_time = _Fn("libvlc_media_player_set_time", 0)
            libvlc_media_player_is_seekable = _Fn("libvlc_media_player_is_seekable", 1)
            libvlc_media_player_set_rate = _Fn("libvlc_media_player_set_rate", 0)
            libvlc_media_player_get_rate = _Fn("libvlc_media_player_get_rate", 1.0)
            libvlc_audio_get_volume = _Fn("libvlc_audio_get_volume", 100)
            libvlc_audio_set_volume = _Fn("libvlc_audio_set_volume", 0)
            libvlc_video_set_mouse_input = _Fn("libvlc_video_set_mouse_input", 0)
            libvlc_video_set_key_input = _Fn("libvlc_video_set_key_input", 0)
            libvlc_audio_get_track_description = _Fn("libvlc_audio_get_track_description", None)
            libvlc_audio_get_track = _Fn("libvlc_audio_get_track", 1)
            libvlc_audio_set_track = _Fn("libvlc_audio_set_track", 0)
            libvlc_video_get_spu_description = _Fn("libvlc_video_get_spu_description", None)
            libvlc_video_get_spu = _Fn("libvlc_video_get_spu", -1)
            libvlc_video_set_spu = _Fn("libvlc_video_set_spu", 0)
            libvlc_video_set_crop_geometry = _Fn("libvlc_video_set_crop_geometry", 0)
            libvlc_video_get_crop_geometry = _Fn("libvlc_video_get_crop_geometry", None)
            libvlc_video_set_aspect_ratio = _Fn("libvlc_video_set_aspect_ratio", 0)
            libvlc_video_get_aspect_ratio = _Fn("libvlc_video_get_aspect_ratio", None)
            libvlc_track_description_list_release = _Fn("libvlc_track_description_list_release", 0)
            libvlc_audio_get_delay = _Fn("libvlc_audio_get_delay", 0)
            libvlc_audio_set_delay = _Fn("libvlc_audio_set_delay", 0)
            libvlc_video_get_spu_delay = _Fn("libvlc_video_get_spu_delay", 0)
            libvlc_video_set_spu_delay = _Fn("libvlc_video_set_spu_delay", 0)
            libvlc_media_player_add_slave = _Fn("libvlc_media_player_add_slave", 0)
            libvlc_video_take_snapshot = _Fn("libvlc_video_take_snapshot", 0)
            libvlc_audio_equalizer_new = _Fn("libvlc_audio_equalizer_new", 404)
            libvlc_audio_equalizer_set_preamp = _Fn("libvlc_audio_equalizer_set_preamp", 0)
            libvlc_audio_equalizer_set_amp_at_index = _Fn("libvlc_audio_equalizer_set_amp_at_index", 0)
            libvlc_media_player_set_equalizer = _Fn("libvlc_media_player_set_equalizer", 0)
            libvlc_audio_equalizer_release = _Fn("libvlc_audio_equalizer_release", 0)

        return _FakeLib(), events

    @staticmethod
    def _reserve_ephemeral_port():
        import socket
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        return port

    def test_inbuilt_player_starts_event_loop_before_slow_libvlc_init(self):
        fake_lib, events = self._make_fake_libvlc(new_delay=1.2)
        test_port = self._reserve_ephemeral_port()
        main_tid = threading.get_ident()
        remote_ready_at = []
        stop_err = []

        def _probe_early_remote():
            deadline = time.monotonic() + 2.5
            while time.monotonic() < deadline:
                try:
                    with app.urllib.request.urlopen(f"http://127.0.0.1:{test_port}/requests/status.json", timeout=0.4) as r:
                        data = json.loads(r.read().decode("utf-8"))
                    remote_ready_at.append((time.monotonic(), data.get("state")))
                    break
                except Exception:
                    time.sleep(0.03)
            try:
                app.urllib.request.urlopen(f"http://127.0.0.1:{test_port}/requests/status.json?command=pl_stop", timeout=1.0).read()
            except Exception as exc:
                stop_err.append(str(exc))

        with (
            mock.patch.object(app, "VLC_HTTP_PORT", test_port),
            mock.patch.object(app, "_find_libvlc_dir", return_value=tempfile.gettempdir()),
            mock.patch("ctypes.CDLL", return_value=fake_lib),
        ):
            threading.Thread(target=_probe_early_remote, daemon=True).start()
            app._run_inbuilt_player(
                cfg_override={"target": "http://127.0.0.1:9/test.mkv", "title": "Startup Test", "seekable": True},
                headless_test=True,
            )

        libvlc_new_ev = next((ev for ev in events if ev[0] == "libvlc_new"), None)
        libvlc_done_ev = next((ev for ev in events if ev[0] == "libvlc_new_done"), None)
        self.assertIsNotNone(libvlc_new_ev, "libvlc_new should run during initialization")
        self.assertNotEqual(libvlc_new_ev[1], main_tid, "libvlc_new must NOT block the Tk UI thread before mainloop()")
        self.assertTrue(remote_ready_at, "Player HTTP bridge / event loop did not respond")
        if libvlc_done_ev is not None:
            self.assertLess(
                remote_ready_at[0][0],
                libvlc_done_ev[2],
                "Player UI / HTTP bridge must become responsive BEFORE slow libvlc_new finishes",
            )
        self.assertEqual(stop_err, [])

    def test_inbuilt_player_shutdown_does_not_block_ui_on_stalled_libvlc_stop(self):
        fake_lib, events = self._make_fake_libvlc(stop_delay=2.0)
        test_port = self._reserve_ephemeral_port()
        stop_req_at = []

        def _trigger_stop_once_playing():
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                try:
                    with app.urllib.request.urlopen(f"http://127.0.0.1:{test_port}/requests/status.json", timeout=0.4) as r:
                        st = json.loads(r.read().decode("utf-8")).get("state")
                    if st == "playing":
                        break
                except Exception:
                    pass
                time.sleep(0.05)
            time.sleep(0.05)
            stop_req_at.append(time.monotonic())
            app.urllib.request.urlopen(f"http://127.0.0.1:{test_port}/requests/status.json?command=pl_stop", timeout=1.5).read()

        with (
            mock.patch.object(app, "VLC_HTTP_PORT", test_port),
            mock.patch.object(app, "_find_libvlc_dir", return_value=tempfile.gettempdir()),
            mock.patch("ctypes.CDLL", return_value=fake_lib),
        ):
            threading.Thread(target=_trigger_stop_once_playing, daemon=True).start()
            app._run_inbuilt_player(
                cfg_override={"target": "http://127.0.0.1:9/stalled.mkv", "title": "Close Test", "seekable": True},
                headless_test=True,
            )
            closed_at = time.monotonic()

        self.assertTrue(stop_req_at)
        close_elapsed = closed_at - stop_req_at[0]
        self.assertLess(close_elapsed, 1.3, f"pl_stop teardown took {close_elapsed:.2f}s — libvlc_media_player_stop froze UI")

    def test_inbuilt_player_hls_slice_switch_stops_libvlc_off_ui_thread(self):
        import inspect
        src = inspect.getsource(app._run_inbuilt_player)
        idx = src.find("def _apply_hls_slice")
        end_idx = src.find("\n    def _is_nonseekable_active", idx)
        self.assertGreater(idx, 0)
        self.assertGreater(end_idx, idx)
        block = src[idx:end_idx]
        self.assertIn("Thread(", block, "_apply_hls_slice must stop/swap stalled HLS streams off the Tk UI thread")

    def test_launch_inbuilt_player_uses_cfg_file_sanitizes_env_and_kills_process_tree(self):
        with tempfile.TemporaryDirectory() as td:
            big_opts = [{"title": f"1080p_{i}", "link": "https://example.com/" + ("x" * 1200)} for i in range(40)]
            body = {
                "stream_url": "https://cdn.example.com/movie.mkv",
                "title": "Tree Kill Test",
                "next_episode": {"title": "Next Ep", "quality_options": big_opts},
            }
            spawned = []
            taskkill_cmds = []

            class _FakeProc:
                def __init__(self, pid):
                    self.pid = pid
                    self._alive = True

                def poll(self):
                    return None if self._alive else 0

                def terminate(self):
                    self._alive = False

                def wait(self, timeout=None):
                    return 0

                def kill(self):
                    self._alive = False

            def _fake_popen(cmd, **kwargs):
                p = _FakeProc(9000 + len(spawned) + 1)
                spawned.append((list(cmd), dict(kwargs.get("env") or {}), p))
                return p

            def _fake_run(cmd, **kwargs):
                if isinstance(cmd, (list, tuple)) and cmd and str(cmd[0]).lower() == "taskkill":
                    taskkill_cmds.append(list(cmd))
                return mock.MagicMock(returncode=0)

            old_proc = app._INBUILT_PLAYER_PROC
            try:
                app._INBUILT_PLAYER_PROC = None
                with (
                    mock.patch.object(app, "_APP_DATA_DIR", td),
                    mock.patch.object(app, "_find_libvlc_dir", return_value=td),
                    mock.patch.object(app, "_prepare_play_target", return_value=({"target": "http://127.0.0.1:5050/s/a.mkv", "title": "Tree Kill Test", "next_episode": body["next_episode"]}, None)),
                    mock.patch.object(app.sys, "frozen", True, create=True),
                    mock.patch.object(app.sys, "_MEIPASS", r"C:\Temp\_MEI99999", create=True),
                    mock.patch.dict(app.os.environ, {
                        "_PYI_APPLICATION_HOME_DIR": r"C:\Temp\_MEI99999",
                        "_MEIPASS2": r"C:\Temp\_MEI99999",
                        "TCL_LIBRARY": r"C:\Temp\_MEI99999\_tcl_data",
                        "TK_LIBRARY": r"C:\Temp\_MEI99999\_tk_data",
                        "SSL_CERT_FILE": r"C:\Temp\_MEI99999\cacert.pem",
                    }),
                    mock.patch("subprocess.Popen", side_effect=_fake_popen),
                    mock.patch("subprocess.run", side_effect=_fake_run),
                    mock.patch.object(app.urllib.request, "urlopen", side_effect=OSError("no previous listener")),
                ):
                    res1 = app.launch_inbuilt_player(body, srv_port=5050)
                    res2 = app.launch_inbuilt_player(body, srv_port=5050)
            finally:
                app._INBUILT_PLAYER_PROC = old_proc

            self.assertTrue(res1.get("success"))
            self.assertTrue(res2.get("success"))
            self.assertEqual(len(spawned), 2)

            cmd1, env1, _ = spawned[0]
            self.assertIn("--player-cfg", cmd1, "Config must be passed via --player-cfg file to avoid Win32 32KB env limit")
            cfg_idx = cmd1.index("--player-cfg")
            self.assertTrue(os.path.isfile(cmd1[cfg_idx + 1]))
            self.assertNotIn("STREAMHUB_PLAYER_CFG", env1)
            for leaky in ("_PYI_APPLICATION_HOME_DIR", "_MEIPASS2", "TCL_LIBRARY", "TK_LIBRARY", "SSL_CERT_FILE"):
                self.assertNotIn(leaky, env1)
            self.assertEqual(env1.get("PYINSTALLER_RESET_ENVIRONMENT"), "1")

            self.assertTrue(
                any("/T" in c and str(spawned[0][2].pid) in c for c in taskkill_cmds),
                f"Previous PyInstaller --onefile process tree must be terminated via taskkill /T, got {taskkill_cmds}",
            )

    def test_play_inbuilt_frontend_debounce_and_threadsafe_focus(self):
        with open(app.__file__, "r", encoding="utf-8") as f:
            src = f.read()
        self.assertIn("_inbuiltPlayInFlight", src)
        focus_idx = src.find("def _focus_desktop_window()")
        self.assertGreater(focus_idx, 0)
        focus_block = src[focus_idx:focus_idx + 700]
        self.assertIn("ShowWindowAsync", focus_block)

    def test_inbuilt_player_caches_libvlc_cdll_and_supports_stop_callback(self):
        fake_lib, _ = self._make_fake_libvlc()
        app._CACHED_LIBVLC.clear()
        cdll_calls = []

        def _fake_cdll(path):
            cdll_calls.append(path)
            return fake_lib

        with (
            mock.patch.object(app, "_find_libvlc_dir", return_value=tempfile.gettempdir()),
            mock.patch("ctypes.CDLL", side_effect=_fake_cdll),
        ):
            for idx in range(2):
                p_port = self._reserve_ephemeral_port()
                holder = [None]

                def _trigger_cb(h=holder):
                    deadline = time.monotonic() + 2.0
                    while time.monotonic() < deadline and h[0] is None:
                        time.sleep(0.02)
                    if h[0] is not None:
                        h[0]()

                with mock.patch.object(app, "VLC_HTTP_PORT", p_port):
                    threading.Thread(target=_trigger_cb, daemon=True).start()
                    app._run_inbuilt_player(
                        cfg_override={"target": f"http://127.0.0.1:9/m{idx}.mkv", "title": f"Cached {idx}", "seekable": True},
                        headless_test=True,
                        stop_cb_holder=holder,
                    )

        self.assertEqual(len(cdll_calls), 1, f"libvlc.dll should be loaded once per process, got {len(cdll_calls)}")

    def test_launch_inbuilt_player_reuses_prewarmed_worker_without_onefile_spawn(self):
        received = []
        tok = "test-worker-token"

        class _WorkerH(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass
            def do_GET(self):
                if self.path == "/ping" and self.headers.get("X-SH-Token") == tok:
                    body = json.dumps({"ok": True, "pid": 42424}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(403); self.end_headers()
            def do_POST(self):
                if self.path == "/open" and self.headers.get("X-SH-Token") == tok:
                    ln = int(self.headers.get("Content-Length", "0") or 0)
                    received.append(json.loads(self.rfile.read(ln).decode("utf-8")))
                    body = json.dumps({"success": True, "pid": 42424}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(403); self.end_headers()

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _WorkerH)
        w_port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as td:
                with open(os.path.join(td, "inbuilt_worker.json"), "w", encoding="utf-8") as f:
                    json.dump({"pid": 42424, "ppid": os.getpid(), "port": w_port, "token": tok}, f)
                with (
                    mock.patch.object(app, "_APP_DATA_DIR", td),
                    mock.patch.object(app, "_find_libvlc_dir", return_value=td),
                    mock.patch.object(app, "_prepare_play_target", return_value=({"target": "http://127.0.0.1:5050/s/fast.mkv", "title": "Instant Movie"}, None)),
                    mock.patch("subprocess.Popen", side_effect=AssertionError("Should NOT spawn fresh --onefile process when worker is warm")),
                ):
                    res = app.launch_inbuilt_player({"stream_url": "https://cdn.example.com/a.mkv", "title": "Instant Movie"}, srv_port=5050)
        finally:
            srv.shutdown()

        self.assertTrue(res.get("success"))
        self.assertTrue(res.get("fast_worker"))
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0].get("title"), "Instant Movie")

    def test_v403_resolve_hubcloud_promotes_fast_worker_over_throttled_r2(self):
        fake_html = """
        <html><head><title>Dune Part Two 2024 4K.mkv</title></head><body>
        <span id="size">43.94 GB</span>
        <a href="https://ea440757db08188919db6927408e5661.r2.cloudflarestorage.com/hub/dune.mkv">FSL Server</a>
        <a href="https://fast-cdn.workers.dev/hub/dune.mkv">Worker Server</a>
        </body></html>
        """
        r2_u = "https://ea440757db08188919db6927408e5661.r2.cloudflarestorage.com/hub/dune.mkv"
        w_u = "https://fast-cdn.workers.dev/hub/dune.mkv"

        def _fake_alive(u, referer=None):
            if "r2.cloudflarestorage.com" in u:
                app._record_probe_bps(u, 300_000)
                return True
            if "workers.dev" in u:
                app._record_probe_bps(u, 1_316_900)
                return True
            return False

        app._HOP_HTML_CACHE.clear()
        with (
            mock.patch.object(app, "fetch_html", return_value=(fake_html, "https://hubcloud.mov/drive/dune44")),
            mock.patch.object(app, "check_link_alive", side_effect=_fake_alive),
            mock.patch.object(app.StreamSession, "warm_async", return_value=None),
        ):
            res = app.resolve_hubcloud("https://hubcloud.mov/drive/dune44")

        self.assertTrue(res.get("success"))
        self.assertEqual(res.get("stream_url"), w_u)
        self.assertEqual(res.get("seek_url"), r2_u)

    def test_v403_resolve_hubcloud_rejects_pending_fallback_dead_worker(self):
        fake_html = """
        <html><head><title>Interstellar 2014 23.35 GB.mkv</title></head><body>
        <span id="size">23.35 GB</span>
        <a href="https://aws-es.mixis94992.workers.dev/dead/interstellar.mkv">Download File [23.35 GB]</a>
        </body></html>
        """
        app._HOP_HTML_CACHE.clear()
        with (
            mock.patch.object(app, "fetch_html", return_value=(fake_html, "https://gamerxyt.com/hubcloud.php?host=hubcloud&id=deadw")),
            mock.patch.object(app, "check_link_alive", return_value=False),
            mock.patch.object(app.StreamSession, "warm_async", return_value=None),
        ):
            res = app.resolve_hubcloud("https://hubcloud.mov/drive/deadw")

        self.assertFalse(res.get("success"), f"Dead Pending Fallback worker must not return success=True: {res}")

    def test_v403_search_4khdhub_filters_irrelevant_matches(self):
        fake_cards = [
            {"title": "Ant-Man Marvel Phase 2", "permalink": "https://4khdhub.one/ant-man-marvel-phase-2/"},
            {"title": "Street Fighter", "permalink": "https://4khdhub.one/street-fighter/"},
            {"title": "Stree 2", "permalink": "https://4khdhub.one/stree-2/"},
            {"title": "K.G.F: Chapter 2", "permalink": "https://4khdhub.one/kgf-chapter-2/"},
            {"title": "Dune: Part Two", "permalink": "https://4khdhub.one/dune-part-two/"},
        ]
        with mock.patch.object(app, "fetch_html", return_value=("<html></html>", "https://4khdhub.one/")), mock.patch.object(app, "_parse_4khdhub_cards", return_value=fake_cards):
            pushpa_res = app.search_4khdhub("Pushpa 2")
            stree_res = app.search_4khdhub("Stree 2")
            kgf_res = app.search_4khdhub("KGF")
            dune_res = app.search_4khdhub("Dune Part Two")

        self.assertEqual(pushpa_res, [])
        self.assertEqual([x["title"] for x in stree_res], ["Stree 2"])
        self.assertEqual([x["title"] for x in kgf_res], ["K.G.F: Chapter 2"])
        self.assertEqual([x["title"] for x in dune_res], ["Dune: Part Two"])


class VipCheckoutAndRestoreTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig_cfg_file = app._CONFIG_FILE
        app._CONFIG_FILE = os.path.join(self._tmp.name, "streamhub_config.json")
        with app._VIP_LOCK:
            app._VIP_RUNTIME.update({
                "loaded": True, "active": False, "code": "", "label": "",
                "duration_seconds": 0, "max_devices": 1, "allow_4k": False,
                "allow_download": False, "price_inr": None, "device_id": "dev_test1234567890",
                "activated_epoch": 0.0, "expires_epoch": 0.0, "unlock_until_mono": 0.0,
                "last_remote_check_mono": 0.0, "last_reason": "",
            })

    def tearDown(self):
        app._CONFIG_FILE = self._orig_cfg_file
        self._tmp.cleanup()

    def test_4field_validation_and_family_pricing_formula(self):
        self.assertEqual(app.compute_vip_plan_price_inr(199, 1, {"family_3_pct": 150, "family_5_pct": 200}), 199)
        self.assertEqual(app.compute_vip_plan_price_inr(199, 3, {"family_3_pct": 150, "family_5_pct": 200}), 299)
        self.assertEqual(app.compute_vip_plan_price_inr(199, 5, {"family_3_pct": 150, "family_5_pct": 200}), 398)

        bad_cases = [
            {"buyer_name": "A", "buyer_phone": "9876543210", "buyer_email": "r@test.com", "utr": "435912847102", "plan_id": "6m", "max_devices": 3},
            {"buyer_name": "Rahul", "buyer_phone": "98765", "buyer_email": "r@test.com", "utr": "435912847102", "plan_id": "6m", "max_devices": 3},
            {"buyer_name": "Rahul", "buyer_phone": "9876543210", "buyer_email": "bad-email", "utr": "435912847102", "plan_id": "6m", "max_devices": 3},
            {"buyer_name": "Rahul", "buyer_phone": "9876543210", "buyer_email": "r@test.com", "utr": "12345", "plan_id": "6m", "max_devices": 3},
            {"buyer_name": "Rahul", "buyer_phone": "9876543210", "buyer_email": "r@test.com", "utr": "435912847102", "plan_id": "bad", "max_devices": 3},
            {"buyer_name": "Rahul", "buyer_phone": "9876543210", "buyer_email": "r@test.com", "utr": "435912847102", "plan_id": "6m", "max_devices": 2},
        ]
        for case in bad_cases:
            cleaned, err = app.validate_upi_order_payload(case)
            self.assertIsNone(cleaned)
            self.assertTrue(bool(err))

        ok, err = app.validate_upi_order_payload({
            "buyer_name": "  Rahul Sharma  ",
            "buyer_phone": "9876543210",
            "buyer_email": "rahul@gmail.com",
            "utr": "4359 1284 7102",
            "plan_id": "6m",
            "max_devices": 3,
        })
        self.assertEqual(err, "")
        self.assertEqual(ok["buyer_name"], "Rahul Sharma")
        self.assertEqual(ok["utr"], "435912847102")

    def test_submit_order_atomic_commit_duplicate_utr_and_auto_activate(self):
        commits = []
        remote_cfg = app._default_remote_app_config("firestore")
        remote_cfg.update({"upi_id": "merchant@upi", "family_3_pct": 150})

        def _fake_fs(method, url, payload=None, id_token=None):
            if method == "POST" and url.endswith(":commit"):
                commits.append(payload)
                if len(commits) == 1:
                    return 200, {"writeResults": []}, time.time()
                return 409, {"error": {"status": "ALREADY_EXISTS", "message": "Document already exists"}}, time.time()
            if method == "GET" and "/payment_requests/" in url:
                return 200, {
                    "fields": {
                        "status": {"stringValue": "approved"},
                        "issued_key": {"stringValue": "SHVIP-6M4K-ABCD"},
                        "buyer_name": {"stringValue": "Rahul Sharma"},
                        "buyer_email": {"stringValue": "rahul@gmail.com"},
                    }
                }, time.time()
            return 404, {}, time.time()

        payload = {
            "buyer_name": "Rahul Sharma",
            "buyer_phone": "9876543210",
            "buyer_email": "rahul@gmail.com",
            "utr": "435912847102",
            "plan_id": "6m",
            "max_devices": 3,
        }
        with (
            mock.patch.object(app, "_firebase_ensure_token", return_value=("tok1", "uid1", "")),
            mock.patch.object(app, "get_remote_app_config", return_value=remote_cfg),
            mock.patch.object(app, "_get_vip_device_id", return_value="dev_test1234567890"),
            mock.patch.object(app, "_firestore_request", side_effect=_fake_fs),
        ):
            r1 = app.submit_vip_order(payload)
            self.assertTrue(r1.get("success"))
            self.assertEqual(r1["pending_order"]["amount_inr"], 299)
            self.assertEqual(len(commits[0]["writes"]), 2)

            r_dup = app.submit_vip_order(payload)
            self.assertFalse(r_dup.get("success"))
            self.assertTrue(r_dup.get("duplicate_utr"))

            with mock.patch.object(app, "activate_vip_key", return_value={"success": True, "active": True, "code": "SHVIP-6M4K-ABCD"}) as act_mock:
                st = app.get_vip_order_status(r1["order_id"])
            act_mock.assert_called_once_with("SHVIP-6M4K-ABCD")
            self.assertTrue(st.get("activated"))
            self.assertIsNone(app._load_app_config().get("pending_vip_order"))

    def test_device_binding_restore_handles_valid_and_revoked_keys(self):
        with (
            mock.patch.object(app, "_firebase_ensure_token", return_value=("tok1", "uid1", "")),
            mock.patch.object(app, "_get_vip_device_id", return_value="abcdef1234567890abcdef12"),
            mock.patch.object(app, "_firestore_request", return_value=(200, {"fields": {"vip_code": {"stringValue": "SHVIP-6M4K-REST"}}}, time.time())),
            mock.patch.object(app, "activate_vip_key", return_value={"success": True, "active": True, "code": "SHVIP-6M4K-REST"}),
        ):
            res_ok = app.restore_vip_from_device_binding()
        self.assertTrue(res_ok.get("restored"))

        with (
            mock.patch.object(app, "_firebase_ensure_token", return_value=("tok1", "uid1", "")),
            mock.patch.object(app, "_get_vip_device_id", return_value="abcdef1234567890abcdef12"),
            mock.patch.object(app, "_firestore_request", return_value=(200, {"fields": {"vip_code": {"stringValue": "SHVIP-6M4K-DEAD"}}}, time.time())),
            mock.patch.object(app, "activate_vip_key", return_value={"success": False, "error": "Revoked"}),
        ):
            res_bad = app.restore_vip_from_device_binding()
        self.assertFalse(res_bad.get("restored"))

    def test_stitch_checkout_ui_and_expiry_banner_markup(self):
        for token in (
            "vipExpiryBanner",
            "vipOfferBadgePill",
            "vipDeviceSelector",
            "vipCheckoutStepWrap",
            "vipOrderName",
            "vipOrderPhone",
            "vipOrderEmail",
            "vipOrderUtr",
            "btnSubmitUpiOrder",
            "openUpiPaymentApp",
            "restoreSavedVipFromPasswordManager",
            "__shOnSavedVipCredential",
            "10-digit Phone",
            "12-digit UTR",
            "const featRes =",
            "const featAudio =",
            "const featDl =",
            "vipActivePassWrap",
            "You have this plan",
            "Other Plans &amp; Prices",
            "profileVipPlansCard",
            "My VIP Plans",
            "_isVipPlanOwnedOrCovered",
            "handleVipModalBack",
            "!el.classList.contains('sh-page-closing')",
        ):
            self.assertIn(token, app.HTML_PAGE)
        self.assertNotIn("if (window.scrollY > 360)", app.HTML_PAGE)

    def test_vip_revocation_sync_drops_access_immediately_and_preserves_history(self):
        now_w = time.time()
        app._record_purchased_vip_plan(
            code="SHVIP-6M4K-LIVE",
            label="6 Months VIP",
            duration_seconds=15552000,
            max_devices=1,
            allow_4k=True,
            allow_download=True,
            price_inr=199,
            activated_epoch=now_w - 60.0,
            expires_epoch=now_w + 15551940.0,
            status="active",
        )
        app._vip_persist_session(
            code="SHVIP-6M4K-LIVE",
            label="6 Months VIP",
            duration_seconds=15552000,
            max_devices=1,
            allow_4k=True,
            allow_download=True,
            price_inr=199,
            device_id="dev_revoke_test",
            activated_epoch=now_w - 60.0,
            expires_epoch=now_w + 15551940.0,
            remaining_sec=15551940.0,
            reason="VIP Active",
        )
        with app._VIP_LOCK:
            app._VIP_RUNTIME["last_remote_check_mono"] = 0.0

        with (
            mock.patch.object(app, "_firebase_ensure_token", return_value=("tok1", "uid1", "")),
            mock.patch.object(app, "_get_vip_device_id", return_value="dev_revoke_test"),
            mock.patch.object(app, "_firestore_request", return_value=(404, {"error": {"status": "NOT_FOUND"}}, now_w)),
        ):
            st_live = app.get_vip_status(verify_remote=True)
            ok, err = app._require_vip_or_error()

        self.assertFalse(st_live["active"])
        self.assertFalse(ok)
        self.assertTrue(err.get("vip_required"))
        st = app.get_vip_status(verify_remote=False)
        self.assertFalse(st["active"])
        self.assertEqual(len(st.get("purchased_plans") or []), 1)
        self.assertEqual(st["purchased_plans"][0]["status"], "removed")

        # Verify _require_vip_or_error itself NEVER performs blocking remote HTTP during active streaming
        app._vip_persist_session(
            code="SHVIP-6M4K-LIVE",
            label="6 Months VIP",
            duration_seconds=15552000,
            max_devices=1,
            allow_4k=True,
            allow_download=True,
            price_inr=199,
            device_id="dev_revoke_test",
            activated_epoch=now_w - 10.0,
            expires_epoch=now_w + 15551990.0,
            remaining_sec=15551990.0,
            reason="VIP Active",
        )
        with app._VIP_LOCK:
            app._VIP_RUNTIME["last_remote_check_mono"] = time.monotonic()
        with mock.patch.object(app, "_firestore_request", side_effect=AssertionError("Must not block stream thread on Firestore")):
            ok_fast, _ = app._require_vip_or_error()
        self.assertTrue(ok_fast)

    def test_hubcloud_tbox_resolver_and_r2_concurrency_cap(self):
        tbox_html = """<!doctype html><html><script>
        var S = {"name":"Avatar.2160p.HDR.mkv.zip","size":31603803376,"state":"ready","link":"https:\\/\\/ddl2.example.workers.dev\\/Avatar.mkv.zip"};
        </script></html>"""
        with mock.patch.object(app, "fetch_html", return_value=(tbox_html, "https://hubcloud.mov/drive/zd/tok1")):
            got_u = app._resolve_hubcloud_tbox_url("https://hubcloud.mov/drive/zd/tok1")
        self.assertEqual(got_u, "https://ddl2.example.workers.dev/Avatar.mkv.zip")
        self.assertTrue(app._is_known_zip_url(got_u))

        r2_u = "https://abc123.r2.cloudflarestorage.com/box/movie_1080p.mkv"
        sess = app.StreamSession(r2_u, seek_url=r2_u)
        sess.total_size = 12 * 1024 * 1024 * 1024
        sess.record_mirror_bw(r2_u, 900_000.0)
        self.assertLessEqual(sess._prefetch_slots_limit(), 6)
        self.assertEqual(sess._background_split_parts(r2_u, 0), 1)
        self.assertTrue(sess.should_use_continuous_pipe(r2_u))
        sess.note_rate_limited(r2_u, sec=3.0)
        self.assertTrue(sess.should_use_continuous_pipe(r2_u))
        s_38 = app._score_quality_candidate("King (2026) 1080p x264 [3.8GB]", pref_quality="1080p")
        s_27 = app._score_quality_candidate("King (2026) HQ 1080p [27.4GB]", pref_quality="1080p")
        self.assertGreater(s_38, s_27)
        self.assertLess(app._score_quality_candidate("[SAMPLE]", pref_quality="auto"), s_38)

        app._store_probe_head_cache(r2_u, b"M" * 32768, "video/x-matroska", 99_000_000, 1_500_000.0)
        cached_probe = app._get_probe_head_cache(r2_u)
        self.assertIsNotNone(cached_probe)
        self.assertEqual(len(cached_probe[0]), 32768)
        self.assertEqual(cached_probe[2], 99_000_000)

    def test_deep_seek_abort_429_foreground_and_android_caps(self):
        import io
        # 1. _pipe_and_cache must register upstream response in epoch_conns so seeks force_abort it immediately
        u = "https://pipe-abort.example.r2.cloudflarestorage.com/movie.mkv"
        sess = app.StreamSession(u, seek_url=u)
        sess.total_size = 10 * 1024 * 1024
        aborted_flag = threading.Event()
        read_entered = threading.Event()
        seen_pf_epochs = []

        class _FakeResp:
            def __init__(self):
                self.status = 206
                self.headers = {"Content-Range": f"bytes 0-{sess.total_size - 1}/{sess.total_size}"}
                self._sent = 0
            def read1(self, n):
                if self._sent == 0:
                    self._sent += 1
                    return b"A" * min(n, app.LRU_BLOCK_SIZE)
                if self._sent <= 16:
                    self._sent += 1
                    return b"A" * n
                read_entered.set()
                aborted_flag.wait(timeout=2.0)
                return b""
            read = read1
            def force_abort(self):
                aborted_flag.set()
            def close(self):
                aborted_flag.set()

        handler = object.__new__(app.RequestHandler)
        handler.wfile = io.BytesIO()
        handler.close_connection = False
        ep0 = sess.note_foreground_seek(0)
        fake_resp = _FakeResp()
        with mock.patch.object(sess, "prefetch_ahead", side_effect=lambda *a, **kw: seen_pf_epochs.append(kw.get("epoch"))):
            t_pipe = threading.Thread(
                target=handler._pipe_and_cache,
                args=(sess, u, fake_resp, 0, sess.total_size - 1),
                kwargs={"check_abort": lambda: ep0 != sess.current_seek_epoch(), "allow_prefetch": True, "epoch": ep0, "is_foreground": True},
                daemon=True,
            )
            t_pipe.start()
            self.assertTrue(read_entered.wait(timeout=1.5), "pipe should enter read1")
            sess.note_foreground_seek(6 * 1024 * 1024)
            t_pipe.join(timeout=1.5)
        self.assertFalse(t_pipe.is_alive(), "seek epoch bump must force_abort active _pipe_and_cache socket immediately")
        self.assertTrue(aborted_flag.is_set())
        self.assertTrue(seen_pf_epochs and all(e == ep0 for e in seen_pf_epochs))

        # 2. _stream_subsplit_range must force_abort stalled zombie slice BEFORE calling _recover_subsplit_tail
        u_sub = "https://subsplit-abort.example.com/movie.mkv"
        sess_sub = app.StreamSession(u_sub, seek_url=u_sub)
        sess_sub.total_size = 4 * 1024 * 1024
        slice_aborted = []
        rec_saw_aborted = []

        class _FastPart0:
            status = 206
            headers = {}
            def __init__(self, sz):
                self._rem = sz
            def read1(self, n):
                if self._rem <= 0:
                    return b""
                take = min(n, self._rem)
                self._rem -= take
                return b"0" * take
            read = read1
            def force_abort(self):
                pass
            def close(self):
                pass
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        class _HungPart1:
            status = 206
            headers = {}
            def __init__(self):
                self._stop = threading.Event()
            def read1(self, n):
                self._stop.wait(timeout=3.0)
                return b""
            read = read1
            def force_abort(self):
                slice_aborted.append(True)
                self._stop.set()
            def close(self):
                self._stop.set()
            def __enter__(self):
                return self
            def __exit__(self, *a):
                self._stop.set()
                return False

        def _fake_open_seek(primary, rng, cur_pos=0, **kw):
            if cur_pos == 0:
                return _FastPart0(512 * 1024), 206, u_sub
            return _HungPart1(), 206, u_sub

        def _fake_recover(primary_url, seg_start, seg_end, on_bytes, **kw):
            rec_saw_aborted.append(bool(slice_aborted))
            on_bytes(b"1" * (seg_end - seg_start + 1))
            return seg_end - seg_start + 1

        out_buf = []
        with (
            mock.patch.object(sess_sub, "open_seek_range", side_effect=_fake_open_seek),
            mock.patch.object(sess_sub, "_recover_subsplit_tail", side_effect=_fake_recover),
        ):
            got = sess_sub._stream_subsplit_range(0, 1024 * 1024 - 1, u_sub, 2, out_buf.append, timeout=3.0, is_foreground=True)
        self.assertEqual(got, 1024 * 1024)
        self.assertEqual(rec_saw_aborted, [True], "zombie slice socket must be aborted before recovery starts")

        # 3. Foreground open_upstream_range must respect retries=1 and cap 429 host-cooldown sleep
        u_rl = "https://fg-rl-test.example.com/movie.mkv"
        app._record_host_rate_limit(u_rl, 5.0)
        sleeps = []
        calls = []
        err_429 = app.urllib.error.HTTPError(u_rl, 429, "Too Many Requests", {"Retry-After": "4"}, None)
        with (
            mock.patch.object(app.time, "sleep", side_effect=lambda s: sleeps.append(s)),
            mock.patch.object(app._HTTP_POOL, "open", side_effect=lambda *a, **kw: (calls.append(1), (_ for _ in ()).throw(err_429))[1]),
        ):
            with self.assertRaises(app.urllib.error.HTTPError):
                app.open_upstream_range(u_rl, range_hdr="bytes=0-100", retries=1, is_foreground=True)
        self.assertEqual(len(calls), 1, "foreground multi-mirror failover with retries=1 must fail fast after 1 attempt")
        self.assertTrue(all(s <= 0.25 for s in sleeps), f"foreground cooldown sleep must be <=0.25s, got {sleeps}")

        # 4. use_continuous_pipe must honor bounded Range end_byte (>=4MB, < total_sz-1)
        u_bnd = "https://bounded-r2.example.r2.cloudflarestorage.com/movie.mkv"
        sess_b = app.StreamSession(u_bnd, seek_url=u_bnd)
        sess_b.total_size = 50 * 1024 * 1024
        sess_b.head_buf = b"H" * 256
        sess_b.initialized = True
        sess_b.record_mirror_bw(u_bnd, 1_500_000.0)
        req_start = 2 * 1024 * 1024
        req_end = 7 * 1024 * 1024 - 1
        seen_ranges = []
        seen_hdrs = []

        class _BoundedResp:
            status = 206
            headers = {}
            def read1(self, n):
                return b""
            read = read1
            def close(self):
                pass

        h_b = object.__new__(app.RequestHandler)
        h_b.path = f"/api/stream?url={app.urllib.parse.quote(u_bnd, safe='')}"
        h_b.headers = {"Range": f"bytes={req_start}-{req_end}"}
        h_b.wfile = io.BytesIO()
        h_b.connection = mock.Mock()
        h_b.close_connection = False
        h_b._send_stream_headers = lambda status, ctype, sb, eb, tot, has_r, accept_ranges='bytes': seen_hdrs.append((status, sb, eb, tot))
        h_b._pipe_and_cache = lambda sess_x, url_x, resp_x, cp, eb, **kw: seen_ranges.append((cp, eb, kw.get("epoch"), kw.get("is_foreground"))) or True
        with (
            mock.patch.object(app, "get_stream_session", return_value=sess_b),
            mock.patch.object(sess_b, "open_seek_range", side_effect=lambda p, rng, **kw: (seen_ranges.append(("open", rng)), (_BoundedResp(), 206, u_bnd))[1]),
        ):
            h_b._serve_direct_stream((u_bnd, u_bnd, 0, None, 0, []))
        self.assertEqual(seen_hdrs[0][2], req_end, "continuous pipe must honor bounded Range end_byte")
        self.assertEqual(seen_ranges[0], ("open", f"bytes={req_start}-{req_end}"))
        self.assertEqual(seen_ranges[1][1], req_end)
        self.assertTrue(seen_ranges[1][3])

        # 5. Android runtime caps keep 1 socket/block (no sub-split storm) while unlocking 16 sockets for heavy/4K R2
        u_and = "https://android-cap.example.com/ultra4k.mkv"
        sess_a = app.StreamSession(u_and, seek_url=u_and)
        sess_a.total_size = 60 * 1024 * 1024 * 1024
        sess_a.record_mirror_bw(u_and, 900_000.0)
        with mock.patch.object(app, "_ON_ANDROID_RUNTIME", True):
            self.assertEqual(sess_a._prefetch_slots_limit(), 16)
            self.assertLessEqual(sess_a.lookahead_blocks(), 18)
            self.assertEqual(sess_a._background_split_parts(u_and, 0), 1)
            self.assertLessEqual(sess_a.compute_parallel_parts(1024 * 1024, max_parts=6, primary_seek=u_and), 2)
            sess_a.total_size = 27 * 1024 * 1024 * 1024
            self.assertEqual(sess_a._prefetch_slots_limit(), 16)
            self.assertEqual(sess_a.lookahead_blocks(), 16)
            sess_a.total_size = 4 * 1024 * 1024 * 1024
            self.assertEqual(sess_a._prefetch_slots_limit(), 8)
            sess_a.total_size = 2 * 1024 * 1024 * 1024
            self.assertEqual(sess_a._prefetch_slots_limit(), 5)
            self.assertEqual(sess_a.lookahead_blocks(), 6)

    def test_offline_download_language_matching_and_android_continuous_pipe(self):
        # 1. _offline_match_audio_track must match parse_mkv_media_info schema (track_num/lang/label)
        tracks = [
            {"track_num": 1, "stream_num": 2, "lang": "English", "codec": "EAC3", "channels": "5.1", "label": "Track 1: English [EAC3 5.1]"},
            {"track_num": 2, "stream_num": 3, "lang": "Hindi", "codec": "AAC", "channels": "2.0", "label": "Track 2: Hindi [AAC 2.0]"},
            {"track_num": 3, "stream_num": 4, "lang": "Tamil", "codec": "AAC", "channels": "2.0", "label": "Track 3: Tamil [AAC 2.0]"},
        ]
        self.assertEqual(app._offline_match_audio_track(tracks, "Hindi"), 2)
        self.assertEqual(app._offline_match_audio_track(tracks, "Tamil"), 3)
        self.assertEqual(app._offline_match_audio_track(tracks, "English"), 1)
        # ISO 2-letter code matching with word boundaries (no false match on "china")
        iso_tracks = [
            {"track_num": 1, "lang": "zh", "label": "Track 1: China Original"},
            {"track_num": 2, "lang": "hi", "label": "Track 2: hi [AAC]"},
        ]
        self.assertEqual(app._offline_match_audio_track(iso_tracks, "Hindi"), 2)
        # Legacy {id, name} format still supported
        self.assertEqual(app._offline_match_audio_track([{"id": 1, "name": "English"}, {"id": 2, "name": "Hindi"}], "Hindi"), 2)

        # 2. _prepare_play_target must pass saved offline language & recomputed track_num
        fake_entry = {
            "id": "dl_lang_test",
            "title": "Test Dual Audio Movie",
            "language": "Hindi",
            "quality_label": "720p HD",
            "media_key": "mk_lang_test",
            "status": "completed",
            "audio_tracks": tracks,
            "preferred_audio_track": 1,  # simulates previously saved buggy value
        }
        with (
            mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)),
            mock.patch.object(app, "_get_offline_entry", return_value=fake_entry),
            mock.patch.object(app, "_offline_item_path", return_value=__file__),
        ):
            cfg, err = app._prepare_play_target({"offline_id": "dl_lang_test", "preferred_language": "Auto"}, srv_port=5050)
        self.assertIsNone(err)
        self.assertEqual(cfg["preferred_language"], "Hindi")
        self.assertEqual(cfg["audio_track"], 2)

        # 3. Android must keep R2 on parallel striping (unless 429-limited) & fast non-R2 on continuous pipe
        u_r2 = "https://abc.r2.cloudflarestorage.com/box/king_27gb.mkv"
        sess_r2 = app.StreamSession(u_r2, seek_url=u_r2)
        sess_r2.total_size = 27 * 1024 * 1024 * 1024
        sess_r2.record_mirror_bw(u_r2, 1_700_000.0)
        u1 = "https://cdn1.example.com/movie.mkv"
        u2 = "https://cdn2.example.com/movie.mkv"
        sess_c = app.StreamSession(u1, seek_url=u1, backup_urls=[u2])
        sess_c.total_size = 4 * 1024 * 1024 * 1024
        sess_c.record_mirror_bw(u1, 1_500_000.0)
        sess_c.record_mirror_bw(u2, 1_400_000.0)
        with mock.patch.object(app, "_ON_ANDROID_RUNTIME", True):
            self.assertFalse(sess_r2.should_use_continuous_pipe(u_r2))
            sess_r2.note_rate_limited(u_r2, sec=3.0)
            self.assertTrue(sess_r2.should_use_continuous_pipe(u_r2))
            self.assertTrue(sess_c.should_use_continuous_pipe(u1))

    def test_v4011_tuner_weighted_striping_disk_ring_and_hevc_bitrate_scoring(self):
        # 1. Adaptive Socket Auto-Tuner scales up when throughput grows & halves immediately on 429
        u_t = "https://tuner.example.r2.cloudflarestorage.com/movie_27gb.mkv"
        sess = app.StreamSession(u_t, seek_url=u_t)
        sess.total_size = 27 * 1024 * 1024 * 1024
        sess.media_info = {"duration_sec": 11000}
        with mock.patch.object(app, "_ON_ANDROID_RUNTIME", True):
            self.assertEqual(sess._prefetch_slots_limit(), 16)
            # First window: 4MB in 3.5s (~1.14MB/s < req 2.5MB/s * 1.35) -> should step up to 18
            sess._tuner_win_t0 = time.monotonic() - 3.5
            sess._tuner_last_429 = 0.0
            for _ in range(4):
                sess._record_tuner_sample(1024 * 1024, is_429=False)
            self.assertEqual(sess._prefetch_slots_limit(), 18)
            # 429 must immediately step down by half (18 -> 9)
            sess._record_tuner_sample(0, is_429=True)
            self.assertEqual(sess._prefetch_slots_limit(), 9)

        # 2. Multi-mirror weighted striping excludes size-mismatched mirrors & weights faster mirrors higher
        u_r2 = "https://m1.r2.cloudflarestorage.com/a.mkv"
        u_pd = "https://pixeldrain.dev/api/file/abc"
        u_bad = "https://mismatch.example.com/a.mkv"
        sess_m = app.StreamSession(u_r2, seek_url=u_r2, backup_urls=[u_pd, u_bad])
        sess_m.total_size = 2_000_000_000
        sess_m.record_mirror_bw(u_r2, 300_000.0)
        sess_m.record_mirror_bw(u_pd, 800_000.0)
        sess_m.record_mirror_bw(u_bad, 1_500_000.0)
        sess_m._mirror_verified_size[u_r2] = 2_000_000_000
        sess_m._mirror_verified_size[u_pd] = 2_000_000_000
        sess_m._mirror_verified_size[u_bad] = 1_500_000_000  # wrong file!
        healthy = sess_m.healthy_seek_candidates(u_r2)
        self.assertIn(u_pd, healthy)
        self.assertIn(u_r2, healthy)
        self.assertNotIn(u_bad, healthy)
        sched = sess_m._weighted_mirror_schedule([u_pd, u_r2], 8)
        self.assertGreater(sched.count(u_pd), sched.count(u_r2))

        # 3. Async 500MB Disk Ring-Buffer persists evicted 1MB blocks and serves rewinds cleanly
        ring = app._DiskRingCache("unit_ring_test_key", max_blocks=2)
        try:
            b0 = b"0" * 16384
            b1 = b"1" * 16384
            b2 = b"2" * 16384
            ring.put_async(0, b0)
            ring.put_async(1, b1)
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and not (ring.has(0) and ring.has(1) and not ring._writer_running):
                time.sleep(0.02)
            self.assertEqual(ring.get(0), b0)
            ring.put_async(2, b2)
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and (ring._writer_running or not ring.has(2)):
                time.sleep(0.02)
            self.assertEqual(ring.get(2), b2)
            # Oldest accessed (block 1) should be evicted because max_blocks=2
            self.assertIsNone(ring.get(1))
        finally:
            ring.clear()

        # 4. Smart Bitrate Selection prefers streamable HEVC/x265 <=16GB over bloated remuxes
        s_hevc = app._score_quality_candidate("Movie 2026 1080p x265 HEVC [2.4GB]", pref_quality="1080p")
        s_remux = app._score_quality_candidate("Movie 2026 1080p Remux [28GB]", pref_quality="1080p")
        self.assertGreater(s_hevc, s_remux)

    def test_v18_fixes_default_profile_hblinks_4kurl_and_fallbacks(self):
        # 1. No hardcoded personal name "Khushal" for new users; default engine is "auto"
        self.assertNotEqual(app._DEFAULT_PROFILE["name"].lower(), "khushal")
        self.assertFalse(any("khushal" in str(p.get("name", "")).lower() for p in app._DEFAULT_PROFILES_LIST))
        self.assertEqual(app._DEFAULT_PLAYBACK_PREFS["player_engine"], "auto")
        self.assertNotIn("name: 'Khushal'", app.HTML_PAGE)
        self.assertNotIn("|| 'Khushal'", app.HTML_PAGE)
        self.assertNotIn(">Khushal<", app.HTML_PAGE)
        self.assertIn("player_engine: 'auto'", app.HTML_PAGE)

        # 2. _parse_4khdhub_cards produces no double slash after domain
        sample_4k_html = (
            '<a href="/dc-league-movie-4403/" class="movie-card">'
            '<img src="https://img/p.jpg" alt="DC League">'
            '<span class="quality-badge">4K</span></a>'
        )
        cards = app._parse_4khdhub_cards(sample_4k_html)
        self.assertEqual(len(cards), 1)
        self.assertEqual(cards[0]["permalink"], f"{app.FOURK_BASE_URL.rstrip('/')}/dc-league-movie-4403/")

        # 3. HBLInks tries sibling mirror (hubdrive) when primary (hubcloud) fails
        hb_html = (
            '<div class="entry-content">'
            '<a href="https://hubcloud.mov/drive/bad1">HubCloud</a>'
            '<a href="https://hubdrive.blog/file/good2">HubDrive</a>'
            '</div>'
        )
        tried = []
        orig_resolve = app.resolve_hubcloud
        def fake_hop(u, referer=None, timeout=8):
            if "hblinks.lol" in u:
                return hb_html, u
            return "", u
        def fake_resolve(u):
            tried.append(u)
            if "hblinks.lol" in u:
                return orig_resolve(u)
            if "hubdrive.blog/file/good2" in u:
                return {"success": True, "stream_url": "https://cdn.example/movie.mkv", "mirrors": [{"url": "https://cdn.example/movie.mkv", "alive": True, "type": "r2"}]}
            return {"success": False, "error": "No working stream link found. The server may be offline."}
        with mock.patch.object(app, "_fetch_hop_html_cached", side_effect=fake_hop), \
             mock.patch.object(app, "resolve_hubcloud", side_effect=fake_resolve):
            res_hb = orig_resolve("https://hblinks.lol/archives/99999")
        self.assertTrue(res_hb.get("success"))
        self.assertEqual(res_hb.get("stream_url"), "https://cdn.example/movie.mkv")
        self.assertIn("https://hubcloud.mov/drive/bad1", tried)
        self.assertIn("https://hubdrive.blog/file/good2", tried)

        # 4. _prepare_play_target falls back from explicit dead quality to sibling working HD quality (never locked 4K)
        q_opts = [
            {"title": "4K 2160p [16GB]", "link": "https://hubdrive.blog/file/dead4k"},
            {"title": "720p HEVC [900MB]", "link": "https://hubdrive.blog/file/dead720"},
            {"title": "1080p HEVC [2GB]", "link": "https://hubdrive.blog/file/ok1080"},
        ]
        def fake_ep_res(lnk):
            if lnk == "https://hubdrive.blog/file/ok1080":
                return {
                    "success": True,
                    "title": "DC 2026 1080p",
                    "size": "2GB",
                    "sid": "s1080",
                    "stream_url": "https://r2.example/dc1080.mkv",
                    "seek_url": "https://r2.example/dc1080.mkv",
                    "mirrors": [{"url": "https://r2.example/dc1080.mkv", "alive": True, "type": "r2"}],
                }
            return {"success": False, "error": "No working stream link found."}
        with mock.patch.object(app, "_require_vip_or_error", return_value=(True, None)), \
             mock.patch.object(app, "is_4k_unlocked", return_value=False), \
             mock.patch.object(app, "_resolve_episode_cached", side_effect=fake_ep_res), \
             mock.patch.object(app, "get_stream_session", return_value=mock.MagicMock()):
            cfg, err = app._prepare_play_target({
                "title": "DC 2026",
                "hdhub_link": "https://hubdrive.blog/file/dead720",
                "selected_quality_id": 1,
                "quality_options": q_opts,
            }, srv_port=5050)
        self.assertIsNone(err)
        self.assertIsNotNone(cfg)
        self.assertEqual(cfg.get("hdhub_link"), "https://hubdrive.blog/file/ok1080")
        self.assertEqual(cfg.get("selected_quality_id"), 2)
        self.assertIn("dc1080.mkv", str(cfg.get("target") or ""))

        # 5. Offline download worker falls back from dead 720p to working 1080p fallback_qualities (skipping HLS)
        dl_entry = {
            "id": "dl_fb_test",
            "title": "DC 2026",
            "quality_label": "720p",
            "size_label": "900MB",
            "hdhub_link": "https://hubdrive.blog/file/dead720",
            "fallback_links": [],
            "fallback_qualities": [
                {"hdhub_link": "https://hdstream4u.com/file/hls1", "quality_label": "HLS", "size_label": ""},
                {"hdhub_link": "https://hubdrive.blog/file/ok1080", "quality_label": "1080p", "size_label": "2GB"},
            ],
            "stream_url": "",
            "seek_url": "",
            "base_off": 0,
            "sub_size": None,
            "compress_method": 0,
            "backup_urls": [],
            "file_name": "dl_fb_test.mkv",
            "downloaded_bytes": 0,
            "total_bytes": 0,
            "status": "queued",
        }
        updates = []
        def fake_upd(did, fields):
            dl_entry.update(fields)
            updates.append(dict(fields))
            return dict(dl_entry)
        with mock.patch.object(app, "_get_offline_entry", side_effect=lambda _: dict(dl_entry)), \
             mock.patch.object(app, "_update_offline_entry", side_effect=fake_upd), \
             mock.patch.object(app, "is_4k_unlocked", return_value=False), \
             mock.patch.object(app, "_resolve_episode_cached", side_effect=fake_ep_res), \
             mock.patch.object(app, "open_upstream_range", side_effect=RuntimeError("stop-after-resolve")):
            app._run_offline_download_worker("dl_fb_test")
        self.assertEqual(dl_entry["hdhub_link"], "https://hubdrive.blog/file/ok1080")
        self.assertEqual(dl_entry["quality_label"], "1080p")
        self.assertEqual(dl_entry["stream_url"], "https://r2.example/dc1080.mkv")

        # 6. First-run welcome profile onboarding asks user name and persists profile_onboarded=True
        self.assertIn('id="welcomeProfileSheet"', app.HTML_PAGE)
        self.assertIn("function confirmWelcomeProfile()", app.HTML_PAGE)
        fake_cfg = {}
        def fake_save(upd):
            fake_cfg.update(upd)
        with mock.patch.object(app, "_load_app_config", side_effect=lambda: dict(fake_cfg)), \
             mock.patch.object(app, "_save_app_config", side_effect=fake_save):
            s_fresh = app.get_user_settings()
            self.assertFalse(s_fresh["profile_onboarded"])
            self.assertEqual(s_fresh["profile"]["name"], "User")
            s_after = app.save_user_settings({
                "profile": {"name": "Rahul"},
                "profiles": [{"id": "main", "name": "Rahul", "is_kids": False, "color": "#2563eb"}],
                "active_profile_id": "main",
                "profile_onboarded": True,
            })
            self.assertTrue(s_after["profile_onboarded"])
            self.assertEqual(s_after["profile"]["name"], "Rahul")
            self.assertEqual(s_after["profiles"][0]["name"], "Rahul")
            # Existing custom profile name before migration is treated as already onboarded
            fake_cfg.clear()
            fake_cfg["profile"] = {"name": "Priya"}
            self.assertTrue(app.get_user_settings()["profile_onboarded"])

        # 7. 4K download honesty: 32GB/64GB storage limits, check_download_options, and no silent 4K->1080p downgrade
        self.assertEqual(app._DEFAULT_DOWNLOAD_PREFS["storage_limit_gb"], 32)
        with mock.patch.object(app, "_load_app_config", side_effect=lambda: dict(fake_cfg)), \
             mock.patch.object(app, "_save_app_config", side_effect=fake_save):
            saved_64 = app.save_user_settings({"download_prefs": {"storage_limit_gb": 64}})
            self.assertEqual(saved_64["download_prefs"]["storage_limit_gb"], 64)
        def fake_chk(u):
            if "ok4k" in u:
                return {"success": True, "stream_url": "https://r2.example/4k.mkv", "compress_method": 0}
            if "prep4k" in u:
                return {"success": False, "error": "Mirror server (TBOX) is still preparing this file — please try another quality."}
            return {"success": False, "error": "Only blocked external mirror (Buzz/403) is available for this quality — please try another quality."}
        with mock.patch.object(app, "is_4k_unlocked", return_value=True), \
             mock.patch.object(app, "_resolve_episode_cached", side_effect=fake_chk):
            chk = app.check_download_options({"options": [
                {"hdhub_link": "https://hdstream4u.com/file/abc", "label": "HLS"},
                {"hdhub_link": "https://hubdrive.blog/file/ok4k", "label": "4K 2160p [12GB]"},
                {"hdhub_link": "https://hubdrive.blog/file/prep4k", "label": "4K 2160p [15GB]"},
                {"hdhub_link": "https://hubdrive.blog/file/dead4k", "label": "4K 2160p [16.4GB]"},
            ]})
        self.assertEqual(chk["results"]["https://hdstream4u.com/file/abc"]["status"], "hls")
        self.assertEqual(chk["results"]["https://hubdrive.blog/file/ok4k"]["status"], "ready")
        self.assertEqual(chk["results"]["https://hubdrive.blog/file/prep4k"]["status"], "preparing")
        self.assertEqual(chk["results"]["https://hubdrive.blog/file/dead4k"]["status"], "blocked")

        dl4k = {
            "id": "dl_4k_honest",
            "title": "DC 2026",
            "quality_label": "4K 2160p",
            "size_label": "16.4GB",
            "hdhub_link": "https://hubdrive.blog/file/dead4k",
            "fallback_links": [],
            "fallback_qualities": [{"hdhub_link": "https://hubdrive.blog/file/ok1080", "quality_label": "1080p", "size_label": "2GB"}],
            "stream_url": "", "seek_url": "", "base_off": 0, "sub_size": None,
            "compress_method": 0, "backup_urls": [], "file_name": "dl_4k_honest.mkv",
            "downloaded_bytes": 0, "total_bytes": 0, "status": "queued",
        }
        with mock.patch.object(app, "_get_offline_entry", side_effect=lambda _: dict(dl4k)), \
             mock.patch.object(app, "_update_offline_entry", side_effect=lambda _, f: dl4k.update(f) or dict(dl4k)), \
             mock.patch.object(app, "is_4k_unlocked", return_value=True), \
             mock.patch.object(app, "_resolve_episode_cached", side_effect=fake_chk):
            app._run_offline_download_worker("dl_4k_honest")
        self.assertEqual(dl4k["status"], "error")
        self.assertIn("4K download unavailable", dl4k["error"])


class ReelsFeedTests(unittest.TestCase):
    def setUp(self):
        app._REELS_CACHE.clear()
        app._YT_HOOKS_CACHE.clear()

    def test_format_and_default_hooks(self):
        self.assertEqual(app._format_mmss(0), "0:00")
        self.assertEqual(app._format_mmss(42), "0:42")
        self.assertEqual(app._format_mmss(88), "1:28")

        long_hooks = app._build_default_reel_hooks(160)
        self.assertEqual(len(long_hooks), 3)
        self.assertTrue(any(h["is_best"] for h in long_hooks))
        self.assertTrue(all(h["end"] > h["start"] + 6 for h in long_hooks))

        short_hooks = app._build_default_reel_hooks(50)
        self.assertEqual(len(short_hooks), 2)
        self.assertTrue(any(h["is_best"] for h in short_hooks))

        fallback_hooks = app._build_default_reel_hooks(0)
        self.assertEqual(len(fallback_hooks), 3)
        self.assertEqual(fallback_hooks[1]["time_lbl"], "0:42")
        self.assertTrue(fallback_hooks[1]["is_best"])

    def test_curated_override_takes_priority(self):
        ov = {
            "dQw4w9WgXcQ": [
                {"label": "Tease", "start": 12, "end": 40},
                {"label": "Chase Peak", "start": 55, "end": 92, "is_best": True},
                {"label": "Finale", "start": 108, "end": 140},
            ]
        }
        dur, hooks, src = app._build_reel_hooks("dQw4w9WgXcQ", remote_overrides=ov, fetch_yt=False)
        self.assertEqual(src, "curated")
        self.assertEqual(dur, 0)
        self.assertEqual([h["label"] for h in hooks], ["Tease", "Chase Peak", "Finale"])
        self.assertTrue(hooks[1]["is_best"])

    def test_extract_yt_heatmap_and_chapters(self):
        class _FakeResp:
            def __init__(self, body):
                self._body = body.encode("utf-8")
            def read(self, n=-1):
                return self._body[:n] if n and n > 0 else self._body
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False

        heat_html = (
            '{"lengthSeconds":"150",'
            '"heatMarkerRenderer":{"startMillis":"1000","intensityScoreNormalized":0.99},'
            '"heatMarkerRenderer":{"startMillis":"58000","intensityScoreNormalized":0.95},'
            '"heatMarkerRenderer":{"startMillis":"112000","intensityScoreNormalized":0.78}}'
        )
        with mock.patch.object(app.urllib.request, "urlopen", return_value=_FakeResp(heat_html)):
            info = app._extract_yt_trailer_info("ytHeatTest1")
        self.assertEqual(info["source"], "heatmap")
        self.assertEqual(info["duration_sec"], 150)
        best = [h for h in info["hooks"] if h["is_best"]][0]
        self.assertEqual(best["start"], 58)

        chap_html = (
            '{"lengthSeconds":"165",'
            '"chapterRenderer":{"title":{"simpleText":"Studio Logo Intro"},"timeRangeStartMillis":0},'
            '"chapterRenderer":{"title":{"simpleText":"Opening Scene"},"timeRangeStartMillis":18000},'
            '"chapterRenderer":{"title":{"simpleText":"Epic Action Chase"},"timeRangeStartMillis":64000},'
            '"chapterRenderer":{"title":{"simpleText":"Final Climax"},"timeRangeStartMillis":122000}}'
        )
        with mock.patch.object(app.urllib.request, "urlopen", return_value=_FakeResp(chap_html)):
            info2 = app._extract_yt_trailer_info("ytChapTest2")
        self.assertEqual(info2["source"], "chapters")
        self.assertFalse(any("Logo" in h["label"] for h in info2["hooks"]))
        best2 = [h for h in info2["hooks"] if h["is_best"]][0]
        self.assertEqual(best2["start"], 64)

    def test_get_reels_feed_filters_paginates_and_caches(self):
        fake_hub = {
            "latest": [
                {"title": "Movie A (2026)", "permalink": "https://hdhub4u.test/movie-a/", "thumbnail": "https://img/a.jpg", "badges": "4K HDR"},
                {"title": "Movie B (2026)", "permalink": "https://hdhub4u.test/movie-b/", "thumbnail": "https://img/b.jpg", "badges": "1080p"},
                {"title": "No Trailer (2026)", "permalink": "https://hdhub4u.test/movie-c/", "thumbnail": "https://img/c.jpg", "badges": "1080p"},
            ],
            "bollywood": [], "hollywood": [], "south_hindi": [],
            "hindi_dubbed": [], "netflix": [], "prime": [], "hotstar": [],
        }
        pages = {
            "https://hdhub4u.test/movie-a/": '<main><a href="https://youtu.be/abc12345678">Trailer</a><img src="https://image.tmdb.org/t/p/w500/a.jpg"></main>',
            "https://hdhub4u.test/movie-b/": '<main><iframe src="https://www.youtube.com/embed/def98765432"></iframe></main>',
            "https://hdhub4u.test/movie-c/": '<main><p>No video link here</p></main>',
        }
        fetch_calls = {"n": 0}
        def fake_post(url, timeout=6, is_4k=False):
            fetch_calls["n"] += 1
            return pages[url], url

        with mock.patch.object(app, "get_home_hub", return_value=fake_hub), \
             mock.patch.object(app, "_get_post_html_cached", side_effect=fake_post), \
             mock.patch.object(app, "_extract_yt_trailer_info", return_value={"duration_sec": 140, "hooks": app._build_default_reel_hooks(140), "source": "duration"}):
            p1 = app.get_reels_feed(filter_key="for_you", offset=0, limit=1)
            self.assertTrue(p1["success"])
            self.assertEqual(p1["total"], 2)
            self.assertTrue(p1["has_more"])
            self.assertEqual(p1["items"][0]["youtube_id"], "abc12345678")
            calls_after_first = fetch_calls["n"]

            p2 = app.get_reels_feed(filter_key="for_you", offset=1, limit=1)
            self.assertEqual(fetch_calls["n"], calls_after_first)
            self.assertFalse(p2["has_more"])
            self.assertEqual(p2["items"][0]["youtube_id"], "def98765432")

    def test_get_reels_feed_refresh_rotates_pages_and_prioritizes_unseen(self):
        app._REELS_CACHE.clear()
        app._REELS_PAGE_CURSOR.clear()
        fake_hub = {
            "latest": [
                {"title": "Movie Seen (2026)", "permalink": "https://hdhub4u.test/movie-seen/", "thumbnail": "https://img/s.jpg"},
            ],
            "bollywood": [], "hollywood": [], "south_hindi": [],
            "hindi_dubbed": [], "netflix": [], "prime": [], "hotstar": [],
        }
        pages_seen = []
        def fake_extra(page=1, category="", filter_links=True, max_items=48):
            pages_seen.append(page)
            return [{"title": f"Fresh P{page} (2026)", "permalink": f"https://hdhub4u.test/fresh-p{page}/", "thumbnail": "https://img/f.jpg"}]
        def fake_post(url, timeout=6, is_4k=False):
            yt = "ytseen11111" if "movie-seen" in url else f"ytfresh{url[-2]}2222"
            return f'<main><a href="https://youtu.be/{yt}">Trailer</a></main>', url

        with mock.patch.object(app, "get_home_hub", return_value=fake_hub), \
             mock.patch.object(app, "get_latest_hdhub4u_movies", side_effect=fake_extra), \
             mock.patch.object(app, "_get_post_html_cached", side_effect=fake_post), \
             mock.patch.object(app, "_extract_yt_trailer_info", return_value={"duration_sec": 120, "hooks": app._build_default_reel_hooks(120), "source": "duration"}):
            r1 = app.get_reels_feed(filter_key="for_you", offset=0, limit=5, force_refresh=True, exclude_ids=["movie-seen"], shuffle=True)
            self.assertEqual(r1["unseen_count"], 1)
            self.assertEqual(r1["items"][0]["id"], "fresh-p2")
            r2 = app.get_reels_feed(filter_key="for_you", offset=0, limit=5, force_refresh=True, exclude_ids=["movie-seen"], shuffle=True)
            self.assertEqual(r2["items"][0]["id"], "fresh-p3")
            self.assertEqual(pages_seen, [2, 3])

    def test_extract_yt_blocks_unplayable_and_non_embeddable(self):
        app._YT_HOOKS_CACHE.clear()
        fake_unplayable = b'<html>"playabilityStatus":{"status":"UNPLAYABLE","reason":"Video unavailable"}</html>'
        fake_noembed = b'<html>"playabilityStatus":{"status":"OK","playableInEmbed":false},"lengthSeconds":"120"</html>'
        fake_ok = b'<html>"playabilityStatus":{"status":"OK","playableInEmbed":true},"lengthSeconds":"120"</html>'
        class _R:
            def __init__(self, b): self._b = b
            def read(self, n=-1): return self._b
            def __enter__(self): return self
            def __exit__(self, *a): return False
        for yid, body, want in (
            ("unplayTest1", fake_unplayable, False),
            ("noembTest02", fake_noembed, False),
            ("okPlayTest3", fake_ok, True),
        ):
            with mock.patch("urllib.request.urlopen", return_value=_R(body)):
                info = app._extract_yt_trailer_info(yid)
                self.assertEqual(info["embeddable"], want)
        with mock.patch.object(app, "_get_post_html_cached", return_value=('<main><a href="https://youtu.be/unplayTest1">T</a></main>', "u")), \
             mock.patch.object(app, "_extract_yt_trailer_info", return_value={"duration_sec": 0, "hooks": [], "source": "default", "embeddable": False}):
            self.assertIsNone(app._fetch_reel_item_from_candidate({"title": "Dead", "permalink": "https://hdhub4u.test/dead/"}))

    def test_cinemeta_enriches_missing_cast_and_imdb_rating(self):
        app._META_ENRICH_CACHE.clear()
        fake_meta = {
            "meta": {
                "imdb_id": "tt5946852",
                "name": "Janatha Garage",
                "imdbRating": "7.2",
                "cast": ["N.T. Rama Rao Jr.", "Mohanlal", "Samantha Ruth Prabhu"],
                "director": ["Koratala Siva"],
                "genres": ["Action", "Drama"],
                "runtime": "165 min",
                "releaseInfo": "2016",
                "description": "An environmental activist meets a garage owner.",
            }
        }
        with mock.patch.object(app, "_resolve_imdb_and_rating", return_value={"imdb_id": "tt5946852", "rating": 7.2}), \
             mock.patch.object(app, "_cinemeta_fetch_json", return_value=fake_meta), \
             mock.patch.object(app, "_fetch_full_cast_profiles", return_value=[
                 {"name": "N.T. Rama Rao Jr.", "photo": "https://commons.wikimedia.org/wiki/Special:FilePath/NTR.jpg?width=220", "role": "Anand"},
                 {"name": "Mohanlal", "photo": "https://commons.wikimedia.org/wiki/Special:FilePath/Mohanlal.jpg?width=220", "role": "Satyam"},
                 {"name": "Samantha Ruth Prabhu", "photo": "", "role": "Bujji"},
             ]):
            out = app._enrich_meta_from_cinemeta({"year": "2016"}, title="Janatha Garage (2016) 1080p", post_url="https://hdhub4u.test/janatha-garage-2016/", is_series=False)
        self.assertEqual(out["imdb_rating"], "7.2")
        self.assertEqual(out["imdb_id"], "tt5946852")
        self.assertIn("Mohanlal", out["cast"])
        self.assertEqual(out["cast_list"], ["N.T. Rama Rao Jr.", "Mohanlal", "Samantha Ruth Prabhu"])
        self.assertEqual(len(out["cast_profiles"]), 3)
        self.assertEqual(out["cast_profiles"][0]["role"], "Anand")
        self.assertEqual(out["creator"], "Koratala Siva")
        self.assertEqual(out["genres"], "Action, Drama")
        self.assertEqual(out["runtime"], "165 min")
        self.assertIn("sh-cast-strip", app.HTML_PAGE)
        self.assertIn("sh-cast-avatar", app.HTML_PAGE)
        self.assertIn("grid-template-columns: minmax(0, 1fr);", app.HTML_PAGE)
        self.assertIn("overflow-x: hidden !important;", app.HTML_PAGE)
        d_idx = app.HTML_PAGE.index('id="detailDetailsSection"')
        d_end = app.HTML_PAGE.index('id="detailMiniPlayer"', d_idx)
        self.assertIn('id="detailCreditsGrid"', app.HTML_PAGE[d_idx:d_end])
        self.assertNotIn("#movieDetailPageModal .sh-credits-grid { display: none !important; }", app.HTML_PAGE)

    def test_remote_free_trial_toggle_blocks_and_pauses_trial(self):
        doc_off = {"fields": {"free_trial_enabled": {"booleanValue": False}}}
        doc_on = {"fields": {"free_trial_enabled": {"booleanValue": True}}}
        self.assertFalse(app._decode_remote_app_config_doc(doc_off)["free_trial_enabled"])
        self.assertTrue(app._decode_remote_app_config_doc(doc_on)["free_trial_enabled"])
        self.assertTrue(app._decode_remote_app_config_doc({"fields": {}})["free_trial_enabled"])
        with mock.patch.object(app, "_is_eligible_for_auto_free_trial", return_value=True), \
             mock.patch.object(app, "_is_free_trial_remotely_enabled", return_value=False):
            prev_act = app._VIP_RUNTIME["active"]
            try:
                app._VIP_RUNTIME["active"] = False
                res = app.ensure_free_trial_for_device()
                self.assertTrue(res.get("trial_disabled"))
                self.assertFalse(res.get("active"))
            finally:
                app._VIP_RUNTIME["active"] = prev_act
                app._FREE_TRIAL_TERMINAL = False

    def test_v61_desktop_ui_no_reels_and_cloud_watch_sync(self):
        html = app.HTML_PAGE
        self.assertIn('id="shDeskRoot"', html)
        self.assertIn('id="shDeskSettings"', html)
        self.assertIn("sh-desk-mode #dockBtnReels", html)
        self.assertIn("shDeskSetHomeStyle", html)
        self.assertIn("IMAX Split-Stage", html)
        self.assertIn("Modern Bento", html)
        self.assertIn("/api/watch_sync", html)
        # Test deterministic sync key derivation & LWW merge
        with mock.patch.object(app, "_load_app_config", return_value={"watch_sync": {"enabled": True, "sync_id": "Khushal@Mail.com", "sync_pin": "1234"}}):
            k1, m1, _ = app._watch_sync_identity()
            k2, m2, _ = app._watch_sync_identity()
            self.assertEqual(m1, "custom_id")
            self.assertEqual(k1, k2)
            self.assertRegex(k1, r"^[a-f0-9]{64}$")
        local_m = {"m1": {"key": "m1", "position_sec": 120, "updated_at": 100.0}, "m2": {"key": "m2", "position_sec": 50, "updated_at": 200.0}}
        remote_m = {"m1": {"key": "m1", "position_sec": 640, "updated_at": 250.0}, "m3": {"key": "m3", "position_sec": 900, "updated_at": 150.0}}
        merged = app._merge_watch_progress_maps(local_m, remote_m)
        self.assertEqual(merged["m1"]["position_sec"], 640)
        self.assertEqual(merged["m2"]["position_sec"], 50)
        self.assertEqual(merged["m3"]["position_sec"], 900)

    def test_reels_ui_and_dock_layout(self):
        html = app.HTML_PAGE
        self.assertIn('id="reelsPageModal"', html)
        self.assertIn('id="reelsFeedScroller"', html)
        self.assertIn('id="btnTopSettings"', html)
        self.assertIn('id="dockSettingsDot"', html)
        self.assertIn('id="btnReelsTopFit"', html)
        self.assertIn('id="btnReelsTopRefresh"', html)
        self.assertIn('name="referrer" content="strict-origin-when-cross-origin"', html)
        self.assertIn("let _reelsFitMode = 'fill';", html)
        self.assertIn("sh_reels_fit_v2", html)
        self.assertIn("hls.js@1.7.5", html)
        self.assertNotIn("hls.js@latest", html)
        self.assertIn('id="btnReelsTopAuto"', html)
        self.assertIn('data-rf="liked"', html)
        self.assertIn("toggleReelPause", html)
        self.assertIn("_bindReelsScrubBar", html)
        self.assertIn("_rlPrefetchNearbyPosters", html)
        self.assertIn("_rlOnYtMessage", html)
        self.assertIn('/api/reels', html)
        self.assertIn("openReelsModal", html)
        self.assertIn("closeReelsModal", html)
        self.assertIn("_rlCleanMovieTitle", html)
        self.assertIn("192dvh", html)
        self.assertIn("_rlMarkSeen(item.id);", html)
        self.assertIn("_rlSyncFitBtn", html)
        self.assertEqual(html.count(".sh-rl-vignette {"), 1)
        self.assertNotIn('class="sh-rl-hook-badge"', html)
        self.assertNotIn('class="sh-rl-hook-chip', html)
        idx_remote = html.index('id="dockBtnRemote"')
        idx_reels = html.index('id="dockBtnReels"')
        idx_search = html.index('id="dockBtnSearch"')
        self.assertTrue(idx_remote < idx_reels < idx_search)
        self.assertNotIn('id="dockBtnQr"', html)


if __name__ == "__main__":
    unittest.main()

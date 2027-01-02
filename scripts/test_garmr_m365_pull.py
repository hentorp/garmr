# SPDX-FileCopyrightText: 2026 Vetra Automation AB
# SPDX-License-Identifier: AGPL-3.0-only
"""The puller against a stand-in for the Management Activity API and for garmr.

Run: python3 scripts/test_garmr_m365_pull.py
"""
import http.server
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import unittest

SCRIPT = pathlib.Path(__file__).with_name("garmr-m365-pull.py")


class Fake(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, body, code=200, **headers):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def do_POST(self):
        s = self.server
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        s.auth.append((self.path.split("?")[0], self.headers.get("Authorization")))
        if self.path.startswith("/ingest/"):
            if s.garmr_down:
                return self.reply({}, 503)
            s.received.extend((self.path, r["Id"]) for r in json.loads(body))
            return self.reply({})
        if self.path.endswith("/token"):
            return self.reply({"access_token": "ms-token"})
        s.started.append(self.path.rsplit("=", 1)[1])
        self.reply({"status": "enabled"})

    def do_GET(self):
        s, base = self.server, f"http://127.0.0.1:{self.server.server_port}/api/v1.0/t/activity/feed"
        s.auth.append((self.path.split("?")[0], self.headers.get("Authorization")))
        if "/subscriptions/list" in self.path:
            return self.reply([{"contentType": "Audit.Exchange", "status": "enabled"}])
        if "/subscriptions/content" in self.path:
            if "Audit.Exchange" not in self.path:
                return self.reply([])
            n = 2 if "nextPage" in self.path else 1
            extra = {} if n == 2 else {"NextPageUri": f"{base}/subscriptions/content?contentType=Audit.Exchange&nextPage=x"}
            uri = s.content_uri or f"{base}/audit/b{n}"
            return self.reply([{"contentId": f"b{n}", "contentUri": uri}], **extra)
        blob = self.path.rsplit("/", 1)[1]
        self.reply([{"Id": f"{blob}-1"}, {"Id": f"{blob}-2"}])


class PullTest(unittest.TestCase):
    def setUp(self):
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fake)
        self.srv.received, self.srv.started, self.srv.auth = [], [], []
        self.srv.garmr_down, self.srv.content_uri = False, None
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)

    def run_once(self):
        url = f"http://127.0.0.1:{self.srv.server_port}"
        return subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, text=True, env={
            **os.environ, "M365_LOGIN_URL": url, "M365_API_URL": url, "GARMR_URL": url,
            "M365_TENANT_ID": "t", "M365_CLIENT_ID": "c", "M365_CLIENT_SECRET": "s3cret",
            "GARMR_COLLECTOR_TOKEN": "garmr-token", "GARMR_M365_STATE": f"{self.tmp.name}/state.json"})

    def ids(self):
        return [i for _, i in self.srv.received]

    def test_every_page_is_delivered_to_the_m365_format(self):
        r = self.run_once()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.ids(), ["b1-1", "b1-2", "b2-1", "b2-2"])
        self.assertEqual({p for p, _ in self.srv.received}, {"/ingest/v1/events?format=m365"})
        # Only what was not subscribed to yet; Microsoft throttles repeats.
        self.assertEqual(self.srv.started, ["Audit.AzureActiveDirectory", "Audit.General"])

    def test_each_side_sees_only_its_own_token(self):
        self.run_once()
        for path, auth in self.srv.auth:
            want = "Bearer garmr-token" if path.startswith("/ingest/") else "Bearer ms-token"
            self.assertEqual(auth, None if path.endswith("/token") else want, path)

    def test_nothing_is_skipped_while_garmr_is_down(self):
        self.srv.garmr_down = True
        r = self.run_once()
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("s3cret", r.stderr)
        self.srv.garmr_down = False
        self.assertEqual(self.run_once().returncode, 0)
        self.assertEqual(self.ids(), ["b1-1", "b1-2", "b2-1", "b2-2"])

    def test_the_token_is_not_sent_to_an_address_from_a_listing(self):
        self.srv.content_uri = "http://localhost:1/steal"
        r = self.run_once()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("outside the API", r.stderr)


if __name__ == "__main__":
    unittest.main()

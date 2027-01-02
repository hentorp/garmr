#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Vetra Automation AB
# SPDX-License-Identifier: AGPL-3.0-only
"""Fetch the Microsoft 365 audit log and hand it to garmr.

The Office 365 Management Activity API does not stream: it publishes "content
blobs" that must be listed and then fetched one by one, which no Vector source
does. This does one round and exits; run it from a timer every five minutes.

    https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-reference

Needs an app registration with the application permission ActivityFeed.Read on
"Office 365 Management APIs", and a garmr collector token bound to the source
`m365`. See docs/operations/source-onboarding.md.

Delivery is at least once. A blob counts as delivered only when garmr has answered
2xx, and the state file is written after each blob, so an interrupted round
repeats at most the blob it was working on.
"""
import datetime as dt
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

CONTENT_TYPES = "Audit.Exchange,Audit.AzureActiveDirectory,Audit.General"
# The API's own limits: content is kept 7 days, one listing spans at most 24 hours.
OLDEST = dt.timedelta(days=7) - dt.timedelta(minutes=10)
WINDOW = dt.timedelta(hours=24)
STAMP = "%Y-%m-%dT%H:%M:%S"


def env(name, default=None):
    value = os.environ.get(name, default)
    if not value:
        sys.exit(f"garmr-m365-pull: set {name}")
    return value


def request(url, token=None, data=None, content_type=None):
    """Return (parsed JSON or None, headers). Raises on anything but 2xx."""
    req = urllib.request.Request(url, data=data, method="GET" if data is None else "POST")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if content_type:
        req.add_header("Content-Type", content_type)
    with urllib.request.urlopen(req, timeout=60) as resp:
        body = resp.read()
        is_json = "json" in resp.headers.get("Content-Type", "")
        return (json.loads(body) if body and is_json else None), resp.headers


def microsoft_token():
    login = env("M365_LOGIN_URL", "https://login.microsoftonline.com")
    form = urllib.parse.urlencode({
        "grant_type": "client_credentials",
        "client_id": env("M365_CLIENT_ID"),
        "client_secret": env("M365_CLIENT_SECRET"),
        "scope": "https://manage.office.com/.default",
    }).encode()
    url = f"{login}/{env('M365_TENANT_ID')}/oauth2/v2.0/token"
    return request(url, data=form, content_type="application/x-www-form-urlencoded")[0]["access_token"]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry a bearer token to an address nobody configured."""

    def redirect_request(self, *args):
        return None


def load(path):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def save(path, state):
    with open(path + ".tmp", "w") as f:
        json.dump(state, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(path + ".tmp", path)


def pull(api, token, content_type, state, deliver, checkpoint, now):
    """Deliver every blob of `content_type` published since the last round."""
    mine = state.setdefault(content_type, {"from": (now - WINDOW).strftime(STAMP), "done": []})
    start = dt.datetime.strptime(mine["from"], STAMP)
    if start < now - OLDEST:
        print(f"garmr-m365-pull: {content_type}: no round since {start}Z; "
              "what Microsoft no longer keeps is lost", file=sys.stderr)
        start = now - OLDEST
    while start < now:
        end = min(start + WINDOW, now)
        query = urllib.parse.urlencode({
            "contentType": content_type,
            "startTime": start.strftime(STAMP),
            "endTime": end.strftime(STAMP),
        })
        page = f"{api}/subscriptions/content?{query}"
        while page:
            blobs, headers = request(page, token)
            for blob in blobs or []:
                if blob["contentId"] in mine["done"]:
                    continue
                uri = blob["contentUri"]
                # The token goes only to the API, whatever a listing says.
                if urllib.parse.urlsplit(uri)[:2] != urllib.parse.urlsplit(api)[:2]:
                    raise ValueError(f"content outside the API: {uri}")
                deliver(request(uri, token)[0] or [])
                mine["done"].append(blob["contentId"])
                checkpoint()
            page = headers.get("NextPageUri")
            if page and urllib.parse.urlsplit(page)[:2] != urllib.parse.urlsplit(api)[:2]:
                raise ValueError(f"next page outside the API: {page}")
        mine["from"], mine["done"] = end.strftime(STAMP), []
        checkpoint()
        start = end


def main():
    urllib.request.install_opener(urllib.request.build_opener(NoRedirect))
    garmr = env("GARMR_URL", "http://127.0.0.1:3100").rstrip("/")
    garmr_token = env("GARMR_COLLECTOR_TOKEN")
    state_file = env("GARMR_M365_STATE", "/var/lib/garmr/m365-pull.json")
    api = f"{env('M365_API_URL', 'https://manage.office.com')}/api/v1.0/{env('M365_TENANT_ID')}/activity/feed"
    state = load(state_file)
    count = 0

    def deliver(records):
        nonlocal count
        for i in range(0, len(records), 500):
            body = json.dumps(records[i:i + 500]).encode()
            request(f"{garmr}/ingest/v1/events?format=m365", garmr_token, body, "application/json")
        count += len(records)

    token = microsoft_token()
    subscriptions = request(f"{api}/subscriptions/list", token)[0] or []
    enabled = {s["contentType"] for s in subscriptions if s.get("status") == "enabled"}
    now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None, microsecond=0)
    for content_type in env("M365_CONTENT_TYPES", CONTENT_TYPES).split(","):
        if content_type not in enabled:
            # Microsoft may take up to 12 hours to publish the first content.
            request(f"{api}/subscriptions/start?contentType={content_type}", token, b"", "application/json")
            print(f"garmr-m365-pull: subscribed to {content_type}", file=sys.stderr)
        pull(api, token, content_type, state, deliver, lambda: save(state_file, state), now)
    print(f"garmr-m365-pull: delivered {count} records", file=sys.stderr)


if __name__ == "__main__":
    try:
        main()
    except urllib.error.HTTPError as e:
        sys.exit(f"garmr-m365-pull: {e.url.split('?')[0]}: HTTP {e.code}: {e.read(500).decode(errors='replace')}")
    except (OSError, ValueError, KeyError) as e:
        sys.exit(f"garmr-m365-pull: {type(e).__name__}: {e}")

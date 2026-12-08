"""Small stdlib JSON HTTP helper used between the drill, writer and broker."""
import json
import urllib.error
import urllib.request


def request_json(method, url, payload=None, timeout=10):
    data = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8", "replace")
            try:
                parsed = json.loads(body) if body else {}
            except json.JSONDecodeError:
                parsed = {"raw": body[:1000]}
            return response.status, parsed
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError:
            parsed = {"raw": body[:1000]}
        return exc.code, parsed
    except (OSError, urllib.error.URLError) as exc:
        return 0, {"error": f"{type(exc).__name__}: {exc}"}


def wait_health(url, timeout=20.0, interval=0.25, path="/healthz"):
    import time

    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        status, body = request_json("GET", url + path, timeout=3)
        if status == 200 and body.get("ok") is True:
            return True
        last = (status, body)
        time.sleep(interval)
    raise RuntimeError(f"service at {url}{path} did not become healthy: {last}")

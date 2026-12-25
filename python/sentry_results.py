"""Run Sentry's own scrubber on data/events, data/names and the agent's strings, and save the results.

Uses the sentry-relay package that Sentry publishes, with the default settings of a new project
(data scrubber on, defaults on, no extra fields), in the order Sentry uses, normalize first and then scrub.

  pip install sentry-relay==0.10.4
  python3 python/sentry_results.py            write data/sentry and data/sentry-strings.json
  python3 python/sentry_results.py --check    fail if they are out of date
"""
import gzip
import json
import pathlib
import sys

from sentry_relay.processing import StoreNormalizer, convert_datascrubbing_config, pii_strip_event

ROOT = pathlib.Path(__file__).parent.parent
DEFAULTS = {"scrubData": True, "scrubDefaults": True, "scrubIpAddresses": False, "sensitiveFields": [], "excludeFields": []}


def run(event):
    """The event after Sentry's normalizer, and the same event after its scrubber."""
    normal = StoreNormalizer(project_id=1).normalize_event(event=json.loads(json.dumps(event)))
    return as_stored(normal), as_stored(pii_strip_event(convert_datascrubbing_config(DEFAULTS), json.loads(json.dumps(normal))))


def differences(before, after, path=()):
    """Every value the scrubber changed, as dotted path and new value. None means it emptied the field."""
    if isinstance(before, (dict, list)) and isinstance(after, type(before)):
        items = before.items() if isinstance(before, dict) else enumerate(before)
        found = {}
        for key, value in items:
            new = after.get(key) if isinstance(after, dict) else after[key] if key < len(after) else None
            found.update(differences(value, new, (*path, str(key))))
        return found
    return {} if before == after else {".".join(path): after}


def as_stored(event):
    """Sentry keeps tags, headers and cookies as lists of pairs. Better Stack stores objects, so do the same here."""
    if isinstance(event.get("tags"), list):
        event["tags"] = {pair[0]: pair[1] for pair in event["tags"] if pair}
    request = event.get("request") or {}
    for name in ("headers", "cookies", "query_string"):
        if isinstance(request.get(name), list):
            request[name] = {pair[0]: pair[1] for pair in request[name] if pair}
    event.pop("_meta", None)
    return event


def strings():
    """How Sentry treats the agent's strings in extra data, and real names where they appear in a stack trace."""
    found = {"names": {}}
    for name, file in (("first", "strings-1.json"), ("second", "strings-2.json")):
        cases = json.loads((ROOT / "data" / file).read_text())
        _, after = run({"extra": {case["id"]: case["text"] for case in cases}})
        now = {case["id"]: after["extra"].get(case["id"]) or "" for case in cases}
        found[name] = {
            "hidden": sum(case["kind"] == "secret" and case["secret"] not in now[case["id"]] for case in cases),
            "intact": sum(case["kind"] == "benign" and case["text"] == now[case["id"]] for case in cases),
        }
    for name, field in (("laravel12", "function"), ("laravel13", "function"), ("ruby", "module")):
        names = gzip.decompress((ROOT / "data" / "names" / f"{name}.txt.gz").read_bytes()).decode().split("\n")
        names = [n for n in names if n]
        changed = 0
        for i in range(0, len(names), 200):
            before, after = run({"exception": {"values": [{"type": "E", "value": "v", "stacktrace": {"frames": [{field: n} for n in names[i:i + 200]]}}]}})
            changed += len(differences(before["exception"], after["exception"]))
        found["names"][name] = changed
    return found


def save(path, value, stale):
    text = json.dumps(value, indent=1, ensure_ascii=False) + "\n"
    if "--check" not in sys.argv:
        path.write_text(text)
    elif path.read_text() != text:
        stale.append(path.name)
    print(path.name, "DIFFERENT" if path.name in stale else "ok")


def main():
    stale = []
    for path in sorted((ROOT / "data" / "events").glob("*.json")):
        before, after = run(json.loads(path.read_text()))
        for changing in ("event_id", "received", "timestamp", "key_id", "project", "version"):
            after.pop(changing, None)
        save(ROOT / "data" / "sentry" / path.name, {"changed": differences(before, {**before, **after}), "event": after}, stale)
    save(ROOT / "data" / "sentry-strings.json", strings(), stale)
    sys.exit(1 if stale else 0)


if __name__ == "__main__":
    main()

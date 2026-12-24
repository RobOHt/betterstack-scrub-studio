"""Turn captured SDK envelopes into data/events/*.json.

The payload is what the SDK sent. Only my folder names, host name and device details are replaced.

  python3 capture/clean.py <folder with captured envelopes> <that folder's prefix to hide>
"""
import json
import pathlib
import re
import sys

EVENTS = {
    "ruby-oauth2": ("ruby", "/billing/sync"),
    "flask-401": ("python", "/login"),
    "flask-otp": ("python", "/otp"),
    "express-401": ("node", "GET /me"),
    "express-jwt": ("node", "POST /session"),
    "laravel12-account": ("laravel12", "/account/checkout"),
    "laravel13-checkout": ("laravel", "/checkout"),
}


def event_in(path):
    """The event item of one envelope, or None."""
    data = path.read_bytes()
    data = data[data.index(b"\n") + 1:]
    while data.strip():
        end = data.index(b"\n")
        header, data = json.loads(data[:end]), data[end + 1:]
        size = header.get("length")
        if size is None:
            size = data.find(b"\n") if b"\n" in data else len(data)
        item, data = data[:size], data[size:].lstrip(b"\n")
        if header["type"] == "event":
            return json.loads(item)


def main(folder, prefix):
    out = pathlib.Path(__file__).parent.parent / "data" / "events"
    out.mkdir(parents=True, exist_ok=True)
    for name, (sdk, transaction) in EVENTS.items():
        found = [e for p in sorted((pathlib.Path(folder) / sdk).glob("*.envelope")) if (e := event_in(p)) and e["transaction"] == transaction]
        text = json.dumps(found[0], ensure_ascii=False)
        for old in (prefix, "/private" + prefix, prefix.removeprefix("/private")):
            text = text.replace(old, "/srv")
        text = re.sub(r"[\w-]+\.local\b", "web-1", text)
        event = json.loads(text)
        event["server_name"] = "web-1"
        event.get("contexts", {}).pop("device", None)
        event.get("extra", {}).pop("sys.argv", None)
        (out / f"{name}.json").write_text(json.dumps(event, indent=1, ensure_ascii=False) + "\n")
        print(f"{name:20} {event['exception']['values'][-1]['type']:22} {len(json.dumps(event))} bytes")


if __name__ == "__main__":
    main(*sys.argv[1:])

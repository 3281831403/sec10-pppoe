"""PPPoE discovery and session guard.

An access concentrator hands every PPPoE frame to the guard, which walks it
through six ordered stages -- parse, version, tags, session, policy, verdict.
Discovery frames carry no session identifier, established frames must carry
one, and a refusal leaves the client table exactly as it arrived.

A session is opened in order: the solicit creates an offer keyed by the host
unique tag, the request confirms service and host, the confirmation consumes
the offer and takes the smallest free identifier.  Offers expire after the
offer window, and a termination removes the session it names.  Replaying the
same frame against the same table returns the same walk and the same table.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid pppoe frame"

STAGES = ["parse", "version", "tags", "session", "policy", "verdict"]

MAX_PAYLOAD = 1492
MAX_TAGS = 6
MAX_SERVICES = 2
OFFER_TTL = 60
MAX_HOST_UNIQ = 64
MAX_SERVICE = 64
MAX_AC_NAME = 64
MAX_AC_COOKIE = 16
RELAY_SIZE = 16

CODES = {0x09: "PADI", 0x07: "PADO", 0x19: "PADR", 0x65: "PADS", 0xA7: "PADT"}

TAGS = {
    "eol": 0x0000,
    "service": 0x0101,
    "ac_name": 0x0102,
    "host_uniq": 0x0103,
    "ac_cookie": 0x0104,
    "relay": 0x0110,
}

KNOWN = (0x0101, 0x0102, 0x0103, 0x0104, 0x0110)


def parameters():
    """Sizes, lifetimes and tables the guard works with."""
    return {
        "max_payload": MAX_PAYLOAD,
        "max_tags": MAX_TAGS,
        "max_services": MAX_SERVICES,
        "offer_ttl": OFFER_TTL,
        "max_host_uniq": MAX_HOST_UNIQ,
        "max_service": MAX_SERVICE,
        "max_ac_name": MAX_AC_NAME,
        "max_ac_cookie": MAX_AC_COOKIE,
        "relay_size": RELAY_SIZE,
        "codes": dict(CODES),
        "tags": dict(TAGS),
        "stages": list(STAGES),
    }


def encode_tag(code, value):
    """Build one tag record; the length field always matches the value."""
    if not isinstance(code, int) or (code not in KNOWN and code != 0):
        raise ValueError(ERROR)
    data = bytes(value)
    if len(data) > 0xFFFF:
        raise ValueError(ERROR)
    return code.to_bytes(2, "big") + len(data).to_bytes(2, "big") + data


def _scan(blob):
    """Split a tag stream into records without judging their order."""
    data = bytes(blob)
    items = []
    pos = 0
    while pos < len(data):
        if pos + 4 > len(data):
            raise ValueError(ERROR)
        code = int.from_bytes(data[pos : pos + 2], "big")
        size = int.from_bytes(data[pos + 2 : pos + 4], "big")
        pos += 4
        if pos + size > len(data):
            raise ValueError(ERROR)
        items.append({"code": code, "value": data[pos : pos + size]})
        pos += size
    return items


def decode_tags(blob):
    """Tag records in wire order, with the end marker last and alone."""
    data = bytes(blob)
    items = []
    pos = 0
    last = -1
    while pos < len(data):
        if pos + 4 > len(data):
            raise ValueError(ERROR)
        code = int.from_bytes(data[pos : pos + 2], "big")
        size = int.from_bytes(data[pos + 2 : pos + 4], "big")
        pos += 4
        if pos + size > len(data):
            raise ValueError(ERROR)
        if code == TAGS["eol"]:
            if size != 0:
                raise ValueError(ERROR)
            items.append({"code": code, "value": b""})
            if pos != len(data):
                raise ValueError(ERROR)
            break
        if code not in KNOWN:
            raise ValueError(ERROR)
        if code < last:
            raise ValueError(ERROR)
        if code == last and code != TAGS["service"]:
            raise ValueError(ERROR)
        last = code
        items.append({"code": code, "value": data[pos : pos + size]})
        pos += size
        if len(items) > MAX_TAGS:
            raise ValueError(ERROR)
    return items


def parse_frame(raw):
    """Header and a lenient tag scan; the version byte is judged later."""
    data = bytes(raw)
    if len(data) < 6:
        raise ValueError(ERROR)
    code = data[1]
    if code not in CODES:
        raise ValueError(ERROR)
    size = int.from_bytes(data[4:6], "big")
    payload = data[6:]
    if size != len(payload):
        raise ValueError(ERROR)
    if len(payload) > MAX_PAYLOAD:
        raise ValueError(ERROR)
    return {
        "version": data[0],
        "code": code,
        "sid": int.from_bytes(data[2:4], "big"),
        "payload": payload,
        "tags": _scan(payload),
    }


def allocate_session(used):
    """The smallest free session identifier, never zero."""
    taken = {int(value) for value in used}
    sid = 1
    while sid in taken:
        sid += 1
    if sid > 0xFFFF:
        raise ValueError(ERROR)
    return sid


def release_session(table, sid):
    """Drop one open session, refusing an unknown identifier."""
    ledger = {
        "offers": {key: dict(value) for key, value in table.get("offers", {}).items()},
        "sessions": {key: dict(value) for key, value in table.get("sessions", {}).items()},
    }
    key = str(int(sid))
    if key not in ledger["sessions"]:
        raise ValueError(ERROR)
    del ledger["sessions"][key]
    return ledger


def _copy(table):
    return {
        "offers": {key: dict(value) for key, value in table.get("offers", {}).items()},
        "sessions": {key: dict(value) for key, value in table.get("sessions", {}).items()},
    }


def _first(tags, code):
    for item in tags:
        if item["code"] == code:
            return item["value"]
    return None


def _all(tags, code):
    return [item["value"] for item in tags if item["code"] == code]


def guard_frame(raw, table=None, now=0, policy=None):
    """Verdict for one frame, without the stage trace."""
    result = open_walk(raw, table, now, policy)
    return {
        "state": result["state"],
        "stage": result["stage"],
        "reason": result["reason"],
        "sid": result["sid"],
        "code": result["code"],
        "digest": result["digest"],
        "accepted": result["state"] == "guarded",
    }


def open_walk(raw, table=None, now=0, policy=None):
    """Every stage in order; a refusal keeps the table and no digest."""
    stages = list(STAGES)
    pristine = _copy(table or {})
    ledger = _copy(table or {})
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": ["parse"],
        "code": None,
        "sid": None,
        "digest": None,
        "table": pristine,
    }
    try:
        frame = parse_frame(raw)
    except ValueError:
        result["reason"] = "malformed"
        return result
    result["code"] = frame["code"]
    result["sid"] = frame["sid"]

    result["stage"] = "version"
    if frame["version"] != 0x11:
        result["stages"] = stages[:2]
        result["reason"] = "bad_version"
        return result

    result["stage"] = "tags"
    try:
        tags = decode_tags(frame["payload"])
    except ValueError:
        result["stages"] = stages[:3]
        result["reason"] = "malformed_tags"
        return result
    services = _all(tags, TAGS["service"])
    if len(services) > MAX_SERVICES:
        result["stages"] = stages[:3]
        result["reason"] = "bad_tags"
        return result
    for value in services:
        if not 1 <= len(value) <= MAX_SERVICE:
            result["stages"] = stages[:3]
            result["reason"] = "bad_tags"
            return result
    host = _first(tags, TAGS["host_uniq"])
    if host is not None and not 1 <= len(host) <= MAX_HOST_UNIQ:
        result["stages"] = stages[:3]
        result["reason"] = "bad_tags"
        return result
    ac_name = _first(tags, TAGS["ac_name"])
    if ac_name is not None and not 1 <= len(ac_name) <= MAX_AC_NAME:
        result["stages"] = stages[:3]
        result["reason"] = "bad_tags"
        return result
    cookie = _first(tags, TAGS["ac_cookie"])
    if cookie is not None and len(cookie) > MAX_AC_COOKIE:
        result["stages"] = stages[:3]
        result["reason"] = "bad_tags"
        return result
    relay = _first(tags, TAGS["relay"])
    if relay is not None and len(relay) != RELAY_SIZE:
        result["stages"] = stages[:3]
        result["reason"] = "bad_tags"
        return result

    result["stage"] = "session"
    code = frame["code"]
    if code in (0x09, 0x07, 0x19):
        if frame["sid"] != 0:
            result["stages"] = stages[:4]
            result["reason"] = "session_id_forbidden"
            return result
    elif frame["sid"] == 0:
        result["stages"] = stages[:4]
        result["reason"] = "missing_session_id"
        return result
    if code in (0x09, 0x19, 0x65):
        if host is None:
            result["stages"] = stages[:4]
            result["reason"] = "missing_host_uniq"
            return result
    host_key = host.hex() if host is not None else None
    if code == 0x09:
        ledger["offers"][host_key] = {
            "service": services[0] if services else b"",
            "state": "offered",
            "at": now,
            "sid": 0,
        }
    elif code == 0x19:
        offer = ledger["offers"].get(host_key)
        if offer is None or offer["state"] != "offered":
            result["stages"] = stages[:4]
            result["reason"] = "unknown_offer"
            return result
        if services and offer["service"] != services[0]:
            result["stages"] = stages[:4]
            result["reason"] = "service_mismatch"
            return result
        if now - offer["at"] > OFFER_TTL:
            result["stages"] = stages[:4]
            result["reason"] = "offer_expired"
            return result
    elif code == 0x65:
        offer = ledger["offers"].get(host_key)
        if offer is None or offer["state"] != "offered":
            result["stages"] = stages[:4]
            result["reason"] = "unknown_offer"
            return result
        if str(frame["sid"]) in ledger["sessions"]:
            result["stages"] = stages[:4]
            result["reason"] = "session_exists"
            return result
        ledger["sessions"][str(frame["sid"])] = {
            "host": host_key,
            "service": offer["service"],
            "ac": (ac_name or b"").decode("ascii", "replace"),
            "state": "open",
            "at": now,
        }
        ledger["offers"].pop(host_key, None)
    elif code == 0xA7:
        if str(frame["sid"]) not in ledger["sessions"]:
            result["stages"] = stages[:4]
            result["reason"] = "unknown_session"
            return result
        del ledger["sessions"][str(frame["sid"])]

    result["stage"] = "policy"
    allowed = None
    if isinstance(policy, dict):
        allowed = policy.get("services")
    if allowed is not None:
        wanted = [value.decode("ascii", "replace") for value in services]
        if wanted and not any(name in tuple(allowed) for name in wanted):
            result["stages"] = stages[:5]
            result["reason"] = "service_not_allowed"
            return result
    if code == 0x07:
        if ac_name is None:
            result["stages"] = stages[:5]
            result["reason"] = "missing_ac_name"
            return result
        if not services:
            result["stages"] = stages[:5]
            result["reason"] = "missing_service"
            return result
    if code == 0x19 and not services:
        result["stages"] = stages[:5]
        result["reason"] = "missing_service"
        return result
    if code == 0x65 and ac_name is None:
        result["stages"] = stages[:5]
        result["reason"] = "missing_ac_name"
        return result

    blob = bytes([frame["code"]]) + frame["sid"].to_bytes(2, "big") + frame["payload"]
    result["state"] = "guarded"
    result["stage"] = "verdict"
    result["table"] = ledger
    result["stages"] = stages
    result["digest"] = hashlib.sha256(blob).digest()
    return result
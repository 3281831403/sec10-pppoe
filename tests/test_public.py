"""Public smoke tests for the PPPoE guard."""

from __future__ import annotations

import pytest

from pppoesess import (
    CODES,
    MAX_PAYLOAD,
    MAX_SERVICES,
    OFFER_TTL,
    STAGES,
    TAGS,
    allocate_session,
    decode_tags,
    encode_tag,
    guard_frame,
    open_walk,
    parameters,
    parse_frame,
    release_session,
)

HOST = b"host-0001"
SERVICE = b"isp-one"
AC = b"ac-one"


def tag(code, value=b""):
    return encode_tag(code, value)


def frame(code, tags=b"", sid=0, version=0x11, length=None):
    size = len(tags) if length is None else length
    return bytes([version, code]) + sid.to_bytes(2, "big") + size.to_bytes(2, "big") + tags


SOLICIT = tag(TAGS["service"], SERVICE) + tag(TAGS["host_uniq"], HOST)
CONFIRM = (
    tag(TAGS["service"], SERVICE)
    + tag(TAGS["ac_name"], AC)
    + tag(TAGS["host_uniq"], HOST)
)


def test_frame_header_length_and_version() -> None:
    with pytest.raises(ValueError):
        parse_frame(frame(0x09, SOLICIT)[:5])
    with pytest.raises(ValueError):
        parse_frame(frame(0x09, SOLICIT, length=len(SOLICIT) - 2))
    with pytest.raises(ValueError):
        parse_frame(frame(0x08, SOLICIT))
    assert guard_frame(frame(0x09, SOLICIT, version=0x10), {}, 0)["reason"] == "bad_version"
    assert parse_frame(frame(0x09, SOLICIT))["code"] == 0x09
    assert parameters()["max_payload"] == MAX_PAYLOAD


def test_tag_stream_end_marker_and_repeats() -> None:
    with pytest.raises(ValueError):
        decode_tags(tag(TAGS["eol"]) + tag(TAGS["service"], SERVICE))
    repeated = tag(TAGS["service"], SERVICE) + tag(TAGS["service"], b"isp-two")
    assert len(decode_tags(repeated)) == 2
    with pytest.raises(ValueError):
        decode_tags(b"\x01\x11\x00\x00")
    long_host = tag(TAGS["service"], SERVICE) + tag(TAGS["host_uniq"], b"h" * 65)
    assert guard_frame(frame(0x09, long_host), {}, 0)["stage"] == "tags"
    short_relay = tag(TAGS["service"], SERVICE) + tag(TAGS["host_uniq"], HOST) + tag(
        TAGS["relay"], b"r" * 15
    )
    assert guard_frame(frame(0x09, short_relay), {}, 0)["stage"] == "tags"
    assert decode_tags(tag(TAGS["eol"]))[0]["code"] == TAGS["eol"]
    assert MAX_SERVICES == parameters()["max_services"]


def test_session_identifier_rules_and_lifecycle() -> None:
    early = open_walk(frame(0x19, SOLICIT, sid=7), {}, 0)
    assert (early["stage"], early["reason"]) == ("session", "session_id_forbidden")
    unbound = open_walk(frame(0x65, CONFIRM, sid=1), {}, 0)
    assert (unbound["stage"], unbound["reason"]) == ("session", "unknown_offer")
    table = {}
    first = open_walk(frame(0x09, SOLICIT), table, 0)
    assert first["state"] == "guarded"
    assert HOST.hex() in first["table"]["offers"]
    assert table == {}
    second = open_walk(frame(0x19, SOLICIT), first["table"], 10)
    assert second["state"] == "guarded"
    third = open_walk(frame(0x65, CONFIRM, sid=1), second["table"], 20)
    assert third["state"] == "guarded"
    assert list(third["table"]["sessions"]) == ["1"]
    assert third["table"]["offers"] == {}
    done = open_walk(frame(0xA7, b"", sid=1), third["table"], 30)
    assert done["state"] == "guarded"
    assert done["table"]["sessions"] == {}


def test_allocator_prefers_the_lowest_free_identifier() -> None:
    assert allocate_session(set()) == 1
    assert allocate_session({1, 3}) == 2
    assert allocate_session({1, 2}) == 3
    assert allocate_session({"4", "5"}) == 1
    table = {"offers": {}, "sessions": {"1": {"host": "x", "state": "open"}}}
    trimmed = release_session(table, 1)
    assert trimmed["sessions"] == {}
    with pytest.raises(ValueError):
        release_session(table, 9)
    with pytest.raises(ValueError):
        allocate_session(set(range(1, 0x10000)))


def test_digest_binds_the_code_and_sessions_stay_put() -> None:
    tags = tag(TAGS["service"], SERVICE) + tag(TAGS["ac_name"], AC) + tag(TAGS["host_uniq"], HOST)
    solicit = open_walk(frame(0x09, tags), {}, 0)
    offer = open_walk(frame(0x07, tags), {}, 0)
    assert solicit["state"] == offer["state"] == "guarded"
    assert solicit["digest"] != offer["digest"]
    assert open_walk(frame(0x09, tags), {}, 0)["digest"] == solicit["digest"]
    assert solicit["stages"] == STAGES
    stale = open_walk(frame(0x19, tags), {}, OFFER_TTL + 1)
    assert (stale["stage"], stale["reason"]) == ("session", "unknown_offer")
    held = open_walk(frame(0x09, tags), {}, 0)["table"]
    late = open_walk(frame(0x19, tags), held, OFFER_TTL + 1)
    assert late["reason"] == "offer_expired"
    assert late["digest"] is None
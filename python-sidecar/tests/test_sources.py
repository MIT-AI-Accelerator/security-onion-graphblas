import json

from betteronion.sources import normalize, to_canonical_line

ZEEK = {"id.orig_h": "10.0.0.1", "id.resp_h": "10.0.0.2",
        "orig_pkts": 5, "resp_pkts": 3}
ZEEK_NESTED = {"id": {"orig_h": "10.0.0.1", "resp_h": "10.0.0.2"},
               "orig_pkts": 5, "resp_pkts": 3}
SURICATA = {"event_type": "flow", "src_ip": "10.0.0.1", "dest_ip": "10.0.0.2",
            "flow": {"pkts_toserver": 5, "pkts_toclient": 3}}


def test_zeek_flat_keys():
    assert normalize(ZEEK) == ("10.0.0.1", "10.0.0.2", 5, 3)


def test_zeek_nested_id():
    assert normalize(ZEEK_NESTED) == ("10.0.0.1", "10.0.0.2", 5, 3)


def test_suricata_eve_flow():
    assert normalize(SURICATA) == ("10.0.0.1", "10.0.0.2", 5, 3)


def test_ipv6_rejected_because_json2grb_uses_inet_aton():
    rec = dict(ZEEK, **{"id.orig_h": "2001:db8::1"})
    assert normalize(rec) is None


def test_zero_packet_record_rejected():
    rec = dict(ZEEK, orig_pkts=0, resp_pkts=0)
    assert normalize(rec) is None


def test_non_flow_suricata_event_rejected():
    assert normalize({"event_type": "alert", "src_ip": "1.1.1.1"}) is None


def test_canonical_line_is_the_shape_json2grb_parses():
    line = to_canonical_line("10.0.0.1", "10.0.0.2", 5, 3)
    assert json.loads(line) == {
        "src_ip": "10.0.0.1", "dest_ip": "10.0.0.2",
        "flow": {"pkts_toserver": 5, "pkts_toclient": 3},
    }

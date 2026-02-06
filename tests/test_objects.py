from app.engine import _address_matches


def test_address_match_ipmask():
    expected = {"type": "ipmask", "subnet": "192.168.1.0/24"}
    actual = {"type": "ipmask", "subnet": "192.168.1.0 255.255.255.0"}
    match, reason = _address_matches(expected, actual)
    assert match is True
    assert reason is None


def test_address_mismatch_ipmask():
    expected = {"type": "ipmask", "subnet": "192.168.1.0/24"}
    actual = {"type": "ipmask", "subnet": "192.168.2.0 255.255.255.0"}
    match, reason = _address_matches(expected, actual)
    assert match is False
    assert reason is None

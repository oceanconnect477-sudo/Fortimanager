from app.utils import determine_dstintf, determine_srcaddr_for_interface, determine_srcintf


def test_determine_srcintf_single_candidate():
    interfaces = [
        {"name": "internal", "ip": "192.168.1.1"},
        {"name": "wan1", "ip": "203.0.113.2"},
    ]
    srcintf, reason = determine_srcintf(interfaces)
    assert srcintf == "internal"
    assert reason is None
    srcaddr = determine_srcaddr_for_interface(interfaces, srcintf)
    assert srcaddr == "FM_SRC_LAN_1_GRP"


def test_determine_srcintf_multiple_candidates():
    interfaces = [
        {"name": "internal", "ip": "192.168.1.1"},
        {"name": "vlan20", "ip": "192.168.8.1"},
    ]
    srcintf, reason = determine_srcintf(interfaces)
    assert srcintf is None
    assert reason and "LAN candidates" in reason


def test_determine_dstintf():
    routes = [{"dst": "0.0.0.0/0", "device": "wan1"}]
    dstintf, reason = determine_dstintf(routes)
    assert dstintf == "wan1"
    assert reason is None

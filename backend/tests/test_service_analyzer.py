"""Unit tests for ServiceAnalyzer."""

from defusedxml import ElementTree as DefusedET

from app.scanner.service_analyzer import ServiceAnalyzer


def test_analyzes_service_evidence_without_inventing_missing_fields() -> None:
    host_xml = """
    <host>
      <ports>
        <port protocol="tcp" portid="22">
          <state state="open" reason="syn-ack"/>
          <service name="ssh" product="OpenSSH" version="9.6p1" extrainfo="Ubuntu" method="probed" conf="10"/>
        </port>
        <port protocol="tcp" portid="80">
          <state state="open" reason="syn-ack"/>
          <service name="http" product="nginx" method="probed" conf="10"/>
        </port>
        <port protocol="udp" portid="53">
          <state state="open|filtered" reason="no-response"/>
          <service name="domain" method="table" conf="3"/>
        </port>
        <port protocol="tcp" portid="443">
          <state state="filtered" reason="no-response"/>
        </port>
        <port protocol="tcp" portid="99999">
          <state state="open"/>
        </port>
      </ports>
    </host>
    """
    host_elem = DefusedET.fromstring(host_xml)
    ports = ServiceAnalyzer().analyze_ports(host_elem)

    assert len(ports) == 4  # invalid port 99999 skipped

    ssh = ports[0]
    assert ssh.port == 22
    assert ssh.protocol == "tcp"
    assert ssh.state == "open"
    assert ssh.service == "ssh"
    assert ssh.product == "OpenSSH"
    assert ssh.version == "9.6p1"
    assert ssh.extrainfo == "Ubuntu"
    assert ssh.method == "probed"
    assert ssh.confidence == 10
    assert ssh.reason == "syn-ack"

    http = ports[1]
    assert http.product == "nginx"
    assert http.version is None  # not invented

    dns = ports[2]
    assert dns.state == "open|filtered"
    assert dns.protocol == "udp"

    https = ports[3]
    assert https.state == "filtered"
    assert https.service is None

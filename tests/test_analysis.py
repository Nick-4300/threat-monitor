from analysis import assign_risk_level, calculate_risk_score, analyze_logs
from data_sources import load_suricata_log, mock_virustotal


def test_calculate_risk_score():
    score = calculate_risk_score(10.0, 10, 10)
    assert 0.9 <= score <= 1.0
    assert calculate_risk_score(0, 0, 0) == 0.0


def test_assign_risk_level():
    assert assign_risk_level(0.1) == "низкий"
    assert assign_risk_level(0.25) == "средний"
    assert assign_risk_level(0.6) == "высокий"
    assert assign_risk_level(0.8) == "критический"


def test_mock_virustotal_deterministic():
    r1 = mock_virustotal("10.0.0.5")
    r2 = mock_virustotal("10.0.0.5")
    assert r1 == r2
    assert "malicious" in r1


def test_load_suricata_log_missing():
    events = load_suricata_log("/nonexistent/file.log")
    assert events == []


def test_load_suricata_log_valid(tmp_path):
    p = tmp_path / "test.log"
    p.write_text(
        '{"event_type":"alert","src_ip":"1.2.3.4"}\n'
        '{"event_type":"dns","src_ip":"1.2.3.4"}\n',
        encoding="utf-8",
    )
    events = load_suricata_log(str(p))
    assert len(events) == 2


def test_analyze_logs_creates_threats():
    events = [
        {"event_type": "alert", "src_ip": "10.0.0.5", "dest_ip": "8.8.8.8",
         "alert": {"signature": "ET MALWARE C2"}},
        {"event_type": "alert", "src_ip": "10.0.0.5", "dest_ip": "8.8.8.8",
         "alert": {"signature": "ET MALWARE C2"}},
        {"event_type": "dns", "src_ip": "10.0.0.7", "dns": {"query": "example.com"}},
    ] * 6
    threats, ip_freq = analyze_logs(events, cvss_threshold=7.0, dns_threshold=5, api_key=None)
    assert len(threats) >= 1
    for t in threats:
        assert "risk_score" in t
        assert "risk_level" in t

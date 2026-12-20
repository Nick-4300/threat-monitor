import logging
from collections import Counter, defaultdict

from data_sources import query_virustotal

SIGNATURE_CVSS = {
    "ET MALWARE C2": 9.8,
    "ET EXPLOIT": 8.1,
    "ET POLICY Suspicious": 5.0,
    "ET DNS Suspicious": 6.5,
}


def calculate_risk_score(cvss, malicious_count, frequency):
    """
    risk_score = 0.5*(cvss/10) + 0.3*(min(malicious,10)/10) + 0.2*(min(freq,10)/10)
    """
    cvss_norm = min(max(cvss, 0), 10) / 10.0
    malicious_norm = min(max(malicious_count, 0), 10) / 10.0
    freq_norm = min(max(frequency, 0), 10) / 10.0
    return round(0.5 * cvss_norm + 0.3 * malicious_norm + 0.2 * freq_norm, 3)


def assign_risk_level(score):
    if score < 0.25:
        return "низкий"
    if score < 0.5:
        return "средний"
    if score < 0.75:
        return "высокий"
    return "критический"


def analyze_logs(events, cvss_threshold=7.0, dns_threshold=5, api_key=None):
    ip_freq = Counter()
    alerts = []
    dns_events = []

    for e in events:
        src = e.get("src_ip")
        dest = e.get("dest_ip")
        if src:
            ip_freq[src] += 1
        if dest:
            ip_freq[dest] += 1
        if e.get("event_type") == "alert":
            alerts.append(e)
        elif e.get("event_type") == "dns":
            dns_events.append(e)

    dns_freq = Counter(e.get("src_ip") for e in dns_events if e.get("src_ip"))

    vt_cache = {}

    def get_vt(ip):
        if ip not in vt_cache:
            vt_cache[ip] = query_virustotal(ip, api_key)
        return vt_cache[ip]

    threats = []
    alert_groups = defaultdict(list)
    for a in alerts:
        src = a.get("src_ip")
        sig = a.get("alert", {}).get("signature", "unknown")
        alert_groups[(src, sig)].append(a)

    for (src, sig), group in alert_groups.items():
        cvss = SIGNATURE_CVSS.get(sig, 5.0)
        vt = get_vt(src)
        freq = len(group)
        score = calculate_risk_score(cvss, vt["malicious"], freq)
        level = assign_risk_level(score)
        threats.append({
            "type": "alert",
            "ip": src,
            "dest_ip": group[0].get("dest_ip"),
            "signature": sig,
            "cvss": cvss,
            "malicious_count": vt["malicious"],
            "frequency": freq,
            "risk_score": score,
            "risk_level": level,
            "high_cvss": cvss >= cvss_threshold,
        })

    for ip, count in dns_freq.items():
        if count >= dns_threshold:
            vt = get_vt(ip)
            score = calculate_risk_score(5.0, vt["malicious"], count)
            level = assign_risk_level(score)
            threats.append({
                "type": "dns_flood",
                "ip": ip,
                "dest_ip": None,
                "signature": "Suspicious DNS frequency",
                "cvss": 5.0,
                "malicious_count": vt["malicious"],
                "frequency": count,
                "risk_score": score,
                "risk_level": level,
                "high_cvss": False,
            })

    logging.info("Анализ завершён: угроз %d", len(threats))
    return threats, ip_freq
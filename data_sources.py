import hashlib
import json
import logging

import requests


def load_suricata_log(path):
    """Загружает лог Suricata (JSON lines). При ошибках возвращает то, что удалось прочитать."""
    events = []
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError as e:
                    logging.warning("Некорректная строка JSON: %s", e)
    except FileNotFoundError:
        logging.error("Файл лога не найден: %s", path)
    except Exception as e:
        logging.error("Ошибка чтения лога: %s", e)
    return events


def mock_virustotal(ip):
    """Детерминированная имитация ответа VirusTotal для IP."""
    h = int(hashlib.md5(ip.encode()).hexdigest(), 16)
    malicious = h % 5          # 0..4
    suspicious = (h >> 4) % 3  # 0..2
    return {"malicious": malicious, "suspicious": suspicious}


def query_virustotal(ip, api_key=None, timeout=10):
    """Запрос к VirusTotal. При отсутствии ключа или ошибке — имитация."""
    if not api_key:
        logging.warning("API-ключ VirusTotal отсутствует, используется mock для %s", ip)
        return mock_virustotal(ip)

    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": api_key}
    try:
        resp = requests.get(url, headers=headers, timeout=timeout)
        if resp.status_code == 429:
            logging.warning("Превышен лимит запросов VirusTotal (429), используется mock")
            return mock_virustotal(ip)
        resp.raise_for_status()
        data = resp.json()
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        return {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
        }
    except requests.RequestException as e:
        logging.error("Ошибка запроса к VirusTotal: %s", e)
        return mock_virustotal(ip)
import argparse
import logging

from analysis import analyze_logs
from config import get_config
from data_sources import load_suricata_log
from report import plot_risk_levels, plot_top_ips, save_report
from response import respond


def main():
    parser = argparse.ArgumentParser(
        description="Автоматизированный мониторинг и реагирование на угрозы"
    )
    parser.add_argument("--log-file", help="Путь к логу Suricata")
    parser.add_argument("--cvss-threshold", type=float, default=None)
    parser.add_argument("--output-dir", help="Директория для отчётов и графиков")
    parser.add_argument("--format", choices=["json", "csv"])
    parser.add_argument("--vt-api-key", help="API-ключ VirusTotal")
    parser.add_argument("--dns-threshold", type=int, default=None)
    parser.add_argument("--no-plots", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    cfg = get_config(args)
    logging.info("Конфигурация: %s", cfg)

    events = load_suricata_log(cfg["LOG_FILE"])
    if not events:
        logging.warning("События не загружены, анализ невозможен")
        return

    threats, ip_freq = analyze_logs(
        events,
        cvss_threshold=cfg["CVSS_THRESHOLD"],
        dns_threshold=cfg["DNS_THRESHOLD"],
        api_key=cfg["VT_API_KEY"],
    )
    logging.info("Обнаружено угроз: %d", len(threats))

    for t in threats:
        respond(t)

    report_path = save_report(threats, cfg["OUTPUT_DIR"], cfg["FORMAT"])
    logging.info("Отчёт сохранён: %s", report_path)

    if not args.no_plots:
        plot_top_ips(ip_freq, cfg["OUTPUT_DIR"])
        plot_risk_levels(threats, cfg["OUTPUT_DIR"])
        logging.info("Графики сохранены в %s", cfg["OUTPUT_DIR"])


if __name__ == "__main__":
    main()
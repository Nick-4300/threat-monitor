import os


def load_env(path=".env"):
    env = {}
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    env[k.strip()] = v.strip()
    return env


def get_config(args=None):
    env = load_env()
    cfg = {
        "LOG_FILE": env.get("LOG_FILE", "logs/suricata.log"),
        "CVSS_THRESHOLD": float(env.get("CVSS_THRESHOLD", "7.0")),
        "OUTPUT_DIR": env.get("OUTPUT_DIR", "outputs"),
        "FORMAT": env.get("FORMAT", "json"),
        "VT_API_KEY": env.get("VT_API_KEY", ""),
        "DNS_THRESHOLD": int(env.get("DNS_THRESHOLD", "5")),
    }
    if args:
        if args.log_file:
            cfg["LOG_FILE"] = args.log_file
        if args.cvss_threshold is not None:
            cfg["CVSS_THRESHOLD"] = args.cvss_threshold
        if args.output_dir:
            cfg["OUTPUT_DIR"] = args.output_dir
        if args.format:
            cfg["FORMAT"] = args.format
        if args.vt_api_key:
            cfg["VT_API_KEY"] = args.vt_api_key
        if args.dns_threshold is not None:
            cfg["DNS_THRESHOLD"] = args.dns_threshold
    return cfg
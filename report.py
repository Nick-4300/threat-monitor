import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd


def save_report(threats, output_dir, fmt="json"):
    os.makedirs(output_dir, exist_ok=True)
    path = os.path.join(output_dir, f"report.{fmt}")
    if fmt == "json":
        with open(path, "w", encoding="utf-8") as f:
            json.dump(threats, f, ensure_ascii=False, indent=2)
    elif fmt == "csv":
        pd.DataFrame(threats).to_csv(path, index=False, encoding="utf-8")
    return path


def plot_top_ips(ip_freq, output_dir):
    os.makedirs(output_dir, exist_ok=True)
    top = sorted(ip_freq.items(), key=lambda x: x[1], reverse=True)[:5]
    ips = [x[0] for x in top]
    counts = [x[1] for x in top]

    plt.figure(figsize=(8, 5))
    plt.bar(ips, counts, color="steelblue")
    plt.title("Топ-5 IP по количеству событий")
    plt.xlabel("IP-адрес")
    plt.ylabel("Количество событий")
    plt.xticks(rotation=45)
    plt.tight_layout()
    path = os.path.join(output_dir, "top_ips.png")
    plt.savefig(path)
    plt.close()
    return path


def plot_risk_levels(threats, output_dir):
    os.makedirs(output_dir, exist_ok=True)
    levels = ["низкий", "средний", "высокий", "критический"]
    counts = {l: 0 for l in levels}
    for t in threats:
        counts[t["risk_level"]] = counts.get(t["risk_level"], 0) + 1

    colors = ["green", "gold", "orange", "red"]
    plt.figure(figsize=(8, 5))
    plt.bar(levels, [counts[l] for l in levels], color=colors)
    plt.title("Распределение угроз по уровням риска")
    plt.xlabel("Уровень риска")
    plt.ylabel("Количество угроз")
    plt.tight_layout()
    path = os.path.join(output_dir, "risk_levels.png")
    plt.savefig(path)
    plt.close()
    return path
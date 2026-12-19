import argparse
import json
import logging
import os
import sys

import matplotlib.pyplot as plt
import pandas as pd
import requests

# Настраиваем запись событий работы скрипта в журнал и в консоль
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler("monitor.log", encoding="utf-8"),
        logging.StreamHandler(sys.stdout),
    ],
)

# Тестовые данные на случай, если API-ключи не заданы или сервис недоступен
MOCK_VT = {
    "185.220.101.1": {"malicious": 8, "suspicious": 3},
    "198.51.100.44": {"malicious": 19, "suspicious": 5},
    "203.0.113.7": {"malicious": 1, "suspicious": 2},
    "192.0.2.99": {"malicious": 0, "suspicious": 0},
}

MOCK_VULNERS = {
    "nginx 1.18.0": {"cve": "CVE-2021-23017", "cvss": 7.7},
    "log4j 2.14.1": {"cve": "CVE-2021-44228", "cvss": 10.0},
    "openssl 1.1.1k": {"cve": "CVE-2021-3712", "cvss": 5.9},
    "openssh 8.2p1": {"cve": "нет критических", "cvss": 2.1},
}


def load_config(config_path):
    """Читаем настройки из config.json."""
    try:
        with open(config_path, "r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        logging.error(f"Файл настроек {config_path} не найден. Использую значения по умолчанию.")
        return {
            "suricata_log_path": "suricata_logs.json",
            "cvss_threshold": 7.0,
            "timeout_seconds": 5,
            "report_json": "threat_report.json",
            "report_csv": "threat_report.csv",
        }


def load_suricata_logs(path):
    """Загружаем логи Suricata с обработкой ошибок отсутствия или поломки файла."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        logging.info(f"Загружено {len(data)} событий из Suricata ({path})")
        return data
    except FileNotFoundError:
        logging.error(f"Файл логов {path} не найден.")
        return []
    except json.JSONDecodeError:
        logging.error(f"Файл логов {path} повреждён (ошибка формата JSON).")
        return []


def check_ip_virustotal(ip, api_key, timeout=5):
    """Проверяем IP через VirusTotal API (или берём учебный ответ, если ключа нет)."""
    if not api_key:
        return MOCK_VT.get(ip, {"malicious": 0, "suspicious": 0})

    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": api_key}
    try:
        resp = requests.get(url, headers=headers, timeout=timeout)
        if resp.status_code == 429:
            logging.warning(f"VirusTotal: превышен лимит запросов (429) для {ip}. Использую mock-данные.")
            return MOCK_VT.get(ip, {"malicious": 0, "suspicious": 0})
        if resp.status_code == 200:
            stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
            return {"malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0)}
        logging.warning(f"VirusTotal вернул код {resp.status_code} для {ip}.")
    except requests.Timeout:
        logging.error(f"VirusTotal: превышено время ожидания для {ip}.")
    except requests.RequestException as err:
        logging.error(f"VirusTotal: ошибка сети ({err}).")

    return MOCK_VT.get(ip, {"malicious": 0, "suspicious": 0})


def check_service_vulners(service_name, api_key, timeout=5):
    """Проверяем сервис через Vulners API (или берём учебный ответ, если ключа нет)."""
    if not api_key:
        return MOCK_VULNERS.get(service_name, {"cve": "unknown", "cvss": 0.0})

    url = "https://vulners.com/api/v3/search/lucene/"
    payload = {"query": service_name, "apiKey": api_key}
    try:
        resp = requests.post(url, json=payload, timeout=timeout)
        if resp.status_code == 429:
            logging.warning(f"Vulners: превышен лимит запросов (429) для {service_name}.")
            return MOCK_VULNERS.get(service_name, {"cve": "unknown", "cvss": 0.0})
        if resp.status_code == 200:
            docs = resp.json().get("data", {}).get("search", [])
            if docs:
                top = docs[0]["_source"]
                return {"cve": top.get("id", "unknown"), "cvss": float(top.get("cvss", {}).get("score", 0.0))}
    except requests.Timeout:
        logging.error(f"Vulners: превышено время ожидания для {service_name}.")
    except requests.RequestException as err:
        logging.error(f"Vulners: ошибка сети ({err}).")

    return MOCK_VULNERS.get(service_name, {"cve": "unknown", "cvss": 0.0})


def calculate_risk_score(cvss, vt_malicious, event_count):
    """
    Формула оценки риска (0–100):
      - вклад CVSS (0–10) умножаем на 5  -> до 50 баллов
      - вклад VirusTotal (malicious * 2) -> до 30 баллов
      - вклад частоты в логах (count/2)  -> до 20 баллов
    """
    cvss_part = min(cvss * 5, 50)
    vt_part = min(vt_malicious * 2, 30)
    freq_part = min(event_count * 0.5, 20)
    return round(cvss_part + vt_part + freq_part, 1)


def get_risk_level(score):
    """Переводим числовой risk_score в текстовый уровень."""
    if score >= 80:
        return "критический"
    elif score >= 60:
        return "высокий"
    elif score >= 35:
        return "средний"
    return "низкий"


def react_to_threat(row):
    """Реагирование в зависимости от уровня риска."""
    level = row["risk_level"]
    ip = row["src_ip"]
    if level == "критический":
        action = f"БЛОКИРОВКА IP {ip} + уведомление в Telegram/Email"
        logging.warning(f"[РЕАКЦИЯ] {action} (score={row['risk_score']})")
    elif level == "высокий":
        action = f"Отправка уведомления аналитику об IP {ip}"
        logging.warning(f"[РЕАКЦИЯ] {action} (score={row['risk_score']})")
    elif level == "средний":
        action = f"Наблюдение за IP {ip} и запись в журнал"
        logging.info(f"[РЕАКЦИЯ] {action} (score={row['risk_score']})")
    else:
        action = "Записано в журнал (угроза низкая)"
        logging.info(f"[РЕАКЦИЯ] IP {ip}: {action}")
    return action


def build_charts(df):
    """Строим два графика: 1) распределение CVSS-баллов, 2) уровни риска."""
    # График 1: Risk Score по IP-адресам (базовый график)
    plt.figure(figsize=(9, 5))
    plt.bar(df["src_ip"], df["risk_score"], color="steelblue")
    plt.title("Итоговая оценка риска (Risk Score) по IP-адресам")
    plt.xlabel("IP-адрес источника")
    plt.ylabel("Risk Score (0–100)")
    plt.ylim(0, 105)
    plt.tight_layout()
    plt.savefig("threat_scores.png", dpi=150)
    plt.close()

    # График 2: Распределение угроз по уровням риска (для блока А)
    order = ["низкий", "средний", "высокий", "критический"]
    counts = df["risk_level"].value_counts().reindex(order, fill_value=0)
    colors = ["green", "gold", "orange", "red"]

    plt.figure(figsize=(8, 5))
    plt.bar(counts.index, counts.values, color=colors)
    plt.title("Распределение угроз по уровням риска")
    plt.xlabel("Уровень риска")
    plt.ylabel("Количество угроз")
    plt.tight_layout()
    plt.savefig("risk_levels.png", dpi=150)
    plt.close()
    logging.info("Графики сохранены: threat_scores.png и risk_levels.png")


def main():
    parser = argparse.ArgumentParser(description="Мониторинг и реагирование на угрозы ИБ")
    parser.add_argument("--config", default="config.json", help="Путь к файлу config.json")
    parser.add_argument("--logs", help="Путь к файлу логов Suricata")
    parser.add_argument("--cvss-min", type=float, help="Порог CVSS")
    parser.add_argument("--format", choices=["json", "csv", "both"], default="both", help="Формат отчёта")
    args = parser.parse_args()

    cfg = load_config(args.config)
    log_path = args.logs or cfg.get("suricata_log_path", "suricata_logs.json")
    timeout = cfg.get("timeout_seconds", 5)

    # Ключи берём только из переменных окружения (в коде их нет)
    vt_key = os.getenv("VT_API_KEY", "").strip()
    vulners_key = os.getenv("VULNERS_API_KEY", "").strip()

    events = load_suricata_logs(log_path)
    if not events:
        logging.warning("Нет событий для анализа. Завершаем работу без ошибок.")
        return

    results = []
    for ev in events:
        ip = ev["src_ip"]
        service = ev["service"]

        # Корреляция: обогащаем событие Suricata данными из VirusTotal и Vulners
        vt_info = check_ip_virustotal(ip, vt_key, timeout)
        vuln_info = check_service_vulners(service, vulners_key, timeout)

        score = calculate_risk_score(vuln_info["cvss"], vt_info["malicious"], ev["count"])
        level = get_risk_level(score)

        row = {
            "src_ip": ip,
            "service": service,
            "alert": ev["alert"],
            "event_count": ev["count"],
            "vt_malicious": vt_info["malicious"],
            "cve": vuln_info["cve"],
            "cvss": vuln_info["cvss"],
            "risk_score": score,
            "risk_level": level,
        }
        row["action"] = react_to_threat(row)
        results.append(row)

    df = pd.DataFrame(results).sort_values(by="risk_score", ascending=False)

    # Сохраняем отчёты
    if args.format in ("json", "both"):
        df.to_json(cfg["report_json"], orient="records", force_ascii=False, indent=2)
        logging.info(f"Отчёт JSON сохранён в {cfg['report_json']}")
    if args.format in ("csv", "both"):
        df.to_csv(cfg["report_csv"], index=False, encoding="utf-8")
        logging.info(f"Отчёт CSV сохранён в {cfg['report_csv']}")

    build_charts(df)
    logging.info("Анализ успешно завершён.")


if __name__ == "__main__":
    main()

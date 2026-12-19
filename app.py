import os
import subprocess
import gradio as gr
import pandas as pd


def run_monitoring(log_file, cvss_min, report_format):
    """Запускает наш скрипт monitor_threats.py и возвращает результаты в веб-интерфейс."""
    log_path = log_file.name if log_file is not None else "suricata_logs.json"

    cmd = [
        "python3", "monitor_threats.py",
        "--config", "config.json",
        "--logs", log_path,
        "--cvss-min", str(cvss_min),
        "--format", report_format,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)

    # Собираем вывод консоли и журнал реагирования
    console_text = (proc.stdout or "") + "\n" + (proc.stderr or "")

    # Загружаем готовый отчёт в таблицу
    if os.path.exists("threat_report.csv"):
        df = pd.read_csv("threat_report.csv")
    else:
        df = pd.DataFrame()

    # Читаем JSON-отчёт для предпросмотра
    json_preview = ""
    if os.path.exists("threat_report.json"):
        with open("threat_report.json", "r", encoding="utf-8") as f:
            json_preview = f.read()

    score_img = "threat_scores.png" if os.path.exists("threat_scores.png") else None
    levels_img = "risk_levels.png" if os.path.exists("risk_levels.png") else None
    files_to_download = [
        p for p in ["threat_report.json", "threat_report.csv", "threat_scores.png", "risk_levels.png", "monitor.log"]
        if os.path.exists(p)
    ]

    return df, score_img, levels_img, console_text.strip(), json_preview, files_to_download


def run_unit_tests():
    """Запускает автотесты unittest из test_monitor.py."""
    proc = subprocess.run(
        ["python3", "-m", "unittest", "test_monitor.py", "-v"],
        capture_output=True,
        text=True,
    )
    return (proc.stdout or "") + "\n" + (proc.stderr or "")


with gr.Blocks(title="Мониторинг и реагирование на угрозы ИБ", theme=gr.themes.Soft()) as demo:
    gr.Markdown(
        "# Автоматизированный мониторинг и реагирование на угрозы\n"
        "Веб-оболочка для запуска анализа логов **Suricata**, корреляции с **VirusTotal** и **Vulners**, "
        "оценки риска (Блок А) и проверки автотестами (Блок Б)."
    )

    with gr.Tab("Анализ угроз и отчёт"):
        with gr.Row():
            log_input = gr.File(
                label="Лог Suricata (.json) — оставьте пустым для учебного suricata_logs.json",
                file_types=[".json"],
            )
            with gr.Column():
                cvss_slider = gr.Slider(
                    minimum=0.0, maximum=10.0, value=7.0, step=0.1,
                    label="Порог CVSS (--cvss-min)"
                )
                fmt_radio = gr.Radio(
                    choices=["both", "json", "csv"], value="both",
                    label="Формат отчёта (--format)"
                )
                run_btn = gr.Button("Запустить мониторинг угроз (нажми меня)", variant="primary")

        gr.Markdown("### Таблица угроз (корреляция Suricata + VirusTotal + Vulners)")
        result_table = gr.Dataframe(label="Итоговый отчёт (threat_report.csv)")

        with gr.Row():
            chart_scores = gr.Image(label="Risk Score по IP-адресам (threat_scores.png)", type="filepath")
            chart_levels = gr.Image(label="Распределение по уровням риска (risk_levels.png)", type="filepath")

        with gr.Accordion("Журнал реагирования и вывод скрипта (logging)", open=True):
            console_out = gr.Textbox(lines=10, label="Консоль и реакции")

        with gr.Accordion("Предпросмотр threat_report.json", open=False):
            json_out = gr.Code(language="json", label="JSON-отчёт")

        download_files = gr.File(label="Скачать готовые файлы отчётов и графиков")

        run_btn.click(
            fn=run_monitoring,
            inputs=[log_input, cvss_slider, fmt_radio],
            outputs=[result_table, chart_scores, chart_levels, console_out, json_out, download_files],
        )

    with gr.Tab("Автотесты (Блок Б)"):
        gr.Markdown("Запуск набора из 4 автотестов `unittest` (`test_monitor.py`).")
        test_btn = gr.Button("Запустить автотесты", variant="secondary")
        test_out = gr.Textbox(lines=10, label="Результат unittest")
        test_btn.click(fn=run_unit_tests, inputs=[], outputs=[test_out])

    with gr.Tab("Описание и формула риска (Блок А)"):
        gr.Markdown(
            "### Формула оценки риска (0–100)\n"
            "`risk_score = min(CVSS * 5, 50) + min(VT_malicious * 2, 30) + min(event_count * 0.5, 20)`\n\n"
            "### Уровни риска и реакция\n"
            "- **Критический (80–100):** имитация блокировки IP + уведомление в Telegram/Email\n"
            "- **Высокий (60–79):** уведомление аналитику\n"
            "- **Средний (35–59):** наблюдение и запись в журнал\n"
            "- **Низкий (< 35):** запись в журнал\n\n"
            "### Примеры команд для CLI\n"
            "```bash\n"
            "python3 monitor_threats.py --config config.json --logs suricata_logs.json --format both\n"
            "python3 -m unittest test_monitor.py -v\n"
            "```"
        )

if __name__ == "__main__":
    demo.launch(share=True)

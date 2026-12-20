# Автоматизированный мониторинг и реагирование на угрозы

## Описание
Скрипт собирает данные из логов Suricata (JSON lines) и проверяет IP-адреса через API VirusTotal (при отсутствии ключа используется детерминированная имитация). Далее выполняется анализ, расчёт риска, реагирование, сохранение отчёта и построение графиков.

## Установка
pip install -r requirements.txt

## Запуск
python main.py
python main.py --log-file logs/suricata.log --format csv --output-dir outputs_csv

## Результаты
- outputs/report.json (или .csv)
- outputs/top_ips.png
- outputs/risk_levels.png

## Задание повышенной сложности
- **Блок А**: корреляция IP из логов с VirusTotal, расчёт risk score, уровни риска, дифференцированное реагирование, график risk_levels.png.
- **Блок Б**: настройки в .env (в репо только .env.example), argparse, обработка ошибок, logging, тесты pytest.

## Формула риска (блок А)
risk_score = 0.5*(cvss/10) + 0.3*(min(malicious_count,10)/10) + 0.2*(min(frequency,10)/10)
Уровни: <0.25 низкий, 0.25–0.49 средний, 0.5–0.74 высокий, ≥0.75 критический.

## Тесты
python -m pytest

### Итоговое домашнее задание. Демяник Н.В. МКБ261

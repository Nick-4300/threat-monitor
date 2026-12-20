import logging


def respond(threat):
    """Реагирование в зависимости от уровня риска."""
    level = threat["risk_level"]
    ip = threat["ip"]
    sig = threat["signature"]
    score = threat["risk_score"]

    if level == "критический":
        msg = f"[БЛОКИРОВКА] IP {ip} заблокирован. Угроза: {sig}, риск {score}"
        print(msg)
        logging.warning(msg)
        action = "blocked"
    elif level == "высокий":
        msg = f"[УВЕДОМЛЕНИЕ] IP {ip} — высокий риск. Угроза: {sig}, риск {score}"
        print(msg)
        logging.warning(msg)
        action = "notified"
    else:
        msg = f"[ЖУРНАЛ] IP {ip} — уровень {level}. Угроза: {sig}, риск {score}"
        logging.info(msg)
        action = "logged"

    threat["action"] = action
    return action
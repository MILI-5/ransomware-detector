import smtplib
from email.mime.text import MIMEText
import requests
import logging

# ==========================
# Email Alert Configuration
# ==========================
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587
EMAIL_USER = "your_email@gmail.com"      # ⚠️ Replace
EMAIL_PASS = "your_app_password"         # ⚠️ Use App Password for Gmail
EMAIL_TO   = "security_team@example.com" # Recipient

# ==========================
# Slack Alert Configuration
# ==========================
SLACK_WEBHOOK_URL = "https://hooks.slack.com/services/xxxx/yyyy/zzzz"  # ⚠️ Replace

def send_email_alert(subject, body):
    """Send an email alert via SMTP"""
    try:
        msg = MIMEText(body)
        msg["Subject"] = subject
        msg["From"] = EMAIL_USER
        msg["To"] = EMAIL_TO

        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
            server.starttls()
            server.login(EMAIL_USER, EMAIL_PASS)
            server.sendmail(EMAIL_USER, EMAIL_TO, msg.as_string())

        logging.info("📧 Email alert sent successfully")
    except Exception as e:
        logging.error(f"❌ Failed to send email alert: {e}")

def send_slack_alert(message):
    """Send an alert message to Slack"""
    try:
        payload = {"text": message}
        response = requests.post(SLACK_WEBHOOK_URL, json=payload)
        if response.status_code == 200:
            logging.info("💬 Slack alert sent successfully")
        else:
            logging.error(f"❌ Slack alert failed: {response.text}")
    except Exception as e:
        logging.error(f"❌ Error sending Slack alert: {e}")

def alert(subject, message):
    """Send both email & Slack alerts"""
    logging.warning(f"⚠️ ALERT: {subject} - {message}")
    send_email_alert(subject, message)
    send_slack_alert(f"{subject}: {message}")

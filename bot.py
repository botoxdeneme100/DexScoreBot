import os
from dotenv import load_dotenv
import requests

load_dotenv()

TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()

def telegram_gonder(mesaj: str) -> None:
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        raise ValueError("TELEGRAM_BOT_TOKEN veya TELEGRAM_CHAT_ID eksik.")
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    yanit = requests.post(
        url,
        json={"chat_id": TELEGRAM_CHAT_ID, "text": mesaj, "disable_web_page_preview": True},
        timeout=10,
    )
    yanit.raise_for_status()

if __name__ == "__main__":
    telegram_gonder("✅ DexScoreBot bağlandı! Aşama 1 tamam.")
    print("Mesaj gonderildi.")

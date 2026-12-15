import os
import time
from typing import Any, Dict, List, Union
from dotenv import load_dotenv
import requests

load_dotenv()

TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()
TIMEOUT = 10
HEADERS = {"Accept": "application/json", "User-Agent": "DexScoreBot/1.0"}


def _cozumlenen_chat_id(ham_id: str) -> Union[int, str]:
    temiz = ham_id.strip()
    if temiz.lstrip("-").isdigit():
        return int(temiz)
    return temiz


def telegram_gonder(mesaj: str) -> None:
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        raise ValueError("TELEGRAM_BOT_TOKEN veya TELEGRAM_CHAT_ID eksik.")

    metin = (mesaj or "").strip() or "ℹ️ Gönderilecek mesaj içeriği boştu."
    chat_id = _cozumlenen_chat_id(TELEGRAM_CHAT_ID)
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"

    yanit = requests.post(
        url,
        json={
            "chat_id": chat_id,
            "text": metin,
            "disable_web_page_preview": True,
        },
        timeout=TIMEOUT,
    )

    if not yanit.ok:
        print(f"TELEGRAM HATA DETAYI ({yanit.status_code}): {yanit.text}")

    yanit.raise_for_status()


def dex_puani_hesapla(pair: Dict[str, Any]) -> float:
    likidite = float((pair.get("liquidity") or {}).get("usd") or 0)
    hacim_24s = float((pair.get("volume") or {}).get("h24") or 0)

    puan = 40.0
    if likidite >= 50000:
        puan += 30
    elif likidite >= 10000:
        puan += 15

    if hacim_24s >= 100000:
        puan += 30
    elif hacim_24s >= 20000:
        puan += 15

    return min(100.0, puan)


def yeni_coinleri_getir(adet: int = 5) -> List[Dict[str, Any]]:
    profiller = requests.get(
        "https://api.dexscreener.com/token-profiles/latest/v1",
        headers=HEADERS,
        timeout=TIMEOUT,
    ).json()

    if not isinstance(profiller, list):
        return []

    bulunanlar: List[Dict[str, Any]] = []
    gorulen = set()

    for item in profiller:
        chain = str(item.get("chainId", "")).lower().strip()
        adres = str(item.get("tokenAddress", "")).strip()
        if not chain or not adres:
            continue

        anahtar = f"{chain}:{adres.lower()}"
        if anahtar in gorulen:
            continue
        gorulen.add(anahtar)

        try:
            pairs_veri = requests.get(
                f"https://api.dexscreener.com/token-pairs/v1/{chain}/{adres}",
                headers=HEADERS,
                timeout=TIMEOUT,
            ).json()
            pairs = pairs_veri if isinstance(pairs_veri, list) else (pairs_veri.get("pairs") or [])
            if not pairs:
                continue

            en_iyi_havuz = max(
                pairs,
                key=lambda p: float((p.get("liquidity") or {}).get("usd") or 0),
            )
            sembol = (en_iyi_havuz.get("baseToken") or {}).get("symbol") or adres[:6]
            likidite = float((en_iyi_havuz.get("liquidity") or {}).get("usd") or 0)
            puan = dex_puani_hesapla(en_iyi_havuz)

            bulunanlar.append({
                "sembol": sembol,
                "chain": chain,
                "adres": adres,
                "likidite": likidite,
                "dex_puan": puan,
            })
        except Exception:
            continue

        if len(bulunanlar) >= adet:
            break
        time.sleep(0.25)

    return bulunanlar


if __name__ == "__main__":
    coinler = yeni_coinleri_getir(adet=5)
    if not coinler:
        telegram_gonder("ℹ️ Şu an kriterlere uyan yeni coin bulunamadı.")
    else:
        satirlar = ["🆕 DEX Screener Yeni Coin Puanları:"]
        for c in coinler:
            satirlar.append(
                f"• {c['sembol']} ({c['chain']}) | DEX Puan: {c['dex_puan']}/100 | "
                f"Lik: ${c['likidite']:,.0f}\n  {c['adres']}"
            )
        telegram_gonder("\n".join(satirlar))
    print("Aşama 2 tamamlandı.")

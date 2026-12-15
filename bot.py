import os
import time
from typing import Any, Dict, List, Tuple, Union
from dotenv import load_dotenv
import requests

load_dotenv()

TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()
GOPLUS_API_KEY = os.getenv("GOPLUS_API_KEY", "").strip()

TIMEOUT = 10
HEADERS = {"Accept": "application/json", "User-Agent": "DexScoreBot/2.1"}

EVM_CHAIN_IDS: Dict[str, str] = {
    "ethereum": "1",
    "eth": "1",
    "bsc": "56",
    "polygon": "137",
    "arbitrum": "42161",
    "base": "8453",
    "avalanche": "43114",
    "optimism": "10",
}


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


def honeypot_sorgula(chain: str, adres: str) -> Dict[str, Any]:
    chain_id = EVM_CHAIN_IDS.get(chain.lower())
    if not chain_id or not adres.startswith("0x"):
        return {"kontrol_edildi": False, "is_honeypot": False}

    try:
        resp = requests.get(
            "https://api.honeypot.is/v2/IsHoneypot",
            params={"address": adres, "chainID": chain_id},
            headers=HEADERS,
            timeout=TIMEOUT,
        )
        if not resp.ok:
            return {"kontrol_edildi": False, "is_honeypot": False}

        data = resp.json() or {}
        hp_res = data.get("honeypotResult") or {}
        return {
            "kontrol_edildi": True,
            "is_honeypot": bool(hp_res.get("isHoneypot", False)),
        }
    except Exception:
        return {"kontrol_edildi": False, "is_honeypot": False}


def goplus_sorgula(chain: str, adres: str) -> Dict[str, Any]:
    headers = dict(HEADERS)
    if GOPLUS_API_KEY:
        headers["Authorization"] = f"Bearer {GOPLUS_API_KEY}"

    try:
        if chain.lower() == "solana":
            resp = requests.get(
                "https://api.gopluslabs.io/api/v1/solana/token_security",
                params={"contract_addresses": adres},
                headers=headers,
                timeout=TIMEOUT,
            )
            if not resp.ok:
                return {"kontrol_edildi": False, "is_honeypot": False, "bayraklar": []}

            result_map = (resp.json() or {}).get("result") or {}
            token_info = result_map.get(adres) or result_map.get(adres.lower()) or {}
            if not token_info:
                return {"kontrol_edildi": False, "is_honeypot": False, "bayraklar": []}

            bayraklar: List[str] = []
            if str((token_info.get("mintable") or {}).get("status", "0")) == "1":
                bayraklar.append("Mint Açık")
            if str((token_info.get("freezeable") or {}).get("status", "0")) == "1":
                bayraklar.append("Freeze Yetkisi")

            return {
                "kontrol_edildi": True,
                "is_honeypot": False,
                "bayraklar": bayraklar,
            }

        chain_id = EVM_CHAIN_IDS.get(chain.lower())
        if not chain_id or not adres.startswith("0x"):
            return {"kontrol_edildi": False, "is_honeypot": False, "bayraklar": []}

        resp = requests.get(
            f"https://api.gopluslabs.io/api/v1/token_security/{chain_id}",
            params={"contract_addresses": adres.lower()},
            headers=headers,
            timeout=TIMEOUT,
        )
        if not resp.ok:
            return {"kontrol_edildi": False, "is_honeypot": False, "bayraklar": []}

        result_map = (resp.json() or {}).get("result") or {}
        token_info = result_map.get(adres.lower()) or result_map.get(adres) or {}
        if not token_info:
            return {"kontrol_edildi": False, "is_honeypot": False, "bayraklar": []}

        bayraklar = []
        is_hp = str(token_info.get("is_honeypot", "0")) == "1"
        if is_hp:
            bayraklar.append("Honeypot")
        if str(token_info.get("is_mintable", "0")) == "1":
            bayraklar.append("Mint Açık")
        if str(token_info.get("is_proxy", "0")) == "1":
            bayraklar.append("Proxy")
        if str(token_info.get("is_blacklisted", "0")) == "1":
            bayraklar.append("Blacklist")
        if str(token_info.get("can_take_back_ownership", "0")) == "1":
            bayraklar.append("Sahiplik Geri Alınabilir")

        return {
            "kontrol_edildi": True,
            "is_honeypot": is_hp,
            "bayraklar": bayraklar,
        }
    except Exception:
        return {"kontrol_edildi": False, "is_honeypot": False, "bayraklar": []}


def ucretsiz_puan_hesapla(
    pair: Dict[str, Any],
    hp_info: Dict[str, Any],
    gp_info: Dict[str, Any],
) -> Tuple[float, str, List[str]]:
    likidite = float((pair.get("liquidity") or {}).get("usd") or 0)
    hacim_24s = float((pair.get("volume") or {}).get("h24") or 0)

    puan = 0.0
    kaynaklar = ["DEXScreener"]
    uyarilar: List[str] = list(gp_info.get("bayraklar") or [])

    # Likidite (25)
    if likidite >= 50000:
        puan += 25.0
    elif likidite >= 10000:
        puan += 15.0
    else:
        puan += 5.0

    # 24s Hacim (25)
    if hacim_24s >= 100000:
        puan += 25.0
    elif hacim_24s >= 20000:
        puan += 15.0
    else:
        puan += 5.0

    # Honeypot kontrolü (30)
    honeypot_var = bool(hp_info.get("is_honeypot")) or bool(gp_info.get("is_honeypot"))
    if hp_info.get("kontrol_edildi"):
        kaynaklar.append("Honeypot.is")

    if honeypot_var:
        puan = min(puan, 20.0)
        if "Honeypot" not in uyarilar:
            uyarilar.insert(0, "HONEYPOT")
    else:
        puan += 30.0 if (hp_info.get("kontrol_edildi") or gp_info.get("kontrol_edildi")) else 15.0

    # Sözleşme / yetki riski (20)
    if gp_info.get("kontrol_edildi"):
        kaynaklar.append("GoPlus")
        ceza = min(20.0, len(uyarilar) * 7.5)
        puan += max(0.0, 20.0 - ceza)
    else:
        puan += 10.0

    toplam = round(max(0.0, min(100.0, puan)), 1)
    return toplam, "+".join(kaynaklar), uyarilar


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

            hp_info = honeypot_sorgula(chain, adres)
            gp_info = goplus_sorgula(chain, adres)
            puan, kaynak_ozeti, uyarilar = ucretsiz_puan_hesapla(en_iyi_havuz, hp_info, gp_info)

            bulunanlar.append({
                "sembol": sembol,
                "chain": chain,
                "adres": adres,
                "likidite": likidite,
                "dex_puan": puan,
                "kaynaklar": kaynak_ozeti,
                "uyarilar": uyarilar,
            })
        except Exception:
            continue

        if len(bulunanlar) >= adet:
            break
        time.sleep(0.35)

    return bulunanlar


if __name__ == "__main__":
    coinler = yeni_coinleri_getir(adet=5)
    if not coinler:
        telegram_gonder("ℹ️ Şu an kriterlere uyan yeni coin bulunamadı.")
    else:
        satirlar = ["🛡️ Ücretsiz Kaynaklı DEX Puan Raporu:"]
        for c in coinler:
            uyari_metni = f" | ⚠️ {', '.join(c['uyarilar'])}" if c["uyarilar"] else " | ✅ Kritik Uyarı Yok"
            satirlar.append(
                f"• {c['sembol']} ({c['chain']}) | Puan: {c['dex_puan']}/100 | "
                f"Lik: ${c['likidite']:,.0f} | [{c['kaynaklar']}]{uyari_metni}\n  {c['adres']}"
            )
        telegram_gonder("\n".join(satirlar))
    print("Ücretsiz kaynaklı tarama tamamlandı.")

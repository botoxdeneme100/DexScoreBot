import hashlib
import json
import os
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

# Ortam degiskenleri
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()
GOPLUS_APP_KEY = os.getenv("GOPLUS_APP_KEY", "").strip()
GOPLUS_APP_SECRET = os.getenv("GOPLUS_APP_SECRET", "").strip()
SOLSNIFFER_API_KEY = os.getenv("SOLSNIFFER_API_KEY", "").strip()
CYBERSCOPE_API_KEY = os.getenv("CYBERSCOPE_API_KEY", "").strip()
SEEN_TOKENS_FILE = os.getenv("SEEN_TOKENS_FILE", "gorulen_tokenler.json").strip()

# Tarama ve puanlama sabitleri
MIN_LIQUIDITY_USD = 10000.0
MIN_ALERT_SCORE = 80
CRITICAL_RISK_CEILING = 79
MAX_CANDIDATES_PER_RUN = 35
MAX_SOLSNIFFER_CALLS_PER_RUN = 5

DEXSCREENER_SEARCH_TERMS = [
    "solana",
    "base",
    "ethereum",
    "bsc",
    "arbitrum",
]

EVM_CHAIN_IDS = {
    "ethereum": "1",
    "bsc": "56",
    "base": "8453",
    "arbitrum": "42161",
    "polygon": "137",
    "avalanche": "43114",
    "optimism": "10",
}

CYBERSCOPE_CHAIN_MAP = {
    "ethereum": "eth",
    "bsc": "bsc",
    "base": "base",
    "arbitrum": "arbitrum",
    "polygon": "matic",
    "avalanche": "avalanche",
    "optimism": "optimism",
}

GOPLUS_TOKEN_PATH_MAP = {
    "ethereum": "1",
    "bsc": "56",
    "base": "8453",
    "arbitrum": "42161",
    "polygon": "137",
    "avalanche": "43114",
    "optimism": "10",
    "solana": "solana",
}

_GOPLUS_TOKEN_CACHE: dict[str, Any] = {"token": "", "expires_at": 0.0}


def log(msg: str) -> None:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    print(f"[{now}] {msg}", flush=True)


def build_isthiscoinascam_url(sembol: str, adres: str) -> str:
    sorgu = (sembol or "").strip()
    if not sorgu or sorgu.upper() == "TOKEN":
        sorgu = adres.strip()
    encoded = urllib.parse.quote(sorgu)
    return f"https://isthiscoinascam.com/?q={encoded}"


def load_seen_tokens(path_str: str) -> set[str]:
    path = Path(path_str)
    if not path.exists():
        return set()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, list):
            return {str(x) for x in raw}
        if isinstance(raw, dict) and isinstance(raw.get("seen"), list):
            return {str(x) for x in raw["seen"]}
    except Exception as exc:
        log(f"Gorulen token dosyasi okunamadi ({path_str}): {exc}")
    return set()


def save_seen_tokens(path_str: str, seen: set[str]) -> None:
    path = Path(path_str)
    try:
        trimmed = sorted(seen)[-5000:]
        path.write_text(json.dumps(trimmed, indent=2), encoding="utf-8")
    except Exception as exc:
        log(f"Gorulen token dosyasi kaydedilemedi ({path_str}): {exc}")


def fetch_dexscreener_candidates(limit_per_query: int = 15) -> list[dict[str, Any]]:
    adaylar: list[dict[str, Any]] = []
    seen_pairs: set[str] = set()

    for term in DEXSCREENER_SEARCH_TERMS:
        url = "https://api.dexscreener.com/latest/dex/search"
        try:
            resp = requests.get(url, params={"q": term}, timeout=12)
            if resp.status_code != 200:
                log(f"DexScreener arama hatasi ({term}): HTTP {resp.status_code}")
                continue

            payload = resp.json() if resp.text else {}
            pairs = payload.get("pairs") or []
            if not isinstance(pairs, list):
                continue

            count_for_term = 0
            for pair in pairs:
                if not isinstance(pair, dict):
                    continue
                chain_id = str(pair.get("chainId") or "").lower().strip()
                base_token = pair.get("baseToken") or {}
                address = str(base_token.get("address") or "").strip()
                pair_address = str(pair.get("pairAddress") or "").strip()

                if not chain_id or not address:
                    continue

                if chain_id != "solana" and chain_id not in EVM_CHAIN_IDS:
                    continue

                unique_key = f"{chain_id}:{address.lower()}"
                if unique_key in seen_pairs:
                    continue

                liquidity_obj = pair.get("liquidity") or {}
                liquidity_usd = float(liquidity_obj.get("usd") or 0.0)
                if liquidity_usd < MIN_LIQUIDITY_USD:
                    continue

                seen_pairs.add(unique_key)
                adaylar.append(
                    {
                        "key": unique_key,
                        "zincir": chain_id,
                        "adres": address,
                        "pair_address": pair_address,
                        "sembol": str(base_token.get("symbol") or "TOKEN").strip(),
                        "ad": str(base_token.get("name") or "").strip(),
                        "likidite_usd": liquidity_usd,
                        "fiyat_usd": pair.get("priceUsd"),
                        "hacim_24s": float((pair.get("volume") or {}).get("h24") or 0.0),
                        "url": str(pair.get("url") or "").strip(),
                    }
                )
                count_for_term += 1
                if count_for_term >= limit_per_query:
                    break

        except Exception as exc:
            log(f"DexScreener istisna ({term}): {exc}")

    return adaylar[:MAX_CANDIDATES_PER_RUN]


def honeypot_sorgula(zincir: str, adres: str, timeout: int = 10) -> dict[str, Any]:
    """EVM tokenleri icin Honeypot.is simülasyon kontrolu."""
    sonuc: dict[str, Any] = {
        "ok": False,
        "is_honeypot": False,
        "zero_tax": True,
        "ceza": 0,
        "kritik_risk": False,
        "uyarilar": [],
    }

    chain_id = EVM_CHAIN_IDS.get(zincir.lower())
    if not chain_id:
        return sonuc

    url = "https://api.honeypot.is/v2/IsHoneypot"
    params = {"address": adres, "chainID": chain_id}

    try:
        resp = requests.get(url, params=params, timeout=timeout)
        if resp.status_code != 200:
            sonuc["uyarilar"].append(f"Honeypot HTTP {resp.status_code}")
            return sonuc

        data = resp.json() if resp.text else {}
        sim_success = bool(data.get("simulationSuccess", False))
        hp_result = data.get("honeypotResult") or {}
        is_hp = bool(hp_result.get("isHoneypot", False))

        buy_tax = float((data.get("simulationResult") or {}).get("buyTax") or 0.0)
        sell_tax = float((data.get("simulationResult") or {}).get("sellTax") or 0.0)

        sonuc["ok"] = True
        sonuc["is_honeypot"] = is_hp

        if not sim_success:
            sonuc["kritik_risk"] = True
            sonuc["ceza"] += 30
            sonuc["uyarilar"].append("Honeypot simülasyonu basarisiz")

        if is_hp:
            sonuc["kritik_risk"] = True
            sonuc["ceza"] += 50
            reason = hp_result.get("honeypotReason") or "Honeypot tespit edildi"
            sonuc["uyarilar"].append(f"Honeypot: {reason}")

        if buy_tax > 0 or sell_tax > 0:
            sonuc["zero_tax"] = False
            sonuc["ceza"] += 40
            sonuc["uyarilar"].append(f"Vergi sifir degil (Alis: {buy_tax}%, Satis: {sell_tax}%)")

        return sonuc

    except Exception as exc:
        sonuc["uyarilar"].append(f"Honeypot hata: {exc}")
        return sonuc


def _get_goplus_access_token(timeout: int = 10) -> str:
    if not GOPLUS_APP_KEY or not GOPLUS_APP_SECRET:
        return ""

    now = time.time()
    if _GOPLUS_TOKEN_CACHE["token"] and now < float(_GOPLUS_TOKEN_CACHE["expires_at"]) - 30:
        return str(_GOPLUS_TOKEN_CACHE["token"])

    ts = str(int(now))
    sign_raw = f"{GOPLUS_APP_KEY}{ts}{GOPLUS_APP_SECRET}".encode("utf-8")
    sign = hashlib.sha256(sign_raw).hexdigest()

    try:
        resp = requests.post(
            "https://api.gopluslabs.io/api/v1/token",
            json={"app_key": GOPLUS_APP_KEY, "time": ts, "sign": sign},
            timeout=timeout,
        )
        if resp.status_code == 200:
            body = resp.json() if resp.text else {}
            result = body.get("result") or {}
            token = str(result.get("access_token") or "").strip()
            expires_in = int(result.get("expires_in") or 3600)
            if token:
                _GOPLUS_TOKEN_CACHE["token"] = token
                _GOPLUS_TOKEN_CACHE["expires_at"] = now + expires_in
                return token
    except Exception as exc:
        log(f"GoPlus token alma hatasi: {exc}")

    return ""


def goplus_sorgula(zincir: str, adres: str, timeout: int = 10) -> dict[str, Any]:
    """EVM ve Solana tokenleri icin GoPlus güvenlik kontrolu."""
    sonuc: dict[str, Any] = {
        "ok": False,
        "zero_tax": True,
        "ceza": 0,
        "kritik_risk": False,
        "uyarilar": [],
    }

    chain_path = GOPLUS_TOKEN_PATH_MAP.get(zincir.lower())
    if not chain_path:
        return sonuc

    url = f"https://api.gopluslabs.io/api/v1/token_security/{chain_path}"
    params = {"contract_addresses": adres}
    headers: dict[str, str] = {"Accept": "application/json"}

    access_token = _get_goplus_access_token(timeout=timeout)
    if access_token:
        headers["Authorization"] = access_token

    try:
        resp = requests.get(url, params=params, headers=headers, timeout=timeout)
        if resp.status_code != 200:
            sonuc["uyarilar"].append(f"GoPlus HTTP {resp.status_code}")
            return sonuc

        body = resp.json() if resp.text else {}
        result_map = body.get("result") or {}
        info = result_map.get(adres.lower()) or result_map.get(adres)

        if not isinstance(info, dict):
            sonuc["uyarilar"].append("GoPlus token verisi bulunamadi")
            return sonuc

        sonuc["ok"] = True

        if str(info.get("is_honeypot", "0")) == "1":
            sonuc["kritik_risk"] = True
            sonuc["ceza"] += 50
            sonuc["uyarilar"].append("GoPlus honeypot isaretli")

        if str(info.get("cannot_sell_all", "0")) == "1":
            sonuc["kritik_risk"] = True
            sonuc["ceza"] += 40
            sonuc["uyarilar"].append("GoPlus tumunu satma engeli")

        buy_tax_raw = info.get("buy_tax")
        sell_tax_raw = info.get("sell_tax")
        if buy_tax_raw is not None or sell_tax_raw is not None:
            b_tax = float(buy_tax_raw or 0.0)
            s_tax = float(sell_tax_raw or 0.0)
            if b_tax > 0 or s_tax > 0:
                sonuc["zero_tax"] = False
                sonuc["ceza"] += 40
                sonuc["uyarilar"].append(f"GoPlus vergi > 0 ({b_tax}/{s_tax})")

        if str(info.get("is_mintable", "0")) == "1":
            sonuc["ceza"] += 15
            sonuc["uyarilar"].append("GoPlus mint yetkisi aktif")

        if str(info.get("is_blacklisted", "0")) == "1":
            sonuc["ceza"] += 10
            sonuc["uyarilar"].append("GoPlus kara liste fonksiyonu var")

        mintable_sol = info.get("mintable")
        if isinstance(mintable_sol, dict) and str(mintable_sol.get("status", "0")) == "1":
            sonuc["ceza"] += 15
            sonuc["uyarilar"].append("GoPlus Solana mint yetkisi acik")

        freeze_sol = info.get("freezeable")
        if isinstance(freeze_sol, dict) and str(freeze_sol.get("status", "0")) == "1":
            sonuc["kritik_risk"] = True
            sonuc["ceza"] += 25
            sonuc["uyarilar"].append("GoPlus Solana freeze yetkisi acik")

        return sonuc

    except Exception as exc:
        sonuc["uyarilar"].append(f"GoPlus hata: {exc}")
        return sonuc


def rugcheck_sorgula(zincir: str, adres: str, timeout: int = 10) -> dict[str, Any]:
    """Solana tokenleri icin RugCheck.xyz raporu."""
    sonuc: dict[str, Any] = {
        "ok": False,
        "ceza": 0,
        "kritik_risk": False,
        "uyarilar": [],
    }

    if zincir.lower() != "solana":
        return sonuc

    url = f"https://api.rugcheck.xyz/v1/tokens/{adres}/report"
    try:
        resp = requests.get(url, timeout=timeout)
        if resp.status_code != 200:
            sonuc["uyarilar"].append(f"RugCheck HTTP {resp.status_code}")
            return sonuc

        data = resp.json() if resp.text else {}
        sonuc["ok"] = True

        score_norm = data.get("score_normalised")
        if score_norm is not None:
            try:
                norm_val = float(score_norm)
                if norm_val >= 70:
                    sonuc["kritik_risk"] = True
                    sonuc["ceza"] += 30
                    sonuc["uyarilar"].append(f"RugCheck yuksek risk skoru ({norm_val})")
                elif norm_val >= 40:
                    sonuc["ceza"] += 12
                    sonuc["uyarilar"].append(f"RugCheck orta risk skoru ({norm_val})")
            except ValueError:
                pass

        risks = data.get("risks") or []
        if isinstance(risks, list):
            for r in risks:
                if not isinstance(r, dict):
                    continue
                level = str(r.get("level") or "").lower()
                name = str(r.get("name") or "Risk").strip()
                if level in {"danger", "high", "critical"}:
                    sonuc["kritik_risk"] = True
                    sonuc["ceza"] += 20
                    sonuc["uyarilar"].append(f"RugCheck kritik: {name}")
                elif level in {"warn", "warning", "medium"}:
                    sonuc["ceza"] += 8
                    sonuc["uyarilar"].append(f"RugCheck uyari: {name}")

        return sonuc

    except Exception as exc:
        sonuc["uyarilar"].append(f"RugCheck hata: {exc}")
        return sonuc


def solsniffer_sorgula(zincir: str, adres: str, timeout: int = 10) -> dict[str, Any]:
    """Solana tokenleri icin SOLSNIFFER_API_KEY ile ek kontrol."""
    sonuc: dict[str, Any] = {
        "ok": False,
        "score": None,
        "ceza": 0,
        "kritik_risk": False,
        "uyarilar": [],
    }

    if zincir.lower() != "solana":
        return sonuc

    if not SOLSNIFFER_API_KEY:
        sonuc["uyarilar"].append("SolSniffer API anahtari tanimli degil")
        return sonuc

    url = f"https://solsniffer.com/api/v2/token/{adres}"
    headers = {
        "X-API-KEY": SOLSNIFFER_API_KEY,
        "Accept": "application/json",
    }

    try:
        resp = requests.get(url, headers=headers, timeout=timeout)
        if resp.status_code != 200:
            sonuc["uyarilar"].append(f"SolSniffer HTTP {resp.status_code}")
            return sonuc

        data = resp.json() if resp.text else {}
        nested = data.get("data") if isinstance(data.get("data"), dict) else {}
        ham_puan = (
            data.get("snifScore")
            or data.get("snif_score")
            or data.get("score")
            or nested.get("snifScore")
            or nested.get("snif_score")
            or nested.get("score")
        )

        if ham_puan is None:
            sonuc["uyarilar"].append("SolSniffer puan alani okunamadi")
            return sonuc

        puan = float(ham_puan)
        sonuc["ok"] = True
        sonuc["score"] = puan

        if puan < 50:
            sonuc["kritik_risk"] = True
            sonuc["ceza"] += 25
            sonuc["uyarilar"].append(f"SolSniffer dusuk skor ({puan})")
        elif puan < 70:
            sonuc["ceza"] += 12
            sonuc["uyarilar"].append(f"SolSniffer orta skor ({puan})")
        elif puan < 80:
            sonuc["ceza"] += 5
            sonuc["uyarilar"].append(f"SolSniffer sinir skor ({puan})")

        return sonuc

    except Exception as exc:
        sonuc["uyarilar"].append(f"SolSniffer hata: {exc}")
        return sonuc


def cyberscope_sorgula(zincir: str, adres: str, timeout: int = 10) -> dict[str, Any]:
    """EVM tokenleri icin CYBERSCOPE_API_KEY ile güvenlik skoru kontrolu."""
    sonuc: dict[str, Any] = {
        "ok": False,
        "score": None,
        "ceza": 0,
        "kritik_risk": False,
        "uyarilar": [],
    }

    if not CYBERSCOPE_API_KEY:
        sonuc["uyarilar"].append("Cyberscope API anahtari tanimli degil")
        return sonuc

    cs_network = CYBERSCOPE_CHAIN_MAP.get(zincir.lower())
    if not cs_network:
        return sonuc

    url = "https://app.cyberscope.io/api/score"
    params = {"address": adres, "network": cs_network}
    headers = {
        "x-api-key": CYBERSCOPE_API_KEY,
        "Accept": "application/json",
    }

    try:
        resp = requests.get(url, params=params, headers=headers, timeout=timeout)
        if resp.status_code != 200:
            sonuc["uyarilar"].append(f"Cyberscope HTTP {resp.status_code}")
            return sonuc

        data = resp.json() if resp.text else {}
        nested = data.get("data") if isinstance(data.get("data"), dict) else {}
        ham_puan = (
            data.get("score")
            or data.get("security_score")
            or nested.get("score")
            or nested.get("security_score")
        )

        if ham_puan is None:
            sonuc["uyarilar"].append("Cyberscope puan alani okunamadi")
            return sonuc

        puan = float(ham_puan)
        sonuc["ok"] = True
        sonuc["score"] = puan

        if puan < 50:
            sonuc["kritik_risk"] = True
            sonuc["ceza"] += 25
            sonuc["uyarilar"].append(f"Cyberscope dusuk skor ({puan})")
        elif puan < 70:
            sonuc["ceza"] += 12
            sonuc["uyarilar"].append(f"Cyberscope orta-dusuk skor ({puan})")
        elif puan < 80:
            sonuc["ceza"] += 5
            sonuc["uyarilar"].append(f"Cyberscope sinir skor ({puan})")

        return sonuc

    except Exception as exc:
        sonuc["uyarilar"].append(f"Cyberscope hata: {exc}")
        return sonuc


def evaluate_candidate(
    aday: dict[str, Any],
    solsniffer_calls_used: int,
) -> tuple[int, bool, bool, list[str], int]:
    """
    Aday tokeni degerlendirir.
    Dönüş: (final_puan, zero_tax_ok, kritik_risk, uyarilar, updated_solsniffer_calls)
    """
    zincir = aday["zincir"]
    adres = aday["adres"]
    puan = 100
    ceza = 0
    zero_tax_ok = True
    kritik_risk = False
    uyarilar: list[str] = []

    if aday["likidite_usd"] < MIN_LIQUIDITY_USD:
        zero_tax_ok = False
        uyarilar.append(f"Likidite yetersiz (${aday['likidite_usd']:,.0f})")

    if zincir in EVM_CHAIN_IDS:
        hp = honeypot_sorgula(zincir, adres)
        uyarilar.extend(hp["uyarilar"])
        ceza += hp["ceza"]
        if not hp["zero_tax"]:
            zero_tax_ok = False
        if hp["kritik_risk"]:
            kritik_risk = True

        gp = goplus_sorgula(zincir, adres)
        uyarilar.extend(gp["uyarilar"])
        ceza += gp["ceza"]
        if not gp["zero_tax"]:
            zero_tax_ok = False
        if gp["kritik_risk"]:
            kritik_risk = True

        cs = cyberscope_sorgula(zincir, adres)
        uyarilar.extend(cs["uyarilar"])
        ceza += cs["ceza"]
        if cs["kritik_risk"]:
            kritik_risk = True

    elif zincir == "solana":
        gp = goplus_sorgula(zincir, adres)
        uyarilar.extend(gp["uyarilar"])
        ceza += gp["ceza"]
        if not gp["zero_tax"]:
            zero_tax_ok = False
        if gp["kritik_risk"]:
            kritik_risk = True

        rc = rugcheck_sorgula(zincir, adres)
        uyarilar.extend(rc["uyarilar"])
        ceza += rc["ceza"]
        if rc["kritik_risk"]:
            kritik_risk = True

        if SOLSNIFFER_API_KEY and solsniffer_calls_used < MAX_SOLSNIFFER_CALLS_PER_RUN:
            solsniffer_calls_used += 1
            ss = solsniffer_sorgula(zincir, adres)
            uyarilar.extend(ss["uyarilar"])
            ceza += ss["ceza"]
            if ss["kritik_risk"]:
                kritik_risk = True

    final_puan = max(0, puan - ceza)
    if kritik_risk and final_puan > CRITICAL_RISK_CEILING:
        final_puan = CRITICAL_RISK_CEILING

    return final_puan, zero_tax_ok, kritik_risk, uyarilar, solsniffer_calls_used


def send_telegram_alert(text: str) -> None:
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        log("Telegram kimlik bilgileri eksik; bildirim atlandi.")
        return

    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    payload = {
        "chat_id": TELEGRAM_CHAT_ID,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }
    try:
        resp = requests.post(url, json=payload, timeout=10)
        if resp.status_code != 200:
            log(f"Telegram gonderim hatasi: HTTP {resp.status_code} - {resp.text}")
    except Exception as exc:
        log(f"Telegram istisna: {exc}")


def main() -> None:
    log("Dex_Score_Bot taramasi basladi.")
    seen_tokens = load_seen_tokens(SEEN_TOKENS_FILE)
    adaylar = fetch_dexscreener_candidates()
    log(f"On filtreyi gecen aday sayisi: {len(adaylar)}")

    solsniffer_calls_used = 0
    alert_count = 0

    for aday in adaylar:
        key = aday["key"]
        if key in seen_tokens:
            continue

        puan, zero_tax_ok, kritik_risk, uyarilar, solsniffer_calls_used = evaluate_candidate(
            aday, solsniffer_calls_used
        )
        seen_tokens.add(key)

        log(
            f"{aday['zincir'].upper()} | {aday['sembol']} ({aday['adres'][:8]}...) | "
            f"Liq: ${aday['likidite_usd']:,.0f} | ZeroTax: {zero_tax_ok} | "
            f"Kritik: {kritik_risk} | Skor: {puan}"
        )

        if zero_tax_ok and not kritik_risk and puan >= MIN_ALERT_SCORE:
            alert_count += 1
            uyari_metni = "\n".join(f"• {u}" for u in uyarilar[:6]) if uyarilar else "• Kritik bulgu yok"
            dex_link = f'<a href="{aday["url"]}">DexScreener</a>' if aday.get("url") else ""
            scam_check_url = build_isthiscoinascam_url(aday["sembol"], aday["adres"])
            scam_link = f'<a href="{scam_check_url}">IsThisCoinAScam</a>'
            link_satiri = f"\n{dex_link} | {scam_link}" if dex_link else f"\n{scam_link}"

            msg = (
                f"<b>DEX Skor Sinyali ({puan}/100)</b>\n"
                f"Zincir: <b>{aday['zincir'].upper()}</b> | Token: <b>{aday['sembol']}</b>\n"
                f"Likidite: <b>${aday['likidite_usd']:,.0f}</b> | Vergi: <b>0%</b>\n"
                f"Kontrat: <code>{aday['adres']}</code>{link_satiri}\n\n"
                f"<b>Notlar:</b>\n{uyari_metni}"
            )
            send_telegram_alert(msg)

    save_seen_tokens(SEEN_TOKENS_FILE, seen_tokens)
    log(f"Tarama tamamlandi. Yeni bildirim sayisi: {alert_count}, Toplam gorulen: {len(seen_tokens)}")


if __name__ == "__main__":
    main()

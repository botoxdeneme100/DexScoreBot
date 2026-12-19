import argparse
import hashlib
import json
import os
import re
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

# Ortam değişkenleri
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()
GOPLUS_APP_KEY = os.getenv("GOPLUS_APP_KEY", "").strip()
GOPLUS_APP_SECRET = os.getenv("GOPLUS_APP_SECRET", "").strip()
SOLSNIFFER_API_KEY = os.getenv("SOLSNIFFER_API_KEY", "").strip()
CYBERSCOPE_API_KEY = os.getenv("CYBERSCOPE_API_KEY", "").strip()
COINSTATS_API_KEY = os.getenv("COINSTATS_API_KEY", "").strip()
CRYPTORANK_API_KEY = os.getenv("CRYPTORANK_API_KEY", "").strip()
DEXPAPRIKA_API_KEY = os.getenv("DEXPAPRIKA_API_KEY", "").strip()
ENABLE_ISTHISCOINASCAM_SCRAPE = os.getenv("ENABLE_ISTHISCOINASCAM_SCRAPE", "0").strip() == "1"
SEEN_TOKENS_FILE = os.getenv("SEEN_TOKENS_FILE", "gorulen_tokenler.json").strip()
SIGNAL_PERF_FILE = os.getenv("SIGNAL_PERF_FILE", "sinyal_performans.json").strip()
BOT_OFFSET_FILE = os.getenv("BOT_OFFSET_FILE", "telegram_offset.json").strip()
POLL_INTERVAL_SEC = float(os.getenv("POLL_INTERVAL_SEC", "2.0").strip() or "2.0")

# Tarama ve puanlama sabitleri (tümü 0-100 ölçeğinde)
MIN_LIQUIDITY_USD = 10000.0
MIN_CANDIDATE_SCORE = 80
MIN_DATA_CONFIDENCE = 60
MAX_CANDIDATES_PER_RUN = 35
MAX_SOLSNIFFER_CALLS_PER_RUN = 5
MAX_COINSTATS_CALLS_PER_RUN = 3
MAX_CRYPTORANK_CALLS_PER_RUN = 2
MAX_DEXPAPRIKA_CALLS_PER_RUN = 8
MAX_TELEGRAM_MSG_LEN = 3800
TELEGRAM_CHUNK_DELAY_SEC = 1.2

DEXSCREENER_SEARCH_TERMS = [
    "solana",
    "base",
    "ethereum",
    "bsc",
]

EVM_CHAIN_IDS = {
    "ethereum": "1",
    "bsc": "56",
    "base": "8453",
}

GECKO_NETWORK_MAP = {
    "solana": "solana",
    "ethereum": "eth",
    "base": "base",
    "bsc": "bsc",
}

GECKO_TO_CHAIN_MAP = {v: k for k, v in GECKO_NETWORK_MAP.items()}

DEXPAPRIKA_NETWORK_MAP = {
    "solana": "solana",
    "ethereum": "ethereum",
    "base": "base",
    "bsc": "bsc",
}

CYBERSCOPE_CHAIN_MAP = {
    "ethereum": "eth",
    "bsc": "bsc",
    "base": "base",
}

COINSTATS_CHAIN_MAP = {
    "ethereum": "ethereum",
    "bsc": "binance-smart-chain",
    "base": "base",
}

GOPLUS_TOKEN_PATH_MAP = {
    "ethereum": "1",
    "bsc": "56",
    "base": "8453",
    "solana": "solana",
}

ZERO_ADDRESSES = {
    "0x0000000000000000000000000000000000000000",
    "0x000000000000000000000000000000000000dead",
}

_GOPLUS_TOKEN_CACHE: dict[str, Any] = {"token": "", "expires_at": 0.0}


def clamp_100(val: float) -> int:
    return int(round(max(0.0, min(100.0, val))))


def utc_now_ts() -> int:
    return int(time.time())


def log(msg: str) -> None:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    print(f"[{now}] {msg}", flush=True)


def load_json_file(path_str: str, default: Any) -> Any:
    path = Path(path_str)
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        log(f"JSON dosyası okunamadı ({path_str}): {exc}")
        return default


def save_json_file(path_str: str, data: Any) -> None:
    path = Path(path_str)
    try:
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    except Exception as exc:
        log(f"JSON dosyası kaydedilemedi ({path_str}): {exc}")


def load_seen_tokens(path_str: str) -> set[str]:
    raw = load_json_file(path_str, [])
    if isinstance(raw, list):
        return {str(x) for x in raw}
    if isinstance(raw, dict) and isinstance(raw.get("seen"), list):
        return {str(x) for x in raw["seen"]}
    return set()


def save_seen_tokens(path_str: str, seen: set[str]) -> None:
    trimmed = sorted(seen)[-5000:]
    save_json_file(path_str, trimmed)


def load_telegram_offset(path_str: str) -> int:
    raw = load_json_file(path_str, {"offset": 0})
    if isinstance(raw, dict):
        try:
            return int(raw.get("offset") or 0)
        except Exception:
            return 0
    return 0


def save_telegram_offset(path_str: str, offset: int) -> None:
    save_json_file(path_str, {"offset": int(offset)})


def _request_with_429_retry(
    url: str,
    headers: dict[str, str],
    timeout: int,
    sleep_before: float = 0.5,
    retry_sleep: float = 1.5,
) -> requests.Response | None:
    time.sleep(sleep_before)
    try:
        resp = requests.get(url, headers=headers, timeout=timeout)
        if resp.status_code == 429:
            time.sleep(retry_sleep)
            resp = requests.get(url, headers=headers, timeout=timeout)
        return resp
    except Exception:
        return None


def _pair_to_candidate(
    pair: dict[str, Any],
    now_ts: int,
    kaynak: str,
    min_liq_usd: float = MIN_LIQUIDITY_USD,
) -> dict[str, Any] | None:
    chain_id = str(pair.get("chainId") or "").lower().strip()
    if chain_id != "solana" and chain_id not in EVM_CHAIN_IDS:
        return None

    base_token = pair.get("baseToken") or {}
    address = str(base_token.get("address") or "").strip()
    pair_address = str(pair.get("pairAddress") or "").strip()
    if not address:
        return None

    liq_usd = float((pair.get("liquidity") or {}).get("usd") or 0.0)
    if liq_usd < min_liq_usd:
        return None

    txns_h1 = ((pair.get("txns") or {}).get("h1") or {})
    buys_h1 = int(txns_h1.get("buys") or 0)
    sells_h1 = int(txns_h1.get("sells") or 0)
    vol_h24 = float((pair.get("volume") or {}).get("h24") or 0.0)
    vol_h1 = float((pair.get("volume") or {}).get("h1") or 0.0)
    price_change_h1 = float((pair.get("priceChange") or {}).get("h1") or 0.0)
    price_usd = float(pair.get("priceUsd") or 0.0)

    created_at_ms = pair.get("pairCreatedAt")
    age_hours = None
    if created_at_ms:
        try:
            age_hours = max(0.0, (now_ts - (float(created_at_ms) / 1000.0)) / 3600.0)
        except Exception:
            age_hours = None

    sample_trade_usd = 1000.0
    est_price_impact_pct = (sample_trade_usd / (liq_usd + sample_trade_usd)) * 100.0

    return {
        "key": f"{chain_id}:{address.lower()}",
        "zincir": chain_id,
        "adres": address,
        "pair_address": pair_address,
        "sembol": str(base_token.get("symbol") or "TOKEN").strip(),
        "ad": str(base_token.get("name") or "").strip(),
        "likidite_usd": liq_usd,
        "fiyat_usd": price_usd,
        "hacim_24s": vol_h24,
        "hacim_1s": vol_h1,
        "fiyat_degisim_1s": price_change_h1,
        "alis_1s": buys_h1,
        "satis_1s": sells_h1,
        "yas_saat": age_hours,
        "tahmini_fiyat_etkisi_pct": est_price_impact_pct,
        "url": str(pair.get("url") or "").strip(),
        "kesif_kaynagi": kaynak,
    }


def fetch_dexscreener_new_tokens(now_ts: int, seen_pairs: set[str]) -> list[dict[str, Any]]:
    endpoints = [
        ("profiles", "https://api.dexscreener.com/token-profiles/latest/v1"),
        ("boosts", "https://api.dexscreener.com/token-boosts/latest/v1"),
    ]
    by_chain: dict[str, list[str]] = {}

    for etiket, url in endpoints:
        try:
            resp = requests.get(url, timeout=12)
            if resp.status_code != 200:
                log(f"DexScreener {etiket} hatası: HTTP {resp.status_code}")
                continue
            raw = resp.json()
            items = raw if isinstance(raw, list) else (raw.get("data") or []) if isinstance(raw, dict) else []
            for item in items:
                if not isinstance(item, dict):
                    continue
                chain_id = str(item.get("chainId") or "").lower().strip()
                addr = str(item.get("tokenAddress") or "").strip()
                if not addr or (chain_id != "solana" and chain_id not in EVM_CHAIN_IDS):
                    continue
                key = f"{chain_id}:{addr.lower()}"
                if key in seen_pairs:
                    continue
                bucket = by_chain.setdefault(chain_id, [])
                if addr not in bucket and len(bucket) < 30:
                    bucket.append(addr)
        except Exception as exc:
            log(f"DexScreener {etiket} istisna: {exc}")

    yeni_adaylar: list[dict[str, Any]] = []
    for chain_id, addresses in by_chain.items():
        if not addresses:
            continue
        joined = ",".join(addresses[:30])
        url = f"https://api.dexscreener.com/tokens/v1/{chain_id}/{joined}"
        try:
            resp = requests.get(url, timeout=12)
            if resp.status_code != 200:
                log(f"DexScreener tokens v1 hatası ({chain_id}): HTTP {resp.status_code}")
                continue
            data = resp.json()
            pairs = data if isinstance(data, list) else (data.get("pairs") or []) if isinstance(data, dict) else []
            for pair in pairs:
                if not isinstance(pair, dict):
                    continue
                cand = _pair_to_candidate(pair, now_ts, "dex_new_feed")
                if not cand or cand["key"] in seen_pairs:
                    continue
                seen_pairs.add(cand["key"])
                yeni_adaylar.append(cand)
        except Exception as exc:
            log(f"DexScreener tokens v1 istisna ({chain_id}): {exc}")

    yeni_adaylar.sort(key=lambda x: (x["yas_saat"] is None, x["yas_saat"] if x["yas_saat"] is not None else 1e9))
    return yeni_adaylar


def fetch_geckoterminal_new_pools(now_ts: int, seen_pairs: set[str], per_network: int = 6) -> list[dict[str, Any]]:
    yeni_havuzlar: list[dict[str, Any]] = []
    headers = {"Accept": "application/json"}

    for network, chain_id in GECKO_TO_CHAIN_MAP.items():
        url = f"https://api.geckoterminal.com/api/v2/networks/{network}/new_pools"
        try:
            resp = _request_with_429_retry(url, headers=headers, timeout=10, sleep_before=0.35, retry_sleep=1.5)
            if resp is None or resp.status_code != 200:
                status = resp.status_code if resp is not None else "Zaman Aşımı"
                log(f"GeckoTerminal new_pools hatası ({network}): HTTP {status}")
                continue

            pools = (resp.json() or {}).get("data") or []
            if not isinstance(pools, list):
                continue

            eklenen = 0
            for pool in pools:
                if not isinstance(pool, dict):
                    continue
                attrs = pool.get("attributes") or {}
                rels = pool.get("relationships") or {}
                base_id = str(((rels.get("base_token") or {}).get("data") or {}).get("id") or "")
                address = base_id.split("_", 1)[1].strip() if "_" in base_id else ""
                if not address:
                    continue

                key = f"{chain_id}:{address.lower()}"
                if key in seen_pairs:
                    continue

                liq_usd = float(attrs.get("reserve_in_usd") or 0.0)
                if liq_usd < MIN_LIQUIDITY_USD:
                    continue

                pool_addr = str(attrs.get("address") or "").strip()
                if "_" in pool_addr and pool_addr.lower().startswith(f"{network}_"):
                    pool_addr = pool_addr.split("_", 1)[1]

                name_raw = str(attrs.get("name") or "TOKEN").strip()
                sembol = name_raw.split("/")[0].strip() if "/" in name_raw else name_raw[:12]

                vol_h24 = float(((attrs.get("volume_usd") or {}).get("h24")) or 0.0)
                vol_h1 = float(((attrs.get("volume_usd") or {}).get("h1")) or 0.0)
                price_change_h1 = float(((attrs.get("price_change_percentage") or {}).get("h1")) or 0.0)
                price_usd = float(attrs.get("base_token_price_usd") or 0.0)

                tx_h1 = ((attrs.get("transactions") or {}).get("h1") or {})
                buys_h1 = int(tx_h1.get("buys") or 0)
                sells_h1 = int(tx_h1.get("sells") or 0)

                age_hours = None
                created_at = attrs.get("pool_created_at")
                if created_at:
                    try:
                        dt = datetime.fromisoformat(str(created_at).replace("Z", "+00:00"))
                        age_hours = max(0.0, (now_ts - dt.timestamp()) / 3600.0)
                    except Exception:
                        age_hours = None

                sample_trade_usd = 1000.0
                est_price_impact_pct = (sample_trade_usd / (liq_usd + sample_trade_usd)) * 100.0

                seen_pairs.add(key)
                yeni_havuzlar.append(
                    {
                        "key": key,
                        "zincir": chain_id,
                        "adres": address,
                        "pair_address": pool_addr,
                        "sembol": sembol or "TOKEN",
                        "ad": name_raw,
                        "likidite_usd": liq_usd,
                        "fiyat_usd": price_usd,
                        "hacim_24s": vol_h24,
                        "hacim_1s": vol_h1,
                        "fiyat_degisim_1s": price_change_h1,
                        "alis_1s": buys_h1,
                        "satis_1s": sells_h1,
                        "yas_saat": age_hours,
                        "tahmini_fiyat_etkisi_pct": est_price_impact_pct,
                        "url": f"https://www.geckoterminal.com/{network}/pools/{pool_addr}" if pool_addr else "",
                        "kesif_kaynagi": "gecko_new_pools",
                    }
                )
                eklenen += 1
                if eklenen >= per_network:
                    break
        except Exception as exc:
            log(f"GeckoTerminal new_pools istisna ({network}): {exc}")

    yeni_havuzlar.sort(key=lambda x: (x["yas_saat"] is None, x["yas_saat"] if x["yas_saat"] is not None else 1e9))
    return yeni_havuzlar


def fetch_geckoterminal_pool(zincir: str, pair_address: str, adres: str = "", timeout: int = 8) -> dict[str, Any]:
    network = GECKO_NETWORK_MAP.get(zincir.lower())
    if not network:
        return {"ok": False, "liq_usd": None, "vol_24h": None, "price_usd": None}

    headers = {"Accept": "application/json"}
    pool_clean = (pair_address or "").strip()
    if "_" in pool_clean and pool_clean.lower().startswith(f"{network}_"):
        pool_clean = pool_clean.split("_", 1)[1]

    if pool_clean:
        url = f"https://api.geckoterminal.com/api/v2/networks/{network}/pools/{pool_clean}"
        resp = _request_with_429_retry(url, headers=headers, timeout=timeout, sleep_before=0.5, retry_sleep=1.5)
        if resp is not None and resp.status_code == 200:
            attrs = ((resp.json() or {}).get("data") or {}).get("attributes") or {}
            liq = attrs.get("reserve_in_usd")
            vol = ((attrs.get("volume_usd") or {}).get("h24"))
            price = attrs.get("base_token_price_usd")
            return {
                "ok": True,
                "liq_usd": float(liq) if liq is not None else None,
                "vol_24h": float(vol) if vol is not None else None,
                "price_usd": float(price) if price is not None else None,
            }

    token_clean = (adres or "").strip()
    if token_clean:
        url = f"https://api.geckoterminal.com/api/v2/networks/{network}/tokens/{token_clean}/pools"
        resp = _request_with_429_retry(url, headers=headers, timeout=timeout, sleep_before=0.5, retry_sleep=1.5)
        if resp is not None and resp.status_code == 200:
            pools = (resp.json() or {}).get("data") or []
            if isinstance(pools, list) and pools:
                attrs = (pools[0] or {}).get("attributes") or {}
                liq = attrs.get("reserve_in_usd")
                vol = ((attrs.get("volume_usd") or {}).get("h24"))
                price = attrs.get("base_token_price_usd")
                return {
                    "ok": True,
                    "liq_usd": float(liq) if liq is not None else None,
                    "vol_24h": float(vol) if vol is not None else None,
                    "price_usd": float(price) if price is not None else None,
                }

    return {"ok": False, "liq_usd": None, "vol_24h": None, "price_usd": None}


def dexpaprika_sorgula(zincir: str, adres: str, timeout: int = 8) -> dict[str, Any]:
    sonuc: dict[str, Any] = {
        "ok": False,
        "liq_usd": None,
        "price_usd": None,
        "veri_delta": 0.0,
        "risk_delta": 0.0,
        "notlar": [],
    }
    network = DEXPAPRIKA_NETWORK_MAP.get(zincir.lower())
    adres_temiz = (adres or "").strip()
    if not network or not adres_temiz:
        return sonuc

    headers = {"Accept": "application/json"}
    if DEXPAPRIKA_API_KEY:
        headers["Authorization"] = f"Bearer {DEXPAPRIKA_API_KEY}"

    try:
        resp = requests.get(
            f"https://api.dexpaprika.com/networks/{network}/tokens/{adres_temiz}",
            headers=headers,
            timeout=timeout,
        )
        if resp.status_code == 404:
            sonuc["notlar"].append("DexPaprika: Kayıt yok (çok yeni havuz)")
            return sonuc
        if resp.status_code != 200:
            sonuc["notlar"].append(f"Eksik Denetim: DexPaprika HTTP {resp.status_code}")
            sonuc["veri_delta"] -= 3.0
            return sonuc

        data = resp.json() if resp.text else {}
        summary = data.get("summary") if isinstance(data, dict) else {}
        liq = (summary or {}).get("liquidity_usd") or data.get("liquidity_usd")
        price = (summary or {}).get("price_usd") or data.get("price_usd")

        sonuc["ok"] = True
        sonuc["veri_delta"] += 12.0
        sonuc["liq_usd"] = float(liq) if liq is not None else None
        sonuc["price_usd"] = float(price) if price is not None else None
        return sonuc
    except Exception as exc:
        sonuc["notlar"].append(f"Eksik Denetim: DexPaprika hata ({exc})")
        sonuc["veri_delta"] -= 3.0
        return sonuc


def fetch_dexscreener_candidates(limit_per_query: int = 10) -> list[dict[str, Any]]:
    adaylar: list[dict[str, Any]] = []
    seen_pairs: set[str] = set()
    now_ts = utc_now_ts()

    yeni_akis = fetch_dexscreener_new_tokens(now_ts, seen_pairs)
    adaylar.extend(yeni_akis[:12])
    log(f"DexScreener yeni akış aday sayısı: {len(yeni_akis)} (alınan: {min(len(yeni_akis), 12)})")

    gecko_yeni = fetch_geckoterminal_new_pools(now_ts, seen_pairs, per_network=5)
    adaylar.extend(gecko_yeni[:14])
    log(f"GeckoTerminal new_pools aday sayısı: {len(gecko_yeni)} (alınan: {min(len(gecko_yeni), 14)})")

    for term in DEXSCREENER_SEARCH_TERMS:
        if len(adaylar) >= MAX_CANDIDATES_PER_RUN:
            break
        url = "https://api.dexscreener.com/latest/dex/search"
        try:
            resp = requests.get(url, params={"q": term}, timeout=12)
            if resp.status_code != 200:
                log(f"DexScreener arama hatası ({term}): HTTP {resp.status_code}")
                continue

            pairs = (resp.json() or {}).get("pairs") or []
            if not isinstance(pairs, list):
                continue

            count_for_term = 0
            for pair in pairs:
                if not isinstance(pair, dict):
                    continue
                cand = _pair_to_candidate(pair, now_ts, "dex_search")
                if not cand or cand["key"] in seen_pairs:
                    continue

                seen_pairs.add(cand["key"])
                adaylar.append(cand)
                count_for_term += 1
                if count_for_term >= limit_per_query or len(adaylar) >= MAX_CANDIDATES_PER_RUN:
                    break

        except Exception as exc:
            log(f"DexScreener istisna ({term}): {exc}")

    return adaylar[:MAX_CANDIDATES_PER_RUN]


def fetch_single_token_candidate(adres: str, zincir: str | None = None) -> dict[str, Any] | None:
    adres_temiz = (adres or "").strip()
    if not adres_temiz:
        return None

    now_ts = utc_now_ts()
    chains_to_try = (
        [zincir.lower().strip()]
        if zincir
        else (["base", "bsc", "ethereum"] if adres_temiz.startswith("0x") else ["solana"])
    )

    for chain_id in chains_to_try:
        if chain_id != "solana" and chain_id not in EVM_CHAIN_IDS:
            continue
        url = f"https://api.dexscreener.com/tokens/v1/{chain_id}/{adres_temiz}"
        try:
            resp = requests.get(url, timeout=12)
            if resp.status_code != 200:
                continue
            data = resp.json()
            pairs = data if isinstance(data, list) else (data.get("pairs") or []) if isinstance(data, dict) else []
            valid_pairs = [p for p in pairs if isinstance(p, dict)]
            if not valid_pairs:
                continue
            valid_pairs.sort(key=lambda p: float((p.get("liquidity") or {}).get("usd") or 0.0), reverse=True)
            cand = _pair_to_candidate(valid_pairs[0], now_ts, "manual_query", min_liq_usd=0.0)
            if cand:
                return cand
        except Exception as exc:
            log(f"Tekli token sorgu hatası ({chain_id}:{adres_temiz}): {exc}")
    return None


def honeypot_sorgula(zincir: str, adres: str, timeout: int = 10) -> dict[str, Any]:
    sonuc: dict[str, Any] = {
        "ok": False,
        "zero_tax": True,
        "risk_delta": 0.0,
        "veri_delta": 0.0,
        "risk_cap": 100.0,
        "kritik_risk": False,
        "notlar": [],
    }
    chain_id = EVM_CHAIN_IDS.get(zincir.lower())
    adres_temiz = (adres or "").strip()
    if not chain_id or not adres_temiz.startswith("0x"):
        return sonuc

    try:
        resp = requests.get(
            "https://api.honeypot.is/v2/IsHoneypot",
            params={"address": adres_temiz, "chainID": chain_id},
            timeout=timeout,
        )
        if resp.status_code == 404:
            log(f"Honeypot 404 ({zincir}:{adres_temiz}) -> {resp.text[:180]}")
            sonuc["notlar"].append("Eksik Denetim: Honeypot kaydı bulunamadı (404)")
            sonuc["veri_delta"] -= 8.0
            sonuc["risk_delta"] -= 5.0
            return sonuc
        if resp.status_code != 200:
            log(f"Honeypot HTTP {resp.status_code} ({zincir}:{adres_temiz}) -> {resp.text[:180]}")
            sonuc["notlar"].append(f"Eksik Denetim: Honeypot HTTP {resp.status_code}")
            sonuc["veri_delta"] -= 10.0
            sonuc["risk_delta"] -= 8.0
            return sonuc

        data = resp.json() if resp.text else {}
        sim_success = bool(data.get("simulationSuccess", False))
        hp_res = data.get("honeypotResult") or {}
        is_hp = bool(hp_res.get("isHoneypot", False))
        buy_tax = float((data.get("simulationResult") or {}).get("buyTax") or 0.0)
        sell_tax = float((data.get("simulationResult") or {}).get("sellTax") or 0.0)

        sonuc["ok"] = True
        sonuc["veri_delta"] += 15.0

        if not sim_success:
            sonuc["kritik_risk"] = True
            sonuc["risk_delta"] -= 45.0
            sonuc["veri_delta"] -= 25.0
            sonuc["risk_cap"] = min(sonuc["risk_cap"], 25.0)
            sonuc["notlar"].append("Honeypot simülasyonu başarısız (veto/tavan uygulandı)")
        else:
            sonuc["risk_delta"] += 3.0

        if is_hp:
            sonuc["kritik_risk"] = True
            sonuc["risk_delta"] -= 65.0
            sonuc["veri_delta"] -= 20.0
            sonuc["risk_cap"] = min(sonuc["risk_cap"], 20.0)
            sonuc["notlar"].append("Honeypot tespit edildi")
        else:
            sonuc["risk_delta"] += 5.0

        if buy_tax > 0 or sell_tax > 0:
            sonuc["zero_tax"] = False
            sonuc["risk_delta"] -= 45.0
            sonuc["risk_cap"] = min(sonuc["risk_cap"], 30.0)
            sonuc["notlar"].append(f"Vergi > 0 (Alış: %{buy_tax:.1f}, Satış: %{sell_tax:.1f})")
        else:
            sonuc["risk_delta"] += 3.0

        return sonuc
    except Exception as exc:
        sonuc["notlar"].append(f"Eksik Denetim: Honeypot hata ({exc})")
        sonuc["veri_delta"] -= 10.0
        sonuc["risk_delta"] -= 8.0
        return sonuc


def _get_goplus_access_token(timeout: int = 10) -> str:
    if not GOPLUS_APP_KEY or not GOPLUS_APP_SECRET:
        return ""
    now = time.time()
    if _GOPLUS_TOKEN_CACHE["token"] and now < float(_GOPLUS_TOKEN_CACHE["expires_at"]) - 30:
        return str(_GOPLUS_TOKEN_CACHE["token"])

    ts = str(int(now))
    sign = hashlib.sha256(f"{GOPLUS_APP_KEY}{ts}{GOPLUS_APP_SECRET}".encode("utf-8")).hexdigest()
    try:
        resp = requests.post(
            "https://api.gopluslabs.io/api/v1/token",
            json={"app_key": GOPLUS_APP_KEY, "time": ts, "sign": sign},
            timeout=timeout,
        )
        if resp.status_code == 200:
            res = (resp.json() or {}).get("result") or {}
            token = str(res.get("access_token") or "").strip()
            exp = int(res.get("expires_in") or 3600)
            if token:
                _GOPLUS_TOKEN_CACHE["token"] = token
                _GOPLUS_TOKEN_CACHE["expires_at"] = now + exp
                return token
    except Exception as exc:
        log(f"GoPlus token alma hatası: {exc}")
    return ""


def _normalize_tax_pct(raw_val: Any) -> float | None:
    if raw_val is None or str(raw_val).strip() == "":
        return None
    try:
        val = float(raw_val)
    except Exception:
        return None
    if 0.0 <= val <= 1.0:
        return val * 100.0
    return val


def goplus_sorgula(zincir: str, adres: str, timeout: int = 10) -> dict[str, Any]:
    sonuc: dict[str, Any] = {
        "ok": False,
        "zero_tax": True,
        "risk_delta": 0.0,
        "kalite_delta": 0.0,
        "veri_delta": 0.0,
        "risk_cap": 100.0,
        "kritik_risk": False,
        "notlar": [],
        "detay_tr": [],
    }
    chain_path = GOPLUS_TOKEN_PATH_MAP.get(zincir.lower())
    if not chain_path:
        return sonuc

    headers: dict[str, str] = {"Accept": "application/json"}
    token = _get_goplus_access_token(timeout=timeout)
    if token:
        headers["Authorization"] = token

    try:
        resp = requests.get(
            f"https://api.gopluslabs.io/api/v1/token_security/{chain_path}",
            params={"contract_addresses": adres},
            headers=headers,
            timeout=timeout,
        )
        if resp.status_code != 200:
            sonuc["notlar"].append(f"Eksik Denetim: GoPlus HTTP {resp.status_code}")
            sonuc["veri_delta"] -= 12.0
            sonuc["risk_delta"] -= 12.0
            return sonuc

        res_map = (resp.json() or {}).get("result") or {}
        info = res_map.get(adres.lower()) or res_map.get(adres)
        if not isinstance(info, dict):
            sonuc["notlar"].append("Eksik Denetim: GoPlus verisi bulunamadı")
            sonuc["veri_delta"] -= 12.0
            sonuc["risk_delta"] -= 12.0
            return sonuc

        sonuc["ok"] = True
        sonuc["veri_delta"] += 22.0
        detay_tr: list[str] = []

        def _bayrak_tr(alan: str, etiket: str) -> str:
            val = str(info.get(alan, "")).strip()
            if val == "":
                return f"{etiket}: Bilinmiyor"
            return f"{etiket}: {'Evet' if val == '1' else 'Hayır'}"

        b_tax = _normalize_tax_pct(info.get("buy_tax"))
        s_tax = _normalize_tax_pct(info.get("sell_tax"))
        hp_raw = str(info.get("is_honeypot", "")).strip()
        cant_sell_raw = str(info.get("cannot_sell_all", "")).strip()
        open_src_raw = str(info.get("is_open_source", "")).strip()
        proxy_raw = str(info.get("is_proxy", "")).strip()
        mint_raw = str(info.get("is_mintable", "")).strip()
        pause_raw = str(info.get("transfer_pausable", "")).strip()
        cooldown_raw = str(info.get("trading_cooldown", "")).strip()
        blacklist_raw = str(info.get("is_blacklisted", "")).strip()
        whitelist_raw = str(info.get("is_whitelisted", "")).strip()

        detay_tr.append(f"Alış Vergisi: {f'%{b_tax:.1f}' if b_tax is not None else 'Bilinmiyor'}")
        detay_tr.append(f"Satış Vergisi: {f'%{s_tax:.1f}' if s_tax is not None else 'Bilinmiyor'}")

        if (b_tax is not None and b_tax > 0) or (s_tax is not None and s_tax > 0):
            sonuc["zero_tax"] = False
            sonuc["risk_delta"] -= 45.0
            sonuc["risk_cap"] = min(sonuc["risk_cap"], 30.0)
            sonuc["notlar"].append(f"GoPlus vergi > 0 (Alış: %{b_tax or 0.0:.1f}, Satış: %{s_tax or 0.0:.1f})")
        elif b_tax == 0.0 and s_tax == 0.0:
            sonuc["risk_delta"] += 3.0
            sonuc["kalite_delta"] += 2.0

        if hp_raw == "1":
            sonuc["kritik_risk"] = True
            sonuc["risk_delta"] -= 65.0
            sonuc["risk_cap"] = min(sonuc["risk_cap"], 20.0)
            sonuc["notlar"].append("GoPlus honeypot")
        elif hp_raw == "0":
            sonuc["risk_delta"] += 5.0

        if cant_sell_raw == "1":
            sonuc["kritik_risk"] = True
            sonuc["risk_delta"] -= 50.0
            sonuc["risk_cap"] = min(sonuc["risk_cap"], 25.0)
            sonuc["notlar"].append("GoPlus satış engeli")
        elif cant_sell_raw == "0":
            sonuc["risk_delta"] += 4.0

        if open_src_raw == "1":
            sonuc["kalite_delta"] += 4.0
            sonuc["risk_delta"] += 2.0
        elif open_src_raw == "0":
            sonuc["kalite_delta"] -= 15.0
            sonuc["risk_delta"] -= 12.0
            sonuc["veri_delta"] -= 6.0
            sonuc["notlar"].append("Açık kaynak değil")

        if proxy_raw == "1":
            sonuc["kalite_delta"] -= 12.0
            sonuc["risk_delta"] -= 25.0
            sonuc["veri_delta"] -= 12.0
            sonuc["notlar"].append("Proxy kontrat")
            if b_tax is None or s_tax is None or hp_raw == "":
                sonuc["kalite_delta"] -= 10.0
                sonuc["veri_delta"] -= 20.0
                sonuc["risk_cap"] = min(sonuc["risk_cap"], 55.0)
                sonuc["notlar"].append("Eksik Denetim: Proxy kontratta vergi/honeypot bilinmiyor (tavan 55)")
        elif proxy_raw == "0":
            sonuc["kalite_delta"] += 3.0
            sonuc["risk_delta"] += 3.0

        if mint_raw == "1":
            sonuc["kalite_delta"] -= 15.0
            sonuc["risk_delta"] -= 15.0
            sonuc["notlar"].append("Mint yetkisi aktif")
        elif mint_raw == "0":
            sonuc["kalite_delta"] += 3.0
            sonuc["risk_delta"] += 3.0

        if pause_raw == "1":
            sonuc["risk_delta"] -= 25.0
            sonuc["kalite_delta"] -= 6.0
            sonuc["risk_cap"] = min(sonuc["risk_cap"], 45.0)
            sonuc["notlar"].append("Transfer durdurma yetkisi aktif (tavan 45)")
        elif pause_raw == "0":
            sonuc["risk_delta"] += 3.0

        if cooldown_raw == "1":
            sonuc["risk_delta"] -= 6.0
            sonuc["notlar"].append("İşlem bekleme süresi aktif")

        if blacklist_raw == "1":
            sonuc["risk_delta"] -= 20.0
            sonuc["risk_cap"] = min(sonuc["risk_cap"], 50.0)
            sonuc["notlar"].append("Kara liste yetkisi var (tavan 50)")
        elif blacklist_raw == "0":
            sonuc["risk_delta"] += 2.0

        if whitelist_raw == "1":
            sonuc["risk_delta"] -= 5.0
            sonuc["notlar"].append("Beyaz liste kısıtlaması var")

        detay_tr.append(_bayrak_tr("is_honeypot", "Honeypot"))
        detay_tr.append(_bayrak_tr("cannot_sell_all", "Tümünü Satamama"))
        detay_tr.append(_bayrak_tr("is_open_source", "Açık Kaynak"))
        detay_tr.append(_bayrak_tr("is_proxy", "Proxy Kontrat"))
        detay_tr.append(_bayrak_tr("is_mintable", "Mint Yetkisi"))
        detay_tr.append(_bayrak_tr("transfer_pausable", "Transfer Durdurma"))
        detay_tr.append(_bayrak_tr("trading_cooldown", "İşlem Bekleme Süresi"))
        detay_tr.append(_bayrak_tr("is_blacklisted", "Kara Liste"))
        detay_tr.append(_bayrak_tr("is_whitelisted", "Beyaz Liste"))

        owner = str(info.get("owner_address") or "").strip()
        if owner:
            devredildi = owner.lower() in ZERO_ADDRESSES
            if devredildi:
                sonuc["risk_delta"] += 4.0
                sonuc["kalite_delta"] += 3.0
            else:
                sonuc["risk_delta"] -= 8.0
                sonuc["notlar"].append("Sahiplik devredilmemiş")
            detay_tr.append(f"Sahiplik Devredildi mi: {'Evet' if devredildi else 'Hayır'} ({owner[:8]}...)")
        else:
            sonuc["veri_delta"] -= 4.0
            detay_tr.append("Sahiplik Devredildi mi: Bilinmiyor")

        holder_count = info.get("holder_count")
        if holder_count is not None and str(holder_count).strip() != "":
            detay_tr.append(f"Holder Sayısı: {holder_count}")
            try:
                hc = int(float(holder_count))
                if hc >= 500:
                    sonuc["kalite_delta"] += 3.0
                elif hc < 50:
                    sonuc["kalite_delta"] -= 6.0
            except Exception:
                pass

        lp_holders = info.get("lp_holder_count")
        if lp_holders is not None and str(lp_holders).strip() != "":
            detay_tr.append(f"LP Holder Sayısı: {lp_holders}")
            try:
                lp_val = int(float(lp_holders))
                if lp_val <= 3:
                    sonuc["risk_delta"] -= 10.0
                    sonuc["notlar"].append(f"Düşük LP holder sayısı ({lp_val})")
                elif lp_val >= 10:
                    sonuc["risk_delta"] += 2.0
            except Exception:
                pass

        mint_sol = info.get("mintable")
        if isinstance(mint_sol, dict):
            if str(mint_sol.get("status", "0")) == "1":
                sonuc["kalite_delta"] -= 20.0
                sonuc["risk_delta"] -= 20.0
                sonuc["notlar"].append("Solana mint yetkisi açık")
                detay_tr.append("Solana Mint Yetkisi: Açık")
            else:
                sonuc["risk_delta"] += 3.0
                detay_tr.append("Solana Mint Yetkisi: Kapalı")

        freeze_sol = info.get("freezeable")
        if isinstance(freeze_sol, dict):
            if str(freeze_sol.get("status", "0")) == "1":
                sonuc["kritik_risk"] = True
                sonuc["risk_delta"] -= 35.0
                sonuc["risk_cap"] = min(sonuc["risk_cap"], 25.0)
                sonuc["notlar"].append("Solana freeze yetkisi açık (tavan 25)")
                detay_tr.append("Solana Freeze Yetkisi: Açık")
            else:
                sonuc["risk_delta"] += 4.0
                detay_tr.append("Solana Freeze Yetkisi: Kapalı")

        sonuc["detay_tr"] = detay_tr
        return sonuc
    except Exception as exc:
        sonuc["notlar"].append(f"Eksik Denetim: GoPlus hata ({exc})")
        sonuc["veri_delta"] -= 12.0
        sonuc["risk_delta"] -= 12.0
        return sonuc


def rugcheck_sorgula(zincir: str, adres: str, timeout: int = 10) -> dict[str, Any]:
    sonuc: dict[str, Any] = {
        "ok": False,
        "risk_delta": 0.0,
        "veri_delta": 0.0,
        "risk_cap": 100.0,
        "kritik_risk": False,
        "notlar": [],
    }
    if zincir.lower() != "solana":
        return sonuc

    try:
        resp = requests.get(f"https://api.rugcheck.xyz/v1/tokens/{adres}/report", timeout=timeout)
        if resp.status_code != 200:
            sonuc["notlar"].append(f"Eksik Denetim: RugCheck HTTP {resp.status_code}")
            sonuc["veri_delta"] -= 10.0
            sonuc["risk_delta"] -= 10.0
            return sonuc

        data = resp.json() if resp.text else {}
        sonuc["ok"] = True
        sonuc["veri_delta"] += 20.0

        norm_raw = data.get("score_normalised")
        if norm_raw is not None:
            norm_val = float(norm_raw)
            if norm_val >= 70:
                sonuc["kritik_risk"] = True
                sonuc["risk_delta"] -= 35.0
                sonuc["risk_cap"] = min(sonuc["risk_cap"], 30.0)
                sonuc["notlar"].append(f"RugCheck yüksek risk ({norm_val})")
            elif norm_val >= 40:
                sonuc["risk_delta"] -= 15.0
                sonuc["notlar"].append(f"RugCheck orta risk ({norm_val})")
            elif norm_val < 20:
                sonuc["risk_delta"] += 4.0

        for r in data.get("risks") or []:
            if not isinstance(r, dict):
                continue
            lvl = str(r.get("level") or "").lower()
            name = str(r.get("name") or "Risk").strip()
            if lvl in {"danger", "high", "critical"}:
                sonuc["kritik_risk"] = True
                sonuc["risk_delta"] -= 20.0
                sonuc["risk_cap"] = min(sonuc["risk_cap"], 35.0)
                sonuc["notlar"].append(f"RugCheck kritik: {name}")
            elif lvl in {"warn", "warning", "medium"}:
                sonuc["risk_delta"] -= 8.0
                sonuc["notlar"].append(f"RugCheck uyarı: {name}")
        return sonuc
    except Exception as exc:
        sonuc["notlar"].append(f"Eksik Denetim: RugCheck hata ({exc})")
        sonuc["veri_delta"] -= 10.0
        sonuc["risk_delta"] -= 10.0
        return sonuc


def solsniffer_sorgula(zincir: str, adres: str, timeout: int = 10) -> dict[str, Any]:
    sonuc: dict[str, Any] = {
        "ok": False,
        "risk_delta": 0.0,
        "veri_delta": 0.0,
        "risk_cap": 100.0,
        "kritik_risk": False,
        "notlar": [],
    }
    if zincir.lower() != "solana" or not SOLSNIFFER_API_KEY:
        return sonuc

    try:
        resp = requests.get(
            f"https://solsniffer.com/api/v2/token/{adres}",
            headers={"X-API-KEY": SOLSNIFFER_API_KEY, "Accept": "application/json"},
            timeout=timeout,
        )
        if resp.status_code != 200:
            sonuc["notlar"].append(f"Eksik Denetim: SolSniffer HTTP {resp.status_code}")
            sonuc["veri_delta"] -= 5.0
            return sonuc

        data = resp.json() if resp.text else {}
        nested = data.get("data") if isinstance(data.get("data"), dict) else {}
        ham = (
            data.get("snifScore")
            or data.get("snif_score")
            or data.get("score")
            or nested.get("snifScore")
            or nested.get("snif_score")
            or nested.get("score")
        )
        if ham is None:
            sonuc["notlar"].append("Eksik Denetim: SolSniffer skoru okunamadı")
            sonuc["veri_delta"] -= 5.0
            return sonuc

        puan = float(ham)
        sonuc["ok"] = True
        sonuc["veri_delta"] += 15.0
        if puan < 50:
            sonuc["kritik_risk"] = True
            sonuc["risk_delta"] -= 25.0
            sonuc["risk_cap"] = min(sonuc["risk_cap"], 35.0)
            sonuc["notlar"].append(f"SolSniffer düşük skor ({puan})")
        elif puan < 70:
            sonuc["risk_delta"] -= 12.0
            sonuc["notlar"].append(f"SolSniffer orta skor ({puan})")
        elif puan < 80:
            sonuc["risk_delta"] -= 5.0
        else:
            sonuc["risk_delta"] += 3.0
        return sonuc
    except Exception as exc:
        sonuc["notlar"].append(f"Eksik Denetim: SolSniffer hata ({exc})")
        sonuc["veri_delta"] -= 5.0
        return sonuc


def cyberscope_sorgula(zincir: str, adres: str, timeout: int = 10) -> dict[str, Any]:
    sonuc: dict[str, Any] = {
        "ok": False,
        "risk_delta": 0.0,
        "veri_delta": 0.0,
        "risk_cap": 100.0,
        "kritik_risk": False,
        "notlar": [],
    }
    cs_net = CYBERSCOPE_CHAIN_MAP.get(zincir.lower())
    adres_temiz = (adres or "").strip()
    if not cs_net or not CYBERSCOPE_API_KEY or not adres_temiz:
        return sonuc

    try:
        resp = requests.get(
            "https://app.cyberscope.io/api/score",
            params={"address": adres_temiz, "network": cs_net},
            headers={"x-api-key": CYBERSCOPE_API_KEY, "Accept": "application/json"},
            timeout=timeout,
        )
        if resp.status_code == 400:
            log(f"Cyberscope 400 ({cs_net}:{adres_temiz}) -> {resp.text[:180]}")
            sonuc["notlar"].append("Eksik Denetim: Cyberscope geçersiz istek/ağ (400)")
            sonuc["veri_delta"] -= 5.0
            return sonuc
        if resp.status_code != 200:
            log(f"Cyberscope HTTP {resp.status_code} ({cs_net}:{adres_temiz}) -> {resp.text[:180]}")
            sonuc["notlar"].append(f"Eksik Denetim: Cyberscope HTTP {resp.status_code}")
            sonuc["veri_delta"] -= 5.0
            return sonuc

        data = resp.json() if resp.text else {}
        nested = data.get("data") if isinstance(data.get("data"), dict) else {}
        ham = (
            data.get("score")
            or data.get("security_score")
            or nested.get("score")
            or nested.get("security_score")
        )
        if ham is None:
            sonuc["notlar"].append("Eksik Denetim: Cyberscope skoru okunamadı")
            sonuc["veri_delta"] -= 5.0
            return sonuc

        puan = float(ham)
        sonuc["ok"] = True
        sonuc["veri_delta"] += 12.0
        if puan < 50:
            sonuc["kritik_risk"] = True
            sonuc["risk_delta"] -= 25.0
            sonuc["risk_cap"] = min(sonuc["risk_cap"], 35.0)
            sonuc["notlar"].append(f"Cyberscope düşük skor ({puan})")
        elif puan < 70:
            sonuc["risk_delta"] -= 12.0
            sonuc["notlar"].append(f"Cyberscope orta-düşük skor ({puan})")
        elif puan < 80:
            sonuc["risk_delta"] -= 5.0
        else:
            sonuc["risk_delta"] += 3.0
        return sonuc
    except Exception as exc:
        sonuc["notlar"].append(f"Eksik Denetim: Cyberscope hata ({exc})")
        sonuc["veri_delta"] -= 5.0
        return sonuc


def coinstats_sorgula(zincir: str, adres: str, timeout: int = 10) -> dict[str, Any]:
    sonuc: dict[str, Any] = {
        "ok": False,
        "risk_delta": 0.0,
        "veri_delta": 0.0,
        "risk_cap": 100.0,
        "kritik_risk": False,
        "notlar": [],
    }
    cs_chain = COINSTATS_CHAIN_MAP.get(zincir.lower())
    adres_temiz = (adres or "").strip()
    if not COINSTATS_API_KEY or not cs_chain or not adres_temiz.startswith("0x"):
        return sonuc

    try:
        resp = requests.get(
            "https://api.coinstats.app/public/v1/token-risks",
            params={"address": adres_temiz, "chain": cs_chain},
            headers={"X-API-KEY": COINSTATS_API_KEY, "Accept": "application/json"},
            timeout=timeout,
        )
        if resp.status_code != 200:
            sonuc["notlar"].append(f"Eksik Denetim: CoinStats HTTP {resp.status_code}")
            sonuc["veri_delta"] -= 4.0
            return sonuc

        data = resp.json() if resp.text else {}
        results = data.get("results") or []
        score = data.get("score")
        if not results and score is None:
            sonuc["notlar"].append("CoinStats: Henüz indekslenmemiş")
            return sonuc

        sonuc["ok"] = True
        sonuc["veri_delta"] += 12.0

        for item in results:
            if not isinstance(item, dict):
                continue
            sev = str(item.get("severity") or "").lower()
            val = str(item.get("value") or "").lower()
            if val == "true" and sev in {"critical", "high"}:
                sonuc["kritik_risk"] = True
                sonuc["risk_delta"] -= 35.0
                sonuc["risk_cap"] = min(sonuc["risk_cap"], 25.0)
                sonuc["notlar"].append(f"CoinStats kritik: {item.get('title') or 'risk'}")

        if score is not None:
            risk_score = float(score)
            if risk_score >= 70:
                sonuc["risk_delta"] -= 25.0
            elif risk_score < 25:
                sonuc["risk_delta"] += 4.0
        return sonuc
    except Exception as exc:
        sonuc["notlar"].append(f"Eksik Denetim: CoinStats hata ({exc})")
        sonuc["veri_delta"] -= 4.0
        return sonuc


def cryptorank_sorgula(sembol: str, timeout: int = 10) -> dict[str, Any]:
    sonuc: dict[str, Any] = {
        "ok": False,
        "risk_delta": 0.0,
        "veri_delta": 0.0,
        "notlar": [],
    }
    sembol_temiz = (sembol or "").strip().upper()
    if not CRYPTORANK_API_KEY or not sembol_temiz:
        return sonuc

    try:
        resp = requests.get(
            "https://api.cryptorank.io/v3/currencies/list",
            params={"symbols": sembol_temiz, "api_key": CRYPTORANK_API_KEY},
            timeout=timeout,
        )
        if resp.status_code != 200:
            sonuc["notlar"].append(f"Eksik Denetim: CryptoRank HTTP {resp.status_code}")
            sonuc["veri_delta"] -= 3.0
            return sonuc

        payload = resp.json() if resp.text else {}
        items = payload.get("data") if isinstance(payload, dict) else []
        if not items:
            sonuc["notlar"].append("CryptoRank: Kayıt yok (yeni DEX token)")
            return sonuc

        sonuc["ok"] = True
        sonuc["veri_delta"] += 8.0
        sonuc["risk_delta"] += 2.0
        return sonuc
    except Exception as exc:
        sonuc["notlar"].append(f"Eksik Denetim: CryptoRank hata ({exc})")
        sonuc["veri_delta"] -= 3.0
        return sonuc


def isthiscoinascam_sorgula(sembol: str, adres: str, timeout: int = 8) -> dict[str, Any]:
    sonuc: dict[str, Any] = {
        "ok": False,
        "rating": None,
        "not": "",
        "risk_delta": 0.0,
        "kritik_risk": False,
    }
    if not ENABLE_ISTHISCOINASCAM_SCRAPE:
        return sonuc

    sorgu = (sembol or "").strip() or (adres or "").strip()
    if not sorgu:
        return sonuc

    url = f"https://isthiscoinascam.com/?q={urllib.parse.quote(sorgu)}"
    headers = {
        "User-Agent": "Mozilla/5.0 (compatible; DexScoreBot/1.0)",
        "Accept": "text/html,application/xhtml+xml",
    }
    try:
        resp = requests.get(url, headers=headers, timeout=timeout, allow_redirects=True)
        if resp.status_code != 200:
            sonuc["not"] = f"IsThisCoinAScam: HTTP {resp.status_code} (puanlanmadı)"
            return sonuc

        html = resp.text or ""
        m_rate = re.search(r"\bRated\s+([A-F][+-]?)\b", html, flags=re.IGNORECASE)
        rating = m_rate.group(1).upper() if m_rate else None
        sonuc["ok"] = True
        sonuc["rating"] = rating

        if rating:
            sonuc["not"] = f"IsThisCoinAScam: {rating}"
            if rating.startswith(("D", "F")):
                sonuc["risk_delta"] -= 10.0
                sonuc["not"] += " (düşük not - ek kontrol)"
            elif rating.startswith(("A", "B")):
                sonuc["risk_delta"] += 3.0
        else:
            sonuc["not"] = "IsThisCoinAScam: Sayfa alındı, net harf notu yok"
        return sonuc
    except Exception as exc:
        sonuc["not"] = f"IsThisCoinAScam: Erişilemedi ({exc})"
        return sonuc


def evaluate_four_scores(
    aday: dict[str, Any],
    solsniffer_calls_used: int = 0,
    coinstats_calls_used: int = 0,
    cryptorank_calls_used: int = 0,
    dexpaprika_calls_used: int = 0,
) -> dict[str, Any]:
    zincir = aday["zincir"]
    adres = aday["adres"]
    liq = float(aday["likidite_usd"])
    vol_24h = float(aday["hacim_24s"])
    vol_1h = float(aday["hacim_1s"])
    buys_1h = int(aday["alis_1s"])
    sells_1h = int(aday["satis_1s"])
    chg_1h = float(aday["fiyat_degisim_1s"])
    age_h = aday["yas_saat"]
    impact_pct = float(aday["tahmini_fiyat_etkisi_pct"])

    notlar: list[str] = []
    goplus_detay_tr: list[str] = []
    zero_tax_ok = True
    kritik_risk = False
    eksik_denetim_var = False
    risk_cap = 100.0

    kalite = 50.0
    if liq >= 100000:
        kalite += 14.0
    elif liq >= 30000:
        kalite += 7.0

    if impact_pct > 5.0:
        kalite -= 18.0
        notlar.append(f"Yüksek fiyat etkisi (~%{impact_pct:.1f})")
    elif impact_pct > 2.5:
        kalite -= 8.0
        notlar.append(f"Orta fiyat etkisi (~%{impact_pct:.1f})")
    else:
        kalite += 4.0

    if age_h is not None and age_h < 1.0:
        kalite -= 10.0
        notlar.append("Havuz 1 saatten genç")
    elif age_h is not None and age_h >= 24.0:
        kalite += 5.0

    momentum = 50.0
    total_tx_1h = buys_1h + sells_1h
    if total_tx_1h >= 30:
        buy_ratio = buys_1h / max(1, total_tx_1h)
        if 0.45 <= buy_ratio <= 0.75:
            momentum += 14.0
        elif buy_ratio < 0.35:
            momentum -= 20.0
            notlar.append("Satış baskısı ağırlıklı (1s)")
        elif buy_ratio > 0.92 and total_tx_1h > 100:
            momentum -= 10.0
            notlar.append("Aşırı tek yönlü işlem yoğunluğu")

    vol_liq_ratio = vol_24h / max(1.0, liq)
    if vol_liq_ratio > 12.0 and abs(chg_1h) < 3.0:
        momentum -= 20.0
        notlar.append("Yüksek hacim ama durgun fiyat (yapay hacim riski)")
    elif 0.5 <= vol_liq_ratio <= 8.0 and chg_1h > 0:
        momentum += 14.0

    if vol_1h > 0 and chg_1h < -15.0:
        momentum -= 20.0
        notlar.append(f"1s sert geri çekilme (%{chg_1h:.1f})")
    elif chg_1h >= 5.0 and vol_1h > 0:
        momentum += 5.0

    risk = 65.0
    veri_guveni = 20.0
    kaynak_basarili = 1

    gecko = fetch_geckoterminal_pool(zincir, aday.get("pair_address", ""), adres=adres)
    if gecko["ok"]:
        kaynak_basarili += 1
        veri_guveni += 18.0
        risk += 3.0
        if gecko["liq_usd"] and liq > 0:
            diff_pct = abs(gecko["liq_usd"] - liq) / max(gecko["liq_usd"], liq) * 100.0
            if diff_pct > 35.0:
                veri_guveni -= 18.0
                risk -= 8.0
                notlar.append(f"DexScreener-GeckoTerminal likidite farkı (%{diff_pct:.0f})")
            else:
                veri_guveni += 4.0
    else:
        eksik_denetim_var = True
        veri_guveni -= 6.0
        risk -= 5.0
        notlar.append("Eksik Denetim: GeckoTerminal çapraz verisi alınamadı")

    if (not gecko["ok"] or dexpaprika_calls_used < MAX_DEXPAPRIKA_CALLS_PER_RUN) and (
        dexpaprika_calls_used < MAX_DEXPAPRIKA_CALLS_PER_RUN
    ):
        dexpaprika_calls_used += 1
        dp = dexpaprika_sorgula(zincir, adres)
        notlar.extend(dp["notlar"])
        veri_guveni += dp["veri_delta"]
        risk += dp["risk_delta"]
        if dp["ok"]:
            kaynak_basarili += 1
            if dp["liq_usd"] and liq > 0:
                dp_diff = abs(dp["liq_usd"] - liq) / max(dp["liq_usd"], liq) * 100.0
                if dp_diff > 35.0:
                    veri_guveni -= 10.0
                    notlar.append(f"DexScreener-DexPaprika likidite farkı (%{dp_diff:.0f})")

    if age_h is None:
        eksik_denetim_var = True
        veri_guveni -= 4.0
        notlar.append("Eksik Denetim: Havuz yaşı bilgisi eksik")

    if zincir in EVM_CHAIN_IDS:
        hp = honeypot_sorgula(zincir, adres)
        notlar.extend(hp["notlar"])
        veri_guveni += hp["veri_delta"]
        risk += hp["risk_delta"]
        risk_cap = min(risk_cap, hp["risk_cap"])
        if hp["ok"]:
            kaynak_basarili += 1
            if not hp["zero_tax"]:
                zero_tax_ok = False
            if hp["kritik_risk"]:
                kritik_risk = True
        else:
            eksik_denetim_var = True

        gp = goplus_sorgula(zincir, adres)
        notlar.extend(gp["notlar"])
        goplus_detay_tr = gp.get("detay_tr") or []
        veri_guveni += gp["veri_delta"]
        risk += gp["risk_delta"]
        kalite += gp["kalite_delta"]
        risk_cap = min(risk_cap, gp["risk_cap"])
        if gp["ok"]:
            kaynak_basarili += 1
            if not gp["zero_tax"]:
                zero_tax_ok = False
            if gp["kritik_risk"]:
                kritik_risk = True
        else:
            eksik_denetim_var = True

        cs = cyberscope_sorgula(zincir, adres)
        notlar.extend(cs["notlar"])
        veri_guveni += cs["veri_delta"]
        risk += cs["risk_delta"]
        risk_cap = min(risk_cap, cs["risk_cap"])
        if cs["ok"]:
            kaynak_basarili += 1
            if cs["kritik_risk"]:
                kritik_risk = True

        if COINSTATS_API_KEY and coinstats_calls_used < MAX_COINSTATS_CALLS_PER_RUN:
            coinstats_calls_used += 1
            cstats = coinstats_sorgula(zincir, adres)
            notlar.extend(cstats["notlar"])
            veri_guveni += cstats["veri_delta"]
            risk += cstats["risk_delta"]
            risk_cap = min(risk_cap, cstats["risk_cap"])
            if cstats["ok"]:
                kaynak_basarili += 1
                if cstats["kritik_risk"]:
                    kritik_risk = True

    elif zincir == "solana":
        gp = goplus_sorgula(zincir, adres)
        notlar.extend(gp["notlar"])
        goplus_detay_tr = gp.get("detay_tr") or []
        veri_guveni += gp["veri_delta"]
        risk += gp["risk_delta"]
        kalite += gp["kalite_delta"]
        risk_cap = min(risk_cap, gp["risk_cap"])
        if gp["ok"]:
            kaynak_basarili += 1
            if not gp["zero_tax"]:
                zero_tax_ok = False
            if gp["kritik_risk"]:
                kritik_risk = True
        else:
            eksik_denetim_var = True

        rc = rugcheck_sorgula(zincir, adres)
        notlar.extend(rc["notlar"])
        veri_guveni += rc["veri_delta"]
        risk += rc["risk_delta"]
        risk_cap = min(risk_cap, rc["risk_cap"])
        if rc["ok"]:
            kaynak_basarili += 1
            if rc["kritik_risk"]:
                kritik_risk = True
        else:
            eksik_denetim_var = True

        if SOLSNIFFER_API_KEY and solsniffer_calls_used < MAX_SOLSNIFFER_CALLS_PER_RUN:
            solsniffer_calls_used += 1
            ss = solsniffer_sorgula(zincir, adres)
            notlar.extend(ss["notlar"])
            veri_guveni += ss["veri_delta"]
            risk += ss["risk_delta"]
            risk_cap = min(risk_cap, ss["risk_cap"])
            if ss["ok"]:
                kaynak_basarili += 1
                if ss["kritik_risk"]:
                    kritik_risk = True

    if CRYPTORANK_API_KEY and cryptorank_calls_used < MAX_CRYPTORANK_CALLS_PER_RUN:
        cryptorank_calls_used += 1
        cr = cryptorank_sorgula(aday["sembol"])
        notlar.extend(cr["notlar"])
        veri_guveni += cr["veri_delta"]
        risk += cr["risk_delta"]
        if cr["ok"]:
            kaynak_basarili += 1

    istc = isthiscoinascam_sorgula(aday["sembol"], adres)
    if istc["not"]:
        notlar.append(istc["not"])
    risk += istc["risk_delta"]
    if istc["kritik_risk"]:
        kritik_risk = True
        risk_cap = min(risk_cap, 25.0)

    temiz_notlar: list[str] = []
    for n in notlar:
        if n not in temiz_notlar:
            temiz_notlar.append(n)

    kalite_i = clamp_100(kalite)
    momentum_i = clamp_100(momentum)
    veri_i = clamp_100(veri_guveni)

    if eksik_denetim_var:
        risk_cap = min(risk_cap, 85.0)
    risk_i = clamp_100(min(risk, risk_cap))

    confidence_factor = 0.55 + (0.45 * (veri_i / 100.0))
    raw_genel = ((kalite_i * 0.25) + (momentum_i * 0.20) + (risk_i * 0.55)) * confidence_factor
    genel_skor = clamp_100(raw_genel)

    if kritik_risk or not zero_tax_ok or risk_i < 45:
        sinif = "Uzak dur"
        if genel_skor > 39:
            genel_skor = 39
    elif genel_skor >= MIN_CANDIDATE_SCORE and veri_i >= MIN_DATA_CONFIDENCE:
        sinif = "Aday"
    else:
        sinif = "İzle"

    return {
        "kalite": kalite_i,
        "momentum": momentum_i,
        "risk": risk_i,
        "veri_guveni": veri_i,
        "genel_skor": genel_skor,
        "sinif": sinif,
        "zero_tax_ok": zero_tax_ok,
        "kritik_risk": kritik_risk,
        "kaynak_sayisi": kaynak_basarili,
        "notlar": temiz_notlar,
        "goplus_detay_tr": goplus_detay_tr,
        "solsniffer_calls_used": solsniffer_calls_used,
        "coinstats_calls_used": coinstats_calls_used,
        "cryptorank_calls_used": cryptorank_calls_used,
        "dexpaprika_calls_used": dexpaprika_calls_used,
    }


def format_coin_card(aday: dict[str, Any], res: dict[str, Any]) -> str:
    alis_1s = int(aday["alis_1s"])
    satis_1s = int(aday["satis_1s"])
    toplam_tx_1s = alis_1s + satis_1s
    alis_oran_str = f" (%{alis_1s / toplam_tx_1s * 100:.0f})" if toplam_tx_1s > 0 else ""

    holder_sayisi_str = ""
    lp_holder_str = ""
    for d in (res.get("goplus_detay_tr") or []):
        if d.startswith("Holder Sayısı:"):
            holder_sayisi_str = d.split(":", 1)[1].strip()
        elif d.startswith("LP Holder Sayısı:"):
            lp_holder_str = d.split(":", 1)[1].strip()

    holder_parcalari: list[str] = []
    if holder_sayisi_str:
        holder_parcalari.append(f"Holder <b>{holder_sayisi_str}</b>")
    if lp_holder_str:
        holder_parcalari.append(f"LP <b>{lp_holder_str}</b>")
    holder_satiri = "\n  👥 " + " · ".join(holder_parcalari) if holder_parcalari else ""

    eksikler = [n.replace("Eksik Denetim: ", "") for n in (res.get("notlar") or []) if "Eksik Denetim" in n]
    eksik_satiri = f"\n  ⚠️ Eksik: {', '.join(eksikler[:2])}" if eksikler else ""

    sinif_ikon = {
        "Aday": "🟢",
        "İzle": "🟡",
        "Uzak dur": "🔴",
    }.get(res["sinif"], "⚪")

    zincir_ikon = {
        "solana": "🟣",
        "base": "🔵",
        "ethereum": "⚪",
        "bsc": "🟨",
    }.get(aday["zincir"].lower(), "🔹")

    skor_ikon = "🔥" if res["genel_skor"] >= 80 else ("⚡" if res["genel_skor"] >= 50 else "❄️")

    return (
        f"{sinif_ikon} <b>{aday['sembol']}</b> ({zincir_ikon} {aday['zincir'].upper()}) — <b>{res['sinif']}</b>\n"
        f"  {skor_ikon} Genel: <b>{res['genel_skor']}/100</b> | 💧 Liq: <b>${aday['likidite_usd']:,.0f}</b> | 🔍 Kaynak: <b>{res['kaynak_sayisi']}</b>\n"
        f"  📊 Hacim: 1s <b>${aday['hacim_1s']:,.0f}</b> · 24s <b>${aday['hacim_24s']:,.0f}</b>\n"
        f"  🔁 İşlem (1s): Alış <b>{alis_1s}</b>{alis_oran_str} · Satış <b>{satis_1s}</b>"
        f"{holder_satiri}\n"
        f"  📐 Kriterler: Kalite <b>{res['kalite']}</b> · Momentum <b>{res['momentum']}</b> · "
        f"Risk <b>{res['risk']}</b> · Veri Güveni <b>{res['veri_guveni']}</b>\n"
        f"  🔑 Kontrat: <code>{aday['adres']}</code>"
        f"{eksik_satiri}"
    )


def update_signal_performance(adaylar: list[dict[str, Any]], perf_path: str) -> list[dict[str, Any]]:
    kayitlar = load_json_file(perf_path, [])
    if not isinstance(kayitlar, list):
        kayitlar = []

    price_map: dict[str, float] = {}
    for a in adaylar:
        p = float(a.get("fiyat_usd") or 0.0)
        if p > 0:
            price_map[a["key"]] = p

    now_ts = utc_now_ts()
    for rec in kayitlar:
        if not isinstance(rec, dict):
            continue
        key = rec.get("key")
        entry_price = float(rec.get("entry_price") or 0.0)
        entry_ts = int(rec.get("entry_ts") or now_ts)
        cur_price = price_map.get(key)
        if cur_price and entry_price > 0:
            pct = ((cur_price - entry_price) / entry_price) * 100.0
            rec["high_pct"] = max(float(rec.get("high_pct", 0.0)), pct)
            rec["low_pct"] = min(float(rec.get("low_pct", 0.0)), pct)
            rec["last_price"] = cur_price
            rec["last_pct"] = round(pct, 2)

            elapsed_h = (now_ts - entry_ts) / 3600.0
            if elapsed_h >= 1.0 and rec.get("pct_1h") is None:
                rec["pct_1h"] = round(pct, 2)
            if elapsed_h >= 6.0 and rec.get("pct_6h") is None:
                rec["pct_6h"] = round(pct, 2)
            if elapsed_h >= 24.0 and rec.get("pct_24h") is None:
                rec["pct_24h"] = round(pct, 2)

    save_json_file(perf_path, kayitlar[-1000:])
    return kayitlar


def record_new_signal(
    kayitlar: list[dict[str, Any]],
    aday: dict[str, Any],
    eval_res: dict[str, Any],
    perf_path: str,
) -> None:
    kayitlar.append(
        {
            "key": aday["key"],
            "zincir": aday["zincir"],
            "sembol": aday["sembol"],
            "adres": aday["adres"],
            "entry_ts": utc_now_ts(),
            "entry_price": float(aday.get("fiyat_usd") or 0.0),
            "last_price": float(aday.get("fiyat_usd") or 0.0),
            "last_pct": 0.0,
            "high_pct": 0.0,
            "low_pct": 0.0,
            "pct_1h": None,
            "pct_6h": None,
            "pct_24h": None,
            "skorlar": {
                "kalite": eval_res["kalite"],
                "momentum": eval_res["momentum"],
                "risk": eval_res["risk"],
                "veri_guveni": eval_res["veri_guveni"],
                "genel": eval_res["genel_skor"],
            },
        }
    )
    save_json_file(perf_path, kayitlar[-1000:])


def _post_telegram_to_chat(chat_id: str, text: str) -> None:
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    payload = {
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }
    try:
        resp = requests.post(url, json=payload, timeout=10)
        if resp.status_code != 200:
            log(f"Telegram gönderim hatası: HTTP {resp.status_code} - {resp.text}")
    except Exception as exc:
        log(f"Telegram istisna: {exc}")


def send_telegram_to_chat(chat_id: str, text: str) -> None:
    if not TELEGRAM_BOT_TOKEN or not chat_id:
        log("Telegram kimlik bilgileri eksik; bildirim atlandı.")
        return

    if len(text) <= MAX_TELEGRAM_MSG_LEN:
        _post_telegram_to_chat(chat_id, text)
        return

    parcalar: list[str] = []
    aktif = ""
    for satir in text.split("\n"):
        aday_metin = f"{aktif}\n{satir}" if aktif else satir
        if len(aday_metin) > MAX_TELEGRAM_MSG_LEN:
            if aktif:
                parcalar.append(aktif)
            aktif = satir
        else:
            aktif = aday_metin
    if aktif:
        parcalar.append(aktif)

    for idx, parca in enumerate(parcalar):
        _post_telegram_to_chat(chat_id, parca)
        if idx < len(parcalar) - 1:
            time.sleep(TELEGRAM_CHUNK_DELAY_SEC)


def send_telegram_alert(text: str) -> None:
    send_telegram_to_chat(TELEGRAM_CHAT_ID, text)


def _parse_token_query(text: str) -> tuple[str | None, str | None]:
    clean = (text or "").strip()
    if not clean:
        return None, None

    parts = clean.split()
    cmd = parts[0].lower().split("@")[0]

    zincir: str | None = None
    adres: str | None = None

    if cmd in {"/kontrol", "/analiz", "/sor"} and len(parts) >= 2:
        if len(parts) >= 3 and parts[1].lower() in {"solana", "base", "ethereum", "bsc"}:
            zincir = parts[1].lower()
            adres = parts[2].strip()
        else:
            adres = parts[1].strip()
    else:
        m_evm = re.search(r"\b0x[a-fA-F0-9]{40}\b", clean)
        if m_evm:
            adres = m_evm.group(0)
            for c in ("solana", "base", "ethereum", "bsc"):
                if re.search(rf"\b{c}\b", clean, flags=re.IGNORECASE):
                    zincir = c
                    break
        else:
            m_sol = re.search(r"\b[1-9A-HJ-NP-Za-km-z]{32,44}\b", clean)
            if m_sol:
                adres = m_sol.group(0)
                zincir = "solana"

    return zincir, adres


def handle_telegram_message(chat_id: str, text: str) -> None:
    clean = (text or "").strip()
    cmd = clean.split()[0].lower().split("@")[0] if clean else ""

    if cmd in {"/start", "/yardim", "/help"}:
        send_telegram_to_chat(
            chat_id,
            "🤖 <b>Dex_Score_Bot Soru Modu</b>\n"
            "• <code>/kontrol base 0x...</code>\n"
            "• <code>/kontrol solana So111...</code>\n"
            "• Veya doğrudan kontrat adresi yapıştır.",
        )
        return

    zincir, adres = _parse_token_query(clean)
    if not adres:
        return

    send_telegram_to_chat(chat_id, f"🔎 İnceleniyor: <code>{adres}</code>")
    aday = fetch_single_token_candidate(adres, zincir=zincir)
    if not aday:
        send_telegram_to_chat(chat_id, f"⚠️ Havuz bulunamadı: <code>{adres}</code>")
        return

    res = evaluate_four_scores(
        aday,
        solsniffer_calls_used=0,
        coinstats_calls_used=0,
        cryptorank_calls_used=0,
        dexpaprika_calls_used=0,
    )
    kart = format_coin_card(aday, res)
    send_telegram_to_chat(chat_id, f"💬 <b>Anlık Sorgu Sonucu</b>\n\n{kart}")


def listen_telegram_questions() -> None:
    if not TELEGRAM_BOT_TOKEN:
        log("TELEGRAM_BOT_TOKEN eksik; dinleme modu başlatılamadı.")
        return

    offset = load_telegram_offset(BOT_OFFSET_FILE)
    log(f"Telegram soru dinleme modu başladı (offset={offset}).")

    while True:
        try:
            resp = requests.get(
                f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/getUpdates",
                params={"offset": offset, "timeout": 25},
                timeout=35,
            )
            if resp.status_code != 200:
                log(f"getUpdates hatası: HTTP {resp.status_code}")
                time.sleep(POLL_INTERVAL_SEC)
                continue

            updates = (resp.json() or {}).get("result") or []
            for upd in updates:
                if not isinstance(upd, dict):
                    continue
                update_id = int(upd.get("update_id") or 0)
                if update_id >= offset:
                    offset = update_id + 1
                    save_telegram_offset(BOT_OFFSET_FILE, offset)

                msg = upd.get("message") or upd.get("edited_message") or {}
                chat_id = str((msg.get("chat") or {}).get("id") or "").strip()
                text = str(msg.get("text") or "").strip()
                if not chat_id or not text:
                    continue

                if TELEGRAM_CHAT_ID and chat_id != TELEGRAM_CHAT_ID:
                    continue

                handle_telegram_message(chat_id, text)
        except Exception as exc:
            log(f"Dinleme döngüsü hatası: {exc}")
            time.sleep(POLL_INTERVAL_SEC)


def run_scan() -> None:
    log("Dex_Score_Bot (Tavan/Veto + Renkli Satır Satır + Kriterli + Kontratlı + CoinStats + CryptoRank + DexPaprika) başladı.")
    seen_tokens = load_seen_tokens(SEEN_TOKENS_FILE)
    adaylar = fetch_dexscreener_candidates()
    kayitlar = update_signal_performance(adaylar, SIGNAL_PERF_FILE)
    log(f"Ön filtreyi geçen aday sayısı: {len(adaylar)} | Kayıtlı sinyal: {len(kayitlar)}")

    solsniffer_calls_used = 0
    coinstats_calls_used = 0
    cryptorank_calls_used = 0
    dexpaprika_calls_used = 0
    alert_count = 0
    evaluated_count = 0
    incelenen_raporlar: list[str] = []

    for aday in adaylar:
        key = aday["key"]
        if key in seen_tokens:
            continue

        evaluated_count += 1
        res = evaluate_four_scores(
            aday,
            solsniffer_calls_used,
            coinstats_calls_used,
            cryptorank_calls_used,
            dexpaprika_calls_used,
        )
        solsniffer_calls_used = res["solsniffer_calls_used"]
        coinstats_calls_used = res["coinstats_calls_used"]
        cryptorank_calls_used = res["cryptorank_calls_used"]
        dexpaprika_calls_used = res["dexpaprika_calls_used"]
        seen_tokens.add(key)

        alis_1s = int(aday["alis_1s"])
        satis_1s = int(aday["satis_1s"])

        log(
            f"{aday['zincir'].upper()} | {aday['sembol']} | Sınıf: {res['sinif']} | "
            f"Genel: {res['genel_skor']} (K:{res['kalite']} M:{res['momentum']} "
            f"R:{res['risk']} VG:{res['veri_guveni']}) | Liq: ${aday['likidite_usd']:,.0f} | "
            f"Vol 1s/24s: ${aday['hacim_1s']:,.0f}/${aday['hacim_24s']:,.0f} | "
            f"A/S 1s: {alis_1s}/{satis_1s}"
        )

        if res["sinif"] == "Aday":
            alert_count += 1
            record_new_signal(kayitlar, aday, res, SIGNAL_PERF_FILE)

        incelenen_raporlar.append(format_coin_card(aday, res))

    save_seen_tokens(SEEN_TOKENS_FILE, seen_tokens)
    log(f"Tarama tamamlandı. Yeni Aday bildirimi: {alert_count}, Toplam görülen: {len(seen_tokens)}")

    if incelenen_raporlar:
        taranan_blogu = "\n\n<b>Taranan Tüm Coinler:</b>\n\n" + "\n\n".join(incelenen_raporlar)
    else:
        taranan_blogu = "\n\n<b>Taranan Tüm Coinler:</b>\n• Yeni coin bulunamadı"

    baslik = (
        f"🟢 <b>TARAMA RAPORU (YENİ ADAY: {alert_count})</b>"
        if alert_count > 0
        else "🟡 <b>TARAMA ÖZETİ (YENİ ADAY YOK)</b>"
    )

    rapor_msg = (
        f"{baslik}\n"
        f"Ön filtre aday: <b>{len(adaylar)}</b> | Yeni incelenen: <b>{evaluated_count}</b> | "
        f"Toplam görülen: <b>{len(seen_tokens)}</b>"
        f"{taranan_blogu}"
    )
    send_telegram_alert(rapor_msg)


def main() -> None:
    parser = argparse.ArgumentParser(description="Dex_Score_Bot")
    parser.add_argument(
        "--listen",
        action="store_true",
        help="Telegram'dan gelen coin sorularını polling ile dinler.",
    )
    parser.add_argument(
        "--scan",
        action="store_true",
        help="Tek seferlik tarama raporu üretir (varsayılan).",
    )
    args = parser.parse_args()

    if args.listen:
        listen_telegram_questions()
    else:
        run_scan()


if __name__ == "__main__":
    main()

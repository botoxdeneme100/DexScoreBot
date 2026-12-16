import json
import os
import time
from typing import Any, Dict, List, Optional, Union
from dotenv import load_dotenv
import requests

load_dotenv()

TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()
GOPLUS_API_KEY = os.getenv("GOPLUS_API_KEY", "").strip()

MIN_LIKIDITE_USD = 10000.0
MIN_SKOR = 80
MAX_SKOR_KRITIK_RISK = 79  # Kritik yoğunlaşma/yetki riski varsa 80+ barajına çıkamaz
MAX_VERGI_YUZDE = 0.0  # Alım veya satım vergisi > 0 ise otomatik ele
MAX_RAPOR_ADEDI = 3
MAX_TARAMA_ADEDI = 35
TEKRAR_BEKLEME_SAAT = 24.0  # Aynı token bu süre içinde tekrar bildirilmez
GECE_KAYIT_DOSYASI = os.getenv("SEEN_TOKENS_FILE", "gorulen_tokenler.json").strip() or "gorulen_tokenler.json"
TIMEOUT = 10
HEADERS = {"Accept": "application/json", "User-Agent": "DexScoreBot/3.8"}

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

ZERO_ADDRESSES = {
    "",
    "0x0000000000000000000000000000000000000000",
    "0x000000000000000000000000000000000000dead",
}

YOGUNLASMA_ANAHTARLARI = (
    "whale",
    "insider",
    "concentrat",
    "top holder",
    "holder",
    "lp",
    "liquidity",
    "dev",
    "creator",
    "authority",
    "mint",
    "freeze",
    "high",
    "danger",
    "critical",
)


def _flag_aktif_mi(val: Any) -> bool:
    return str(val).strip().lower() in {"1", "true", "yes"}


def _yuzde_cevir(val: Any) -> Optional[float]:
    if val is None or str(val).strip() == "":
        return None
    try:
        sayi = float(val)
        return sayi * 100.0 if 0 < sayi <= 1.0 else sayi
    except Exception:
        return None


def _cozumlenen_chat_id(ham_id: str) -> Union[int, str]:
    temiz = ham_id.strip()
    if temiz.lstrip("-").isdigit():
        return int(temiz)
    return temiz


def _token_anahtari(chain: str, adres: str) -> str:
    return f"{chain.strip().lower()}:{adres.strip().lower()}"


def gorulen_tokenleri_yukle(dosya_yolu: str = GECE_KAYIT_DOSYASI) -> Dict[str, float]:
    simdi = time.time()
    gecerli_sure = TEKRAR_BEKLEME_SAAT * 3600.0
    kayitlar: Dict[str, float] = {}

    if not os.path.exists(dosya_yolu):
        return kayitlar

    try:
        with open(dosya_yolu, "r", encoding="utf-8") as f:
            ham = json.load(f)
        if isinstance(ham, dict):
            for anahtar, ts in ham.items():
                try:
                    ts_float = float(ts)
                    if (simdi - ts_float) < gecerli_sure:
                        kayitlar[str(anahtar).lower()] = ts_float
                except Exception:
                    continue
    except Exception:
        return {}

    return kayitlar


def gorulen_tokenleri_kaydet(kayitlar: Dict[str, float], dosya_yolu: str = GECE_KAYIT_DOSYASI) -> None:
    try:
        with open(dosya_yolu, "w", encoding="utf-8") as f:
            json.dump(kayitlar, f, indent=2, sort_keys=True)
    except Exception as exc:
        print(f"KAYIT DOSYASI UYARISI ({dosya_yolu}): {exc}")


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
        return {"kontrol_edildi": False, "is_honeypot": False, "buy_tax": None, "sell_tax": None}

    try:
        resp = requests.get(
            "https://api.honeypot.is/v2/IsHoneypot",
            params={"address": adres, "chainID": chain_id},
            headers=HEADERS,
            timeout=TIMEOUT,
        )
        if not resp.ok:
            return {"kontrol_edildi": False, "is_honeypot": False, "buy_tax": None, "sell_tax": None}

        data = resp.json() or {}
        hp_res = data.get("honeypotResult") or {}
        sim_res = data.get("simulationResult") or {}
        return {
            "kontrol_edildi": True,
            "is_honeypot": bool(hp_res.get("isHoneypot", False)),
            "buy_tax": _yuzde_cevir(sim_res.get("buyTax")),
            "sell_tax": _yuzde_cevir(sim_res.get("sellTax")),
        }
    except Exception:
        return {"kontrol_edildi": False, "is_honeypot": False, "buy_tax": None, "sell_tax": None}


def goplus_sorgula(chain: str, adres: str) -> Dict[str, Any]:
    headers = dict(HEADERS)
    if GOPLUS_API_KEY:
        headers["Authorization"] = f"Bearer {GOPLUS_API_KEY}"

    base_out: Dict[str, Any] = {
        "kontrol_edildi": False,
        "is_honeypot": False,
        "buy_tax": None,
        "sell_tax": None,
        "open_source": None,
        "uyarilar": [],
        "ceza": 0.0,
        "kritik_risk": False,
    }

    try:
        if chain.lower() == "solana":
            resp = requests.get(
                "https://api.gopluslabs.io/api/v1/solana/token_security",
                params={"contract_addresses": adres},
                headers=headers,
                timeout=TIMEOUT,
            )
            if not resp.ok:
                return base_out

            result_map = (resp.json() or {}).get("result") or {}
            info = result_map.get(adres) or result_map.get(adres.lower()) or {}
            if not info:
                return base_out

            uyarilar: List[str] = []
            ceza = 0.0
            kritik_risk = False

            if _flag_aktif_mi((info.get("mintable") or {}).get("status")):
                uyarilar.append("Mint Açık (Arz Artabilir)")
                ceza += 14.0
                kritik_risk = True
            if _flag_aktif_mi((info.get("freezeable") or {}).get("status")):
                uyarilar.append("Freeze Yetkisi Açık")
                ceza += 14.0
                kritik_risk = True
            if _flag_aktif_mi((info.get("metadata_mutable") or {}).get("metadataModifiable")):
                uyarilar.append("Metadata Değişebilir")
                ceza += 7.0

            return {
                "kontrol_edildi": True,
                "is_honeypot": False,
                "buy_tax": 0.0,
                "sell_tax": 0.0,
                "open_source": None,
                "uyarilar": uyarilar,
                "ceza": min(32.0, ceza),
                "kritik_risk": kritik_risk,
            }

        chain_id = EVM_CHAIN_IDS.get(chain.lower())
        if not chain_id or not adres.startswith("0x"):
            return base_out

        resp = requests.get(
            f"https://api.gopluslabs.io/api/v1/token_security/{chain_id}",
            params={"contract_addresses": adres.lower()},
            headers=headers,
            timeout=TIMEOUT,
        )
        if not resp.ok:
            return base_out

        result_map = (resp.json() or {}).get("result") or {}
        info = result_map.get(adres.lower()) or result_map.get(adres) or {}
        if not info:
            return base_out

        uyarilar = []
        ceza = 0.0
        kritik_risk = False

        is_hp = _flag_aktif_mi(info.get("is_honeypot"))
        cannot_sell = _flag_aktif_mi(info.get("cannot_sell_all"))
        buy_tax = _yuzde_cevir(info.get("buy_tax"))
        sell_tax = _yuzde_cevir(info.get("sell_tax"))
        open_source = _flag_aktif_mi(info.get("is_open_source"))

        if is_hp:
            uyarilar.append("HONEYPOT")
            ceza += 30.0
            kritik_risk = True
        if cannot_sell:
            uyarilar.append("Satış Engeli")
            ceza += 20.0
            kritik_risk = True
        if (buy_tax or 0.0) > MAX_VERGI_YUZDE or (sell_tax or 0.0) > MAX_VERGI_YUZDE:
            uyarilar.append(f"Vergi A:{buy_tax or 0:g}%/S:{sell_tax or 0:g}%")
            ceza += 12.0 if max(buy_tax or 0.0, sell_tax or 0.0) < 50.0 else 25.0
            kritik_risk = True
        if _flag_aktif_mi(info.get("slippage_modifiable")):
            uyarilar.append("Vergi Değişebilir")
            ceza += 8.0
        if _flag_aktif_mi(info.get("transfer_pausable")):
            uyarilar.append("Transfer Durdurulabilir")
            ceza += 10.0
            kritik_risk = True
        if _flag_aktif_mi(info.get("is_mintable")):
            uyarilar.append("Mint Açık")
            ceza += 14.0
            kritik_risk = True
        if _flag_aktif_mi(info.get("is_proxy")):
            uyarilar.append("Proxy")
            ceza += 6.0
        if _flag_aktif_mi(info.get("is_blacklisted")):
            uyarilar.append("Blacklist")
            ceza += 10.0
            kritik_risk = True
        if _flag_aktif_mi(info.get("is_whitelisted")):
            uyarilar.append("Whitelist")
            ceza += 4.0
        if _flag_aktif_mi(info.get("can_take_back_ownership")):
            uyarilar.append("Sahiplik Geri Alınabilir")
            ceza += 14.0
            kritik_risk = True
        if _flag_aktif_mi(info.get("balance_mutable")):
            uyarilar.append("Bakiye Değiştirilebilir")
            ceza += 16.0
            kritik_risk = True
        if _flag_aktif_mi(info.get("trading_cooldown")):
            uyarilar.append("Cooldown Aktif")
            ceza += 4.0

        owner_addr = str(info.get("owner_address") or "").strip().lower()
        owner_renounced = True
        if owner_addr and owner_addr not in ZERO_ADDRESSES:
            uyarilar.append("Ownership Renounced Değil")
            ceza += 8.0
            owner_renounced = False

        if not open_source:
            uyarilar.append("KONTRAT KAYNAK KODU ACIK DEGIL")
            ceza += 10.0
            if not owner_renounced:
                kritik_risk = True

        return {
            "kontrol_edildi": True,
            "is_honeypot": is_hp or cannot_sell,
            "buy_tax": buy_tax,
            "sell_tax": sell_tax,
            "open_source": open_source,
            "uyarilar": uyarilar,
            "ceza": min(45.0, ceza),
            "kritik_risk": kritik_risk,
        }
    except Exception:
        return base_out


def rugcheck_sorgula(chain: str, adres: str) -> Dict[str, Any]:
    if chain.lower() != "solana" or not adres:
        return {"kontrol_edildi": False, "uyarilar": [], "ceza": 0.0, "kritik_risk": False}

    endpoints = [
        f"https://api.rugcheck.xyz/v1/tokens/{adres}/report",
        f"https://api.rugcheck.xyz/v1/tokens/{adres}/report/summary",
    ]

    for url in endpoints:
        try:
            resp = requests.get(url, headers=HEADERS, timeout=TIMEOUT)
            if not resp.ok:
                continue

            data = resp.json() or {}
            if not isinstance(data, dict) or not data:
                continue

            uyarilar: List[str] = []
            ceza = 0.0
            kritik_risk = False

            raw_score = data.get("score_normalised")
            if raw_score is None:
                raw_score = data.get("score")

            if raw_score is not None:
                try:
                    skor_val = float(raw_score)
                    if skor_val >= 5000 or (0 <= skor_val <= 100 and skor_val >= 50):
                        uyarilar.append(f"RugCheck Yüksek Risk ({skor_val:g})")
                        ceza += 16.0
                        kritik_risk = True
                    elif skor_val >= 1000 or (0 <= skor_val <= 100 and skor_val >= 25):
                        uyarilar.append(f"RugCheck Orta Risk ({skor_val:g})")
                        ceza += 8.0
                except Exception:
                    pass

            risks = data.get("risks")
            if isinstance(risks, list):
                for r in risks[:4]:
                    if isinstance(r, dict):
                        ad = str(r.get("name") or "").strip()
                        seviye = str(r.get("level") or "").strip()
                        etiket = ad or seviye
                        if etiket:
                            kayit_metni = f"RC: {etiket}" if not ad or not seviye else f"RC: {ad} ({seviye})"
                            if kayit_metni not in uyarilar:
                                uyarilar.append(kayit_metni)
                            birlesik = f"{ad} {seviye}".lower()
                            if any(k in birlesik for k in YOGUNLASMA_ANAHTARLARI):
                                ceza += 7.0
                                kritik_risk = True
                            else:
                                ceza += 4.0

            return {
                "kontrol_edildi": True,
                "uyarilar": uyarilar[:4],
                "ceza": min(26.0, ceza),
                "kritik_risk": kritik_risk,
            }
        except Exception:
            continue

    return {"kontrol_edildi": False, "uyarilar": [], "ceza": 0.0, "kritik_risk": False}


def puan_ve_metrik_hazirla(
    pair: Dict[str, Any],
    hp_info: Dict[str, Any],
    gp_info: Dict[str, Any],
    rc_info: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    base_token = pair.get("baseToken") or {}
    coin_adi = str(base_token.get("name") or base_token.get("symbol") or "Bilinmiyor").strip()
    sembol = str(base_token.get("symbol") or "TOKEN").strip()
    chain = str(pair.get("chainId") or "").lower().strip()
    pair_adres = str(pair.get("pairAddress") or "").strip()
    dex_url = str(pair.get("url") or "").strip()
    if not dex_url and chain and pair_adres:
        dex_url = f"https://dexscreener.com/{chain}/{pair_adres}"

    if chain == "solana":
        if not (gp_info.get("kontrol_edildi") and rc_info.get("kontrol_edildi")):
            return None
        alis_vergisi: Optional[float] = 0.0
        satis_vergisi: Optional[float] = 0.0
    elif chain in EVM_CHAIN_IDS:
        if not (hp_info.get("kontrol_edildi") and gp_info.get("kontrol_edildi")):
            return None
        alis_vergisi = hp_info.get("buy_tax") if hp_info.get("buy_tax") is not None else gp_info.get("buy_tax")
        satis_vergisi = hp_info.get("sell_tax") if hp_info.get("sell_tax") is not None else gp_info.get("sell_tax")
        if alis_vergisi is None or satis_vergisi is None:
            return None
        if alis_vergisi > MAX_VERGI_YUZDE or satis_vergisi > MAX_VERGI_YUZDE:
            return None
    else:
        return None

    if bool(hp_info.get("is_honeypot")) or bool(gp_info.get("is_honeypot")):
        return None

    likidite = float((pair.get("liquidity") or {}).get("usd") or 0)
    hacim_5dk = float((pair.get("volume") or {}).get("m5") or 0)
    hacim_24s = float((pair.get("volume") or {}).get("h24") or 0)

    txns_5dk = ((pair.get("txns") or {}).get("m5") or {})
    alim_5dk = int(txns_5dk.get("buys") or 0)
    satim_5dk = int(txns_5dk.get("sells") or 0)
    toplam_islem_5dk = alim_5dk + satim_5dk

    alim_islem_orani = (alim_5dk / toplam_islem_5dk * 100.0) if toplam_islem_5dk > 0 else 0.0
    hacim_likidite_orani = (hacim_24s / likidite * 100.0) if likidite > 0 else 0.0

    created_ms = pair.get("pairCreatedAt")
    parite_yasi_saat: Optional[float] = None
    if created_ms:
        try:
            age_sec = max(0.0, time.time() - (float(created_ms) / 1000.0))
            parite_yasi_saat = round(age_sec / 3600.0, 2)
        except Exception:
            parite_yasi_saat = None

    puan = 0.0
    kaynaklar = ["DEXScreener"]
    uyarilar: List[str] = list(gp_info.get("uyarilar") or [])
    for u in rc_info.get("uyarilar") or []:
        if u not in uyarilar:
            uyarilar.append(u)

    if likidite >= 50000:
        puan += 25.0
    else:
        puan += 15.0

    if hacim_24s >= 100000:
        puan += 25.0
    elif hacim_24s >= 20000:
        puan += 15.0
    else:
        puan += 5.0

    if hp_info.get("kontrol_edildi"):
        kaynaklar.append("Honeypot.is")
    puan += 30.0

    if gp_info.get("kontrol_edildi"):
        kaynaklar.append("GoPlus")
    if rc_info.get("kontrol_edildi"):
        kaynaklar.append("RugCheck")

    ceza = float(gp_info.get("ceza") or 0.0) + float(rc_info.get("ceza") or 0.0)
    puan += max(0.0, 20.0 - ceza)

    kritik_risk = bool(gp_info.get("kritik_risk")) or bool(rc_info.get("kritik_risk"))

    sahiplik_acik = any("Ownership Renounced Değil" in x for x in uyarilar)
    yogunlasma_veya_yetki = any(
        any(k in x.lower() for k in ("rc:", "mint", "freeze", "bakiye", "sahiplik geri", "blacklist", "transfer durdur"))
        for x in uyarilar
    )
    if sahiplik_acik and yogunlasma_veya_yetki:
        puan -= 10.0
        kritik_risk = True

    if toplam_islem_5dk == 0 or hacim_5dk <= 0:
        puan -= 5.0
        uyarilar.append("5dk İşlem/Hacim Düşük")
    else:
        if toplam_islem_5dk < 5:
            puan -= 5.0
            uyarilar.append(f"5dk Az İşlem ({toplam_islem_5dk})")
        if alim_islem_orani < 45.0:
            puan -= 6.0
            uyarilar.append(f"Satış Baskısı Yüksek (Alım %{alim_islem_orani:.1f})")
        elif alim_islem_orani >= 55.0 and toplam_islem_5dk >= 5:
            puan += 2.0

    if kritik_risk:
        puan = min(puan, float(MAX_SKOR_KRITIK_RISK))

    toplam_skor = int(round(max(0.0, min(100.0, puan))))

    return {
        "coin_adi": coin_adi,
        "sembol": sembol,
        "chain": chain,
        "adres": str(base_token.get("address") or "").strip(),
        "skor": toplam_skor,
        "likidite": likidite,
        "hacim_5dk": hacim_5dk,
        "alim_5dk": alim_5dk,
        "satim_5dk": satim_5dk,
        "toplam_islem_5dk": toplam_islem_5dk,
        "alim_islem_orani": alim_islem_orani,
        "hacim_likidite_orani": hacim_likidite_orani,
        "parite_yasi_saat": parite_yasi_saat,
        "alis_vergisi": alis_vergisi,
        "satis_vergisi": satis_vergisi,
        "open_source": gp_info.get("open_source"),
        "kaynaklar": "+".join(kaynaklar),
        "uyarilar": uyarilar,
        "dex_url": dex_url,
    }


def raporu_bicimlendir(c: Dict[str, Any]) -> str:
    parite_yasi_str = f"{c['parite_yasi_saat']:.2f} saat" if c["parite_yasi_saat"] is not None else "Bilinmiyor"
    alis_vergi_str = f"%{c['alis_vergisi']:g}"
    satis_vergi_str = f"%{c['satis_vergisi']:g}"

    satirlar = [
        f"🪙 Coin: {c['coin_adi']}",
        f"🏷️ Symbol: {c['sembol']} ({c['chain']})",
        f"⭐ Skor: {c['skor']}/100",
        f"💧 Likidite: ${c['likidite']:,.2f}",
        f"📊 5 DK Hacim: ${c['hacim_5dk']:,.2f}",
        f"🟢 Alim islemi: {c['alim_5dk']}",
        f"🔴 Satim islemi: {c['satim_5dk']}",
        f"📈 Alim islem orani: %{c['alim_islem_orani']:.1f}",
        f"📊 Hacim/Likidite: %{c['hacim_likidite_orani']:.2f}",
        f"⏱️ Parite yasi: {parite_yasi_str}",
        "",
        "🐳 ISLEM OZETI (5 DK)",
        f"Son 5 dk islem sayisi: {c['toplam_islem_5dk']}",
        f"Son 5 dk hacim: ${c['hacim_5dk']:,.2f}",
        f"Islem bazli alim orani: %{c['alim_islem_orani']:.1f}",
        f"Kaynaklar: {c['kaynaklar']}",
        "Not: Tam dogrulanmis API verisiyle ozetlenir; holder veya bagimsiz yatirimci kaniti degildir.",
        "",
        "🔒 GUVENLIK KONTROLU",
        f"✅ Alis vergisi: {alis_vergi_str}",
        f"✅ Satis vergisi: {satis_vergi_str}",
    ]

    if c["open_source"] is False:
        satirlar.append("⚠️ KONTRAT KAYNAK KODU ACIK DEGIL")

    for u in c["uyarilar"]:
        if u != "KONTRAT KAYNAK KODU ACIK DEGIL":
            satirlar.append(f"⚠️ {u}")

    if c["open_source"] is not False and not c["uyarilar"]:
        satirlar.append("✅ Kritik guvenlik uyarisi bulunmadi")

    satirlar.extend([
        "",
        "📄 Token kontratti:",
        c["adres"],
        "",
        f"🔗 DexScreener: {c['dex_url']}",
        "",
        "⚠️ Guvenlik kontrolleri kesin garanti degildir.",
        "⚠️ Otomatik alim yapilmaz. Yatirim tavsiyesi degildir.",
    ])

    return "\n".join(satirlar)


def yeni_coinleri_getir(
    max_rapor: int = MAX_RAPOR_ADEDI,
    max_tarama: int = MAX_TARAMA_ADEDI,
    gorulenler: Optional[Dict[str, float]] = None,
) -> List[Dict[str, Any]]:
    profiller = requests.get(
        "https://api.dexscreener.com/token-profiles/latest/v1",
        headers=HEADERS,
        timeout=TIMEOUT,
    ).json()

    if not isinstance(profiller, list):
        return []

    aktif_gorulenler = gorulenler if gorulenler is not None else {}
    bulunanlar: List[Dict[str, Any]] = []
    gorulen_tur = set()
    taranan = 0

    for item in profiller:
        chain = str(item.get("chainId", "")).lower().strip()
        adres = str(item.get("tokenAddress", "")).strip()
        if not chain or not adres:
            continue

        anahtar = _token_anahtari(chain, adres)
        if anahtar in gorulen_tur:
            continue
        gorulen_tur.add(anahtar)

        # Daha önce bildirilen token (süre dolmadıysa) API'lere yormadan doğrudan atlanır
        if anahtar in aktif_gorulenler:
            continue

        taranan += 1
        if taranan > max_tarama:
            break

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
            likidite = float((en_iyi_havuz.get("liquidity") or {}).get("usd") or 0)

            if likidite < MIN_LIKIDITE_USD:
                continue

            hp_info = honeypot_sorgula(chain, adres)
            gp_info = goplus_sorgula(chain, adres)
            rc_info = rugcheck_sorgula(chain, adres)

            kayit = puan_ve_metrik_hazirla(en_iyi_havuz, hp_info, gp_info, rc_info)
            if kayit is None:
                continue

            if not kayit["adres"]:
                kayit["adres"] = adres

            if kayit["skor"] < MIN_SKOR:
                continue

            bulunanlar.append(kayit)
        except Exception:
            continue

        if len(bulunanlar) >= max_rapor:
            break
        time.sleep(0.35)

    return bulunanlar


if __name__ == "__main__":
    simdi = time.time()
    gorulenler = gorulen_tokenleri_yukle()
    coinler = yeni_coinleri_getir(
        max_rapor=MAX_RAPOR_ADEDI,
        max_tarama=MAX_TARAMA_ADEDI,
        gorulenler=gorulenler,
    )

    if coinler:
        for c in coinler:
            telegram_gonder(raporu_bicimlendir(c))
            anahtar = _token_anahtari(str(c.get("chain") or ""), str(c.get("adres") or ""))
            if anahtar != ":":
                gorulenler[anahtar] = simdi
            time.sleep(0.5)

        gorulen_tokenleri_kaydet(gorulenler)
        print(f"{len(coinler)} adet yeni, tam dogrulanmis ve yuksek puanli coin raporu gonderildi.")
    else:
        gorulen_tokenleri_kaydet(gorulenler)
        print(
            f"Su an daha once bildirilmemis, tam dogrulanmis, Likidite >= ${MIN_LIKIDITE_USD:,.0f}, "
            f"Skor >= {MIN_SKOR} ve Vergi = %0 kriterine uyan coin bulunamadi."
        )

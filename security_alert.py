#!/usr/bin/env python3
"""
Kullanilan araclarin guvenlik aciklarini Google Chat'e gonderir.
Izlenecek araclar ve seviye: izleme.json

Kaynaklar (ucretsiz):
  1. GitHub Advisory Database - Laravel, NestJS, Express gibi paketlerin
     gelistiricilerinin kendi yayimladigi guvenlik duyurulari
  2. NVD - nginx, MySQL, PostgreSQL gibi sunucu yazilimlarinin yeni CVE'leri
  3. CISA KEV - bu araclarda aktif olarak istismar edilen aciklar

Ortam degiskenleri:
  GCHAT_WEBHOOK_URL  (zorunlu) Google Chat webhook adresi
  GITHUB_TOKEN       (Actions otomatik verir) GitHub API limiti icin
"""
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
GHSA_URL = "https://api.github.com/advisories"

WEBHOOK = os.environ.get("GCHAT_WEBHOOK_URL", "").strip()
GH_TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()
STATE_FILE = os.environ.get("STATE_FILE", "seen.json")
CONFIG_FILE = os.environ.get("CONFIG_FILE", "izleme.json")
LOOKBACK_HOURS = 24  # gunde 2 tarama + pay; tekrarlar seen.json ile engellenir

with open(CONFIG_FILE, encoding="utf-8") as f:
    CFG = json.load(f)
SEVERITIES = [s.upper() for s in CFG.get("seviyeler", ["CRITICAL"])]
PRODUCTS = CFG.get("urunler", [])
PACKAGES = CFG.get("paketler", {})


def get_json(url, headers=None, retries=3):
    h = {"User-Agent": "vuln-alert/2.0"}
    h.update(headers or {})
    for i in range(retries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=60) as r:
                return json.load(r)
        except Exception as e:
            print(f"Hata ({url[:70]}...): {e}", file=sys.stderr)
            time.sleep(10 * (i + 1))
    return None


def mentions_product(text, product):
    # "nginx" -> nginx-ui gibi baska urunleri de yakalamasin diye kelime sinirli arama
    return re.search(r"(?<![\w-])" + re.escape(product.lower()) + r"(?![\w-])", text.lower()) is not None


# ---------- 1) GitHub Advisory Database: paket gelistiricilerinin duyurulari ----------
def fetch_ghsa():
    since = (datetime.now(timezone.utc) - timedelta(hours=LOOKBACK_HOURS)).strftime("%Y-%m-%d")
    # GitHub "critical/high/medium/low" kullanir
    gh_sev = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "MODERATE": "medium", "LOW": "low"}
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if GH_TOKEN:
        headers["Authorization"] = f"Bearer {GH_TOKEN}"
    items = []
    for eco, pkgs in PACKAGES.items():
        if not pkgs:
            continue
        for sev in {gh_sev[s] for s in SEVERITIES if s in gh_sev}:
            q = urllib.parse.urlencode({
                "type": "reviewed",
                "ecosystem": eco,
                "affects": ",".join(pkgs),
                "severity": sev,
                "published": f">={since}",
                "per_page": 100,
            })
            data = get_json(f"{GHSA_URL}?{q}", headers) or []
            for a in data:
                names = sorted({v["package"]["name"] for v in a.get("vulnerabilities", []) if v.get("package")})
                ident = a.get("cve_id") or a["ghsa_id"]
                items.append({
                    "id": ident,
                    "title": f"{sev.upper()} – {', '.join(names)} (geliştirici duyurusu)",
                    "desc": a.get("summary", ""),
                    "url": a.get("html_url", ""),
                    "src": "ghsa",
                })
    return items


# ---------- 2) NVD: sunucu yazilimlarinin yeni CVE'leri ----------
def fetch_nvd():
    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=LOOKBACK_HOURS)
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    items = []
    for product in PRODUCTS:
        for sev in SEVERITIES:
            nvd_sev = "MEDIUM" if sev == "MODERATE" else sev
            q = urllib.parse.urlencode({
                "pubStartDate": start.strftime(fmt),
                "pubEndDate": end.strftime(fmt),
                "cvssV3Severity": nvd_sev,
                "keywordSearch": product,
                "keywordExactMatch": "",
                "resultsPerPage": 100,
            }).replace("keywordExactMatch=", "keywordExactMatch")
            data = get_json(f"{NVD_URL}?{q}")
            time.sleep(6)  # anahtarsiz NVD limiti: 30 sn'de 5 istek
            if not data:
                continue
            for v in data.get("vulnerabilities", []):
                c = v["cve"]
                desc = next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), "")
                if not mentions_product(desc, product):
                    continue
                score = ""
                for key in ("cvssMetricV31", "cvssMetricV30"):
                    m = c.get("metrics", {}).get(key)
                    if m:
                        score = m[0]["cvssData"]["baseScore"]
                        break
                items.append({
                    "id": c["id"],
                    "title": f"{nvd_sev} {score} – {product}".replace("  ", " "),
                    "desc": desc,
                    "url": f"https://nvd.nist.gov/vuln/detail/{c['id']}",
                    "src": "nvd",
                })
    return items


# ---------- 3) CISA KEV: aktif istismar ----------
def fetch_kev():
    data = get_json(KEV_URL)
    if not data:
        return []
    cutoff = (datetime.now(timezone.utc) - timedelta(days=2)).date().isoformat()
    names = PRODUCTS + [p.split("/")[-1] for pkgs in PACKAGES.values() for p in pkgs]
    items = []
    for v in data.get("vulnerabilities", []):
        if v.get("dateAdded", "") < cutoff:
            continue
        text = f"{v.get('vendorProject','')} {v.get('product','')} {v.get('shortDescription','')}"
        if any(mentions_product(text, n) for n in names):
            items.append({
                "id": v["cveID"],
                "title": f"⚠️ AKTİF İSTİSMAR – {v.get('vendorProject','')} {v.get('product','')}",
                "desc": v.get("shortDescription", ""),
                "url": f"https://nvd.nist.gov/vuln/detail/{v['cveID']}",
                "src": "kev",
            })
    return items


def load_seen():
    try:
        with open(STATE_FILE) as f:
            return set(json.load(f))
    except Exception:
        return set()


def save_seen(seen):
    with open(STATE_FILE, "w") as f:
        json.dump(sorted(seen)[-5000:], f)


def send(text):
    req = urllib.request.Request(
        WEBHOOK,
        data=json.dumps({"text": text}).encode(),
        headers={"Content-Type": "application/json; charset=UTF-8"},
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        r.read()
    time.sleep(1)


def main():
    if not WEBHOOK:
        sys.exit("GCHAT_WEBHOOK_URL tanimli degil.")

    seen = load_seen()
    found = {}
    # Oncelik: aktif istismar > gelistirici duyurusu > NVD (ayni CVE tek mesajda)
    for it in fetch_kev() + fetch_ghsa() + fetch_nvd():
        key = f"{it['id']}|{it['src']}"
        if key in seen or it["id"] in found:
            continue
        # Daha once baska kaynaktan bildirildiyse (ve bu KEV degilse) tekrar gonderme
        if it["src"] != "kev" and any(s.startswith(it["id"] + "|") for s in seen):
            continue
        found[it["id"]] = (key, it)

    if not found:
        print("Izlenen araclarda yeni acik yok.")
        return

    lines = []
    for _, it in found.values():
        desc = it["desc"][:280] + ("…" if len(it["desc"]) > 280 else "")
        lines.append(f"*{it['id']}* — {it['title']}\n{desc}\n<{it['url']}|Detay>")

    header = f"🔐 *Kullandığın araçlarda yeni güvenlik açıkları* ({len(lines)} adet)\n\n"
    chunk = header
    for line in lines:
        if len(chunk) + len(line) + 2 > 3900:
            send(chunk)
            chunk = ""
        chunk += line + "\n\n"
    if chunk.strip():
        send(chunk)

    for key, _ in found.values():
        seen.add(key)
    save_seen(seen)
    print(f"{len(lines)} acik gonderildi.")


if __name__ == "__main__":
    main()

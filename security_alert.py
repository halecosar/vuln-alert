#!/usr/bin/env python3
"""
Yeni bildirilen güvenlik açıklarını Google Chat'e gönderir.

Kaynaklar (ikisi de ücretsiz, API anahtarı gerekmez):
  - NVD (nvd.nist.gov): son 24 saatte yayımlanan KRİTİK / YÜKSEK CVE'ler
  - CISA KEV: aktif olarak istismar edildiği doğrulanan açıklar

Ortam değişkenleri:
  GCHAT_WEBHOOK_URL  (zorunlu) Google Chat alanının gelen webhook adresi
  KEYWORDS           (isteğe bağlı) virgülle ayrılmış filtre, ör: "fortinet,cisco,windows,nginx"
                     Boş bırakılırsa tüm kritik açıklar gönderilir.
  SEVERITIES         (isteğe bağlı) varsayılan "CRITICAL". Ör: "CRITICAL,HIGH"
  STATE_FILE         (isteğe bağlı) daha önce gönderilenlerin listesi, varsayılan seen.json
"""
import json
import os
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
UA = {"User-Agent": "vuln-alert/1.0"}

WEBHOOK = os.environ.get("GCHAT_WEBHOOK_URL", "").strip()
KEYWORDS = [k.strip().lower() for k in os.environ.get("KEYWORDS", "").split(",") if k.strip()]
SEVERITIES = [s.strip().upper() for s in os.environ.get("SEVERITIES", "CRITICAL").split(",") if s.strip()]
STATE_FILE = os.environ.get("STATE_FILE", "seen.json")
LOOKBACK_HOURS = 24  # günde 2 tarama + çakışma payı; tekrarlar seen.json ile engellenir


def get_json(url, retries=3):
    for i in range(retries):
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.load(r)
        except Exception as e:  # NVD bazen 503/429 döner
            print(f"Hata ({url[:60]}...): {e}", file=sys.stderr)
            time.sleep(10 * (i + 1))
    return None


def matches(text):
    if not KEYWORDS:
        return True
    t = text.lower()
    return any(k in t for k in KEYWORDS)


def fetch_nvd():
    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=LOOKBACK_HOURS)
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    items = []
    for sev in SEVERITIES:
        q = urllib.parse.urlencode({
            "pubStartDate": start.strftime(fmt),
            "pubEndDate": end.strftime(fmt),
            "cvssV3Severity": sev,
            "resultsPerPage": 200,
        })
        data = get_json(f"{NVD_URL}?{q}")
        if not data:
            continue
        for v in data.get("vulnerabilities", []):
            c = v["cve"]
            desc = next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), "")
            score = ""
            for key in ("cvssMetricV31", "cvssMetricV30"):
                m = c.get("metrics", {}).get(key)
                if m:
                    score = m[0]["cvssData"]["baseScore"]
                    break
            if matches(c["id"] + " " + desc):
                items.append({
                    "id": c["id"],
                    "title": f"{sev} {score}".strip(),
                    "desc": desc,
                    "url": f"https://nvd.nist.gov/vuln/detail/{c['id']}",
                })
        time.sleep(6)  # anahtarsız NVD limiti: 30 sn'de 5 istek
    return items


def fetch_kev():
    data = get_json(KEV_URL)
    if not data:
        return []
    cutoff = (datetime.now(timezone.utc) - timedelta(days=2)).date().isoformat()
    items = []
    for v in data.get("vulnerabilities", []):
        if v.get("dateAdded", "") < cutoff:
            continue
        text = f"{v['cveID']} {v.get('vendorProject','')} {v.get('product','')} {v.get('shortDescription','')}"
        if matches(text):
            items.append({
                "id": v["cveID"],
                "title": f"AKTİF İSTİSMAR – {v.get('vendorProject','')} {v.get('product','')}",
                "desc": v.get("shortDescription", ""),
                "url": f"https://nvd.nist.gov/vuln/detail/{v['cveID']}",
            })
    return items


def load_seen():
    try:
        with open(STATE_FILE) as f:
            return set(json.load(f))
    except Exception:
        return set()


def save_seen(seen):
    # Dosya şişmesin: son 5000 kaydı tut
    with open(STATE_FILE, "w") as f:
        json.dump(sorted(seen)[-5000:], f)


def send(text):
    body = json.dumps({"text": text}).encode()
    req = urllib.request.Request(
        WEBHOOK, data=body, headers={"Content-Type": "application/json; charset=UTF-8"}
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        r.read()
    time.sleep(1)


def main():
    if not WEBHOOK:
        sys.exit("GCHAT_WEBHOOK_URL tanımlı değil.")

    seen = load_seen()
    found = {}
    for it in fetch_kev() + fetch_nvd():  # KEV önce: aynı CVE ikisinde de varsa KEV etiketi kalsın
        key = f"{it['id']}|{'kev' if 'İSTİSMAR' in it['title'] else 'nvd'}"
        if key not in seen and it["id"] not in found:
            found[it["id"]] = (key, it)

    if not found:
        print("Yeni açık yok.")
        return

    lines = []
    for key, it in found.values():
        desc = it["desc"][:280] + ("…" if len(it["desc"]) > 280 else "")
        lines.append(f"*{it['id']}* — {it['title']}\n{desc}\n<{it['url']}|Detay>")

    header = f"🔐 *Yeni güvenlik açıkları* ({len(lines)} adet) — {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC\n\n"
    # Google Chat mesaj sınırı ~4096 karakter: parçalara böl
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
    print(f"{len(lines)} açık gönderildi.")


if __name__ == "__main__":
    main()

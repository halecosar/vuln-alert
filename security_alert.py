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


ERRORS = []


def _note_error(url):
    host = urllib.parse.urlparse(url).netloc
    path = urllib.parse.urlparse(url).path
    tag = host + ("" if host != "api.github.com" else " " + "/".join(path.split("/")[2:4]))
    if tag not in ERRORS:
        ERRORS.append(tag)


def get_json(url, headers=None, retries=3):
    h = {"User-Agent": "vuln-alert/2.0"}
    h.update(headers or {})
    for i in range(retries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=60) as r:
                return json.load(r)
        except Exception as e:
            print(f"Hata ({url[:70]}...): {e}", file=sys.stderr)
            code = getattr(e, "code", None)
            if code and 400 <= code < 500 and code != 429:
                _note_error(url)
                return None  # kalici hata, tekrar denemeye gerek yok
            time.sleep(10 * (i + 1))
    _note_error(url)
    return None


def mentions_product(text, product):
    # "nginx" -> nginx-ui gibi baska urunleri de yakalamasin diye kelime sinirli arama
    return re.search(r"(?<![\w-])" + re.escape(product.lower()) + r"(?![\w-])", text.lower()) is not None


OFFICIAL = [s.lower() for s in CFG.get("resmi_duyurular", [])]
NGINX_URL = "https://raw.githubusercontent.com/nginx/nginx.org/main/xml/en/security_advisories.xml"
NODE_URL = "https://nodejs.org/en/feed/vulnerability.xml"


def get_text(url, retries=3):
    for i in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "vuln-alert/2.0"})
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.read().decode("utf-8", "replace")
        except Exception as e:
            print(f"Hata ({url}): {e}", file=sys.stderr)
            time.sleep(10 * (i + 1))
    _note_error(url)
    return None


def _strip(html):
    import html as h
    txt = re.sub(r"<br\s*/?>", "\n", html, flags=re.I)
    txt = re.sub(r"<[^>]+>", "", txt)
    return h.unescape(txt)


def parse_nginx(page):
    """nginx'in kendi kaynak dosyasi: <item name=... cve=... good=... vulnerable=...>"""
    import html as h
    items = []
    for attrs in re.findall(r"<item\s+([^>]*)>", page, flags=re.S):
        a = {k: h.unescape(v) for k, v in re.findall(r'(\w+)="([^"]*)"', attrs)}
        if "name" not in a:
            continue
        cves = re.findall(r"\d{4}-\d+", a.get("cve", ""))
        ident = f"CVE-{cves[0]}" if cves else "nginx:" + a["name"]
        extra = []
        if a.get("vulnerable"):
            extra.append(f"Etkilenen: {a['vulnerable']}")
        if a.get("good"):
            extra.append(f"Güvenli: {a['good']}")
        items.append({
            "grp": a.get("good", ""),
            "id": ident,
            "title": "nginx resmi duyuru" + (f" – önem: {a['severity']}" if a.get("severity") else ""),
            "desc": a["name"] + (". " + ". ".join(extra) if extra else ""),
            "url": a.get("advisory") or "https://nginx.org/en/security_advisories.html",
            "src": "resmi",
        })
    return items


def parse_node(xml):
    import html as h
    items = []
    for it in re.findall(r"<item>(.*?)</item>", xml, flags=re.S | re.I):
        title = re.search(r"<title>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</title>", it, flags=re.S)
        link = re.search(r"<link>(.*?)</link>", it, flags=re.S)
        desc = re.search(r"<description>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</description>", it, flags=re.S)
        pub = re.search(r"<pubDate>(.*?)</pubDate>", it, flags=re.S)
        if not title or not link:
            continue
        date = None
        if pub:
            try:
                from email.utils import parsedate_to_datetime
                date = parsedate_to_datetime(pub.group(1).strip())
            except Exception:
                pass
        items.append({
            "date": date,
            "id": link.group(1).strip(),
            "title": "Node.js resmi güvenlik duyurusu",
            "desc": h.unescape(title.group(1).strip()) + (
                " – " + _strip(h.unescape(desc.group(1))).strip()[:200] if desc and desc.group(1).strip() else ""),
            "url": link.group(1).strip(),
            "src": "resmi",
        })
    return items


PG_URL = "https://www.postgresql.org/support/security/"


def parse_postgresql(page):
    """PostgreSQL guvenlik sayfasi: her CVE icin aciklama satirini bul."""
    items = []
    text = _strip(re.sub(r"</(tr|td|p|div)>", "\n", page, flags=re.I))
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    for i, l in enumerate(lines):
        m = re.fullmatch(r"(CVE-\d{4}-\d+)", l)
        if not m or any(x["id"] == m.group(1) for x in items):
            continue
        # Aciklama genelde CVE'den hemen once ("... more details") ya da sonra gelir
        desc = ""
        for j in range(i - 1, max(i - 4, -1), -1):
            cand = lines[j]
            if cand.lower() not in ("more details", "announcement") and not cand.startswith("CVE-") \
                    and len(cand) > 15 and not re.match(r"^[\d.,\s]+$", cand) and "AV:" not in cand:
                desc = cand
                break
        score = ""
        for j in range(i + 1, min(i + 10, len(lines))):
            if lines[j].startswith("CVE-"):
                break
            if lines[j].startswith("AV:") and re.fullmatch(r"\d{1,2}\.\d", lines[j - 1]):
                score = lines[j - 1]
                break
        items.append({
            "id": m.group(1),
            "title": f"PostgreSQL resmi duyuru{(' – CVSS ' + score) if score else ''}",
            "desc": desc,
            "url": PG_URL,
            "src": "resmi",
        })
    return items


OPENSSH_URL = "https://www.openssh.com/security.html"
GH_REPOS = CFG.get("resmi_github_depolari", [])
GROUPS = CFG.get("paket_gruplari", [])


def gh_headers():
    h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if GH_TOKEN:
        h["Authorization"] = f"Bearer {GH_TOKEN}"
    return h


def _iso(s):
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except Exception:
        return None


def fetch_openssl():
    """OpenSSL'in kendi GitHub deposundaki (openssl/release-metadata) CVE JSON dosyalari."""
    import glob
    import subprocess
    import tempfile
    d = tempfile.mkdtemp()
    r = subprocess.run(["git", "clone", "-q", "--depth", "1",
                        "https://github.com/openssl/release-metadata", d], capture_output=True)
    if r.returncode != 0:
        print(f"OpenSSL deposu indirilemedi: {r.stderr.decode()[:200]}", file=sys.stderr)
        return []
    items = []
    for f in glob.glob(os.path.join(d, "secjson", "CVE-*.json")):
        try:
            j = json.load(open(f, encoding="utf-8"))
            cna = j["containers"]["cna"]
        except Exception:
            continue
        sev = ""
        for m in cna.get("metrics", []):
            sev = m.get("other", {}).get("content", {}).get("text", "") or sev
        refs = [x["url"] for x in cna.get("references", []) if "secadv" in x.get("url", "")]
        items.append({
            "date": _iso(cna.get("datePublic", "")),
            "id": j["cveMetadata"]["cveId"],
            "title": "OpenSSL resmi duyuru" + (f" – önem: {sev}" if sev else ""),
            "desc": cna.get("title") or cna.get("descriptions", [{}])[0].get("value", "")[:200],
            "url": refs[0] if refs else "https://openssl-library.org/news/vulnerabilities/",
            "src": "resmi",
        })
    items.sort(key=lambda x: x["date"] or datetime.min.replace(tzinfo=timezone.utc), reverse=True)
    return items


def parse_openssh(page):
    items = []
    for li in re.findall(r"<li>(.*?)</li>", page, flags=re.S | re.I):
        lines = [l.strip() for l in _strip(li).splitlines() if l.strip()]
        if not lines:
            continue
        m = re.match(r"([A-Z][a-z]+ \d{1,2}, \d{4})", lines[0])
        if not m:
            continue
        try:
            date = datetime.strptime(m.group(1), "%B %d, %Y").replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        body = " ".join(lines[1:])
        cves = re.findall(r"CVE-\d{4}-\d+", body)
        summary = " ".join(lines[1:3])
        items.append({
            "date": date,
            "id": cves[0] if cves else f"openssh:{m.group(1)}:{summary[:60]}",
            "title": f"OpenSSH resmi duyuru ({m.group(1)})",
            "desc": summary,
            "url": "https://www.openssh.com/security.html",
            "src": "resmi",
        })
    return items


def fetch_gh_repo(repo):
    """Projenin kendi GitHub deposunda yayimladigi guvenlik duyurulari."""
    q = urllib.parse.urlencode({"state": "published", "per_page": 100, "sort": "published", "direction": "desc"})
    data = get_json(f"https://api.github.com/repos/{repo}/security-advisories?{q}", gh_headers()) or []
    items = []
    for a in data:
        items.append({
            "date": _iso(a.get("published_at") or ""),
            "id": a.get("cve_id") or a["ghsa_id"],
            "title": f"{repo} resmi duyuru – önem: {a.get('severity', '?')}",
            "desc": a.get("summary", ""),
            "url": a.get("html_url", ""),
            "src": "resmi",
        })
    return items


def fetch_official(seen):
    """Resmi duyurular. Bir kaynak ilk kez taraniyorsa eski duyurulari kaydeder, son 30 gunu gonderir."""
    out = []
    sources = {
        "nginx": lambda: parse_nginx(get_text(NGINX_URL) or ""),
        "nodejs": lambda: parse_node(get_text(NODE_URL) or ""),
        "postgresql": lambda: parse_postgresql(get_text(PG_URL) or ""),
        "openssl": fetch_openssl,
        "openssh": lambda: parse_openssh(get_text(OPENSSH_URL) or ""),
    }
    jobs = [(n, sources.get(n)) for n in OFFICIAL] + [(f"gh:{r}", (lambda r=r: fetch_gh_repo(r))) for r in GH_REPOS]
    for name, fn in jobs:
        if fn is None:
            print(f"Desteklenmeyen resmi kaynak: {name}", file=sys.stderr)
            continue
        try:
            items = fn()
        except Exception as e:
            print(f"{name}: hata: {e}", file=sys.stderr)
            continue
        if not items:
            print(f"{name}: duyuru bulunamadi", file=sys.stderr)
            continue
        marker = f"init|{name}"
        if marker not in seen:
            # Ilk calisma: eski duyurulari kaydet, ama SON duyurulari yine de gonder
            recent_cut = datetime.now(timezone.utc) - timedelta(days=30)
            latest_grp = items[0].get("grp") if items else None
            recent = []
            for idx, it in enumerate(items):
                d = it.get("date")
                is_recent = (d is not None and d >= recent_cut) or \
                    (latest_grp and it.get("grp") == latest_grp) or \
                    (name == "postgresql" and idx < 3)
                if is_recent:
                    recent.append(it)
                else:
                    seen.add(f"{it['id']}|{it['src']}")
            seen.add(marker)
            print(f"{name}: ilk tarama, {len(items) - len(recent)} eski kaydedildi, {len(recent)} yeni gonderilecek.")
            out.extend(recent)
            continue
        out.extend(items)
    return out


# ---------- GitHub Advisory Database: paket gelistiricilerinin duyurulari ----------
def fetch_ghsa():
    since = (datetime.now(timezone.utc) - timedelta(hours=LOOKBACK_HOURS)).strftime("%Y-%m-%d")
    gh_sev = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "MODERATE": "medium", "LOW": "low"}
    items = []
    for g in GROUPS:
        pkgs = g.get("paketler", [])
        if not pkgs:
            continue
        for sev in {gh_sev[s.upper()] for s in g.get("seviyeler", SEVERITIES) if s.upper() in gh_sev}:
            q = urllib.parse.urlencode({
                "type": "reviewed",
                "ecosystem": g.get("ekosistem", "npm"),
                "affects": ",".join(pkgs),
                "severity": sev,
                "published": f">={since}",
                "per_page": 100,
            })
            for a in get_json(f"{GHSA_URL}?{q}", gh_headers()) or []:
                names = sorted({v["package"]["name"] for v in a.get("vulnerabilities", []) if v.get("package")})
                items.append({
                    "id": a.get("cve_id") or a["ghsa_id"],
                    "title": f"{sev.upper()} – {', '.join(names)} [{g.get('ad', '')}]",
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
    names = PRODUCTS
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


def status_line(found_count):
    tr = datetime.now(timezone.utc) + timedelta(hours=3)
    n_src = len(OFFICIAL) + len(GH_REPOS) + len(GROUPS) + len(PRODUCTS)
    if found_count:
        msg = f"✅ {tr:%d.%m %H:%M} taraması bitti: {found_count} yeni açık bildirildi."
    else:
        msg = f"✅ {tr:%d.%m %H:%M} taraması bitti: {n_src} kaynak tarandı, yeni açık yok."
    if ERRORS:
        msg += "\n⚠️ Okunamayan kaynak: " + ", ".join(ERRORS[:8])
    return msg


def main():
    if not WEBHOOK:
        sys.exit("GCHAT_WEBHOOK_URL tanimli degil.")
    if os.environ.get("TEST_MESAJI") == "true":
        send("✅ Güvenlik açığı bildirimi bağlantısı çalışıyor. Yeni açıklar her gün 09:00 ve 21:00'de bu alana gelecek.")

    seen = load_seen()
    found = {}
    seen_before = set(seen)
    # Oncelik: aktif istismar > resmi duyuru > gelistirici duyurusu > NVD (ayni CVE tek mesajda)
    official = fetch_official(seen)
    for it in fetch_kev() + official + fetch_ghsa() + fetch_nvd():
        key = f"{it['id']}|{it['src']}"
        if key in seen or it["id"] in found:
            continue
        # Daha once baska kaynaktan bildirildiyse (ve bu KEV degilse) tekrar gonderme
        if it["src"] != "kev" and any(s.startswith(it["id"] + "|") for s in seen):
            continue
        found[it["id"]] = (key, it)

    if not found:
        if seen != seen_before:
            save_seen(seen)
        if os.environ.get("DURUM_MESAJI", "true") == "true":
            send(status_line(0))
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
    if ERRORS and os.environ.get("DURUM_MESAJI", "true") == "true":
        send(status_line(len(lines)))
    print(f"{len(lines)} acik gonderildi.")


if __name__ == "__main__":
    main()

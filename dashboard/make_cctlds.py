#!/usr/bin/env python3
"""Regenerate cctlds.json -- the country-code TLD catalogue the UI offers.

Two live sources, no third-party packages:

  IANA   https://data.iana.org/TLD/tlds-alpha-by-domain.txt
         The authoritative list of delegated TLDs. Every 2-letter entry is a
         country-code TLD.
  ISO    https://raw.githubusercontent.com/lukes/ISO-3166-Countries-with-Regional-Codes
         Country names for those codes.

`risk` is NOT from the sources -- it is a hand-maintained judgement about how
likely blocking that TLD is to break ordinary browsing, because a handful of
ccTLDs are used as generic global suffixes:

    high  blocking it will break sites people actually use (.io, .co, .ai, ...)
    med   real legitimate presence outside the country, blocking is a trade-off
    low   overwhelmingly national, blocking is usually what you meant

Re-run this script (then rebuild the dashboard image) when IANA adds or removes
a ccTLD; unmapped codes fall back to the raw code as the display name.

    python3 make_cctlds.py > cctlds.json
"""

import json
import sys
import urllib.request

IANA = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"
ISO = ("https://raw.githubusercontent.com/lukes/ISO-3166-Countries-with-Regional-Codes"
       "/master/all/all.json")

# ISO's names are long/official forms; these read better in a picker.
SHORT = {
    "us": "United States", "gb": "United Kingdom", "uk": "United Kingdom",
    "kr": "South Korea", "kp": "North Korea", "ru": "Russia", "vn": "Vietnam",
    "ir": "Iran", "sy": "Syria", "la": "Laos", "md": "Moldova",
    "cd": "DR Congo", "cg": "Congo", "tz": "Tanzania", "bo": "Bolivia",
    "ve": "Venezuela", "mm": "Myanmar", "mk": "North Macedonia",
    "ci": "Côte d'Ivoire", "fm": "Micronesia", "ps": "Palestine",
    "va": "Vatican City", "bn": "Brunei", "cv": "Cabo Verde",
    "tl": "Timor-Leste", "do": "Dominican Republic",
    "tt": "Trinidad & Tobago", "vc": "St Vincent & the Grenadines",
    "kn": "St Kitts & Nevis", "lc": "St Lucia", "gd": "Grenada",
    "ag": "Antigua & Barbuda", "bs": "Bahamas", "ky": "Cayman Islands",
    "vg": "British Virgin Islands", "vi": "US Virgin Islands",
    "pr": "Puerto Rico", "gu": "Guam", "mp": "Northern Mariana Islands",
    "as": "American Samoa", "bl": "St Barthélemy", "mf": "St Martin",
    "sx": "Sint Maarten", "cw": "Curaçao", "ax": "Åland Islands",
    "fo": "Faroe Islands", "gs": "South Georgia", "hm": "Heard & McDonald Is",
    "io": "British Indian Ocean Territory", "sh": "St Helena",
    "ac": "Ascension Island", "eu": "European Union", "su": "Soviet Union (legacy)",
    "aq": "Antarctica", "bv": "Bouvet Island", "tf": "French Southern Territories",
    "sj": "Svalbard & Jan Mayen", "um": "US Minor Outlying Islands",
    "hk": "Hong Kong", "mo": "Macao", "tw": "Taiwan",
}

# code -> (risk, note). Anything absent is low risk with no note.
JUDGED = {
    "io": ("high", "Generic tech suffix; blocks github.io mirrors and many SaaS sites."),
    "ai": ("high", "Nearly every AI/LLM company sits here."),
    "co": ("high", "Used worldwide as a 'company' suffix; blocks countless legit sites."),
    "me": ("high", "Personal sites, profiles and redirects."),
    "tv": ("high", "Streaming and video infrastructure."),
    "cc": ("high", "Generic suffix; shorteners and free hosting."),
    "ly": ("high", "bit.ly and many shorteners and SaaS products."),
    "fm": ("high", "Podcast and internet-radio hosting."),
    "am": ("high", "Used globally for AM/morning brands and radio."),
    "gg": ("high", "Gaming, gambling and SaaS."),
    "je": ("high", "Same pattern as .gg."),
    "im": ("high", "SaaS and gambling brands."),
    "sh": ("high", "Shorteners and some CDNs."),
    "ac": ("high", "Academic institutions and shorteners."),
    "to": ("high", "Shorteners and redirectors."),
    "nu": ("high", "Widely used by Nordic and global sites."),
    "ws": ("high", "Original 'website' suffix, still in wide use."),
    "so": ("high", "Startups and open-source projects."),
    "vc": ("high", "Used globally, same pattern as .co."),
    "gd": ("high", "Shortener-style domains, used globally."),
    "tk": ("high", "Free registrations: heavy abuse, but some legit use."),
    "ml": ("high", "Free registrations (Freenom legacy)."),
    "ga": ("high", "Free registrations (Freenom legacy)."),
    "cf": ("high", "Free registrations (Freenom legacy)."),
    "gq": ("high", "Free registrations; heavy abuse, little legit use."),
    "pw": ("high", "Startups and mail hosting."),
    "st": ("high", "Shortener-style domains."),
    "cx": ("high", "Shortener-style domains, heavy abuse."),
    "su": ("high", "Legacy Soviet suffix, still serving Russian sites."),
    "ru": ("med", "Blocks Yandex, mail.ru, VK and most Russian services."),
    "cn": ("med", "Blocks Chinese services and some app back-ends."),
    "in": ("med", "Large legitimate Indian web presence."),
    "id": ("med", "Large legitimate Indonesian web presence."),
    "ph": ("med", "Legitimate presence alongside abuse."),
    "ng": ("med", "Legitimate presence alongside heavy abuse."),
    "ke": ("med", "Legitimate presence."),
    "ag": ("med", "Used by some European companies."),
    "ir": ("med", "Blocks Iranian sites and some CDNs."),
    "vn": ("med", "Legitimate presence."),
}


def fetch(url):
    """Fetch over https. macOS's python.org build ships without a CA bundle, so
    urllib fails with CERTIFICATE_VERIFY_FAILED there -- fall back to curl,
    which uses the system trust store."""
    req = urllib.request.Request(url, headers={"User-Agent": "unbound-dashboard/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.read().decode("utf-8", "replace")
    except urllib.error.URLError as exc:
        if "CERTIFICATE_VERIFY_FAILED" not in str(exc) and "certificate verify" not in str(exc):
            raise
        import subprocess
        p = subprocess.run(["curl", "-fsS", "-m", "60", "-A", "unbound-dashboard/1.0", url],
                           capture_output=True, text=True)
        if p.returncode != 0:
            raise SystemExit("curl fallback failed: %s" % (p.stderr.strip() or p.returncode))
        return p.stdout


def main():
    tlds = [ln.strip().lower() for ln in fetch(IANA).splitlines()
            if ln.strip() and not ln.startswith("#")]
    codes = sorted(t for t in tlds if len(t) == 2 and t.isalpha())

    names = {}
    for row in json.loads(fetch(ISO)):
        a2 = (row.get("alpha-2") or "").strip().lower()
        if a2:
            names[a2] = row.get("name")

    out = {}
    for c in codes:
        risk, note = JUDGED.get(c, ("low", ""))
        out[c] = {
            "tld": c,
            "name": SHORT.get(c) or names.get(c) or c.upper(),
            "risk": risk,
            "note": note,
        }
    json.dump({"generated_at": None, "source": IANA, "cctlds": out},
              sys.stdout, indent=1, sort_keys=True, ensure_ascii=False)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()

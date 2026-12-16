#!/usr/bin/env python3
"""The Situation Monitor: one picture of the hacks, breaches and exploited bugs happening now.

Sweeps public sources (security news RSS, CISA KEV, ransomware leak-site
trackers, Have I Been Pwned, GitHub's malware advisories, Hacker News),
normalises everything into one incident list, scores severity, groups the
stories several outlets are covering into "developing situations", works out
the SITCON level, writes the website's data files and alerts on new incidents.
Standard library only; Python 3.9+.

  python3 monitor.py                 sweep, rebuild the site data, send alerts
  python3 monitor.py --summary       same, then print a compact JSON summary
  python3 monitor.py --brief         print the current situation as text (no network)
  python3 monitor.py --rebuild       rebuild outputs from the last sweep (no network)
  python3 monitor.py --no-alerts     sweep without sending alerts
  python3 monitor.py --test-alert    send a test message to every configured channel
  python3 monitor.py --save-db-version N   record the live-store version after a sync
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import html
import json
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
from email.utils import format_datetime, parsedate_to_datetime
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

ROOT = Path(__file__).resolve().parent
SITE = ROOT / "site"
DATA = SITE / "data"
STATE = ROOT / "state"

UA = "Mozilla/5.0 (Macintosh) SituationMonitor/1.0 (+public threat-feed aggregator)"
WINDOW_DAYS = 14          # how long an incident stays on the board
PACKAGE_DAYS = 7          # how long a malicious package stays listed
STORE_BUDGET = 225_000    # bytes; the website's live store refuses documents over 256 KiB

SEVERITIES = ("low", "medium", "high", "critical")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
SEV_WEIGHT = {"low": 0.0, "medium": 0.6, "high": 2.5, "critical": 6.0}
LEVELS = {
    5: ("QUIET", "Background noise. Still monitoring."),
    4: ("GUARDED", "Routine incidents. Keep patching on schedule."),
    3: ("ELEVATED", "Active campaigns. Check your exposure this week."),
    2: ("SEVERE", "Mass exploitation or major breaches underway. Act today."),
    1: ("CRITICAL", "Internet-scale incident. Drop everything and monitor the situation."),
}
DEFAULT_THRESHOLDS = [250, 290, 405, 430]  # heat needed for SITCON 4, 3, 2 and 1 (fitted Nov 2026; see README)
EVENT_OUTLETS = 10  # SITCON 1 also needs one critical story on at least this many outlets


# ---------------------------------------------------------------- small helpers

# The machine's clock can be wrong (the owner's Mac ran three hours fast for weeks), so a sweep takes real time
# from the Date headers of a few well-known servers and every timestamp goes through now_utc().
CLOCK = {"skew": 0.0, "source": "local clock", "samples": 0}
CLOCK_PROBES = ("https://api.github.com/", "https://www.google.com/", "https://www.cloudflare.com/")
CLOCK_TOLERANCE = 2.0    # seconds; Date headers only resolve to the second
CLOCK_WARN = 120.0       # seconds; past this the summary warns that the machine's clock is off


def _local_now() -> datetime:
    return datetime.now(timezone.utc)


def now_utc() -> datetime:
    return (_local_now() + timedelta(seconds=CLOCK["skew"])).replace(microsecond=0)


def _server_date(url: str) -> datetime | None:
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "Mozilla/5.0 (Macintosh) SituationMonitor/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            value = resp.headers.get("Date")
    except urllib.error.HTTPError as e:
        value = e.headers.get("Date") if e.headers else None
    except Exception:
        return None
    try:
        return parsedate_to_datetime(value) if value else None
    except (TypeError, ValueError):
        return None


def measure_clock(probe=None) -> dict:
    """Set CLOCK["skew"] (real time minus this machine's time) from the median of the servers' Date headers."""
    probe = probe or _server_date
    with ThreadPoolExecutor(max_workers=len(CLOCK_PROBES)) as pool:
        answers = list(pool.map(lambda url: (probe(url), _local_now()), CLOCK_PROBES))
    samples = sorted((server - local).total_seconds() for server, local in answers if server)
    if not samples:
        CLOCK.update(skew=0.0, source="local clock (no time server answered)", samples=0)
        return CLOCK
    skew = samples[len(samples) // 2]
    CLOCK.update(skew=skew if abs(skew) > CLOCK_TOLERANCE else 0.0, source="server Date headers", samples=len(samples))
    return CLOCK


def clock_note() -> dict:
    skew = round(CLOCK["skew"])
    note = {"skew_seconds": skew, "source": CLOCK["source"]}
    if abs(skew) > CLOCK_WARN:
        note["warning"] = (f"This machine's clock is {abs(skew) / 3600:.1f} h {'behind' if skew > 0 else 'ahead'}; "
                           "timestamps use real time from server Date headers. Fix the system clock.")
    return note


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


ISO_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2}))?(\.\d+)?)?\s*(Z|[+-]\d{2}:?\d{2})?$")


def parse_iso(s: str) -> datetime | None:
    m = ISO_RE.match((s or "").strip())
    if not m:
        return None
    y, mo, d, hh, mi, ss, frac, tz = m.groups()
    tzinfo = timezone.utc
    if tz and tz != "Z":
        sign = 1 if tz[0] == "+" else -1
        digits = tz[1:].replace(":", "")
        tzinfo = timezone(sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:4])))
    try:
        return datetime(int(y), int(mo), int(d), int(hh or 0), int(mi or 0), int(ss or 0),
                        int((frac[1:] + "000000")[:6]) if frac else 0, tzinfo=tzinfo)
    except ValueError:
        return None


def parse_date(s: str) -> datetime | None:
    s = (s or "").strip()
    if not s:
        return None
    if not s[:4].isdigit():
        try:
            dt = parsedate_to_datetime(s)
            if dt is not None:
                return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except (TypeError, ValueError, IndexError):
            pass
    return parse_iso(s)


def hours_since(stamp: str, now: datetime) -> float:
    dt = parse_iso(stamp)
    return (now - dt).total_seconds() / 3600 if dt else 1e9


def load_json(path: Path, default):
    try:
        with path.open(encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def save_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def save_json(path: Path, obj, compact: bool = False) -> None:
    if compact:
        save_text(path, json.dumps(obj, ensure_ascii=False, separators=(",", ":")))
    else:
        save_text(path, json.dumps(obj, ensure_ascii=False, indent=1))


TAG_RE = re.compile(r"<[^>]+>")
BOILERPLATE_RE = re.compile(r"(The post .{0,200}? appeared first on .{0,80}$|Continue reading.{0,60}$|Read more.{0,40}$|\[…\]|\[\.\.\.\])", re.I)


def clean(s: str, limit: int = 320) -> str:
    """Plain text from feed HTML, trimmed at a word boundary."""
    if not s:
        return ""
    s = str(s)
    # Feeds double- and triple-encode their HTML. Decode until the text stops changing and strip tags after
    # every pass, so an encoded "&amp;lt;/tag&amp;gt;" can never come out the other end as a literal tag.
    for _ in range(5):
        decoded = TAG_RE.sub(" ", html.unescape(s))
        if decoded == s:
            break
        s = decoded
    s = TAG_RE.sub(" ", s).replace("\ufffd", "")
    s = BOILERPLATE_RE.sub("", re.sub(r"\s+", " ", s)).strip()
    if len(s) > limit:
        s = s[:limit].rsplit(" ", 1)[0].rstrip(",;:.-– ") + "…"
    return s


def prompt_safe(s: str, limit: int = 600) -> str:
    """One line of feed-derived text for the master prompt: no angle brackets, so nothing a feed says can open
    or close a tag in the prompt, and no line long enough to bury the instructions around it."""
    s = re.sub(r"\s+", " ", str(s)).replace("<", "\u2039").replace(">", "\u203a").strip()
    return s if len(s) <= limit else s[: limit - 1].rstrip() + "\u2026"


def norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


TRACKING = ("utm_", "fbclid", "gclid", "mc_cid", "mc_eid", "cmpid", "rss", "ref_src", "_hsenc", "_hsmi")


def strip_tracking(url: str) -> str:
    try:
        p = urllib.parse.urlsplit((url or "").strip())
    except ValueError:
        return ""
    if p.scheme not in ("http", "https") or not p.netloc or p.netloc.lower().endswith(".onion"):
        return ""
    q = [(k, v) for k, v in urllib.parse.parse_qsl(p.query, keep_blank_values=True)
         if not k.lower().startswith(TRACKING)]
    return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path, urllib.parse.urlencode(q), p.fragment))


def canon_url(url: str) -> str:
    p = urllib.parse.urlsplit(url)
    host = p.netloc.lower()
    host = host[4:] if host.startswith("www.") else host
    path = p.path[:-4] if p.path.endswith("/amp/") else p.path
    return f"{host}{path.rstrip('/') or '/'}" + (f"?{p.query}" if p.query else "")


def uniq(seq):
    out = []
    for x in seq:
        if x and x not in out:
            out.append(x)
    return out


CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)


# ---------------------------------------------------------------- network

def http(url: str, data: bytes | None = None, headers: dict | None = None, timeout: int = 25) -> bytes:
    hdrs = {"User-Agent": UA}
    if headers:
        hdrs.update(headers)
    if url.startswith("https://api.github.com/") and os.environ.get("GITHUB_TOKEN"):
        hdrs["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    req = urllib.request.Request(url, data=data, headers=hdrs)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def fetch(url: str, accept: str = "*/*") -> bytes:
    last: Exception = RuntimeError("no attempt")
    for attempt in range(2):
        try:
            return http(url, headers={"Accept": accept})
        except urllib.error.HTTPError as e:
            last = e
            if e.code in (400, 401, 403, 404, 410, 451):
                break
        except Exception as e:  # timeouts, resets, TLS hiccups
            last = e
        time.sleep(1.5)
    raise last


def fetch_json(url: str):
    return json.loads(fetch(url, "application/json"))


# ---------------------------------------------------------------- feed parsing

def _local(tag) -> str:
    return tag.rsplit("}", 1)[-1].lower() if isinstance(tag, str) else ""


def _text(el, *names) -> str:
    for c in el:
        if _local(c.tag) in names:
            txt = (c.text or "").strip() or "".join(c.itertext()).strip()
            if txt:
                return txt
    return ""


def _atom_link(el) -> str:
    fallback = ""
    for c in el:
        if _local(c.tag) != "link":
            continue
        href = c.get("href")
        if href and c.get("rel", "alternate") == "alternate":
            return href
        if href and not fallback:
            fallback = href
        if not href and (c.text or "").strip().startswith("http"):
            return c.text.strip()
    return fallback


ENTRY_RE = re.compile(r"<(item|entry)\b[^>]*>(.*?)</\1\s*>", re.S | re.I)


def _loose_field(block: str, *names) -> str:
    for n in names:
        m = re.search(rf"<{n}\b[^>]*>(.*?)</{n}\s*>", block, re.S | re.I)
        if m:
            v = re.sub(r"^\s*<!\[CDATA\[(.*?)\]\]>\s*$", r"\1", m.group(1), flags=re.S).strip()
            if v:
                return v
    return ""


def parse_feed_loose(text: str) -> list[dict]:
    """Last resort for feeds that are not well-formed XML: pull entries out with patterns."""
    entries = []
    for _, block in ENTRY_RE.findall(text):
        m = re.search(r"<link\b[^>]*href=[\"']([^\"']+)[\"']", block, re.I)
        link = html.unescape(m.group(1)) if m else html.unescape(_loose_field(block, "link"))
        if not link.startswith("http"):
            guid = html.unescape(_loose_field(block, "guid", "id"))
            link = guid if guid.startswith("http") else ""
        entries.append({
            "title": html.unescape(_loose_field(block, "title")),
            "link": link,
            "summary": _loose_field(block, "description", "summary", "content:encoded", "content"),
            "date": _loose_field(block, "pubDate", "published", "dc:date", "updated"),
        })
    return entries


def parse_feed(raw: bytes) -> list[dict]:
    """RSS 2.0, RSS 1.0 and Atom entries as plain dicts, tolerating sloppy XML."""
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        text = raw.decode("utf-8", "replace")
        text = re.sub(r"^\s*<\?xml[^>]*\?>", "", text)
        text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", text)
        text = re.sub(r"&(?!(?:#\d+|#x[0-9a-fA-F]+|[a-zA-Z][a-zA-Z0-9]*);)", "&amp;", text)
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            return parse_feed_loose(text)
    entries = []
    for el in root.iter():
        kind = _local(el.tag)
        if kind not in ("item", "entry"):
            continue
        link = _text(el, "link") if kind == "item" else ""
        if not link.startswith("http"):
            link = _atom_link(el) or ""
        if not link:
            guid = _text(el, "guid", "id")
            link = guid if guid.startswith("http") else ""
        entries.append({
            "title": _text(el, "title"),
            "link": link,
            "summary": _text(el, "description", "summary") or _text(el, "encoded", "content"),
            "date": _text(el, "pubdate", "published", "date", "updated", "issued", "modified"),
        })
    return entries


# ---------------------------------------------------------------- scoring

def _rx(p: str):
    return re.compile(p, re.I)


# Severity is "should a security team hear about this today". It is measured
# against a hand-labelled set of 300 real headlines in tests/fixtures/scoring_gold.json
# (python3 -m unittest tests.test_scoring -v prints precision and recall); change
# these rules only with that test passing.
#
# Rules in the "event" group describe that something happened (a breach, an attack,
# a malicious release). A story usually says so several ways, so the group counts
# once, at its strongest rule; every other rule adds up.
OUTAGE = _rx(
    r"\boutages?\b(?! lures?)|\b(?:goes|went|is|was|are|were) (?:down|offline)\b|\bground stop\b|\bground(?:s|ed|ing)? (?:all |\w+ )?(?:flights|planes|aircraft)\b"
    r"|\bflights? (?:were |are )?(?:grounded|halted|suspended)|\bdisruptions?\b|\bdisrupt(?:s|ed|ing)? (?:\w+ ){0,3}(?:services|operations|flights|systems|email|outlook|teams|businesses|production|internal)\b"
    r"|\b(?:services?|operations|systems|flights|networks?) (?:were |was |are |is )?(?:disrupted|unavailable|knocked out)\b|\brestor(?:es|ed|ing) (?:\w+ )?(?:services|systems|operations)\b"
    r"|\boffl+ine\b|\bknock(?:s|ed)? (?:\w+ ){0,2}offline\b|\bhalt(?:s|ed)? (?:operations|production|flights|work)\b")
# An outage that stops a country, a government or a platform millions depend on is news in itself.
OUTAGE_SCALE = _rx(
    r"global|worldwide|nationwide|massive|across the (?:us|u\.s\.|united states|country)|all flights|\bfaa\b|air traffic|airports?|airlines?|flights|planes"
    r"|classified|\bnsa\b|national security agency|pentagon|military|government|federal|hospitals?|\bbanks?\b|banking|jpmorgan"
    r"|microsoft|office 365|outlook|azure|\baws\b|amazon web services|google cloud|gmail|icloud|apple|cloudflare|crowdstrike|github|slack|okta")

RULES = [  # (pattern, points, tag, group)
    (_rx(r"actively exploit|exploited in the wild|in-the-wild|under active (?:attack|exploitation)|mass[- ]exploit|being exploited|(?<!be )(?<!if )\bexploited\b|\bexploitation\b|\bexploit(?:s|ing)\b|(?:hackers?|attackers?|threat actors?|criminals|gangs?|groups?|apts?)\s+(?:\w+\s+){0,2}exploit\b"), 3, "actively-exploited", None),
    (_rx(r"\bzero[- ]?days?\b|\b0[- ]?days?\b"), 3, "zero-day", None),
    (_rx(r"supply[- ]chain|malicious (?:\w+ )?(?:packages?|versions?|releases?|updates?|extensions?|npm|pypi|plugins?|scripts?|apps?|crates?|gems?|images?)|compromised (?:package|release|pipeline|build|version|account|maintainer)|typosquat|dependency confusion|release (?:pipeline|automation)|hijacked (?:package|account|script|extension|update)|poisoned (?:\w+ )?(?:updates?|packages?|releases?|versions?|installers?)|trojani[sz]ed|backdoored|hardware implant"), 4, "supply-chain", "event"),
    (_rx(r"ransomware|extortion|leak site|encrypted (?:files|systems|servers)"), 3, "ransomware", "event"),
    (_rx(r"data breach|\bbreach(?:ed|es|ing)?\b|\bhack(?:ed|s)?\b|\bpwned\b|\bstol(?:e|en)\b|\bsteal(?:s|ing)?\b|\btheft\b|\bheists?\b|\bpilfer|\bleak(?:s|ed)?\b|\bexpos(?:e|ed|es|ing)\b|exfiltrat|unauthori[sz]ed (?:access|party|actor)|suspicious activity|(?:change|reset) (?:their |your )?passwords|security incident|cyber[- ]?(?:incident|intrusion)|\bintrusions?\b|\bcompromis(?:e|ed|es|ing)\b|\bdrain(?:s|ed|ing)\b|\bdoxx?(?:ed|ing)?\b"), 3, "breach", "event"),
    (_rx(r"cyber[- ]?attack\b|\battacks? (?:on|against)\b|amid attacks|\bhit(?:s|ting)?\b(?! (?:a )?(?:record|new|high|low|\d))|\bsabotage|\broots\b|\b(?:push(?:es|ing)?|spread(?:s|ing)?|deliver(?:s|ing|ed)?|deploy(?:s|ing|ed)?|drop(?:s|ping)?|serv(?:e|es|ed|ing)) (?:\S+ ){0,2}(?:malware|backdoors?|infostealers?|stealers?|ransomware|trojans?|rats?|spyware|loaders?|web ?shells?)\b|mercenary spyware|commercial spyware|(?:school|hospital|university|bank|airline|retail|supermarket|government|council|city|county) (?:\w+ )?attacks?\b|\btarget(?:s|ed|ing)?\b|\bvictims?\b|\binfect(?:s|ed|ions?)\b|\brooted\b|\bhijack(?:s|ed|ing)?\b|\bdefac(?:e|ed|ement)\b|(?:phishing|malware|espionage|cyberespionage|hacking|spam|smishing|extortion|attack|influence|exploitation) (?:campaigns?|waves?|spree|attempts|incident)|\bwaves? of (?:cyber)?attacks"), 3, "attack", "event"),
    (_rx(r"cyber[- ]?attacks\b"), 2, "attack", "event"),
    # Outages: a service, network or flights going down, whatever the cause (OUTAGE_SCALE below raises the big ones).
    # Police "disrupting" a malware campaign and phishing that uses outage lures are not outages.
    (OUTAGE, 2, "outage", "event"),
    (_rx(r"\bworm\b|self-propagat|\bwiper\b"), 3, "worm", None),
    (_rx(r"emergency (?:patch|fix|directive|update)|out-of-band|patch now|urgent(?:ly)? patch|shut (?:them |it )?down"), 2, "emergency", None),
    (_rx(r"nation[- ]state|state-sponsored|state-backed|\bapt ?\d*\b|china-(?:linked|nexus|backed|aligned)|russia-(?:linked|aligned|backed)|pro-russian|north korean?|iranian|\biran\b|\bchinese (?:hackers|attackers|threat|state|apt|spies)|\brussian (?:hackers|threat|state|apt|military|intelligence|turla|gru)|lazarus|typhoon|sandworm|kimsuky|turla|fancy bear|cozy bear|\bgru\b|espionage|threat (?:actors?|groups?|clusters?)"), 2, "nation-state", None),
    (_rx(r"\bhackers?\b|\battackers?\b|cybercriminals?|\bcrooks\b|threat actors?|ransomware gang|extortion (?:gang|group)"), 2, "attacker", None),
    (_rx(r"remote code execution|\brce\b|code execution|run (?:malicious |arbitrary )?code|execute (?:arbitrary |remote )?(?:code|commands)|authentication bypass|auth bypass|privilege escalation|unauthenticated|sql injection|command injection|(?:lets?|allows?|allowing|enabl(?:e|es|ing)) (?:remote )?attackers|attackers (?:can|could)|\btake ?over\b|root access|remote root|without (?:login|authentication|user interaction)|lateral movement|\blets? (?:a |an )?(?:remote|unauthenticated)\b"), 2, "rce", None),
    (_rx(r"credential|password|api keys?|secrets?\b|tokens?\b|environment variables|session cookies|private keys|passkeys?"), 1, "credentials", None),
    (_rx(r"backdoor|web ?shells?|infostealer|info-stealer|stealer|trojan|botnet|rootkit|malware|spyware|\brat\b|loader"), 1, "malware", None),
    (_rx(r"phishing|smishing|vishing|social engineering|impersonat|help ?desk"), 1, "phishing", None),
    (_rx(r"\bddos\b|denial[- ]of[- ]service"), 1, "ddos", None),
    (_rx(r"critical(?:\s+[\w.'-]+){0,2}?\s+(?:flaws?|vulnerabilit|bugs?|security|infrastructure|rce)|cvss(?: v?\d(?:\.\d)?)?(?: score)?(?: of)? (?:9\.\d|10)|\b(?:9\.\d|10\.0)(?:[- ]rated| cvss)|max(?:imum)?[- ]severity"), 2, "critical", None),
    (_rx(r"vulnerabilit|\bflaws?\b|\bbugs?\b|\bpatch(?:es|ed)?\b|security update|advisory|\bcve-"), 1, "vuln", None),
    (_rx(r"hospital|healthcare|health system|patients?\b|medical|pharma"), 1, "healthcare", None),
    (_rx(r"power grid|water (?:utility|system)|critical infrastructure|\bics\b|scada|\bot (?:network|systems)|energy sector|pipeline operator"), 1, "critical-infra", None),
    (_rx(r"crypto(?:currency)?|bitcoin|ethereum|defi\b|wallet drainer|exchange (?:hack|heist)"), 1, "crypto", None),
    (_rx(r"\bai\b|\bllms?\b|openai|anthropic|claude|chatgpt|\bgpt|gemini|copilot|agentic|ai agents?|mcp server|inference|litellm|hugging ?face"), 0, "ai", None),
    (_rx(r"\baws\b|azure|google cloud|\bgcp\b|kubernetes|\bk8s\b|cloud"), 0, "cloud", None),
    (_rx(r"okta|entra|active directory|\bsso\b|oauth|\bmfa\b|identity provider"), 0, "identity", None),
    (_rx(r"arrest|charged|sentenced|extradit|takedown|seized|dismantl|indicted|pleads? guilty|europol"), 0, "law-enforcement", None),
]
# Headlines of these kinds are never news a team must act on today, however many
# alarming words they carry: they cost 3 points and can't rise above medium.
NOT_AN_EVENT = _rx(
    # promotion, events and business news
    r"webinar|podcast|sponsored|\bdeal\b|funding|raises \$|acquir|acquisition|partnership|\bappoints?\b|\bhires\b|named (?:ciso|ceo|cto)|\baward|conference|keynote|virtual event|\bsummit\b"
    r"|\blaunch(?:es|ed)?\b|\bunveil|\bintroduc(?:e|es|ed|ing)\b|\bannounces (?!(?:a |a new )?(?:data|security|cyber))|valued at|\braise\b|raises|exits stealth|out of stealth|\bhelps (?:\w+ ){0,3}(?:teams|organi[sz]ations|companies|defenders|businesses)|open[- ]sources?|\brolls? out\b|\bdebuts?\b|startup|valuation|\bipo\b|earnings|in talks to|\bto buy\b|shell out|bug bount|\bbounty\b|product (?:launch|showcase)"
    # advice, opinion, explainers and research findings
    r"|\bhow to\b|\bguide\b|review:|best .{0,30}(?:apps|tools|vpns?)|\binterview(?:ed)? with\b|interview:|opinion|\blessons\b|\btips\b|best practices|explained|what (?:to|you) (?:know|need)"
    r"|the rise of|the future of|the case for|wake-up call|new normal|is a warning|emerges as|\bthriving\b|\bgrowing\b|on the rise|\brise in\b|\bmore (?:companies|organi[sz]ations|firms|businesses) (?:are|seek|seeking|turn|turning|adopt|adopting|plan|say|want)\b|\b(?:hackers|attackers|criminals) (?:could|may|might)\b|\bplans? to\b|financial (?:toll|impact|hit|fallout)|\bcosts? of\b|(?:investigates|disciplines?|fire[sd]|sack(?:s|ed)) (?:staff|employees?|workers)|\bsnoop|emotional|sleepless|grieving|\bhaunts?\b|disrupts? (?:\S+ ){0,4}botnet|found (?:\w+ )?exposed|\b(?:researchers?|academics|white hats?) (?:\w+ )?(?:pwn|hack|bypass|crack|show|demonstrate|reveal|break|exfiltrate|trick|jailbreak)|pwn2own|hackathon|\bctf\b|publicly exposed|\bin public (?:\w+ )?(?:repos|repositories|copies|buckets)\b|\bfaces? (?:\w+ ){0,2}risks?\b|severs? (?:\S+ ){0,3}access|benchmark|\byour\b(?!.*\b(?:patch|update)\b)|(?:model|pipeline|ai agents?)\b.{0,40}\b(?:builds?|built|generates?|chains?|writes?|finds?)\b|\b(?:finds?|found|discover(?:s|ed)?|uncover(?:s|ed)?)\b.{0,40}\b(?:bugs|flaws|vulnerabilities)\b|\bvs\.? |\bmyths?\b|checklist|\bplaybook\b|\bstrateg(?:y|ies)\b|\bjobs? (?:market|report)|careers?\b|predictions"
    r"|survey|report finds|\bstudy\b|\d+(?:\.\d+)?%|\bpercent\b|\bon average\b|\ban average of\b|\bq[1-4]\b|\bby 20\d\d\b|coming (?:months|years)|\bwill (?:face|see)\b|\bmost (?:companies|organi[sz]ations|firms|businesses|consumers|cisos|enterprises|developers)\b|increasingly|\bcoupon|\bsale\b"
    r"|\b(?:patch(?:es|ed)?|fix(?:es|ed)?|address(?:es)?)\s+(?:over |more than |nearly |about |around )?\d{2,}\b|patch tuesday|\b\d{2,}\s+(?:\w+\s+)?(?:vulnerabilities|flaws|bugs)\b"
    # courts, police and policy
    r"|\bsettle(?:s|d|ment)?\b|litigation|attorneys? general|prosecutors|\bcharges?\b|accused of|\bsentence\b|guilty plea|\bbust(?:s|ed)?\b|\bliab(?:le|ility)\b|lawsuit|class action|pleads? guilty|\bsentenced\b|sentencing|\bconvicted\b|\bindicted\b|\bcharged\b|\barrest(?:s|ed)?\b|extradit|\bprison\b|\bjail|behind bars|\bfined\b|\bpenalt(?:y|ies)\b|\bcourt\b|\bjudge\b|\bsues\b|\bsued\b"
    r"|\blaws?\b(?! enforcement)|legislat|\bbills?\b|congress|\bsenate\b|lawmakers|regulators?\b|\bregulat(?:ion|ory)\b|\bban\b|sanctions?\b|\bpolic(?:y|ies)\b|takedown|dismantl|\bseiz(?:e|es|ed|ure)\b|europol"
)
# Critical means "drop everything": it fires the alerts. A story reaches it only when its
# headline itself says something must be patched or hunted now.
URGENT = {"actively-exploited", "zero-day", "supply-chain", "worm", "critical"}
# Questions and advice ("What a CISO should tell the board about leaked credentials").
QUESTION = _rx(r"^(?:what|why|how|when|where|who|which|is|are|can|could|should|do|does|will|would)\b|\?\s*$")
# Promotional words in a summary cost a point; the headline rules above are too broad for summaries.
PROMO = _rx(r"webinar|podcast|sponsored|register now|virtual event|\bcoupon|\bsale\b|product showcase|in this .{0,40}interview")
ROUNDUP = _rx(r"in other news|round-?up|threatsday|weekly recap|week in review|this week in|news brief|recap:|daily briefing|top stories|stormcast")
BIG_NUM = _rx(r"(\$?)(\d+(?:\.\d+)?)\s*(million|billion|bn\b|b\b|m\b)")


def keyword_score(title: str, summary: str = "") -> tuple[float, list[str]]:
    """Headline words count in full, summary-only words count half.

    A headline with no signal of its own, and headlines that are roundups,
    questions, advice, business, court or policy news, never score above
    medium, however busy their summaries are. Only a headline that names
    something to patch or hunt now (URGENT) can reach critical.
    """
    tl, sl = title.lower(), summary.lower()
    score, tags, headline, groups, urgent = 0.0, [], 0.0, {}, False
    for rx, pts, tag, group in RULES:
        if rx is OUTAGE and not rx.search(tl):
            continue  # an outage only counts when the headline says so; summaries mention them in passing
        got = pts if rx.search(tl) else pts / 2 if rx.search(sl) else 0
        if not got and not (pts == 0 and (rx.search(tl) or rx.search(sl))):
            continue
        tags.append(tag)
        if got == pts:
            headline += pts
            urgent = urgent or tag in URGENT
        if group:
            groups[group] = max(groups.get(group, 0), got)
        else:
            score += got
    score += sum(groups.values())
    biggest = 0.0
    for dollar, num, unit in BIG_NUM.findall(f"{tl} {sl}"):
        if unit.lower() in ("m", "b") and not dollar:
            continue
        biggest = max(biggest, float(num) * (1e9 if unit.lower().startswith("b") else 1e6))
    score += 2 if biggest >= 50e6 else 1 if biggest >= 1e6 else 0
    if OUTAGE.search(tl) and OUTAGE_SCALE.search(tl):
        score += 2
    not_event = NOT_AN_EVENT.search(tl) or ROUNDUP.search(tl) or QUESTION.search(tl)
    if not_event:
        score -= 3
    elif PROMO.search(sl):
        score -= 1
    if headline == 0 or not_event:
        score = min(score, 2.9)
    elif not urgent:
        score = min(score, 5.9)
    return score, tags


def sev_from_score(score: float) -> str:
    return "critical" if score >= 6 else "high" if score >= 3 else "medium" if score >= 1 else "low"


def bump(sev: str, steps: int) -> str:
    return SEVERITIES[max(0, min(3, SEV_RANK[sev] + steps))]


SECTOR_TAGS = {"healthcare": "healthcare", "hospital": "healthcare", "government": "government",
               "public sector": "government", "education": "education", "energy": "critical-infra",
               "utilities": "critical-infra", "financial": "finance", "banking": "finance"}


def rescore(it: dict, ctx: dict) -> None:
    """Set severity and tags from the stored fields, so rule changes apply to old items too."""
    t, ex = it["type"], it.get("extra") or {}
    score, tags = keyword_score(it["title"], it.get("summary", ""))
    if t == "kev":
        sev = "critical" if ex.get("ransomware") or hours_since(it["published"], ctx["now"]) <= 72 else "high"
        tags = ["actively-exploited"] + (["ransomware"] if ex.get("ransomware") else []) + [x for x in tags if x in ("rce", "critical-infra")]
    elif t == "ransomware":
        sev = "medium"
        sector = (ex.get("sector") or "").lower()
        tags = ["ransomware"] + [v for k, v in SECTOR_TAGS.items() if k in sector][:1]
    elif t == "breach" and it["source_id"] == "hibp":
        n = ex.get("accounts") or 0
        sev = "low" if ex.get("spam_list") else "critical" if n >= 10_000_000 else "high" if n >= 1_000_000 else "medium"
        tags = ["breach"]
    elif t == "breach":
        sev = sev_from_score(score + 1)
        tags = uniq(["breach"] + tags)
    elif t == "supply-chain":
        sev, tags = "critical", uniq(["supply-chain", "malware"] + tags)
    elif t == "vuln":
        sev = "medium"
        pkgs = [p.split("/", 1)[-1].lower() for p in ex.get("packages", [])]
        if any(c in ctx["kev_cves"] for c in it.get("cves", [])):
            sev = "critical"
        elif any(len(p) >= 4 and mentioned(p, ctx["news_text"]) for p in pkgs):
            sev = "high"
        tags = uniq(["vuln"] + [x for x in tags if x in ("rce", "ai", "cloud", "identity")])
    elif t == "advisory":
        url, title = it.get("url", "").lower(), it["title"].lower()
        sev = sev_from_score(score)
        if re.search(r"adds? .{0,40}known exploited vulnerabilit", title):
            sev = "low"  # the KEV entries themselves are already on the board
        elif "/ics-advisories/" in url or "/ics-medical-advisories/" in url or title.startswith("icsa"):
            sev = "medium" if score >= 4 else "low"
        elif "/cybersecurity-advisories/aa" in url or "joint" in title or "#stopransomware" in title:
            sev = SEVERITIES[max(SEV_RANK[sev], SEV_RANK["high"])]
    elif t == "community":
        sev = bump(sev_from_score(score), -1)
        if (ex.get("points") or 0) >= 300 and sev != "low":
            sev = bump(sev, 1)
    else:
        sev = sev_from_score(score)
    it["severity"] = sev
    it["tags"] = uniq(tags)[:6]


def mentioned(term: str, haystack: str) -> bool:
    return re.search(r"(?<![a-z0-9])" + re.escape(term.lower()) + r"(?![a-z0-9])", haystack) is not None


# ---------------------------------------------------------------- sources

def make_item(src: dict, type_: str, title: str, url: str, published: datetime, summary: str = "",
              extra: dict | None = None, cves: list | None = None, uid: str | None = None) -> dict:
    link = strip_tracking(url)
    title = clean(title, 220)
    summary = clean(summary, 320)
    key = uid or (canon_url(link) if link else f"{src['id']}:{title}")
    found = sorted({c.upper() for c in CVE_RE.findall(f"{title} {summary}")} | set(cves or []))
    return {
        "id": hashlib.sha1(key.encode("utf-8")).hexdigest()[:12],
        "type": type_, "title": title, "url": link, "source": src["name"], "source_id": src["id"],
        "published": iso(published), "summary": summary, "cves": found[:8], "extra": extra or {},
    }


def ad_rss(src, ctx):
    raw = fetch(src["url"], "application/rss+xml, application/atom+xml, application/xml;q=0.9, */*;q=0.5")
    entries = parse_feed(raw)
    if not entries and re.search(rb"<html[\s>]", raw[:2000], re.I):
        raise RuntimeError("the feed URL now returns a web page instead of RSS; the feed may have moved")
    items = []
    for e in entries[: src.get("max_items", 60)]:
        if e["title"] and e["link"]:
            items.append(make_item(src, src.get("type", "news"), e["title"], e["link"],
                                   parse_date(e["date"]) or ctx["now"], e["summary"]))
    return items, []


CSAF_BASE = "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/"
CSAF_FILE = re.compile(r"(?:\d{4}/)?[a-z]+-(\d{2})-(\d{3})-\d{2}\.json")


def ad_cisa_csaf(src, ctx):
    """CISA's ICS and IT advisories, from the CSAF documents CISA publishes on GitHub.

    cisa.gov refuses GitHub's runners, so the advisories feed falls back to this there.
    changes.csv lists the newest documents first; an advisory's file name carries the
    day it was first published, so re-issued old advisories ("Update B") are skipped
    without fetching them, matching CISA's own feed.
    """
    cutoff = ctx["now"] - timedelta(days=WINDOW_DAYS)
    items = []
    for folder in ("OT", "IT"):
        base = f"{CSAF_BASE}{folder}/white/"
        for line in fetch(base + "changes.csv", "text/csv").decode("utf-8", "replace").splitlines()[:40]:
            path, _, changed = (p.strip().strip('"') for p in line.partition(","))
            when, match = parse_iso(changed), CSAF_FILE.fullmatch(path)
            if not when or not match or when < cutoff:
                continue
            first = datetime(2000 + int(match[1]), 1, 1, tzinfo=timezone.utc) + timedelta(days=int(match[2]) - 1)
            if when - first > timedelta(days=7):
                continue  # an update to an older advisory
            doc = fetch_json(base + path).get("document", {})
            web = next((r["url"] for r in doc.get("references", []) if r.get("category") == "self"
                        and str(r.get("url", "")).startswith("https://www.cisa.gov/")), base + path)
            summary = next((n.get("text", "") for n in doc.get("notes", []) if n.get("category") == "summary"), "")
            if doc.get("title"):  # dated by the release day in its name, as CISA's own feed dates it
                published = when if when - first < timedelta(days=1) else first
                items.append(make_item(src, src.get("type", "advisory"), doc["title"], web, published, summary))
            if len(items) >= src.get("max_items", 60):
                return items, []
    return items, []


def ad_kev(src, ctx):
    try:
        data = fetch_json(src["url"])
    except Exception:
        if not src.get("fallback_url"):
            raise
        data = fetch_json(src["fallback_url"])
    vulns = data.get("vulnerabilities", [])
    ctx["kev_cves"] = {v.get("cveID", "") for v in vulns}
    ctx["kev_all"] = [(v.get("dateAdded", "")[:10], v.get("cveID", ""), v.get("vendorProject", ""), v.get("product", ""),
                       v.get("vulnerabilityName", ""), v.get("dueDate", ""), int(v.get("knownRansomwareCampaignUse") == "Known"))
                      for v in vulns if v.get("dateAdded") and v.get("cveID")]
    ctx["vocab"].update(tok.lower() for v in vulns
                        for tok in re.findall(r"[A-Za-z][A-Za-z0-9.+\-]{2,}", f"{v.get('vendorProject', '')} {v.get('product', '')}")
                        if tok.lower() not in STOP)
    cutoff = ctx["now"] - timedelta(days=WINDOW_DAYS)
    items = []
    for v in vulns:
        added = parse_iso(v.get("dateAdded", ""))
        if not added or added < cutoff:
            continue
        cve = v["cveID"]
        name = v.get("vulnerabilityName") or f"{v.get('vendorProject')} {v.get('product')} vulnerability"
        extra = {"vendor": v.get("vendorProject", ""), "product": v.get("product", ""), "due": v.get("dueDate", ""),
                 "ransomware": v.get("knownRansomwareCampaignUse") == "Known",
                 "action": clean(v.get("requiredAction", ""), 220), "date_only": True}
        items.append(make_item(src, "kev", f"{cve}: {name}", f"https://nvd.nist.gov/vuln/detail/{cve}", added,
                               v.get("shortDescription", ""), extra, [cve], uid=f"kev:{cve}"))
    return items, []


def ad_ransomware_live(src, ctx):
    data = fetch_json(src["url"])
    items = []
    for v in data if isinstance(data, list) else data.get("victims", []):
        victim, group = (v.get("victim") or "").strip(), (v.get("group") or "").strip()
        if not victim or not group:
            continue
        group_page = "https://www.ransomware.live/group/" + urllib.parse.quote(group)
        url = v.get("url") if str(v.get("url") or "").startswith("https://") else group_page
        sector = "" if (v.get("activity") or "").lower() in ("", "not found", "unknown") else v["activity"]
        country = v.get("country") or ""
        lead = " · ".join(b for b in (sector, country) if b)
        desc = clean(v.get("description") or "", 200)
        extra = {"group": group, "victim": victim, "country": country, "sector": sector, "domain": v.get("domain") or ""}
        items.append(make_item(src, "ransomware", f"{group} claims {victim}", url,
                               parse_iso(v.get("discovered") or v.get("attackdate") or "") or ctx["now"],
                               f"{lead} — {desc}" if lead and desc else lead or desc, extra,
                               uid=f"rw:{norm(group)}:{norm(victim)}"))
    return items, []


def ad_ransomlook(src, ctx):
    data = fetch_json(src["url"])
    items = []
    for v in data if isinstance(data, list) else []:
        victim, group = (v.get("post_title") or "").strip(), (v.get("group_name") or "").strip()
        if not victim or not group:
            continue
        desc = clean(v.get("description") or "", 200)
        desc = "" if desc.lower() in ("none", "null") else desc
        items.append(make_item(src, "ransomware", f"{group} claims {victim}",
                               "https://www.ransomlook.io/group/" + urllib.parse.quote(group),
                               parse_iso(v.get("discovered") or "") or ctx["now"], desc,
                               {"group": group, "victim": victim, "country": "", "sector": ""},
                               uid=f"rw:{norm(group)}:{norm(victim)}"))
    return items, []


def ad_ransomware_live_attacks(src, ctx):
    data = fetch_json(src["url"])
    cutoff = ctx["now"] - timedelta(days=WINDOW_DAYS)
    items = []
    for v in data if isinstance(data, list) else []:
        added = parse_iso(v.get("added") or v.get("date") or "")
        victim = (v.get("victim") or "").strip()
        url = v.get("url") or v.get("link") or ""
        if not added or added < cutoff or not victim or not url.startswith("http"):
            continue
        title = v.get("title") or f"{victim} discloses a cyberattack"
        extra = {"victim": victim, "country": v.get("country") or "", "attack_date": v.get("date") or "",
                 "gang": v.get("claim_gang") or "", "date_only": True}
        items.append(make_item(src, "breach", title, url, added, v.get("summary") or v.get("description") or "",
                               extra, uid=f"atk:{norm(victim)}:{v.get('date') or ''}"))
    return items, []


def ad_hibp(src, ctx):
    data = fetch_json(src["url"])
    ctx["hibp_all"] = [(str(b.get("AddedDate", ""))[:10], int(b.get("PwnCount") or 0), b.get("Title") or b.get("Name") or "",
                        bool(b.get("IsSpamList")), "https://haveibeenpwned.com/Breach/" + urllib.parse.quote(b.get("Name") or ""))
                       for b in data if b.get("AddedDate") and not b.get("IsFabricated")]
    cutoff = ctx["now"] - timedelta(days=WINDOW_DAYS)
    items = []
    for b in data:
        added = parse_iso(b.get("AddedDate", ""))
        if not added or added < cutoff or b.get("IsFabricated") or b.get("IsRetired"):
            continue
        n = int(b.get("PwnCount") or 0)
        name = b.get("Title") or b.get("Name")
        extra = {"accounts": n, "data_classes": (b.get("DataClasses") or [])[:8], "breach_date": b.get("BreachDate", ""),
                 "domain": b.get("Domain", ""), "spam_list": bool(b.get("IsSpamList")), "victim": name}
        items.append(make_item(src, "breach", f"{name}: {n:,} accounts added to Have I Been Pwned",
                               "https://haveibeenpwned.com/Breach/" + urllib.parse.quote(b["Name"]), added,
                               b.get("Description", ""), extra, uid=f"hibp:{b['Name']}"))
    return items, []


def ad_github_malware(src, ctx):
    data = fetch_json(src["url"])
    packages = []
    for a in data:
        for v in a.get("vulnerabilities") or []:
            p = v.get("package") or {}
            if p.get("name"):
                packages.append({"ghsa": a["ghsa_id"], "ecosystem": p.get("ecosystem", ""), "name": p["name"],
                                 "versions": v.get("vulnerable_version_range") or "",
                                 "published": a.get("published_at", ""), "url": a.get("html_url", ""),
                                 "summary": clean(a.get("summary", ""), 140)})
    return [], packages


def ad_github_advisories(src, ctx):
    data = fetch_json(src["url"])
    items = []
    for a in data:
        pkgs = [(v["package"].get("ecosystem", ""), v["package"].get("name", ""))
                for v in a.get("vulnerabilities") or [] if v.get("package")]
        title = a.get("summary") or a["ghsa_id"]
        if pkgs and pkgs[0][1].lower() not in title.lower():
            title = f"{pkgs[0][1]} ({pkgs[0][0]}): {title}"
        fixed = [v.get("first_patched_version") for v in a.get("vulnerabilities") or [] if v.get("first_patched_version")]
        cvss = (a.get("cvss") or {}).get("score") or ((a.get("cvss_severities") or {}).get("cvss_v4") or {}).get("score")
        extra = {"packages": [f"{e}/{n}" for e, n in pkgs][:5], "fixed": [str(f) for f in fixed][:3],
                 "cvss": cvss, "ghsa": a["ghsa_id"]}
        items.append(make_item(src, "vuln", title, a.get("html_url", ""), parse_iso(a.get("published_at", "")) or ctx["now"],
                               a.get("description", ""), extra, [a["cve_id"]] if a.get("cve_id") else [],
                               uid=f"ghsa:{a['ghsa_id']}"))
    return items, []


HN_RELEVANT = _rx(r"breach|hacked|hackers?\b|ransomware|zero[- ]?day|0[- ]?day|exploit|vulnerab|cve-\d|compromis|malware|backdoor|leak|stolen|supply[- ]chain|phishing|spyware|botnet|ddos|infostealer|\bworm\b|\brce\b|cyberattack|security incident|credential")
HN_NOISE = _rx(r"hacked together|^show hn|^ask hn|^tell hn|life ?hack|growth hack|hackathon|hacker news|hackers? (?:guide|handbook|delight)")


def ad_hn(src, ctx):
    since = int((ctx["now"] - timedelta(days=7)).timestamp())
    hits, failures = {}, 0
    for q in src.get("queries", []):
        url = "https://hn.algolia.com/api/v1/search_by_date?" + urllib.parse.urlencode({
            "query": q, "tags": "story", "hitsPerPage": 30,
            "numericFilters": f"points>{src.get('min_points', 40)},created_at_i>{since}"})
        try:
            data = fetch_json(url)
        except Exception:
            failures += 1
            continue
        for h in data.get("hits", []):
            title = h.get("title") or ""
            if HN_RELEVANT.search(title) and not HN_NOISE.search(title):
                hits.setdefault(h["objectID"], h)
    if failures and failures == len(src.get("queries", [])):
        raise RuntimeError("every Hacker News query failed")
    ctx["hn_hits"] = [hn_row(h) for h in hits.values()]
    items = []
    for h in hits.values():
        hn_url = f"https://news.ycombinator.com/item?id={h['objectID']}"
        extra = {"points": h.get("points") or 0, "comments": h.get("num_comments") or 0, "hn_url": hn_url}
        items.append(make_item(src, "community", h["title"], h.get("url") or hn_url,
                               parse_iso(h.get("created_at", "")) or ctx["now"],
                               f"{extra['points']} points · {extra['comments']} comments on Hacker News", extra,
                               uid=f"hn:{h['objectID']}"))
    return items, []


ADAPTERS = {
    "rss": ad_rss, "cisa_kev": ad_kev, "ransomware_live": ad_ransomware_live, "ransomlook": ad_ransomlook,
    "ransomware_live_attacks": ad_ransomware_live_attacks, "hibp": ad_hibp, "github_malware": ad_github_malware,
    "github_advisories": ad_github_advisories, "hn": ad_hn, "cisa_csaf": ad_cisa_csaf,
}


def sweep(sources: list[dict], ctx: dict):
    def run(src):
        t0 = time.time()
        try:
            items, packages = ADAPTERS[src["kind"]](src, ctx)
            return src, items, packages, None, None, time.time() - t0
        except Exception as e:
            err = f"{type(e).__name__}: {e}"
        if src.get("fallback_kind"):  # a second route to the same publisher, e.g. its GitHub mirror
            try:
                items, packages = ADAPTERS[src["fallback_kind"]](src, ctx)
                return src, items, packages, None, src.get("fallback_name") or src["fallback_kind"], time.time() - t0
            except Exception as e:
                err += f"; fallback failed too: {type(e).__name__}: {e}"
        return src, [], [], err[:200], None, time.time() - t0

    fetched, packages, status = [], [], []
    with ThreadPoolExecutor(max_workers=10) as pool:
        for src, items, pkgs, err, via, secs in pool.map(run, sources):
            fetched += items
            packages += pkgs
            row = {"id": src["id"], "name": src["name"], "kind": src["kind"], "type": src.get("type", "news"),
                   "home": src.get("home", ""), "ok": err is None, "count": len(items) + len(pkgs),
                   "error": err, "fetched_at": iso(ctx["now"]), "ms": int(secs * 1000)}
            if via:
                row["via"] = via
            status.append(row)
    return fetched, packages, status


# ---------------------------------------------------------------- merging history

def merge_items(previous: list[dict], fetched: list[dict], now: datetime) -> list[dict]:
    by_id: dict[str, dict] = {it["id"]: it for it in previous}
    fresh: set[str] = set()
    for it in fetched:
        old = by_id.get(it["id"])
        if old and it["id"] in fresh and old["source_id"] != it["source_id"]:
            also = old["extra"].setdefault("also", [])
            if it["source"] not in also:
                also.append(it["source"])  # the same incident from a second tracker
            continue
        if old:
            it["first_seen"] = old.get("first_seen")
            if old["source_id"] != it["source_id"]:  # keep whichever tracker reported it first
                also = old["extra"].setdefault("also", [])
                if it["source"] not in also:
                    also.append(it["source"])
                fresh.add(it["id"])
                continue
            if old["extra"].get("also"):
                it["extra"]["also"] = old["extra"]["also"]
            if old["extra"].get("hn"):
                it["extra"]["hn"] = old["extra"]["hn"]
        by_id[it["id"]] = it
        fresh.add(it["id"])

    # A Hacker News thread about a story we already carry becomes a note on that story.
    by_url = {canon_url(it["url"]): it for it in by_id.values() if it["type"] != "community" and it["url"]}
    for it in list(by_id.values()):
        if it["type"] == "community" and it["url"]:
            twin = by_url.get(canon_url(it["url"]))
            if twin:
                twin["extra"]["hn"] = {k: it["extra"].get(k) for k in ("points", "comments", "hn_url")}
                del by_id[it["id"]]

    cutoff = now - timedelta(days=WINDOW_DAYS)
    out = []
    for it in by_id.values():
        dt = parse_iso(it["published"])
        if not dt or dt < cutoff:
            continue
        if dt > now + timedelta(hours=1):
            it["published"] = iso(now)  # feeds with broken time zones
        out.append(it)
    out.sort(key=lambda it: it["published"], reverse=True)
    return out


def merge_packages(previous: list[dict], fetched: list[dict], now: datetime) -> list[dict]:
    by_key: dict[str, dict] = {}
    for p in previous + fetched:
        key = f"{p['ecosystem']}/{p['name']}".lower()
        old = by_key.get(key)
        if old:
            old["versions"] = ", ".join(uniq([*old["versions"].split(", "), *p["versions"].split(", ")]))[:120]
            old["published"] = max(old["published"], p["published"])
        else:
            by_key[key] = dict(p)
    cutoff = iso(now - timedelta(days=PACKAGE_DAYS))
    return sorted((p for p in by_key.values() if p["published"] >= cutoff), key=lambda p: p["published"], reverse=True)


# ---------------------------------------------------------------- developing situations

STOP = set("""
a about above across after again against ago all almost along already also although always am amid among an and another any
are around as at away back be because become been before being below between beyond both but by can cannot could did do does
doing done down during each either else enough even ever every few for from further get gets getting give given gives go goes
going gone got had has have having he her here hers him his how however if in inside into is it its itself just keep keeps
last later least less let like likely made make makes making many may maybe me might more most much must my near nearly need
needs never new next no nor not now of off often on once one only onto or other others our out over own part per perhaps
please put rather really said same say says see seen set several shall she should show shows since so some soon still such
take takes taken than that the their them then there these they thing things this those though through thus to today told
too took toward under until up upon us use used uses using very via want was way we well were what when where whether which
while who whom whose why will with within without would yet you your
first second third two three four five six seven eight nine ten hundreds thousands dozens million millions billion billions
january february march april may june july august september october november december monday tuesday wednesday thursday
friday saturday sunday week weeks weekly month months year years day days daily hour hours minute minutes time times
new news update updates updated report reports reported reporting reveals revealed warns warn warning warnings alert alerts
says said claims claimed confirms confirmed confirm discloses disclosed disclosure announces announced launch launches
patch patches patched patching fix fixes fixed fixing flaw flaws bug bugs vulnerability vulnerabilities vuln vulns issue issues
exploit exploits exploited exploiting exploitation attack attacks attacked attacker attackers hacker hackers hack hacked hacking
breach breaches breached data security cyber cybersecurity cyberattack cyberattacks threat threats actor actors group groups
gang gangs campaign campaigns malware ransomware zero-day zero-days zeroday critical high severe major serious huge massive
users user customers customer company companies firm firms government agency agencies researchers research researcher
expert experts official officials team teams people today latest top how why what when who where which more most still now
inc ltd llc corp corporation co group cve cves cisa fbi nsa ncsc doj sec ftc us u.s. uk eu ai api apis ceo cto ciso it
attempts attempt access accessed stolen stole steal steals leak leaked leaks leaking exposed exposes exposure expose risk risks
risky emergency urgent urgently remote code execution remotely execute executes arbitrary allows allow allowing lets could
affected affects affect affecting impacted impact impacts targeting targeted targets target hit hits hitting new-found
online internet web website websites app apps application applications software service services system systems network
networks server servers device devices platform platforms tool tools product products account accounts information info
personal sensitive private public global world worldwide national federal state states local international american
chinese russian iranian north korean european british largest biggest big small first-ever ever behind inside sources
source open free paid help support supports watch read here this that latest breaking exclusive analysis explained
potential possible possibly probably alleged allegedly suspected suspect suspects linked tied ties link links back-to
""".split())
BROAD_NAMES = set("microsoft google apple amazon aws meta windows linux android chrome ios macos "
                  "claude chatgpt gemini copilot".split())
# Words that name a kind of thing, not one thing. KEV product names bring many of them into the
# vocabulary ("Connect Secure", "Secure Firewall"), and one shared "Secure" must not join two stories.
GENERIC_KEYS = set("""
secure security connect gateway firewall firewalls server servers manager management enterprise edition editions
community cloud center centre client clients desktop mobile portal suite platform router routers switch switches
commerce core
appliance appliances controller controllers studio office console agent agents endpoint endpoints module plugin
plugins extension extensions framework library kernel firmware browser browsers email mail web
ssh vpn ssl tls dns rce dos ddos sql xss csrf mfa sso nas iot ics scada llm llms http https sdk cli ide pdf usb
wifi wi-fi bluetooth uefi bios api
financial finance insurance university universities college school schools hospital hospitals health healthcare bank banks city county council
ministry department airlines airline airport holdings labs foundation institute police library systems networks
technologies solutions services retail retailers supermarket supermarkets
""".split())
# Vendors make poor story names (Cisco has several stories a week) and, alone, poor links between reports.
VENDORS = set("""
ibm cisco sap oracle microsoft google apple adobe fortinet ivanti citrix vmware broadcom juniper sonicwall zyxel qnap
synology d-link netgear tp-link atlassian gitlab github samsung siemens schneider hitachi mitsubishi rockwell honeywell
n-able solarwinds kaseya connectwise veeam f5 checkpoint sophos trend crowdstrike okta cloudflare akamai openai
anthropic meta amazon dell hp hpe lenovo asus intel amd nvidia qualcomm mediatek huawei xiaomi zoho progress
""".split())
VENDOR_NAMES = VENDORS | {"palo alto", "palo alto networks", "check point", "trend micro", "hewlett packard enterprise"}
COUNTRIES = set("""
iran china russia ukraine israel france germany japan korea india taiwan vietnam pakistan uk britain usa america
canada australia italy spain poland belarus moldova romania kazakhstan brazil mexico turkey syria iraq egypt
netherlands belgium sweden norway finland denmark switzerland austria ireland singapore philippines indonesia
""".split())
# "Adobe, Veeam, Juniper Networks Patch ..." or a weekly recap: one headline about several stories.
LIST_HEADLINE = re.compile(r"(?:[\w.'&-]+(?:\s[\w.'&-]+){0,2},\s+){2,}")
CAMEL = re.compile(r"[a-z][A-Z]|[A-Za-z]\d|\d[A-Za-z]|[A-Z]{2,}[a-z]")


def is_bridge(title: str) -> bool:
    """A headline naming several stories at once; it may sit in a story but never joins two."""
    return bool(ROUNDUP.search(title) or LIST_HEADLINE.search(title))


def kev_tokens(it: dict) -> list[tuple[int, str]]:
    """A KEV entry is linked by its CVE and its product's name, never by its vendor alone."""
    product = ((it.get("extra") or {}).get("product") or "").replace("’", "'")
    return [(i, w) for i, w in enumerate(WORD_RE.findall(product))
            if len(w) >= 3 and w.lower() not in STOP and not w.isdigit()]
WORD_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+\-]*[A-Za-z0-9+]|[A-Za-z0-9]")


def is_title_case(title: str) -> bool:
    words = [w for w in re.findall(r"[A-Za-z][A-Za-z'\-]+", title) if len(w) > 3]
    return len(words) >= 3 and sum(w[0].isupper() for w in words) / len(words) >= 0.7


def title_tokens(title: str, vocab: set, sentence_names: set | None) -> list[tuple[int, str]]:
    """Proper-noun-ish tokens with their word positions.

    Capital letters only mean something in sentence-case headlines; in Title
    Case headlines a token counts only if it is a known vendor or product,
    looks like a name (LiteLLM, PHP2Shell, NetScaler), or shows up capitalised
    in some sentence-case headline (sentence_names).
    """
    tc = is_title_case(title)
    out = []
    for i, w in enumerate(WORD_RE.findall(title.replace("’", "'"))):
        w = re.sub(r"'s$", "", w)
        lw = w.lower()
        if len(w) < 3 or lw in STOP or w.isdigit() or CVE_RE.fullmatch(w):
            continue
        special = bool(re.search(r"[a-z][A-Z]|[A-Z]{2,}|[A-Za-z]\d|\d[A-Za-z]", w))
        if not (w[0].isupper() or special):
            continue
        known = special or lw in vocab or (sentence_names is not None and lw in sentence_names)
        if tc and not known:
            continue
        if not tc and i == 0 and not known:
            continue  # the first word of a sentence is capitalised anyway
        out.append((i, w))
    return out


def find_situations(items: list[dict], ctx: dict) -> list[dict]:
    now, vocab = ctx["now"], ctx["vocab"]
    recent = [it for it in items if it["type"] not in ("ransomware", "vuln")
              and it["severity"] != "low" and hours_since(it["published"], now) <= 72]
    sentence_names = {w.lower() for it in recent if not is_title_case(it["title"])
                      for _, w in title_tokens(it["title"], vocab, None)}
    by_id = {it["id"]: it for it in recent}
    index: dict[str, set] = {}
    forms: dict[str, Counter] = {}
    toks_by_id: dict[str, list] = {}
    for it in recent:
        if it["type"] == "kev":
            toks = kev_tokens(it)
        elif is_bridge(it["title"]):
            toks_by_id[it["id"]] = []
            continue
        else:
            toks = title_tokens(it["title"], vocab, sentence_names)
        toks_by_id[it["id"]] = toks
        keys = {c.lower() for c in it.get("cves", [])}
        for _, w in toks:
            keys.add(w.lower())
            forms.setdefault(w.lower(), Counter())[w] += 1
        for k in keys:
            index.setdefault(k, set()).add(it["id"])

    candidates, vendor_keys = [], []
    for key, ids in index.items():
        if key in BROAD_NAMES or key in GENERIC_KEYS:
            continue  # too broad to be a story on its own; still used in names like "Microsoft SharePoint"
        srcs = {by_id[i]["source"] for i in ids}
        has_kev = any(by_id[i]["type"] == "kev" for i in ids)
        if len(srcs) >= 3 or (len(srcs) >= 2 and has_kev):
            (vendor_keys if key in VENDORS else candidates).append((key, ids, srcs))
    candidates.sort(key=lambda c: (-len(c[2]), -len(c[1]), c[0]))

    # Union-find: keys that mostly share reports, or name each other ("php" / "php2shell"), are one story.
    parent = list(range(len(candidates)))

    def root(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    # Two exploited vulnerabilities in different products are two stories, however many reports
    # mention both, so a group never holds KEV entries for two different products.
    products = [{by_id[i]["extra"]["product"].lower() for i in ids
                 if by_id[i]["type"] == "kev" and (by_id[i].get("extra") or {}).get("product")}
                for _, ids, _ in candidates]
    for a in range(len(candidates)):
        for b in range(a + 1, len(candidates)):
            ka, ia, _ = candidates[a]
            kb, ib, _ = candidates[b]
            nested = len(ka) >= 3 and len(kb) >= 3 and not ka.startswith("cve-") and not kb.startswith("cve-") \
                and (ka in kb or kb in ka) and ia & ib
            if nested or len(ia & ib) / min(len(ia), len(ib)) >= 0.5:
                ra, rb = root(a), root(b)
                if ra != rb and not (products[ra] and products[rb] and products[ra].isdisjoint(products[rb])):
                    parent[rb] = ra
                    products[ra] |= products[rb]
    merged: dict[int, dict] = {}
    for i, (key, ids, _) in enumerate(candidates):
        g = merged.setdefault(root(i), {"keys": [], "ids": set()})
        g["keys"].append(key)
        g["ids"] |= ids
    groups = list(merged.values())
    # A vendor's name stands for a story only when nothing more specific does ("Oracle EBS" reports
    # that never repeat a product word); otherwise its reports are already in their products' stories.
    covered = set().union(*(g["ids"] for g in groups)) if groups else set()
    for key, ids, _ in vendor_keys:
        if len(ids & covered) >= 0.5 * len(ids):
            continue
        near = [g for g in groups if g["ids"] & ids]
        if not near:
            groups.append({"keys": [key], "ids": set(ids)})
        elif len(near) == 1:  # the vendor's other reports on the one story they touch
            kev = lambda xs: {by_id[i]["extra"]["product"].lower() for i in xs  # noqa: E731
                              if by_id[i]["type"] == "kev" and (by_id[i].get("extra") or {}).get("product")}
            if not (kev(near[0]["ids"]) and kev(ids) and kev(near[0]["ids"]).isdisjoint(kev(ids))):
                near[0]["ids"] |= ids
                near[0]["keys"].append(key)

    out = []
    for g in groups:
        members = sorted((by_id[i] for i in g["ids"]),
                         key=lambda m: (SEV_RANK[m["severity"]], m["published"]), reverse=True)
        srcs = uniq(m["source"] for m in members)
        top = max(SEV_RANK[m["severity"]] for m in members)
        if len(srcs) < 2 or top < SEV_RANK["high"]:
            continue
        if len(srcs) >= 8:
            top = SEV_RANK["critical"]  # a story this many outlets are on is big by definition
        name = situation_name(g["keys"], members, toks_by_id, forms, index, vocab)
        lead = next((m for m in members if m["type"] in ("news", "advisory", "breach")), members[0])
        weight = sum(SEV_WEIGHT[m["severity"]] for m in members) * (1 + 0.15 * len(srcs))
        out.append({
            "id": hashlib.sha1(name.lower().encode()).hexdigest()[:10], "name": name,
            "severity": SEVERITIES[top], "source_count": len(srcs), "sources": srcs[:8], "count": len(members),
            "cves": sorted({c for m in members for c in m.get("cves", [])})[:6], "items": [m["id"] for m in members],
            "first": min(m["published"] for m in members), "last": max(m["published"] for m in members),
            "lead": {k: lead[k] for k in ("title", "url", "source", "published")},
            "tags": [t for t, _ in Counter(t for m in members for t in m.get("tags", [])).most_common(4)],
            "weight": round(weight, 1),
        })
    out.sort(key=lambda s: -s["weight"])
    return out[:8]


def situation_name(keys: list[str], members: list[dict], toks_by_id: dict, forms: dict, index: dict,
                   vocab: set | None = None) -> str:
    """What people call the story: a coined bug name if there is one, never a bare vendor or country."""
    vocab = vocab or set()
    form = lambda k: forms[k].most_common(1)[0][0] if k in forms else k  # noqa: E731
    bare = lambda name: name.lower() in VENDOR_NAMES or name.lower() in COUNTRIES \
        or name.lower() in BROAD_NAMES or name.lower() in GENERIC_KEYS  # noqa: E731
    reach: Counter = Counter()
    for m in members:
        reach.update({w.lower() for _, w in toks_by_id.get(m["id"], [])})
    words = [k for k in keys if not k.startswith("cve-") and k in forms]
    # A coined name (SSHole, PHP2Shell, ICM2SHELL) that two or more reports use.
    coined = [k for k in reach if reach[k] >= 2 and k in forms and k not in vocab and not bare(k)
              and form(k)[0].isalpha() and CAMEL.search(form(k))]
    if coined:
        return form(min(coined, key=lambda k: (-reach[k], -len(k), k)))
    # A named bug that contains the product's name ("PHP2Shell" for "PHP") is what people call the story.
    words.sort(key=lambda k: -len(index.get(k, ())))
    if words:
        top = words[0]
        for k in words[1:]:
            if top in k and len(index.get(k, ())) >= 0.4 * len(index.get(top, ())):
                return form(k)
    keyset = set(keys)
    phrases: Counter = Counter()
    for m in members:
        toks = toks_by_id.get(m["id"], [])
        seen_here = set()
        for n in (3, 2):
            for j in range(len(toks) - n + 1):
                run = toks[j:j + n]
                if run[-1][0] - run[0][0] != n - 1:
                    continue  # not adjacent in the headline
                if any(w.lower() in keyset for _, w in run):
                    seen_here.add(" ".join(w for _, w in run))
        phrases.update(seen_here)
    best = sorted(((c, len(p.split()), p) for p, c in phrases.items() if c >= 2 and not bare(p)), reverse=True)
    if best:
        return best[0][2]
    named = sorted((k for k in reach if k in forms and not bare(k) and k not in GENERIC_KEYS and reach[k] >= 2),
                   key=lambda k: (k not in keys, -reach[k], k))
    if named:
        return form(named[0])
    kev = [m for m in members if m["type"] == "kev"]
    cves = sorted({c.upper() for m in kev for c in m.get("cves", [])})
    label = form(words[0]) if words else ((kev[0].get("extra") or {}).get("vendor") if kev else "")
    if len(cves) == 1 and label:  # "GitLab CVE-2026-97229" says which GitLab story
        return f"{label} {cves[0]}"
    # Only vendors or countries in common: the lead report's headline says what happened.
    lead = next((m for m in members if m["type"] in ("news", "advisory", "breach")), members[0])
    title = lead["title"] if len(lead["title"]) <= 70 else lead["title"][:70].rsplit(" ", 1)[0] + "…"
    return title


# ---------------------------------------------------------------- the picture

def weekday_cutoff(now: datetime, hours: float) -> datetime:
    """The moment `hours` working hours (Monday to Friday, UTC) before now.

    Newsrooms and CISA mostly stop at weekends, so a window of clock hours makes
    every Sunday look calm. Counting back only weekday hours keeps Thursday and
    Friday in view until Monday; reports published at the weekend still count.
    """
    t, left = now, timedelta(hours=hours)
    while True:
        start = t.replace(hour=0, minute=0, second=0, microsecond=0)
        if start == t:
            start -= timedelta(days=1)
        if start.weekday() < 5:
            if t - start >= left:
                return t - left
            left -= t - start
        t = start


def compute_level(items: list[dict], situations: list[dict], now: datetime, thresholds: list) -> dict:
    """The level the board's current heat calls for. See LEVEL_METHOD for how it is used."""
    news_from, kev_from = iso(weekday_cutoff(now, 48)), iso(weekday_cutoff(now, 72))
    heat, ransom, crit, kev = 0.0, 0.0, 0, 0
    for it in items:
        if it["type"] == "kev":
            if it["published"] >= kev_from:
                heat += 4
                kev += 1
            continue
        if it["type"] == "ransomware":  # leak sites post every day of the week
            ransom += 0.25 if hours_since(it["published"], now) <= 48 else 0
            continue
        if it["published"] < news_from:
            continue
        heat += SEV_WEIGHT[it["severity"]]
        crit += it["severity"] == "critical"
    heat += min(ransom, 20)
    heat += sum(5 for s in situations if s["source_count"] >= 5)
    value = 5
    for lv, th in zip((4, 3, 2, 1), thresholds):
        if heat >= th:
            value = lv
    event = next((s for s in situations if s["severity"] == "critical" and s["source_count"] >= EVENT_OUTLETS), None)
    if value == 1 and not event:
        value = 2  # volume alone is never an internet-scale incident
    bits = []
    if kev:
        bits.append(f"{kev} exploited vulnerabilit{'y' if kev == 1 else 'ies'} added to CISA KEV in the last three working days")
    if crit:
        bits.append(f"{crit} critical report{'s' if crit != 1 else ''} in the last two working days")
    if situations:
        top = event or situations[0]
        bits.append(f"top story: {top['name']} ({top['source_count']} outlets)")
    name, blurb = LEVELS[value]
    reason = "; ".join(bits)
    return {"value": value, "name": name, "blurb": blurb, "heat": round(heat, 1),
            "reason": reason[:1].upper() + reason[1:] + "." if bits else "Nothing notable in the last two working days."}


def settle_level(level: dict, prev: dict, now: datetime, sweep: bool) -> dict:
    """Move the shown level only when two sweeps in a row call for the same new level."""
    want, shown = level["value"], prev.get("value")
    pending = None
    if shown is None:
        shown = want  # the very first sweep
    elif want != shown:
        if sweep and prev.get("pending") == want:
            shown = want
        else:
            pending = want
    out = dict(level, value=shown, name=LEVELS[shown][0], blurb=LEVELS[shown][1], pending=pending)
    if pending:
        out["reason"] += f" SITCON {pending} if the next sweep agrees."
    out["changed_from"] = prev.get("value") if prev.get("value") not in (None, shown) else None
    out["since"] = prev.get("since") if prev.get("value") == shown and prev.get("since") else iso(now)
    return out


def build_stats(items: list[dict], packages: list[dict], status: list[dict], now: datetime, first_sweep: str) -> dict:
    def within(it, h):
        return hours_since(it["published"], now) <= h

    reports = [it for it in items if it["type"] != "ransomware"]
    claims = [it for it in items if it["type"] == "ransomware"]
    groups: dict[str, dict] = {}
    for it in claims:
        if within(it, 168):
            g = it["extra"].get("group") or "unknown"
            row = groups.setdefault(g.lower(), {"group": g, "count": 0, "count_24h": 0})
            row["count"] += 1
            row["count_24h"] += within(it, 24)
    # Feeds keep a few days of backlog, so the days just before the first sweep are covered too.
    first_day = ((parse_iso(first_sweep) or now) - timedelta(days=3)).date()
    daily = []
    for back in range(WINDOW_DAYS - 1, -1, -1):
        day = (now - timedelta(days=back)).date()
        row = {"date": day.isoformat(), "critical": 0, "high": 0, "medium": 0, "partial": day < first_day}
        daily.append(row)
    by_day = {row["date"]: row for row in daily}
    for it in reports:
        row = by_day.get(it["published"][:10])
        if row and it["severity"] in ("critical", "high", "medium"):
            row[it["severity"]] += 1
    return {
        "stats": {
            "reports_24h": sum(within(it, 24) for it in reports),
            "critical_24h": sum(within(it, 24) and it["severity"] == "critical" for it in reports),
            "high_24h": sum(within(it, 24) and it["severity"] == "high" for it in reports),
            "kev_7d": sum(it["type"] == "kev" and within(it, 168) for it in items),
            "kev_ransomware_7d": sum(it["type"] == "kev" and within(it, 168) and it["extra"].get("ransomware") for it in items),
            "ransomware_24h": sum(within(it, 24) for it in claims),
            "ransomware_7d": sum(within(it, 168) for it in claims),
            "breaches_7d": sum(it["type"] == "breach" and within(it, 168) for it in items),
            "packages_72h": sum(hours_since(p["published"], now) <= 72 for p in packages),
            "packages_ecosystems": dict(Counter(p["ecosystem"] for p in packages if hours_since(p["published"], now) <= 72)),
            "sources_ok": sum(s["ok"] for s in status),
            "sources_total": len(status),
        },
        "daily": daily,
        "ransomware": {"groups_7d": sorted(groups.values(), key=lambda r: (-r["count"], r["group"].lower()))[:10]},
    }


GENERIC_PACKAGE_NAMES = set("""test demo core utils util common sdk api app node python react client server config
index main http https request requests crypto security update install setup build tools tool cli helper helpers
logger auth token login wallet bot proxy""".split())


def promote_packages(packages: list[dict], ctx: dict) -> list[dict]:
    """A malicious release of a package the news is talking about goes on the main board."""
    src = {"id": "github-malware", "name": "GitHub Advisory DB (malware)"}
    out = []
    for p in packages:
        name = p["name"].lower()
        p["in_news"] = len(name) >= 4 and name not in GENERIC_PACKAGE_NAMES and mentioned(name, ctx["news_text"])
        if p["in_news"]:
            it = make_item(src, "supply-chain", f"Malicious {p['ecosystem']} release: {p['name']} {p['versions']}".strip(),
                           p["url"], parse_iso(p["published"]) or ctx["now"],
                           f"{p['summary']} Flagged in the GitHub Advisory Database and named in this week's coverage.",
                           {"packages": [f"{p['ecosystem']}/{p['name']}"], "versions": p["versions"]}, uid=f"pkg:{p['ghsa']}")
            it["first_seen"] = ctx["seen"].get(it["id"])
            rescore(it, ctx)  # promoted after build() rescored the rest: it needs a severity and tags too
            out.append(it)
    return out


# ---------------------------------------------------------------- history

# The situation chart is rebuilt from the sources that keep archives, scored the same way every day,
# so any two days compare fairly. (The live SITCON level also counts news coverage, which has no archive.)
HISTORY_DAYS = 180
HIST_W = {"kev": 4.0, "kev_ransomware": 2.0, "claim": 0.25, "claims_cap": 10.0,
          "breach_10m": 6.0, "breach_1m": 2.5, "breach": 0.6, "hn": 0.6, "hn_hot": 2.5}
HN_HOT_POINTS = 300


def hn_row(h: dict) -> list:
    oid = str(h["objectID"])
    return [oid, str(h.get("created_at") or "")[:10], int(h.get("points") or 0), str(h.get("title") or "")[:120],
            h.get("url") or f"https://news.ycombinator.com/item?id={oid}"]


def months_between(start: datetime, end: datetime) -> list[str]:
    y, m, out = start.year, start.month, []
    while (y, m) <= (end.year, end.month):
        out.append(f"{y:04d}-{m:02d}")
        y, m = (y + 1, 1) if m == 12 else (y, m + 1)
    return out


def fetch_claims_month(month: str) -> dict | None:
    """Leak-site claims per day for one month, from ransomware.live's monthly archive."""
    try:
        data = fetch_json("https://api.ransomware.live/v2/victims/{}/{}".format(*month.split("-")))
    except Exception:
        return None
    seen, counts = set(), Counter()
    for v in data if isinstance(data, list) else []:
        day = str(v.get("discovered") or v.get("attackdate") or "")[:10]
        key = (norm(v.get("group") or ""), norm(v.get("victim") or ""))
        if day.startswith(month) and key[1] and key not in seen:
            seen.add(key)
            counts[day] += 1
    return dict(counts)


def backfill_hn(since: datetime, src: dict) -> tuple[list, int]:
    rows, ok = [], 0
    for q in src.get("queries", []):
        url = "https://hn.algolia.com/api/v1/search_by_date?" + urllib.parse.urlencode({
            "query": q, "tags": "story", "hitsPerPage": 1000,
            "numericFilters": f"points>{src.get('min_points', 40)},created_at_i>{int(since.timestamp())}"})
        try:
            data = fetch_json(url)
        except Exception:
            continue
        ok += 1
        rows += [hn_row(h) for h in data.get("hits", [])
                 if HN_RELEVANT.search(h.get("title") or "") and not HN_NOISE.search(h.get("title") or "")]
    return rows, ok


def kev_days(rows: list) -> dict:
    out: dict[str, list] = {}
    for day, cve, vendor, product, name, due, rw in rows:
        d = out.setdefault(day, [0, 0, "", ""])
        d[0] += 1
        d[1] += rw
        if not d[2] or rw:
            d[2], d[3] = f"{cve}: {vendor} {product}", f"https://nvd.nist.gov/vuln/detail/{cve}"
    return out


def hibp_days(rows: list) -> dict:
    out: dict[str, list] = {}
    for day, accounts, title, spam, url in rows:
        d = out.setdefault(day, [0, 0, 0.0, "", "", 0])
        d[0] += 1
        d[1] += accounts
        d[2] += 0.0 if spam else HIST_W["breach_10m"] if accounts >= 10_000_000 else HIST_W["breach_1m"] if accounts >= 1_000_000 else HIST_W["breach"]
        if accounts > d[5]:
            d[3], d[4], d[5] = f"{title}: {accounts:,} accounts", url, accounts
    return out


def cve_history(rows: list, now: datetime) -> dict:
    """The CVE monitor: CISA KEV additions over the catalog's whole life."""
    today = now.date()
    tomorrow = (today + timedelta(days=1)).isoformat()
    monthly, monthly_rw, weekly, weekly_rw = Counter(), Counter(), Counter(), Counter()
    for r in rows:
        d = date.fromisoformat(r[0])
        wk = (d - timedelta(days=d.weekday())).isoformat()
        monthly[r[0][:7]] += 1
        monthly_rw[r[0][:7]] += r[6]
        weekly[wk] += 1
        weekly_rw[wk] += r[6]
    since = min((r[0] for r in rows), default=today.isoformat())
    months = months_between(datetime.fromisoformat(since), datetime(today.year, today.month, 1))
    this_week = today - timedelta(days=today.weekday())
    weeks = [(this_week - timedelta(weeks=n)).isoformat() for n in range(51, -1, -1)]

    def count(a: str, b: str) -> int:
        return sum(1 for r in rows if a <= r[0] < b)

    def vendors(days: int | None) -> list:
        cutoff = (today - timedelta(days=days)).isoformat() if days else ""
        return [list(v) for v in Counter(r[2] for r in rows if r[0] >= cutoff).most_common(10)]

    recent = sorted((r for r in rows if r[0] >= (today - timedelta(days=60)).isoformat()), key=lambda r: (r[0], r[1]), reverse=True)
    return {
        "since": since, "total": len(rows), "ransomware": sum(r[6] for r in rows),
        "added_30d": count((today - timedelta(days=30)).isoformat(), tomorrow),
        "added_prev_30d": count((today - timedelta(days=60)).isoformat(), (today - timedelta(days=30)).isoformat()),
        "added_ytd": count(f"{today.year}-01-01", tomorrow), "year": today.year,
        "monthly": [[m, monthly[m], monthly_rw[m]] for m in months],
        "weekly": [[w, weekly[w], weekly_rw[w]] for w in weeks],
        "vendors": {"12w": vendors(84), "1y": vendors(365), "all": vendors(None)},
        "recent": [[r[1], r[2], r[3], clean(r[4], 100), r[0], r[5], r[6]] for r in recent[:60]],
    }


# The CVE monitor's other half: every CVE published, not only the exploited ones, as counted by NIST's National
# Vulnerability Database. NVD gives one count per query, for a window of at most 120 days, so each month since 1999
# and each of the last twelve weeks is counted once and kept. Open windows are recounted every sweep, closed ones
# again for two days after they close, and the oldest count is rechecked now and then. seed/nvd_cve_months.json holds the
# counts made when this started (python3 monitor.py --seed-nvd remakes it with the same queries).
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_FIRST_YEAR = 1999
NVD_WEEKS = 12
NVD_GAP = 6.2  # NVD allows five requests in any 30 seconds without an API key
NVD_ASKS = 8  # requests a sweep may make; what's left waits for the next sweep
NVD_RECHECK_DAYS = 60


def nvd_seed_path() -> Path:
    return ROOT / "seed" / "nvd_cve_months.json"


def nvd_count(start: datetime, end: datetime) -> int | None:
    """How many CVEs NVD published in [start, end), rejected ones left out."""
    stamp = lambda dt: dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"  # noqa: E731
    q = urllib.parse.urlencode({"resultsPerPage": 1, "pubStartDate": stamp(start),
                                "pubEndDate": stamp(end - timedelta(milliseconds=1))}, safe=":")
    try:
        n = fetch_json(f"{NVD_API}?{q}&noRejected").get("totalResults")
    except Exception:
        return None
    return n if isinstance(n, int) and n >= 0 else None


def nvd_windows(now: datetime) -> dict:
    """Every window NVD is asked about, as [start, end): each month since 1999 and the last twelve weeks."""
    utc, months, weeks = timezone.utc, {}, {}
    for m in months_between(datetime(NVD_FIRST_YEAR, 1, 1, tzinfo=utc), now):
        y, mo = map(int, m.split("-"))
        months[m] = (datetime(y, mo, 1, tzinfo=utc), datetime(y + (mo == 12), mo % 12 + 1, 1, tzinfo=utc))
    monday = datetime.combine(now.date() - timedelta(days=now.weekday()), datetime.min.time(), utc)
    for n in range(NVD_WEEKS - 1, -1, -1):
        s = monday - timedelta(weeks=n)
        weeks[s.date().isoformat()] = (s, s + timedelta(weeks=1))
    return {"months": months, "weeks": weeks}


def nvd_due(table: dict, windows: dict, now: datetime) -> list[tuple[str, str]]:
    """What to count next: open windows, then ones not counted since two days after they closed, then missing ones
    (newest first), then the one count most overdue for a recheck."""
    open_, settling, missing, stale = [], [], [], []
    for kind in ("months", "weeks"):
        have = table.get(kind) or {}
        for key, (start, end) in windows[kind].items():
            got = have.get(key)
            if end > now:
                open_.append((kind, key))
            elif not got:
                missing.append((start, kind, key))
            elif got[1] < iso(end + timedelta(days=2)):
                settling.append((kind, key))
            elif hours_since(got[1], now) > NVD_RECHECK_DAYS * 24:
                stale.append((got[1], kind, key))
    missing.sort(reverse=True)
    return open_ + settling + [(k, key) for _, k, key in missing] + [(k, key) for _, k, key in sorted(stale)[:1]]


def update_nvd(table: dict | None, now: datetime, asks: int = NVD_ASKS, gap: float = NVD_GAP,
               count=None, sleep=time.sleep) -> dict:
    """The NVD counts with this sweep's share recounted. Stops at the first failure: NVD is down, try next sweep."""
    count = count or nvd_count
    windows, table = nvd_windows(now), table or {}
    out = {"months": dict(table.get("months") or {}), "weeks": {}, "checked": table.get("checked")}
    out["weeks"] = {w: v for w, v in (table.get("weeks") or {}).items() if w in windows["weeks"]}
    seed = load_json(nvd_seed_path(), {})
    for kind in ("months", "weeks"):
        for key, v in (seed.get(kind) or {}).items():
            if key in windows[kind] and key not in out[kind]:
                out[kind][key] = v
    for i, (kind, key) in enumerate(nvd_due(out, windows, now)[:asks]):
        if i:
            sleep(gap)
        start, end = windows[kind][key]
        n = count(start, min(end, now))
        if n is None:
            break
        out[kind][key] = [n, iso(now)]
        if end > now and kind == "months":
            out["checked"] = iso(now)
    return out


def nvd_seed_text(seed: dict) -> str:
    """One window per line, so a reseed reads as a short diff."""
    parts = [f'"note": {json.dumps(seed.get("note") or "")}']
    for kind in ("months", "weeks"):
        rows = ",\n".join(f"  {json.dumps(k)}: {json.dumps(v)}" for k, v in sorted((seed.get(kind) or {}).items()))
        parts.append(f'"{kind}": {{\n{rows}\n}}')
    return "{\n" + ",\n".join(parts) + "\n}\n"


def seed_nvd() -> int:
    """Fill seed/nvd_cve_months.json with every closed month and week, saving as it goes."""
    measure_clock()  # real time, as a sweep takes it, not the last sweep's correction for this machine
    path, now = nvd_seed_path(), now_utc()
    seed = load_json(path, {})
    windows = nvd_windows(now)
    todo = [(k, key) for k in ("months", "weeks") for key, (_, end) in reversed(windows[k].items())
            if end <= now and key not in (seed.get(k) or {})]
    print(f"{len(todo)} windows to count, about {len(todo) * NVD_GAP / 60:.0f} minutes.", flush=True)
    for i, (kind, key) in enumerate(todo):
        if i:
            time.sleep(NVD_GAP)
        start, end = windows[kind][key]
        n = None
        for attempt in range(4):
            n = nvd_count(start, end)
            if n is not None:
                break
            time.sleep(10 * (attempt + 1))
        if n is None:
            print(f"NVD did not answer for {key}; run again to resume.", file=sys.stderr)
            return 1
        seed.setdefault(kind, {})[key] = [n, iso(now_utc())]
        seed.setdefault("note", "CVEs NVD published per UTC month and per week (Monday to Sunday), rejected ones left "
                                "out, from " + NVD_API + "?pubStartDate=...&pubEndDate=...&noRejected.")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(nvd_seed_text(seed), encoding="utf-8")
        print(kind, key, n, flush=True)
    return 0


def cve_volume(table: dict | None, now: datetime) -> dict | None:
    """Every CVE published, per year since 1999, per month for the last year and per week for twelve weeks, with
    the headline the CVE monitor leads with."""
    if not table or not table.get("months"):
        return None
    windows, months, weeks = nvd_windows(now), table["months"], table.get("weeks") or {}
    year, this_month = now.year, f"{now:%Y-%m}"
    yearly = []
    for y in range(NVD_FIRST_YEAR, year + 1):
        keys = [m for m in windows["months"] if m.startswith(f"{y}-")]
        if all(k in months for k in keys):
            yearly.append([y, sum(months[k][0] for k in keys)])
    monthly = [[m, months[m][0], (months.get(f"{int(m[:4]) - 1}{m[4:]}") or [None])[0]]
               for m in list(windows["months"])[-13:] if m in months]
    weekly = [[w, weeks[w][0]] for w in windows["weeks"] if w in weeks]
    per_year = dict(yearly)

    def month_name(m: str) -> str:
        return f"{datetime.strptime(m, '%Y-%m'):%B}"

    def times(a: int, b: int) -> str:
        r = a / b
        return "twice" if 1.95 <= r < 2.05 else "three times" if 2.95 <= r < 3.05 else f"{r:.1f}".removesuffix(".0") + " times"

    lines = []
    ytd, last = per_year.get(year), per_year.get(year - 1)
    if ytd is not None and last:
        lines.append(f"{ytd:,} CVEs published so far in {year}"
                     + (f", already {times(ytd, last)} as many as in all of {year - 1} ({last:,})." if ytd > last
                        else f", against {last:,} in all of {year - 1}."))
    prev = monthly[-2] if len(monthly) >= 2 and monthly[-1][0] == this_month else monthly[-1] if monthly else None
    if prev:
        m, n = prev[:2]
        before = months.get(f"{int(m[:4]) - 1}{m[4:]}")
        record = n >= max(v[0] for v in months.values())
        bits = [f"{month_name(m)} had {n:,}"]
        if record:
            bits.append(f"the most of any month since {NVD_FIRST_YEAR}")
        if before and before[0] and n >= 1.5 * before[0]:
            bits.append(f"{times(n, before[0])} {month_name(m)} {int(m[:4]) - 1}")
        lines.append(", ".join(bits) + ".")
    if this_month in months:
        elapsed = max(1.0, (now - windows["months"][this_month][0]).total_seconds() / 86400)
        lines.append(f"This month so far: {months[this_month][0]:,}, about {round(months[this_month][0] / elapsed):,} a day.")
    return {"source": "NIST National Vulnerability Database", "checked": table.get("checked"),
            "since": NVD_FIRST_YEAR, "year": year, "month": this_month, "week": list(windows["weeks"])[-1],
            "ytd": ytd, "last_year": last, "summary": " ".join(lines),
            "yearly": yearly, "monthly": monthly, "weekly": weekly}


def update_history(ctx: dict, items: list[dict], now: datetime, sources: list[dict]) -> None:
    hist = load_json(STATE / "history.json", {})
    start = now - timedelta(days=HISTORY_DAYS)
    cutoff = start.date().isoformat()
    if ctx.get("nvd"):
        hist["nvd"] = ctx["nvd"]
    if ctx.get("kev_all"):
        hist["kev"] = {d: v for d, v in kev_days(ctx["kev_all"]).items() if d >= cutoff}
        hist["cves"] = cve_history(ctx["kev_all"], now)
        hist["kev_due"] = [[due, cve, vendor, product, rw] for _, cve, vendor, product, _, due, rw in ctx["kev_all"]
                           if due >= now.date().isoformat()]
    if ctx.get("hibp_all"):
        hist["hibp"] = {d: v for d, v in hibp_days(ctx["hibp_all"]).items() if d >= cutoff}

    # Ransomware claims: fetch each month's archive once, and refresh the latest two at most daily.
    fetched, claims = hist.setdefault("claims_fetched", {}), hist.setdefault("claims", {})
    months = months_between(start, now)
    todo = [m for m in months if m not in fetched or (m in months[-2:] and hours_since(fetched[m], now) > 20)]
    with ThreadPoolExecutor(max_workers=3) as pool:
        for month, counts in zip(todo, pool.map(fetch_claims_month, todo)):
            if counts is None:
                continue
            for d in [d for d in claims if d.startswith(month)]:
                del claims[d]
            claims.update(counts)
            fetched[month] = iso(now)
    # The archive lags by up to a day; our own sweeps (both trackers, de-duplicated) cover the latest days.
    recent = (now - timedelta(days=2)).date().isoformat()
    for d, n in Counter(it["published"][:10] for it in items if it["type"] == "ransomware").items():
        if d >= recent:
            claims[d] = max(claims.get(d, 0), n)

    # Hacker News: one backfill, then each sweep's hits keep it current.
    hn = hist.setdefault("hn", {})
    if str(hist.get("hn_since", "9999")) > cutoff:
        rows, ok = backfill_hn(start, next((s for s in sources if s.get("kind") == "hn"), {}))
        for row in rows:
            hn[row[0]] = row[1:]
        if ok:
            hist["hn_since"] = cutoff
    for row in ctx.get("hn_hits", []):
        old = hn.get(row[0])
        hn[row[0]] = [row[1], max(row[2], old[1] if old else 0), row[3], row[4]]

    hist["hn"] = {k: v for k, v in hn.items() if v[0] >= cutoff}
    hist["claims"] = {d: n for d, n in claims.items() if d >= cutoff}
    hist["claims_fetched"] = {m: t for m, t in fetched.items() if m >= cutoff[:7]}
    save_json(STATE / "history.json", hist, compact=True)


EVENT_TYPES = ("news", "advisory", "breach", "supply-chain")
EVENTS_PER_DAY = 3
EXTRA_OUTAGES = 2  # outage lines a day can add beyond the top stories
EVENT_DAYS = 90  # how long the chart keeps each day's top stories


def story_words(title: str) -> set:
    return {w for w in re.findall(r"[a-z0-9]{4,}", title.lower()) if w not in STOP}


def day_events(items: list[dict], day: str) -> list[list]:
    """The day's biggest stories for the trend chart's hover: the three biggest critical and high reports, the
    most widely covered first, one per story (headlines sharing three or more words count as one), plus up to two
    of the day's outages. Each is [title, url, source, severity, "outage" or ""]."""
    pool = [it for it in items if it["type"] in EVENT_TYPES and (it.get("published") or "")[:10] == day
            and (SEV_RANK[it["severity"]] >= 2 or (_has(it, "outage") and SEV_RANK[it["severity"]] >= 1))]
    words = {it["id"]: story_words(it["title"]) for it in pool}
    reach = {it["id"]: sum(len(words[it["id"]] & words[o["id"]]) >= 3 for o in pool) for it in pool}
    pool.sort(key=lambda it: (SEV_RANK[it["severity"]], reach[it["id"]], _has(it, "outage"), it.get("published") or ""),
              reverse=True)

    def pick(cands, picked, limit):
        for it in cands:
            if len(picked) >= limit:
                break
            if all(len(words[it["id"]] & words[q["id"]]) < 3 for q in picked):
                picked.append(it)
        return picked

    picked = pick(pool, [], EVENTS_PER_DAY)
    # Up to two more lines for the day's outages, the ones that stopped a country, a government or a big platform first.
    outages = sorted((it for it in pool if _has(it, "outage")), reverse=True,
                     key=lambda it: (SEV_RANK[it["severity"]], bool(OUTAGE_SCALE.search(it["title"])), reach[it["id"]]))
    picked = pick(outages, picked, EVENTS_PER_DAY + EXTRA_OUTAGES)
    return [[clean(it["title"], 140), it["url"] if str(it.get("url", "")).startswith("https://") else "", it["source"],
             it["severity"], "outage" if _has(it, "outage") else ""] for it in picked]


def update_events(hist: dict, items: list[dict], now: datetime) -> None:
    """Recompute each day the board still fully covers; days that have left the board keep what was recorded."""
    ev = hist.setdefault("events", {})
    for back in range(WINDOW_DAYS):
        day = (now - timedelta(days=back)).date().isoformat()
        got = day_events(items, day)
        if got:
            ev[day] = got
    keep = (now - timedelta(days=EVENT_DAYS)).date().isoformat()
    hist["events"] = {d: v for d, v in sorted(ev.items()) if d >= keep}


def history_series(hist: dict, now: datetime) -> dict:
    kev, hibp, claims = hist.get("kev", {}), hist.get("hibp", {}), hist.get("claims", {})
    covered = set(hist.get("claims_fetched", {}))
    stories: dict[str, list] = {}
    for day, pts, title, url in hist.get("hn", {}).values():
        stories.setdefault(day, []).append((pts, title, url))
    rows = []
    for back in range(HISTORY_DAYS - 1, -1, -1):
        d = (now - timedelta(days=back)).date().isoformat()
        k = kev.get(d, [0, 0, "", ""])
        b = hibp.get(d, [0, 0, 0.0, "", "", 0])
        c = claims.get(d, 0 if d[:7] in covered else None)
        s = sorted(stories.get(d, []), reverse=True)
        hot = sum(1 for x in s if x[0] >= HN_HOT_POINTS)
        top = (s[0][1], s[0][2]) if s else (k[2], k[3]) if k[2] else (b[3], b[4])
        rows.append([d,
                     round(HIST_W["kev"] * k[0] + HIST_W["kev_ransomware"] * k[1], 2),
                     None if c is None else round(min(HIST_W["claim"] * c, HIST_W["claims_cap"]), 2),
                     round(b[2], 2),
                     round(HIST_W["hn"] * (len(s) - hot) + HIST_W["hn_hot"] * hot, 2),
                     k[0], c, b[0], b[1], len(s), clean(top[0], 90), top[1] if str(top[1]).startswith("https://") else ""])
    totals = [sum(v or 0 for v in r[1:5]) for r in rows]
    full = [t for r, t in zip(rows, totals) if r[2] is not None]
    avg90 = sum(full[-90:]) / len(full[-90:]) if full else 0.0
    last7 = sum(totals[-7:]) / 7
    peak = max(range(max(0, len(rows) - 30), len(rows)), key=lambda i: totals[i]) if rows else None
    horizon = iso(now + timedelta(minutes=5))
    readings = sorted((r for r in hist.get("sitcon", []) if r[0] <= horizon), key=lambda r: r[0])
    changes = []
    for at, lv, _heat in readings:
        if not changes or changes[-1][1] != lv:
            changes.append([at, lv])
    return {
        "fields": ["date", "exploited", "ransomware", "breaches", "community", "kev", "claims", "breach_count",
                   "accounts", "stories", "top", "top_url"],
        "days": rows, "weights": HIST_W, "hot_points": HN_HOT_POINTS,
        "avg90": round(avg90, 1), "last7": round(last7, 1), "ratio": round(last7 / avg90, 2) if avg90 else None,
        "peak30": [rows[peak][0], round(totals[peak], 1), rows[peak][10]] if peak is not None else None,
        "claims_from": min((d for d in claims), default=None),
        "sitcon": changes[-300:], "sitcon_since": readings[0][0] if readings else None,
        "events": {r[0]: hist["events"][r[0]] for r in rows if r[0] in (hist.get("events") or {})},
    }


def load_sitrep(now: datetime) -> dict | None:
    # The scheduled analyst writes state/sitrep.json and commits a copy as sitrep.json at the
    # repository root, so the GitHub deploy can show it too. Whichever is newer wins.
    found = [load_json(STATE / "sitrep.json", None), load_json(ROOT / "sitrep.json", None)]
    found = [f for f in found if isinstance(f, dict) and f.get("headline")]
    if not found:
        return None
    raw = max(found, key=lambda f: str(f.get("written_at") or ""))
    # Never show a briefing stamped later than the sweep it appears in (the analyst's clock can run fast).
    written_at = min(str(raw.get("written_at") or ""), iso(now))
    if hours_since(written_at, now) > 36:
        return None  # stale analysis is worse than none

    def safe_url(u):
        return u if isinstance(u, str) and u.startswith("https://") else ""

    bullets = []
    for b in raw.get("bullets", [])[:6]:
        if isinstance(b, str):
            b = {"text": b}
        if isinstance(b, dict) and b.get("text"):
            bullets.append({"text": clean(b["text"], 360), "url": safe_url(b.get("url"))})
    return {"written_at": written_at, "by": clean(raw.get("by") or "Claude", 40),
            "headline": clean(raw["headline"], 160), "bullets": bullets,
            "actions": [clean(a, 200) for a in raw.get("actions", [])[:6] if isinstance(a, str) and a.strip()]}


AUTO_SITREP_HOURS = 26  # a day, plus two hours for an analyst run that starts late
KEV_CATALOG = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"


def analyst_written_at(sr: dict | None) -> str | None:
    """When the analyst last wrote a briefing. The automatic one doesn't count: it must never look like the
    analyst's work, or the analyst would skip a briefing that is due."""
    return sr["written_at"] if sr and not sr.get("auto") else None


def auto_sitrep(data: dict, kev_due: list, now: datetime) -> dict | None:
    """A plain briefing made from the board, for days the analyst (a Claude task on the owner's Mac) didn't run.
    It only quotes what the sources reported: the most covered stories, the CISA fixes due soon (kev_due: the
    whole catalog's open deadlines, since an entry often leaves the 14-day board before its fix is due), then the
    newest critical reports, each with its source link."""
    today, soon = now.date().isoformat(), (now + timedelta(days=3)).date().isoformat()

    def when(day: str) -> str:
        return "today" if day == today else f"{datetime.strptime(day, '%Y-%m-%d'):%b} {int(day[8:])}"

    def affected(vendor: str, product: str) -> str:
        return product if product.lower().startswith(vendor.lower()) else f"{vendor} {product}".strip()

    top = [s for s in data["situations"] if s["severity"] in ("critical", "high")][:4]
    due = [(day, cve, affected(vendor, product)) for day, cve, vendor, product, _ in
           sorted(kev_due, key=lambda r: (r[0], -r[4], r[1])) if today <= day <= soon]
    covered = {i for s in data["situations"] for i in s["items"]}
    latest = [it for it in data["items"] if it["severity"] == "critical" and it["type"] not in ("kev", "ransomware")
              and it["id"] not in covered and hours_since(it["published"], now) <= 48]

    bullets = [(f"\"{clean(s['lead']['title'], 220)}\" ({s['lead']['source']}; {s['source_count']} outlets in the last 72 hours).",
                s["lead"]["url"]) for s in top]
    if due:
        more = f"; and {len(due) - 4} more" if len(due) > 4 else ""
        bullets.append(("CISA fix deadlines: " + "; ".join(f"{what} {cve} ({when(day)})" for day, cve, what in due[:4]) + more + ".",
                        KEV_CATALOG))
    bullets += [(f"\"{clean(it['title'], 220)}\" ({it['source']}).", it["url"]) for it in latest[:6 - len(bullets)]]
    if not bullets:
        return None

    lead = top[0]["lead"]["title"] if top else latest[0]["title"] if latest else ""
    fixes = f"{len(due)} CISA fix{'es' if len(due) > 1 else ''} due by {when(due[-1][0])}" if due else ""
    actions = [f"Patch {what} ({cve}) {'' if day == today else 'by '}{when(day)}." for day, cve, what in due[:4]]
    actions += [f"Check your lockfiles for the malicious {'PyPI' if p['ecosystem'] == 'pip' else p['ecosystem']} package {p['name']}."
                for p in data["packages"] if p.get("in_news")][:1]
    actions.append("Check whether you run anything named in these reports, and confirm with the vendor's advisory.")
    return {"written_at": iso(now), "by": "Automatic summary", "auto": True,
            "headline": "; ".join(filter(None, [clean(lead, 120), fixes])),
            "bullets": [{"text": clean(text, 360), "url": url if str(url).startswith("https://") else ""} for text, url in bullets],
            "actions": [clean(a, 200) for a in actions]}


def load_prompt_parts() -> dict:
    text = (ROOT / "MASTER_PROMPT.md").read_text(encoding="utf-8")
    parts, current = {}, None
    for line in text.splitlines(keepends=True):
        m = re.match(r"^<!--\s*([a-z:-]+)\s*-->\s*$", line)
        if m:
            current = m.group(1)
            parts[current] = ""
        elif current:
            parts[current] += line
    parts = {k: v.strip() for k, v in parts.items()}
    return {"template": parts.get("prompt", ""),
            "run_mode": {"code": parts.get("run-mode:code", ""), "chat": parts.get("run-mode:chat", "")},
            "alerts": {"feed": parts.get("alerts:feed", ""), "nofeed": parts.get("alerts:nofeed", "")}}


def make_brief(data: dict, now: datetime) -> str:
    lv, items = data["level"], data["items"]
    lines = [f"SITCON {lv['value']} of 5 ({lv['name']}): {lv['blurb']} {lv['reason']}"]
    hs = data.get("history") or {}
    if hs.get("ratio"):
        lines.append(f"Over time: the last 7 days scored {hs['ratio']}x the 90-day average on the archive-based situation score "
                     "(exploited vulnerabilities, ransomware claims, breach dumps, Hacker News security stories).")
    sr = data.get("sitrep")
    if sr and not sr.get("auto"):  # the automatic one only repeats what follows
        lines += ["", f"Analyst summary ({sr['written_at']}): {sr['headline']}"]
        lines += [f"- {b['text']}" + (f" ({b['url']})" if b.get("url") else "") for b in sr["bullets"]]
    if data["situations"]:
        lines += ["", "Developing situations (three or more outlets in the last 72 hours):"]
        for s in data["situations"]:
            cves = f"; {', '.join(s['cves'])}" if s["cves"] else ""
            ld = s["lead"]
            lines.append(f"- {s['name']}: {s['source_count']} outlets, worst severity {s['severity']}{cves}. "
                         f"Lead report: \"{ld['title']}\" ({ld['source']}, {ld['published'][:10]}) {ld['url']}")
    hot = [it for it in items if it["severity"] in ("critical", "high") and it["type"] not in ("ransomware", "kev")
           and hours_since(it["published"], now) <= 168][:25]
    if hot:
        lines += ["", "Critical and high-severity reports, last 7 days, newest first:"]
        for it in hot:
            extra = [c for c in it["cves"] if c not in it["title"]]
            lines.append(f"- [{it['severity']}] {it['published'][:10]} {it['title']} ({it['source']}) {it['url']}"
                         + (f" [{', '.join(extra)}]" if extra else ""))
    kev = [it for it in items if it["type"] == "kev"][:25]
    if kev:
        lines += ["", "Added to CISA's Known Exploited Vulnerabilities catalog, last 14 days:"]
        for it in kev:
            ex = it["extra"]
            lines.append(f"- {it['cves'][0]}: {ex['vendor']} {ex['product']}. {it['title'].split(': ', 1)[-1]}. "
                         f"Added {it['published'][:10]}, federal due date {ex['due']}, "
                         f"known ransomware use: {'yes' if ex.get('ransomware') else 'unknown'}.")
    pk = data["packages"]
    if pk:
        lines += ["", f"Malicious packages in the GitHub Advisory Database, last {PACKAGE_DAYS} days "
                      f"({len(pk)} listed; newest 40 shown; any named in the news come first):"]
        newest = sorted(pk, key=lambda p: p["published"], reverse=True)
        for p in sorted(newest, key=lambda p: not p.get("in_news"))[:40]:
            lines.append(f"- {p['ecosystem']}/{p['name']} {p['versions']}".rstrip() + (" (in the news)" if p.get("in_news") else ""))
    groups = data["ransomware"]["groups_7d"][:8]
    if groups:
        lines += ["", "Most active ransomware groups by leak-site claims, last 7 days: "
                  + ", ".join(f"{g['group']} ({g['count']})" for g in groups) + "."]
    breaches = [it for it in items if it["type"] == "breach" or (it["type"] == "news" and "breach" in it["tags"] and it["severity"] != "low")][:14]
    if breaches:
        lines += ["", "Recently disclosed breaches:"]
        lines += [f"- {it['published'][:10]} {it['title']} ({it['source']}) {it['url']}" for it in breaches]
    return "\n".join(prompt_safe(line) for line in lines)


def build(items: list[dict], packages: list[dict], status: list[dict], cfg: dict, now: datetime, meta: dict) -> dict:
    news_text = " ".join(f"{it['title']} {it['summary']}" for it in items
                         if it["type"] in ("news", "advisory", "community", "breach")).lower()
    ctx = {"now": now, "news_text": news_text, "vocab": set(meta.get("vocab", [])),
           "kev_cves": set(meta.get("kev_cves", [])), "seen": meta.get("seen", {})}
    for it in items:
        rescore(it, ctx)
    items = sorted(items + promote_packages(packages, ctx), key=lambda it: it["published"], reverse=True)
    situations = find_situations(items, ctx)
    level = compute_level(items, situations, now, cfg.get("level_thresholds") or DEFAULT_THRESHOLDS)
    level = settle_level(level, meta.get("level") or {}, now, sweep=bool(meta.get("record_reading")))
    site_url = (os.environ.get("SM_SITE_URL") or cfg.get("site_url") or "").strip()
    if site_url and not site_url.endswith("/"):
        site_url += "/"
    data = {
        "schema": 1, "name": "The Situation Monitor", "generated_at": iso(now),
        "first_sweep_at": meta.get("first_sweep_at") or iso(now), "window_days": WINDOW_DAYS,
        "schedule_note": os.environ.get("SM_SCHEDULE_NOTE") or cfg.get("schedule_note") or "",
        "site_url": site_url, "feed_url": site_url + "data/feed.xml" if site_url else "",
        "repo_url": (os.environ.get("SM_REPO_URL") or cfg.get("repo_url") or "").strip(),
        "level": level, "levels": {str(k): {"name": v[0], "blurb": v[1]} for k, v in LEVELS.items()},
        "clock": clock_note(),
        "situations": situations, "sitrep": load_sitrep(now), "items": items, "packages": packages[:300],
        "sources": status,
    }
    data.update(build_stats(items, packages, status, now, data["first_sweep_at"]))
    hist = load_json(STATE / "history.json", {})
    if not data["sitrep"] or hours_since(data["sitrep"]["written_at"], now) > AUTO_SITREP_HOURS:
        try:
            data["sitrep"] = auto_sitrep(data, hist.get("kev_due") or [], now) or data["sitrep"]
        except Exception as e:  # noqa: BLE001 — the board must still publish
            print(f"warning: no automatic briefing: {type(e).__name__}: {e}", file=sys.stderr)
    if meta.get("record_reading"):  # sweeps record the live level; rebuilds don't
        hist.setdefault("sitcon", []).append([iso(now), level["value"], level["heat"]])
        hist["sitcon"] = hist["sitcon"][-6000:]
        update_events(hist, items, now)
        save_json(STATE / "history.json", hist, compact=True)
    data["history"] = history_series(hist, now)
    data["cves"] = hist.get("cves")
    data["cve_volume"] = cve_volume(hist.get("nvd"), now)
    data["prompt"] = load_prompt_parts()
    data["prompt_brief"] = make_brief(data, now)
    for it in data["items"]:
        it.setdefault("first_seen", None)
    return data


# ---------------------------------------------------------------- outputs

def trim_item(it: dict, summary_len: int) -> dict:
    out = {k: v for k, v in it.items() if k != "extra"}
    out["summary"] = clean(it.get("summary", ""), summary_len)
    ex = dict(it.get("extra") or {})
    ex.pop("domain", None)
    if "data_classes" in ex:
        ex["data_classes"] = ex["data_classes"][:4]
    out["extra"] = ex
    return out


def compact_for_store(data: dict) -> dict:
    """The live-store copy: the same shape, cut down to fit one 256 KiB document."""
    live = data
    for hi, med, rw, pk, slen in ((170, 130, 70, 60, 220), (140, 100, 50, 50, 180), (110, 80, 40, 40, 150),
                                  (80, 50, 30, 30, 120), (50, 30, 20, 20, 90)):
        items = data["items"]
        keep = {it["id"] for it in [i for i in items if i["severity"] in ("critical", "high")][:hi]}
        keep |= {it["id"] for it in [i for i in items if i["severity"] == "medium" and i["type"] != "ransomware"][:med]}
        keep |= {it["id"] for it in [i for i in items if i["type"] == "ransomware"][:rw]}
        live = dict(data, items=[trim_item(it, slen) for it in items if it["id"] in keep],
                    packages=data["packages"][:pk], trimmed_for_store=True)
        if len(json.dumps(live, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) <= STORE_BUDGET:
            break
    return live


def rss(data: dict) -> str:
    site = data["site_url"] or "https://github.com/"
    rows = []
    for it in [i for i in data["items"] if i["severity"] in ("critical", "high")][:80]:
        dt = parse_iso(it["published"]) or now_utc()
        rows.append(
            "<item>"
            f"<title>{xml_escape('[' + it['severity'].upper() + '] ' + it['title'])}</title>"
            f"<link>{xml_escape(it['url'] or site)}</link>"
            f"<guid isPermaLink=\"false\">situation-monitor-{it['id']}</guid>"
            f"<pubDate>{format_datetime(dt, usegmt=True)}</pubDate>"
            f"<category>{xml_escape(it['type'])}</category>"
            f"<description>{xml_escape(it['source'] + ' — ' + it['summary'])}</description>"
            "</item>")
    return ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<rss version=\"2.0\"><channel>"
            "<title>The Situation Monitor: critical and high-severity incidents</title>"
            f"<link>{xml_escape(site)}</link>"
            "<description>Hacks, breaches, exploited vulnerabilities and supply-chain attacks, aggregated from public sources.</description>"
            f"<lastBuildDate>{format_datetime(now_utc(), usegmt=True)}</lastBuildDate>"
            + "".join(rows) + "</channel></rss>\n")


def generic_prompt(data: dict) -> str:
    p = data["prompt"]
    alerts = p["alerts"]["feed"].replace("{{FEED_URL}}", data["feed_url"]) if data["feed_url"] else p["alerts"]["nofeed"]
    fills = {
        "TEAM_NAME": "our team", "RUN_MODE": p["run_mode"]["code"], "GENERATED_AT": data["generated_at"],
        "LEVEL": f"{data['level']['value']} {data['level']['name']}", "SITUATION_BRIEF": data["prompt_brief"],
        "ALERTS_HOOKUP": alerts, "DATA_ID": secrets.token_hex(6),
        "TEAM_PROFILE": "(Replace this line with the vendors, products, platforms and packages you rely on. "
                        "The website's \"Protect your team\" builder fills it in for you.)",
    }
    out = p["template"]
    for k, v in fills.items():
        out = out.replace("{{" + k + "}}", v)
    return out + "\n"


PAGE_RESET = ('<style>:root{color-scheme:light;padding-top:env(safe-area-inset-top,0px);padding-bottom:env(safe-area-inset-bottom,0px)}'
              'body{margin:0;font:14px/1.4 system-ui,-apple-system,sans-serif}img{max-width:100%}[hidden]{display:none!important}</style>')
PAGE_TITLE = "The Situation Monitor — Live Hacks, Breaches and CVEs"
SHARE_TITLE = "The Situation Monitor: I am monitoring the situation"
SHARE_TEXT = ("A live board of the hacks, breaches, exploited vulnerabilities and ransomware attacks happening now, "
              "from 25 public sources, with a master prompt teams use to check their exposure.")
META_DESCRIPTION = ("Live cybersecurity situation room tracking hacks, breaches, CISA KEV exploits, and ransomware "
                    "across 25 public sources, with an AI exposure prompt.")


def page_head(data: dict, cfg: dict) -> str:
    """The static site's <head>: search and share tags around the same reset the claude.ai viewer applies."""
    site, e = data.get("site_url") or "", lambda v: html.escape(str(v), quote=True)
    tags = ['<meta charset="utf-8">', '<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">',
            f"<title>{e(PAGE_TITLE)}</title>", f'<meta name="description" content="{e(META_DESCRIPTION)}">',
            '<meta name="theme-color" content="#0a2552">', '<link rel="icon" type="image/png" href="favicon.png">',
            '<link rel="apple-touch-icon" href="apple-touch-icon.png">',
            '<link rel="alternate" type="text/plain" title="LLMs Guide" href="llms.txt">',
            '<link rel="alternate" type="application/rss+xml" title="The Situation Monitor: critical and high reports" href="data/feed.xml">']
    verification = (os.environ.get("SM_GOOGLE_VERIFICATION") or cfg.get("google_site_verification") or "").strip()
    if verification:
        tags.append(f'<meta name="google-site-verification" content="{e(verification)}">')
    if site:
        alt = "I am monitoring the situation: a person in a headset watching a wall of security dashboards, with a breaking-news ticker."
        tags += [f'<link rel="canonical" href="{e(site)}">', '<meta property="og:type" content="website">',
                 '<meta property="og:site_name" content="The Situation Monitor">', f'<meta property="og:title" content="{e(SHARE_TITLE)}">',
                 f'<meta property="og:description" content="{e(SHARE_TEXT)}">', f'<meta property="og:url" content="{e(site)}">',
                 f'<meta property="og:image" content="{e(site)}og-card.png">', '<meta property="og:image:type" content="image/png">',
                 '<meta property="og:image:width" content="1200">', '<meta property="og:image:height" content="630">',
                 f'<meta property="og:image:alt" content="{e(alt)}">', f'<meta property="og:video" content="{e(site)}og-video.mp4">',
                 f'<meta property="og:video:secure_url" content="{e(site)}og-video.mp4">', '<meta property="og:video:type" content="video/mp4">',
                 '<meta property="og:video:width" content="1200">', '<meta property="og:video:height" content="630">',
                 '<meta name="twitter:card" content="summary_large_image">', f'<meta name="twitter:title" content="{e(SHARE_TITLE)}">',
                 f'<meta name="twitter:description" content="{e(SHARE_TEXT)}">', f'<meta name="twitter:image" content="{e(site)}og-card.png">',
                 f'<meta name="twitter:image:alt" content="{e(alt)}">',
                 '<script type="application/ld+json">' + json.dumps({
                     "@context": "https://schema.org", "@type": "WebSite", "name": "The Situation Monitor", "url": site,
                     "description": SHARE_TEXT, "image": site + "og-card.png"}).replace("</", "<\\/") + "</script>"]
    tags.append('<script type="application/ld+json">' + json.dumps(offer_catalog_ld(site or "https://thesituationmonitor.org/")).replace("</", "<\\/") + "</script>")
    tags.append('<script type="application/ld+json">' + json.dumps(home_faq_ld()).replace("</", "<\\/") + "</script>")
    return (
        '<!doctype html><html lang="en"><head>' + "".join(tags) + PAGE_RESET
        + '<script defer src="https://rsio.org/vital.js" data-site="thesituationmonitor.org"></script>'
        + '<script defer src="https://rsio-capi.cuelayer.workers.dev/p.js?site=thesituationmonitor.org"></script>'
        + '</head><body>'
    )


PRICING_OFFERS = (
    {
        "slug": "pro_feed",
        "name": "The Situation Monitor Pro Threat Feed & Alerts",
        "price": "19",
        "price_label": "$19 / month",
        "summary": "Priority threat-intelligence feed access, custom keyword watchlists, and structured severity alerts for solo defenders and security engineers.",
        "cta": "Subscribe — $19/mo",
        "url": "https://buy.stripe.com/eVq8wQ1iOfIwaD21Frd7t0e",
    },
    {
        "slug": "team_briefing",
        "name": "The Situation Monitor SOC Team License",
        "price": "79",
        "price_label": "$79 / month",
        "summary": "Team-wide Slack, Microsoft Teams, Discord, and webhook alert routing plus structured daily analyst briefings for security operations teams.",
        "cta": "Subscribe — $79/mo",
        "url": "https://buy.stripe.com/fZu9AU6D80NC4eEabXd7t0f",
    },
    {
        "slug": "security_sponsor",
        "name": "The Situation Monitor Cybersecurity Partner Sponsor",
        "price": "399",
        "price_label": "$399 / month",
        "summary": "Clearly labeled sponsor placement across The Situation Monitor dashboard and briefings with complete editorial independence on severity scoring.",
        "cta": "Reserve Sponsor Slot — $399/mo",
        "url": "https://buy.stripe.com/14A00kaToeEs3aAck5d7t0g",
    },
)


def home_faq_ld() -> dict:
    return {
        "@context": "https://schema.org",
        "@type": "FAQPage",
        "mainEntity": [
            {
                "@type": "Question",
                "name": "Does the live Situation Monitor board stay free?",
                "acceptedAnswer": {
                    "@type": "Answer",
                    "text": "Yes. Live SITCON scoring, CISA KEV tracking, public RSS alerts, and JSON snapshots remain free with zero cookies.",
                },
            },
            {
                "@type": "Question",
                "name": "How does SITCON severity scoring work?",
                "acceptedAnswer": {
                    "@type": "Answer",
                    "text": "SITCON scores public hacks, exploited CVEs, breaches, and malicious packages from the last two working days on a 1–5 condition scale.",
                },
            },
            {
                "@type": "Question",
                "name": "How can security researchers or engineers lead a mission?",
                "acceptedAnswer": {
                    "@type": "Answer",
                    "text": "Visit the Lead a mission page to steward open parsers and source feeds or apply through RSIO Vision and Persist Cofoundathon.",
                },
            },
        ],
    }


def offer_catalog_ld(site_url: str) -> dict:
    base = site_url.rstrip("/")
    return {
        "@context": "https://schema.org",
        "@type": "OfferCatalog",
        "name": "The Situation Monitor Pro Feeds, SOC Licenses & Sponsorships",
        "url": f"{base}/pricing",
        "itemListElement": [
            {
                "@type": "Offer",
                "name": o["name"],
                "url": o["url"],
                "price": o["price"],
                "priceCurrency": "USD",
                "availability": "https://schema.org/InStock",
                "priceSpecification": {
                    "@type": "UnitPriceSpecification",
                    "price": o["price"],
                    "priceCurrency": "USD",
                    "unitCode": "MON",
                    "billingDuration": 1,
                },
            }
            for o in PRICING_OFFERS
        ],
    }


_AI_CRAWLERS = (
    "GPTBot",
    "OAI-SearchBot",
    "ChatGPT-User",
    "ClaudeBot",
    "Claude-Web",
    "PerplexityBot",
    "Google-Extended",
)


def robots_txt(site_url: str) -> str:
    blocks = ["User-agent: *\nAllow: /\nDisallow: /app.html"]
    for bot in _AI_CRAWLERS:
        blocks.append(f"User-agent: {bot}\nAllow: /\nDisallow: /app.html")
    return "\n\n".join(blocks) + f"\n\nSitemap: {site_url}sitemap.xml\n"


def breadcrumb_ld(items: list[tuple[str, str]]) -> dict:
    return {
        "@context": "https://schema.org",
        "@type": "BreadcrumbList",
        "itemListElement": [
            {"@type": "ListItem", "position": idx, "name": name, "item": url}
            for idx, (name, url) in enumerate(items, start=1)
        ],
    }


def _sticky_dismiss_script(key: str) -> str:
    return (
        f'<script>(function(){{var k={json.dumps(key)},b=document.getElementById("sticky-bar"),'
        'x=document.getElementById("sticky-close");if(!b||!x)return;'
        'try{if(sessionStorage.getItem(k)==="1"){b.hidden=true;return;}}catch(e){}'
        'x.addEventListener("click",function(){b.hidden=true;try{sessionStorage.setItem(k,"1");}catch(e){}});})();</script>'
    )


def pricing_page(data: dict, cfg: dict) -> str:
    e = lambda s: html.escape(str(s), quote=True)
    site = (data.get("site_url") or "https://thesituationmonitor.org/").rstrip("/") + "/"
    canonical = site + "pricing"
    st = data.get("stats") or {}
    sources_total = int(st.get("sources_total") or 25)
    sources_ok = int(st.get("sources_ok") or sources_total)
    faqs = (
        ("Does the public Situation Monitor board remain free?",
         "Yes. The live situation dashboard, RSS alert feed, CISA KEV tracker, and public JSON snapshots remain free to read with zero cookies."),
        ("What paid tiers are available on The Situation Monitor?",
         "The Situation Monitor offers Pro Threat Feed & Alerts ($19/mo), SOC Team License ($79/mo), and Cybersecurity Partner Sponsor ($399/mo), all billed transparently via Stripe Checkout."),
        ("Does sponsorship influence severity scoring or SITCON levels?",
         "No. Incident scoring, SITCON calculations, and source inclusion remain 100% deterministic and editorially independent of partner sponsorships."),
        ("Can monthly subscriptions be canceled anytime?",
         "Yes. Every monthly subscription is managed directly through Stripe billing with instant receipts and cancellation anytime."),
    )
    faq_ld = {
        "@context": "https://schema.org",
        "@type": "FAQPage",
        "mainEntity": [
            {"@type": "Question", "name": q, "acceptedAnswer": {"@type": "Answer", "text": a}}
            for q, a in faqs
        ],
    }
    web_ld = {
        "@context": "https://schema.org",
        "@type": "WebSite",
        "name": "The Situation Monitor",
        "url": site,
        "description": SHARE_TEXT,
    }
    crumbs_ld = breadcrumb_ld([("Live Board", site), ("Pricing", canonical)])
    cards = "".join(
        f'<article class="card">'
        f'<div class="price">{e(o["price_label"])}</div>'
        f'<h2>{e(o["name"])}</h2>'
        f'<p>{e(o["summary"])}</p>'
        f'<a class="btn" href="{e(o["url"])}" target="_blank" rel="nofollow noopener noreferrer" '
        f'data-vital-event="offer_clicked" data-vital-path="{e(o["url"])}">{e(o["cta"])} →</a>'
        f'</article>'
        for o in PRICING_OFFERS
    )
    compare_rows = (
        ("Live Threat Dashboard, KEV &amp; JSON", "Included", "Included", "Included", "Included"),
        ("Custom Keyword Watchlists &amp; Alerts", "Manual web check", "Included", "Multi-seat", "Team included"),
        ("Slack / Teams / Discord &amp; Webhook Routing", "—", "Webhook", "Full team routing", "Full team routing"),
        ("Daily Structured Analyst SITREP", "Web archive", "Priority feed", "Team delivery", "Executive summary"),
        ("Editorial Sponsor Placement", "—", "—", "—", "Dashboard + briefings"),
    )
    compare_html = "".join(
        f'<tr><th scope="row">{feat}</th><td>{c0}</td><td>{c1}</td><td>{c2}</td><td>{c3}</td></tr>'
        for feat, c0, c1, c2, c3 in compare_rows
    )
    faq_html = "".join(
        f'<details><summary>{e(q)}</summary><p>{e(a)}</p></details>'
        for q, a in faqs
    )
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<title>Pricing — Pro Threat Feed, SOC License &amp; Sponsors | The Situation Monitor</title>'
        '<meta name="description" content="The Situation Monitor plans via Stripe Checkout: Pro Threat Feed ($19/mo), SOC Team License ($79/mo), and Cybersecurity Partner Sponsor ($399/mo).">'
        f'<link rel="canonical" href="{e(canonical)}">'
        '<link rel="alternate" type="text/plain" title="LLMs Guide" href="/llms.txt">'
        '<link rel="icon" type="image/png" href="favicon.png">'
        f'<meta property="og:type" content="website"><meta property="og:site_name" content="The Situation Monitor">'
        '<meta property="og:title" content="Pricing — Pro Threat Feed, SOC License &amp; Sponsors | The Situation Monitor">'
        '<meta property="og:description" content="Pro Threat Feed ($19/mo), SOC Team License ($79/mo), and Cybersecurity Partner Sponsor ($399/mo) via Stripe Checkout.">'
        f'<meta property="og:url" content="{e(canonical)}"><meta property="og:image" content="{e(site)}og-card.png">'
        '<meta name="twitter:card" content="summary_large_image">'
        '<script type="application/ld+json">' + json.dumps(web_ld).replace("</", "<\\/") + '</script>'
        '<script type="application/ld+json">' + json.dumps(crumbs_ld).replace("</", "<\\/") + '</script>'
        '<script type="application/ld+json">' + json.dumps(offer_catalog_ld(site)).replace("</", "<\\/") + '</script>'
        '<script type="application/ld+json">' + json.dumps(faq_ld).replace("</", "<\\/") + '</script>'
        '<script defer src="https://rsio.org/vital.js" data-site="thesituationmonitor.org"></script>'
        '<script defer src="https://rsio-capi.cuelayer.workers.dev/p.js?site=thesituationmonitor.org"></script>'
        '<style>'
        ':root{--bg:#edf0f5;--panel:#ffffff;--ink:#0c1a33;--muted:#5f6c84;--line:#d2d9e4;--brand:#0a2552;--alert:#c8102e}'
        '*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;line-height:1.6;padding-bottom:72px}'
        'a{color:var(--brand);text-decoration:none}a:hover{text-decoration:underline}'
        'header{background:var(--brand);color:#fff;border-bottom:3px solid var(--alert)}'
        '.wrap{max-width:1040px;margin:0 auto;padding:0 20px}'
        '.nav{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:14px 0;flex-wrap:wrap}'
        '.brand{font-weight:800;font-size:1.15rem;color:#fff;letter-spacing:.02em;text-transform:uppercase}'
        '.links{display:flex;gap:16px;font-size:.92rem}.links a{color:#b9c7e2}.links a.active,.links a:hover{color:#fff}'
        '.proof{background:#e3e8f1;border-bottom:1px solid var(--line);font-size:.86rem;color:var(--ink)}'
        '.proof .wrap{display:flex;gap:18px;flex-wrap:wrap;justify-content:space-between;padding:9px 20px;align-items:center}'
        '.proof strong{color:var(--brand)}'
        '.hero{padding:36px 0 22px}.kicker{font-size:.78rem;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--alert)}'
        'h1{margin:8px 0 10px;font-size:clamp(1.8rem,3.6vw,2.5rem);line-height:1.15}.lead{color:var(--muted);max-width:720px;margin:0}'
        '.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(270px,1fr));gap:18px;margin:24px 0 28px}'
        '.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:22px;display:flex;flex-direction:column}'
        '.price{font-size:1.5rem;font-weight:800;color:var(--brand);margin-bottom:6px}'
        '.card h2{margin:0 0 8px;font-size:1.12rem}.card p{margin:0 0 18px;color:var(--muted);flex:1;font-size:.94rem}'
        '.btn{display:inline-block;text-align:center;background:var(--brand);color:#fff;font-weight:700;padding:11px 16px;border-radius:7px;font-size:.92rem}'
        '.btn:hover{text-decoration:none;background:#153b7a}'
        '.btn.secondary{background:#fff;color:var(--brand);border:1px solid var(--brand)}'
        '.compare{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:20px;margin:0 0 32px;overflow-x:auto}'
        '.compare h2{margin:0 0 12px;font-size:1.25rem}'
        '.compare table{width:100%;border-collapse:collapse;font-size:.9rem;min-width:620px}'
        '.compare th,.compare td{padding:10px 12px;border-top:1px solid var(--line);text-align:left}'
        '.compare thead th{border-top:0;color:var(--muted);font-size:.78rem;text-transform:uppercase;letter-spacing:.05em}'
        '.bridge{background:#0c1a33;color:#e2e8f0;border-radius:10px;padding:20px 22px;margin:0 0 28px;display:flex;flex-wrap:wrap;gap:14px;align-items:center;justify-content:space-between}'
        '.bridge p{margin:0;font-size:.93rem;max-width:640px}.bridge strong{color:#fff}'
        '.faq{margin:16px 0 40px}.faq h2{font-size:1.35rem;margin:0 0 14px}'
        'details{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:14px 16px;margin-bottom:10px}'
        'summary{cursor:pointer;font-weight:700}details p{margin:10px 0 0;color:var(--muted);font-size:.94rem}'
        'footer{border-top:1px solid var(--line);padding:20px 0 36px;color:var(--muted);font-size:.88rem}'
        '.sticky{position:fixed;left:0;right:0;bottom:0;z-index:40;background:var(--brand);color:#fff;border-top:2px solid var(--alert);padding:10px 16px}'
        '.sticky .wrap{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}'
        '.sticky-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap}'
        '.sticky-btn{background:#fff;color:var(--brand);font-weight:700;padding:7px 12px;border-radius:6px;font-size:.85rem}'
        '.sticky-btn.alt{background:transparent;color:#fff;border:1px solid rgba(255,255,255,.45)}'
        '.sticky-close{background:transparent;color:#b9c7e2;border:0;font-size:1.1rem;cursor:pointer;padding:4px 8px}'
        '</style></head><body>'
        '<header><div class="wrap nav"><a class="brand" href="/">The Situation Monitor</a>'
        '<nav class="links" aria-label="Primary"><a href="/">Live Board</a><a href="/#cves">CVEs</a><a href="/#alerts">Alerts</a><a href="/#sources">Sources</a><a href="/lead">Lead a mission</a><a class="active" href="/pricing">Pricing</a></nav></div></header>'
        f'<div class="proof"><div class="wrap"><span><strong>{sources_ok}/{sources_total} public sources</strong> monitored live · Zero cookies</span><span>Stripe Checkout · Cancel anytime · <a href="/lead">Open Steward Tracks →</a></span></div></div>'
        '<main class="wrap"><section class="hero"><div class="kicker">Transparent Monetization · Independent Scoring</div>'
        '<h1>Pro Threat Feeds, SOC Licenses &amp; Cybersecurity Sponsorships</h1>'
        '<p class="lead">The public live dashboard, RSS feed, and JSON snapshots stay free with zero cookies. Subscribe via direct Stripe Checkout for structured alert feeds, team routing, or a clearly labeled sponsor slot.</p></section>'
        f'<section class="grid" aria-label="Plans">{cards}</section>'
        '<section class="compare" aria-labelledby="compare-heading"><h2 id="compare-heading">Compare Public Board vs. Paid Threat Feeds</h2>'
        '<table><thead><tr><th>Capability</th><th>Public Board ($0)</th><th>Pro Feed ($19/mo)</th><th>SOC Team ($79/mo)</th><th>Sponsor ($399/mo)</th></tr></thead>'
        f'<tbody>{compare_html}</tbody></table></section>'
        '<section class="bridge"><div><strong>Want to steward open cyber telemetry or co-found a defense product?</strong>'
        '<p>Compare commercial alert plans above or step forward as a founding mission steward via RSIO Vision and Persist Cofoundathon.</p></div>'
        '<a class="sticky-btn" href="/lead">View Steward Tracks →</a></section>'
        f'<section class="faq" id="faq"><h2>Pricing &amp; Billing FAQ</h2>{faq_html}</section></main>'
        '<footer><div class="wrap">The Situation Monitor aggregates public reporting and can be late or wrong. Confirm with the vendor or original source before acting. · <a href="/">Live Board</a> · <a href="/lead">Lead a mission</a> · <a href="/llms.txt">llms.txt</a> · <a href="/sitemap.xml">sitemap.xml</a></div></footer>'
        '<aside class="sticky" id="sticky-bar" aria-label="Quick checkout bar"><div class="wrap">'
        '<span><strong>Direct Stripe Checkout</strong> · Pro Threat Feed ($19/mo) &amp; SOC Team ($79/mo)</span>'
        '<div class="sticky-actions">'
        '<a class="sticky-btn" href="https://buy.stripe.com/eVq8wQ1iOfIwaD21Frd7t0e" target="_blank" rel="nofollow noopener noreferrer" data-vital-event="offer_clicked" data-vital-path="https://buy.stripe.com/eVq8wQ1iOfIwaD21Frd7t0e">Pro — $19/mo</a>'
        '<a class="sticky-btn alt" href="https://buy.stripe.com/fZu9AU6D80NC4eEabXd7t0f" target="_blank" rel="nofollow noopener noreferrer" data-vital-event="offer_clicked" data-vital-path="https://buy.stripe.com/fZu9AU6D80NC4eEabXd7t0f">SOC — $79/mo</a>'
        '<button type="button" class="sticky-close" id="sticky-close" aria-label="Dismiss checkout bar">×</button>'
        '</div></div></aside>'
        + _sticky_dismiss_script("sm_pricing_bar_closed")
        + '</body></html>\n'
    )


def lead_page(data: dict, cfg: dict) -> str:
    """Engine B Steward & Operator Recruitment page at /lead."""
    base = (data.get("site_url") or "https://thesituationmonitor.org/").rstrip("/")
    site = base + "/"
    canonical = f"{base}/lead"
    st = data.get("stats") or {}
    sources_total = int(st.get("sources_total") or 25)
    sources_ok = int(st.get("sources_ok") or sources_total)
    title = "Lead a Mission — Steward Open Security Telemetry | The Situation Monitor"
    desc = "Steward open threat-intelligence parsers, verified CVE/KEV source feeds, and autonomous detection missions on The Situation Monitor."
    ld = json.dumps({
        "@context": "https://schema.org",
        "@type": "WebPage",
        "name": title,
        "description": desc,
        "url": canonical,
    }).replace("</", "<\\/")
    crumbs_ld = json.dumps(breadcrumb_ld([("Live Board", site), ("Lead a Mission", canonical)])).replace("</", "<\\/")
    faqs = (
        ("What does a Situation Monitor steward do?",
         "Stewards curate and verify open CVE, CISA KEV, CERT, ransomware, and package-registry parsers with deterministic SITCON scoring and zero cookies."),
        ("How do operators apply to co-found or lead this mission?",
         "Use the Apply to Persist Cofoundathon or Join RSIO Vision Steward Network links on this page to submit your background and ship plan."),
        ("Does public threat telemetry stay free for defenders?",
         "Yes. The live situation room, RSS feed, and JSON snapshots remain free while optional Pro ($19/mo), SOC ($79/mo), and Sponsor ($399/mo) tiers fund operations."),
    )
    faq_ld = json.dumps({
        "@context": "https://schema.org",
        "@type": "FAQPage",
        "mainEntity": [
            {"@type": "Question", "name": q, "acceptedAnswer": {"@type": "Answer", "text": a}}
            for q, a in faqs
        ],
    }).replace("</", "<\\/")
    tracks = [
        (
            "Threat Parser & Source Steward",
            "Verify and maintain public CVE, CISA KEV, CERT, and vendor advisory parsers with deterministic severity scoring.",
            "https://rsio.org/vision#join",
            "Steward a Source Track",
        ),
        (
            "Detection & Alert Operator",
            "Design high-signal deduplication, exploit correlation, and zero-cookie telemetry alerts for SOC and incident responders.",
            "https://rsio.org/vision#join",
            "Apply as Operator",
        ),
        (
            "Venture & Cofoundathon Builder",
            "Ship an independent security product or co-found the next open cyber-defense mission inside the Persist Venture ecosystem.",
            "https://persist.org/apply-to-cofoundathon",
            "Apply to Cofoundathon",
        ),
    ]
    cards = "".join(
        f'<article class="card"><h2>{html.escape(name)}</h2><p>{html.escape(summary)}</p>'
        f'<div class="actions"><a class="btn primary" href="{href}" target="_blank" rel="noopener noreferrer" data-vital-event="operator_applied" data-track="{html.escape(name, quote=True)}">{html.escape(cta)}</a></div></article>'
        for name, summary, href, cta in tracks
    )
    faq_html = "".join(
        f'<details><summary>{html.escape(q)}</summary><p>{html.escape(a)}</p></details>'
        for q, a in faqs
    )
    return (
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<title>{html.escape(title)}</title>'
        f'<meta name="description" content="{html.escape(desc, quote=True)}">'
        f'<link rel="canonical" href="{html.escape(canonical, quote=True)}">'
        '<link rel="alternate" type="text/plain" title="LLMs Guide" href="/llms.txt">'
        f'<meta property="og:title" content="{html.escape(title, quote=True)}">'
        f'<meta property="og:description" content="{html.escape(desc, quote=True)}">'
        f'<meta property="og:url" content="{html.escape(canonical, quote=True)}">'
        f'<meta property="og:image" content="{html.escape(base, quote=True)}/og-card.png">'
        '<meta name="twitter:card" content="summary_large_image">'
        f'<script type="application/ld+json">{ld}</script>'
        f'<script type="application/ld+json">{crumbs_ld}</script>'
        f'<script type="application/ld+json">{faq_ld}</script>'
        '<script defer src="https://rsio.org/vital.js" data-site="thesituationmonitor.org"></script>'
        '<script defer src="https://rsio-capi.cuelayer.workers.dev/p.js?site=thesituationmonitor.org"></script>'
        '<style>'
        '*{box-sizing:border-box}body{margin:0;background:#0b1018;color:#e6edf3;font:15px/1.6 -apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;padding-bottom:72px}'
        '.wrap{max-width:1040px;margin:0 auto;padding:0 20px}'
        'header{border-bottom:1px solid #1e293b;background:#0f172a}'
        '.nav{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:14px 0;flex-wrap:wrap}'
        '.brand{color:#f8fafc;font-weight:700;text-decoration:none;font-size:16px}'
        '.links{display:flex;gap:16px;flex-wrap:wrap}'
        '.links a{color:#94a3b8;text-decoration:none;font-size:14px}'
        '.links a:hover,.links a.active{color:#38bdf8}'
        '.proof{background:#111827;border-bottom:1px solid #1f2937;font-size:13px;color:#cbd5e1}'
        '.proof .wrap{display:flex;gap:14px;flex-wrap:wrap;justify-content:space-between;padding:9px 20px;align-items:center}'
        '.proof a{color:#38bdf8;text-decoration:none}'
        '.hero{padding:40px 0 24px}'
        '.kicker{color:#38bdf8;font-size:12px;font-weight:700;letter-spacing:.08em;text-transform:uppercase}'
        'h1{margin:10px 0 12px;font-size:clamp(28px,4vw,40px);line-height:1.15;color:#f8fafc}'
        '.lead{max-width:720px;color:#cbd5e1;font-size:17px;margin:0 0 22px}'
        '.hero-cta{display:flex;gap:12px;flex-wrap:wrap}'
        '.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(270px,1fr));gap:18px;padding:12px 0 28px}'
        '.card{background:#111827;border:1px solid #1f2937;border-radius:12px;padding:22px;display:flex;flex-direction:column;justify-content:space-between;gap:16px}'
        '.card h2{margin:0;font-size:19px;color:#f8fafc}'
        '.card p{margin:0;color:#94a3b8;font-size:14px}'
        '.btn{display:inline-block;padding:10px 16px;border-radius:8px;font-weight:600;text-decoration:none;font-size:14px;border:1px solid #334155;color:#e2e8f0}'
        '.btn.primary{background:#0284c7;border-color:#0284c7;color:#ffffff}'
        '.bridge{background:#0f172a;border:1px solid #1e293b;border-radius:12px;padding:20px 22px;margin:0 0 28px;display:flex;flex-wrap:wrap;gap:14px;align-items:center;justify-content:space-between}'
        '.bridge p{margin:4px 0 0;color:#94a3b8;font-size:14px;max-width:620px}'
        '.faq{margin:8px 0 36px}.faq h2{font-size:20px;color:#f8fafc;margin:0 0 14px}'
        'details{background:#111827;border:1px solid #1f2937;border-radius:10px;padding:14px 16px;margin-bottom:10px}'
        'summary{cursor:pointer;font-weight:600;color:#f8fafc}details p{margin:10px 0 0;color:#94a3b8;font-size:14px}'
        'footer{border-top:1px solid #1e293b;padding:24px 0 36px;color:#94a3b8;font-size:13px}'
        'footer a{color:#38bdf8;text-decoration:none}'
        '.sticky{position:fixed;left:0;right:0;bottom:0;z-index:40;background:#0f172a;border-top:2px solid #0284c7;padding:10px 16px;color:#f8fafc}'
        '.sticky .wrap{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}'
        '.sticky-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap}'
        '.sticky-close{background:transparent;color:#94a3b8;border:0;font-size:18px;cursor:pointer;padding:4px 8px}'
        '</style></head><body>'
        '<header><div class="wrap nav"><a class="brand" href="/">The Situation Monitor</a>'
        '<nav class="links" aria-label="Primary"><a href="/">Live Board</a><a href="/#cves">CVEs</a><a href="/#alerts">Alerts</a><a href="/#sources">Sources</a><a class="active" href="/lead">Lead a mission</a><a href="/pricing">Pricing</a></nav></div></header>'
        f'<div class="proof"><div class="wrap"><span><strong>{sources_ok}/{sources_total} open sources</strong> tracked live · CISA KEV + ransomware + package alerts</span><span>Need commercial team feeds? <a href="/pricing">View Pro ($19/mo) &amp; SOC ($79/mo) →</a></span></div></div>'
        '<main class="wrap"><section class="hero"><div class="kicker">Engine B Mission Stewardship · Open Security Telemetry</div>'
        '<h1>Lead an Open Cyber Telemetry Mission</h1>'
        '<p class="lead">The Situation Monitor keeps real-time threat tracking free and public. If you build threat parsers, analyze zero-day advisories, or want to launch an AI-native defense startup, step in as a mission steward.</p>'
        '<div class="hero-cta">'
        '<a class="btn primary" href="https://rsio.org/vision#join" target="_blank" rel="noopener noreferrer" data-vital-event="operator_applied" data-track="vision">Join RSIO Vision Steward Network</a>'
        '<a class="btn" href="https://persist.org/apply-to-cofoundathon" target="_blank" rel="noopener noreferrer" data-vital-event="operator_applied" data-track="cofoundathon">Apply to Persist Cofoundathon</a>'
        '</div></section>'
        f'<section class="grid" aria-label="Steward Tracks">{cards}</section>'
        '<section class="bridge"><div><strong>Commercial Threat Feeds &amp; Team Alerts</strong>'
        '<p>Already protecting a security team? Subscribe via Stripe Checkout for Pro watchlists ($19/mo) or SOC Slack/Teams routing ($79/mo).</p></div>'
        '<div class="hero-cta"><a class="btn primary" href="https://buy.stripe.com/eVq8wQ1iOfIwaD21Frd7t0e" target="_blank" rel="nofollow noopener noreferrer" data-vital-event="offer_clicked" data-vital-path="https://buy.stripe.com/eVq8wQ1iOfIwaD21Frd7t0e">Pro Feed ($19/mo)</a><a class="btn" href="/pricing">Compare Plans →</a></div></section>'
        f'<section class="faq" id="faq"><h2>Steward &amp; Operator FAQ</h2>{faq_html}</section></main>'
        '<footer><div class="wrap">The Situation Monitor aggregates public reporting and can be late or wrong. Confirm with the vendor or original source before acting. · <a href="/">Live Board</a> · <a href="/pricing">Pricing</a> · <a href="/llms.txt">llms.txt</a> · <a href="/sitemap.xml">sitemap.xml</a></div></footer>'
        '<aside class="sticky" id="sticky-bar" aria-label="Steward application bar"><div class="wrap">'
        '<span><strong>Steward The Situation Monitor</strong> · Open security parsers &amp; co-founder tracks</span>'
        '<div class="sticky-actions">'
        '<a class="btn primary" href="https://rsio.org/vision#join" target="_blank" rel="noopener noreferrer" data-vital-event="operator_applied" data-track="sticky-vision">Join RSIO Vision</a>'
        '<a class="btn" href="https://persist.org/apply-to-cofoundathon" target="_blank" rel="noopener noreferrer" data-vital-event="operator_applied" data-track="sticky-cofoundathon">Apply Cofoundathon</a>'
        '<button type="button" class="sticky-close" id="sticky-close" aria-label="Dismiss steward bar">×</button>'
        '</div></div></aside>'
        + _sticky_dismiss_script("sm_lead_bar_closed")
        + '</body></html>\n'
    )


def sitemap(data: dict) -> str:
    base = xml_escape(data["site_url"])
    return ('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            f'<url><loc>{base}</loc><lastmod>{data["generated_at"]}</lastmod><changefreq>hourly</changefreq></url>'
            f'<url><loc>{base}lead</loc><lastmod>{data["generated_at"]}</lastmod><changefreq>weekly</changefreq></url>'
            f'<url><loc>{base}pricing</loc><lastmod>{data["generated_at"]}</lastmod><changefreq>weekly</changefreq></url>'
            "</urlset>\n")


def scrub(obj):
    """Drop U+FFFD replacement characters that upstream feeds sometimes carry."""
    if isinstance(obj, str):
        return obj.replace("�", "")
    if isinstance(obj, list):
        return [scrub(x) for x in obj]
    if isinstance(obj, dict):
        return {k: scrub(v) for k, v in obj.items()}
    return obj


# ---------------------------------------------------------------- the page: first load and static HTML

FIRST_LOAD_BUDGET = 150_000  # bytes over the wire (gzip) for the page plus data/situation.json
FIRST_LOAD_SLACK = 8_000     # of which this is left for the favicon and response headers
BOARD_PRIORITY = (150, 120, 90, 60, 40)  # newest critical and high reports kept in the first file, tried in turn
BOARD_PACKAGES = 20          # newest malicious packages kept in the first file (plus any in the news)
RAIL_CLAIMS, RAIL_BREACHES = 6, 7  # what the Ransomware and Breach disclosures panels list
STATIC_REPORTS = 20          # reports written into index.html


def _has(it: dict, tag: str) -> bool:
    return tag in (it.get("tags") or [])


def breach_panel(it: dict) -> bool:
    """An item the Breach disclosures panel lists (renderBreaches in site/app.html)."""
    return it["type"] == "breach" or (it["type"] == "news" and _has(it, "breach") and SEV_RANK[it["severity"]] >= 2)


# The feed's filter tabs, exactly as FILTERS in site/app.html defines them. data/situation.json carries each tab's
# count over the whole board, so the tabs read right before data/more.json has loaded. A test keeps the two in step.
FEED_FILTERS = (
    ("priority", "Priority", lambda it: it["severity"] in ("critical", "high")),
    ("all", "Everything", lambda it: True),
    ("exploited", "Exploited", lambda it: it["type"] == "kev" or _has(it, "actively-exploited") or _has(it, "zero-day")),
    ("breach", "Breaches", lambda it: it["type"] == "breach" or (it["type"] == "news" and _has(it, "breach") and it["severity"] != "low")),
    ("outage", "Outages", lambda it: _has(it, "outage")),
    ("ransomware", "Ransomware", lambda it: it["type"] == "ransomware" or _has(it, "ransomware")),
    ("supply", "Supply chain", lambda it: it["type"] == "supply-chain" or _has(it, "supply-chain")),
    ("vulns", "Advisories", lambda it: it["type"] in ("advisory", "vuln")),
    ("community", "Hacker News", lambda it: it["type"] == "community" or bool((it.get("extra") or {}).get("hn"))),
)


def gzip_size(obj) -> int:
    text = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return len(gzip.compress(text.encode("utf-8"), 6))


def split_board(data: dict, budget: int) -> tuple[dict, dict]:
    """Split the board between data/situation.json, which the page loads first, and data/more.json, which it loads
    the first time a view needs it (another tab, a search, a watchlist, a situation's reports, or scrolling past
    the newest critical and high reports).

    The first file keeps everything the page shows on arrival: the newest critical and high reports (as many of
    BOARD_PRIORITY as fit in budget gzip bytes), every CISA KEV addition, the newest ransomware claims and breach
    disclosures for the side panels, every report in a developing situation, and the newest malicious packages.
    Its "more" key says what was left out. Everything else (the ransomware claims, low-severity and older reports)
    goes to the second file. Both keep the board's newest-first order."""
    items, packages = data["items"], data["packages"]
    priority = [it for it in items if it["severity"] in ("critical", "high")]
    always = {it["id"] for it in items if it["type"] == "kev"}
    always |= {it["id"] for it in [i for i in items if i["type"] == "ransomware"][:RAIL_CLAIMS]}
    always |= {it["id"] for it in [i for i in items if breach_panel(i)][:RAIL_BREACHES]}
    always |= {i for s in data.get("situations") or [] for i in s.get("items", [])}
    first_pk = [p for i, p in enumerate(packages) if i < BOARD_PACKAGES or p.get("in_news")]
    rest_pk = [p for i, p in enumerate(packages) if not (i < BOARD_PACKAGES or p.get("in_news"))]
    counts = {fid: sum(1 for it in items if test(it)) for fid, _, test in FEED_FILTERS}
    for n in BOARD_PRIORITY:
        keep = always | {it["id"] for it in priority[:n]}
        first = [it for it in items if it["id"] in keep]
        rest = [it for it in items if it["id"] not in keep]
        board = dict(data, items=first, packages=first_pk, more={
            "url": "data/more.json", "items": len(rest), "packages": len(rest_pk),
            "priority": min(n, len(priority)),  # the newest this many critical and high reports are all in this file
            "counts": counts})
        if gzip_size(board) <= budget:
            break
    return board, {"schema": 1, "generated_at": data["generated_at"], "items": rest, "packages": rest_pk}


def join_board(board: dict, rest: dict | None) -> dict:
    """The whole board again from data/situation.json and data/more.json, newest first."""
    if not board.get("more"):
        return board
    if not rest or rest.get("generated_at") != board.get("generated_at"):
        raise ValueError("data/more.json is missing or from a different sweep than data/situation.json")

    def newest_first(a, b):
        return sorted(a + b, key=lambda x: x.get("published") or "", reverse=True)
    out = dict(board, items=newest_first(board["items"], rest.get("items") or []),
               packages=newest_first(board.get("packages") or [], rest.get("packages") or []))
    out.pop("more")
    return out


SSR_KIND = {"news": "News", "kev": "Exploited vuln", "ransomware": "Ransomware claim", "breach": "Breach",
            "supply-chain": "Supply chain", "vuln": "Vulnerability", "advisory": "Advisory", "community": "Hacker News"}
SSR_TAGS = {"actively-exploited": "Exploited", "zero-day": "Zero-day", "supply-chain": "Supply chain", "worm": "Worm",
            "emergency": "Emergency", "nation-state": "Nation-state", "ransomware": "Ransomware", "rce": "RCE",
            "credentials": "Credentials", "malware": "Malware", "phishing": "Phishing", "ddos": "DDoS",
            "healthcare": "Healthcare", "critical-infra": "Critical infra", "crypto": "Crypto", "ai": "AI",
            "cloud": "Cloud", "identity": "Identity", "law-enforcement": "Law enforcement", "government": "Government",
            "education": "Education", "finance": "Finance"}
SSR_SEV = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}


class StaticPage:
    """Writes this sweep's content into the page template (site/app.html), so the page reads without JavaScript:
    for search engines, link previews and slow phones. The markup mirrors what the page script renders into the
    same elements, and the script replaces it once the data has loaded. All feed text is escaped, and only
    http(s) links are written."""

    def __init__(self, data: dict):
        self.d = data
        self.now = parse_iso(data["generated_at"]) or now_utc()

    # -- formatting, as the page script does it
    @staticmethod
    def e(s) -> str:
        return html.escape(str(s if s is not None else ""), quote=True)

    @staticmethod
    def day(stamp: str) -> str:
        dt = parse_iso(stamp)
        return f"{dt.astimezone(timezone.utc):%b} {dt.astimezone(timezone.utc).day}" if dt else ""

    @staticmethod
    def utc(stamp: str) -> str:
        dt = parse_iso(stamp)
        return f"{dt.astimezone(timezone.utc):%H:%M} UTC" if dt else ""

    @staticmethod
    def num(n) -> str:
        return f"{int(n or 0):,}"

    @staticmethod
    def compact(n) -> str:
        n = int(n or 0)
        for div, unit in ((1e9, "B"), (1e6, "M")):
            if n >= div:
                return f"{n / div:.1f}".removesuffix(".0") + unit
        return f"{int(n / 1e3 + 0.5)}K" if n >= 1e3 else str(n)

    def ago(self, stamp: str) -> str:
        sec = max(0.0, hours_since(stamp, self.now) * 3600)
        if sec < 90:
            return "just now"
        if sec < 3600:
            return f"{int(sec / 60 + 0.5)} min ago"
        if sec < 86400:
            return f"{int(sec / 3600 + 0.5)} h ago"
        d = int(sec / 86400 + 0.5)
        return f"{d} day ago" if d == 1 else f"{d} days ago"

    def short_ago(self, it: dict) -> str:
        if (it.get("extra") or {}).get("date_only"):
            return self.day(it["published"])
        sec = max(0.0, hours_since(it["published"], self.now) * 3600)
        if sec < 3600:
            return f"{max(1, int(sec / 60 + 0.5))}m"
        return f"{int(sec / 3600 + 0.5)}h" if sec < 86400 else f"{int(sec / 86400 + 0.5)}d"

    def link(self, url, cls: str | None, inner: str) -> str:
        c = f' class="{cls}"' if cls else ""
        if isinstance(url, str) and re.match(r"https?://", url, re.I):
            return f'<a href="{self.e(url)}"{c} target="_blank" rel="noopener noreferrer">{inner}</a>'
        return f"<span{c}>{inner}</span>"

    def sev(self, sev: str) -> str:
        return f'<span class="sev sev-{self.e(sev)}"><i aria-hidden="true"></i>{self.e(SSR_SEV.get(sev, sev))}</span>'

    def code(self, text: str) -> str:
        parts = re.split(r"(`[^`]+`)", str(text))
        return "".join(f"<code>{self.e(p[1:-1])}</code>" if len(p) > 2 and p[0] == p[-1] == "`" else self.e(p) for p in parts)

    def tile(self, label: str, value, sub: str, hot: bool = False) -> str:
        return (f'<div class="tile"><div class="tile-label">{self.e(label)}</div>'
                f'<div class="tile-value{" is-hot" if hot else ""}">{value}</div><div class="tile-sub">{sub}</div></div>')

    def nvd(self, cve: str, cls: str) -> str:
        return self.link("https://nvd.nist.gov/vuln/detail/" + urllib.parse.quote(str(cve)), cls, self.e(cve))

    # -- the blocks
    def fills(self) -> dict:
        d, lv, st, e = self.d, self.d["level"], self.d.get("stats") or {}, self.e
        out = {
            "sweep-status": (f'<b>Swept {e(self.utc(d["generated_at"]))}</b> · '
                             f'{self.num(st.get("sources_ok"))}/{self.num(st.get("sources_total"))} sources'),
            "scale": ("".join(f'<div class="cell lv{v}{" on" if v == lv["value"] else ""}">{v}</div>' for v in (5, 4, 3, 2, 1)),
                      {"aria-label": f'SITCON {lv["value"]} of 5: {lv["name"]}'}),
            "board-since": e(f'since {self.day(lv["since"])} {self.utc(lv["since"])}') if lv.get("since") else "",
            "board-name": e(lv["name"]),
            "board-blurb": e(lv.get("blurb") or ""),
            "eyebrow": (f'<b>Situation as of {e(self.utc(d["generated_at"]))}</b> · {e(self.day(d["generated_at"]))} · '
                        f'{self.num(st.get("sources_ok"))} of {self.num(st.get("sources_total"))} sources reporting'),
            "reason": e(lv.get("reason") or ""),
            "tiles": self.hero_tiles(),
            "sit-grid": self.situations(),
            "tabs": self.tabs(),
            "feed-list": "".join(self.row(it) for it in [i for i in d["items"] if i["severity"] in ("critical", "high")][:STATIC_REPORTS]),
            "cve-volume-summary": e((d.get("cve_volume") or {}).get("summary") or ""),
            "kev-meta": e(f'{self.num(sum(i["type"] == "kev" for i in d["items"]))} added · 14 days'),
            "kev-list": self.kev_list(),
            "foot-meta": self.foot(),
        }
        sr = d.get("sitrep")
        if sr and sr.get("headline"):
            stale = " · may be out of date" if hours_since(sr["written_at"], self.now) > 12 else ""
            out["sitrep"] = (None, {"hidden": None})
            out["sitrep-head"] = e(sr["headline"])
            by = sr["by"] if sr.get("auto") else f'Written by {sr.get("by") or "Claude"}'
            out["sitrep-meta"] = e(f'{by} · {self.day(sr["written_at"])} {self.utc(sr["written_at"])}{stale}')
            out["sitrep-points"] = "".join(
                f'<li><p>{self.code(b["text"])} {self.link(b.get("url"), "src-link", "Source ↗") if b.get("url") else ""}</p></li>'
                for b in sr.get("bullets") or [])
            out["sitrep-actions"] = "".join(
                f'<li><label for="todo-{i}"><input type="checkbox" id="todo-{i}"><span>{self.code(a)}</span></label></li>'
                for i, a in enumerate(sr.get("actions") or []))
        if d.get("cves"):
            out["cve-tiles"], out["cve-table"] = self.cve_tiles(), self.cve_table()
        return out

    def hero_tiles(self) -> str:
        st, n = self.d.get("stats") or {}, self.num
        eco = sorted((st.get("packages_ecosystems") or {}).items(), key=lambda kv: -kv[1])
        eco_text = " · ".join(f'{"PyPI" if k == "pip" else k} {v}' for k, v in eco) or "npm and PyPI"
        rw = st.get("kev_ransomware_7d")
        tiles = [("Critical · 24h", st.get("critical_24h"), f'{n(st.get("high_24h"))} high of {n(st.get("reports_24h"))} reports',
                  bool(st.get("critical_24h"))),
                 ("Exploited vulns · 7d", st.get("kev_7d"), "added to CISA KEV" + (f", {rw} used by ransomware" if rw else ""), False),
                 ("Ransomware claims · 24h", st.get("ransomware_24h"), f'{n(st.get("ransomware_7d"))} this week', False),
                 ("Breaches · 7d", st.get("breaches_7d"), "disclosed or added to HIBP", False),
                 ("Malicious packages · 72h", st.get("packages_72h"), eco_text, False)]
        return ("".join(self.tile(label, n(v), self.e(sub), hot) for label, v, sub, hot in tiles)
                + self.tile("Your stack · 14d", "—", '<a href="#protect">Add what you run</a>'))

    def situations(self) -> str:
        sits = self.d.get("situations") or []
        if not sits:
            return '<div class="empty">No story has three or more outlets on it right now. That\'s good news.</div>'
        e, out = self.e, []
        for s in sits:
            ld = s["lead"]
            chips = "".join(f'<span class="chip">{e(c)}</span>' for c in (s.get("cves") or [])[:3])
            out.append(
                '<article class="sit"><div class="sit-top"><span class="chip-dev">Developing</span>'
                f'<span class="sit-count">{s["source_count"]} outlets · {s["count"]} reports</span></div>'
                f'<h3 class="sit-name">{e(s["name"])}</h3>{self.link(ld.get("url"), "sit-lead", e(ld.get("title")))}'
                f'<div class="sit-meta">{self.sev(s["severity"])}{chips}</div>'
                f'<div class="sit-foot"><span>First reported {e(self.day(s["first"]))} · latest {e(self.ago(s["last"]))}</span></div></article>')
        return "".join(out)

    def tabs(self) -> str:
        items = self.d["items"]
        return "".join(f'<button class="tab" type="button" aria-pressed="{"true" if fid == "priority" else "false"}">{self.e(label)}'
                       f'<span class="n">{self.num(sum(1 for it in items if test(it)))}</span></button>'
                       for fid, label, test in FEED_FILTERS)

    def row(self, it: dict) -> str:
        e, ex = self.e, it.get("extra") or {}
        meta = [self.sev(it["severity"]), f'<span class="kind">{e(SSR_KIND.get(it["type"], it["type"]))}</span>',
                f'<span>{e(it["source"])}</span>']
        if ex.get("also"):
            meta.append(f'<span>also {e(", ".join(map(str, ex["also"])))}</span>')
        chips = [self.nvd(c, "chip") for c in (it.get("cves") or [])[:4]]
        if it["type"] == "kev":
            if ex.get("due"):
                chips.append(f'<span class="chip">Federal due {e(self.day(ex["due"]))}</span>')
            if ex.get("ransomware"):
                chips.append('<span class="chip">Used by ransomware</span>')
        if it["type"] == "ransomware":
            chips += [f'<span class="chip">{e(ex[k])}</span>' for k in ("country", "sector") if ex.get(k)]
        if ex.get("accounts"):
            chips.append(f'<span class="chip">{self.compact(ex["accounts"])} accounts</span>')
        chips += [f'<span class="chip">{e(p)}</span>' for p in (ex.get("packages") or [])[:3]]
        hn = ex.get("hn") if isinstance(ex.get("hn"), dict) else {}
        if hn.get("hn_url"):
            chips.append(self.link(hn["hn_url"], "chip", f'HN · {self.num(hn.get("points"))} pts'))
        if it["type"] == "community" and ex.get("hn_url"):
            chips.append(self.link(ex["hn_url"], "chip", f'Discussion · {self.num(ex.get("comments"))} comments'))
        tags = [t for t in it.get("tags") or [] if t in SSR_TAGS and not (it["type"] == "ransomware" and t == "ransomware")]
        chips += [f'<span class="chip">{SSR_TAGS[t]}</span>' for t in tags[:3]]
        summary = "" if it["type"] == "community" else it.get("summary") or ""
        pub, date_only = e(it["published"]), ' data-date-only="1"' if ex.get("date_only") else ""
        return (f'<li class="row s-{e(it["severity"])}"><div class="row-time"><time datetime="{pub}" title="{pub}" data-ts="{pub}"'
                f'{date_only}>{e(self.short_ago(it))}</time></div>'
                f'<div style="min-width:0"><div class="row-meta">{"".join(meta)}</div>{self.link(it.get("url"), "row-title", e(it["title"]))}'
                + (f'<p class="row-sum">{e(summary)}</p>' if summary else "")
                + (f'<div class="row-chips">{"".join(chips)}</div>' if chips else "") + "</div></li>")

    def kev_list(self) -> str:
        kev = [it for it in self.d["items"] if it["type"] == "kev"][:8]
        if not kev:
            return "<li>No additions in the last 14 days.</li>"
        e, out = self.e, []
        for it in kev:
            ex = it.get("extra") or {}
            cve = (it.get("cves") or [""])[0]
            sub = [f'<span>Added {e(self.day(it["published"]))}</span>']
            if ex.get("due"):
                sub.append(f'<span>Due {e(self.day(ex["due"]))}</span>')
            if ex.get("ransomware"):
                sub.append("<span>Used by ransomware</span>")
            out.append(f'<li><div class="s">{self.sev(it["severity"])}</div>'
                       + self.link(it.get("url"), "t", f'<span class="cve">{e(cve)}</span> {e(ex.get("vendor") or "")} {e(ex.get("product") or "")}')
                       + f'<div class="s">{"".join(sub)}</div></li>')
        return "".join(out)

    def cve_tiles(self) -> str:
        c, n = self.d["cves"], self.num
        sub = ""
        if c.get("added_prev_30d"):
            delta = math_round((c["added_30d"] - c["added_prev_30d"]) / c["added_prev_30d"] * 100)
            sub = (f'<span class="{"up" if delta > 0 else "down"}">{"▲ " if delta > 0 else "▼ "}{abs(delta)}%</span>'
                   " vs the 30 days before")
        since = parse_iso(f'{c["since"]}T00:00:00Z')
        return (self.tile("Added · 30 days", n(c["added_30d"]), sub)
                + self.tile(f'Added in {c["year"]}', n(c["added_ytd"]), "so far this year")
                + self.tile("Used by ransomware", n(c["ransomware"]), f'{math_round(c["ransomware"] / max(1, c["total"]) * 100)}% of the catalog')
                + self.tile("In the catalog", n(c["total"]), f'since {since:%B %Y}' if since else ""))

    def cve_table(self) -> str:
        e, rows = self.e, []
        for cve, vendor, product, name, added, due, rw in (self.d["cves"].get("recent") or [])[:15]:
            rows.append(f'<tr><td class="nowrap">{e(self.day(added))}</td><td class="nowrap">{self.nvd(cve, "cve")}</td>'
                        f'<td>{e(f"{vendor} {product}")}</td><td>{e(name)}</td><td class="nowrap">{e(self.day(due)) if due else ""}</td>'
                        f'<td>{"Known" if rw else "Unknown"}</td></tr>')
        return ("<table><thead><tr><th>Added</th><th>CVE</th><th>Vendor and product</th><th>Vulnerability</th>"
                "<th>Federal due</th><th>Ransomware</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>")

    def foot(self) -> str:
        d = self.d
        repo = d.get("repo_url") or ""
        src = f' · {self.link(repo, None, "Source on GitHub")}' if re.match(r"https?://", repo, re.I) else ""
        return self.e(f'Data window: {d.get("window_days") or 14} days · Sweep {d["generated_at"]} · Built with Claude') + src + "."

    def render(self, page: str) -> str:
        """The template with every block filled. Only the markup before the page script is touched."""
        cut = page.find("<script>")
        head, tail = (page, "") if cut < 0 else (page[:cut], page[cut:])
        for el_id, fill in self.fills().items():
            inner, attrs = fill if isinstance(fill, tuple) else (fill, None)
            head = fill_element(head, el_id, inner, attrs)
        return head + tail


def math_round(x: float) -> int:
    """JavaScript's Math.round (halves round up), so numbers match what the page script shows."""
    return int(x // 1 + (1 if x % 1 >= 0.5 else 0))


def fill_element(page: str, el_id: str, inner: str | None, attrs: dict | None = None) -> str:
    """Replace the contents of the element with this id (None keeps them) and set attributes on it (None drops one)."""
    found = list(re.finditer(r'<([a-z][a-z0-9]*)\b[^>]*\sid="' + re.escape(el_id) + r'"[^>]*>', page))
    if len(found) != 1:
        raise ValueError(f'the page has {len(found)} elements with id="{el_id}"')
    m = found[0]
    tag, open_tag, depth = m.group(1), m.group(0), 1
    for t in re.finditer(r"<(/?)" + tag + r"\b[^>]*>", page[m.end():]):
        depth += -1 if t.group(1) else 1
        if depth == 0:
            close = m.end() + t.start()
            break
    else:
        raise ValueError(f'no closing </{tag}> for id="{el_id}"')
    for name, value in (attrs or {}).items():
        open_tag = re.sub(r"\s" + re.escape(name) + r'(="[^"]*")?(?=[\s>])', "", open_tag)
        if value is not None:
            open_tag = open_tag[:-1] + f' {name}="{html.escape(str(value), quote=True)}">'
    return page[:m.start()] + open_tag + (page[m.end():close] if inner is None else inner) + page[close:]


def static_page(template: str, data: dict) -> str:
    """site/app.html with this sweep's content written in. A rendering error leaves the template as it was (the
    page script still fills it in) instead of stopping the sweep."""
    try:
        return StaticPage(data).render(template)
    except Exception as e:  # noqa: BLE001 — the board must still publish
        print(f"warning: could not write the static page content: {type(e).__name__}: {e}", file=sys.stderr)
        return template


def write_outputs(data: dict, new_items: list[dict], alert_items: list[dict]) -> None:
    data = scrub(data)
    save_json(DATA / "live.json", compact_for_store(data), compact=True)
    save_text(DATA / "feed.xml", rss(data))
    save_text(DATA / "master-prompt.md", generic_prompt(data))
    save_json(DATA / "new.json", {"generated_at": data["generated_at"], "count": len(new_items),
                                  "by_severity": dict(Counter(it["severity"] for it in new_items)),
                                  "alerts": [summary_row(it) for it in alert_items],
                                  "items": [summary_row(it) for it in new_items[:100]]})
    save_json(DATA / "changes.json", changes_doc(data))
    page = ""
    app = SITE / "app.html"
    if app.exists():
        body = re.sub(r"^\s*<title>.*?</title>\s*", "", static_page(app.read_text(encoding="utf-8"), data), count=1, flags=re.S)
        page = page_head(data, load_config()) + body + "</body></html>\n"
        save_text(SITE / "index.html", page)
    cfg = load_config()
    save_text(SITE / "pricing.html", pricing_page(data, cfg))
    save_text(SITE / "lead.html", lead_page(data, cfg))
    # The page and its first data file share the first-load budget; whatever doesn't fit waits in more.json.
    board, rest = split_board(data, FIRST_LOAD_BUDGET - FIRST_LOAD_SLACK - gzip_size(page))
    save_json(DATA / "situation.json", board, compact=True)
    save_json(DATA / "more.json", rest, compact=True)
    if data.get("site_url"):
        save_text(SITE / "sitemap.xml", sitemap(data))
        save_text(SITE / "robots.txt", robots_txt(data["site_url"]))
        save_text(SITE / "llms.txt", (
            "# The Situation Monitor\n\n"
            "> Live public-source cybersecurity and geopolitical incident monitor aggregating hacks, breaches, exploited vulnerabilities, and supply-chain attacks.\n\n"
            "## Endpoints\n\n"
            f"- [Home]({data['site_url']}): Live situation dashboard.\n"
            f"- [Situation JSON]({data['site_url']}data/situation.json): Machine-readable feed snapshot.\n"
            f"- [RSS Feed]({data['site_url']}feed.xml): Syndicated alert feed.\n"
            f"- [Pricing]({data['site_url']}pricing): Pro Threat Feed ($19/mo), SOC Team License ($79/mo), and Cybersecurity Partner Sponsor ($399/mo).\n"
            f"- [Lead a Mission]({data['site_url']}lead): Steward threat-intelligence parsers or apply to build open security missions via RSIO Vision and Persist Cofoundathon.\n"
            "- [MCP Server (Streamable HTTP)](https://rsio-portfolio-mcp.cuelayer.workers.dev/thesituationmonitor/mcp): Live threat brief, incident search, CVE/ransomware lookups, and verified plans.\n"
            f"- [MCP Discovery]({data['site_url']}.well-known/mcp.json): Machine-readable MCP manifest (`/.well-known/mcp/server-card.json`, `/server.json`).\n"
        ))
        save_text(SITE / ".nojekyll", "")
        save_text(SITE / ".well-known" / "mcp.json", json.dumps({'name': 'thesituationmonitor-mcp', 'title': 'The Situation Monitor Live Threat MCP', 'version': '1.0.0', 'description': 'Query live cybersecurity breaches, ransomware, exploited CVEs, and malicious packages over MCP.', 'protocolVersion': '2025-03-26', 'transport': 'streamable-http', 'mcp_endpoint': 'https://rsio-portfolio-mcp.cuelayer.workers.dev/thesituationmonitor/mcp', 'endpoint': 'https://rsio-portfolio-mcp.cuelayer.workers.dev/thesituationmonitor/mcp', 'website_url': 'https://thesituationmonitor.org', 'pricing_url': 'https://thesituationmonitor.org/pricing', 'llms_txt': 'https://thesituationmonitor.org/llms.txt', 'server_card': 'https://thesituationmonitor.org/.well-known/mcp/server-card.json', 'server_json': 'https://thesituationmonitor.org/server.json', 'repository': 'https://github.com/FlicLabs/persist-portfolio-mcp', 'authentication': {'type': 'none'}, 'capabilities': {'tools': {'listChanged': False}}, 'tools': [{'name': 'get_live_threat_brief', 'description': 'Fetch live global threat level, analyst sitrep, 24h/7d stats, and active situations from thesituationmonitor.org/data/situation.json.'}, {'name': 'search_security_incidents', 'description': 'Filter live security incidents, ransomware claims, CVEs, and malicious open-source packages from thesituationmonitor.org/data/situation.json.'}, {'name': 'get_pricing_and_checkout', 'description': 'Return verified The Situation Monitor plans, exact USD pricing, billing intervals, and direct Stripe Checkout or official pricing URLs.'}, {'name': 'read_llms_guide', 'description': 'Fetch live documentation and structured overview from https://thesituationmonitor.org/llms.txt (or homepage summary if llms.txt is unavailable).'}, {'name': 'search_thesituationmonitor_pages', 'description': 'Fetch live public URLs from https://thesituationmonitor.org/sitemap.xml and optionally filter by keyword.'}, {'name': 'fetch_page_summary', 'description': 'Fetch any public HTTPS page on https://thesituationmonitor.org (relative path or allowed canonical URL) and extract its title, description, headings, Stripe links, and clean text excerpt.'}]}, indent=2) + "\n")
        save_text(SITE / ".well-known" / "mcp" / "server-card.json", json.dumps({'schemaVersion': '1.0', 'serverInfo': {'name': 'thesituationmonitor-mcp', 'title': 'The Situation Monitor Live Threat MCP', 'version': '1.0.0'}, 'description': 'Query live cybersecurity breaches, ransomware, exploited CVEs, and malicious packages over MCP.', 'transport': {'type': 'streamable-http', 'endpoint': 'https://rsio-portfolio-mcp.cuelayer.workers.dev/thesituationmonitor/mcp', 'protocolVersion': '2025-03-26'}, 'authentication': {'required': False, 'type': 'none'}, 'capabilities': {'tools': {'listChanged': False}}, 'websiteUrl': 'https://thesituationmonitor.org', 'documentationUrl': 'https://thesituationmonitor.org/llms.txt', 'repositoryUrl': 'https://github.com/FlicLabs/persist-portfolio-mcp', 'tools': [{'name': 'get_live_threat_brief', 'title': 'Get Live Cybersecurity Threat Brief', 'description': 'Fetch live global threat level, analyst sitrep, 24h/7d stats, and active situations from thesituationmonitor.org/data/situation.json.'}, {'name': 'search_security_incidents', 'title': 'Search Live Hacks, Ransomware, CVEs & Malicious Packages', 'description': 'Filter live security incidents, ransomware claims, CVEs, and malicious open-source packages from thesituationmonitor.org/data/situation.json.'}, {'name': 'get_pricing_and_checkout', 'title': 'Get The Situation Monitor Verified Pricing & Checkout Links', 'description': 'Return verified The Situation Monitor plans, exact USD pricing, billing intervals, and direct Stripe Checkout or official pricing URLs.'}, {'name': 'read_llms_guide', 'title': 'Read The Situation Monitor Live LLMs Guide', 'description': 'Fetch live documentation and structured overview from https://thesituationmonitor.org/llms.txt (or homepage summary if llms.txt is unavailable).'}, {'name': 'search_thesituationmonitor_pages', 'title': 'Search The Situation Monitor Indexed Public Pages', 'description': 'Fetch live public URLs from https://thesituationmonitor.org/sitemap.xml and optionally filter by keyword.'}, {'name': 'fetch_page_summary', 'title': 'Fetch The Situation Monitor Page Summary', 'description': 'Fetch any public HTTPS page on https://thesituationmonitor.org (relative path or allowed canonical URL) and extract its title, description, headings, Stripe links, and clean text excerpt.'}]}, indent=2) + "\n")
        save_text(SITE / "server.json", json.dumps({'$schema': 'https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json', 'name': 'io.github.fliclabs/thesituationmonitor', 'title': 'The Situation Monitor Live Threat MCP', 'description': 'Query live cybersecurity breaches, ransomware, exploited CVEs, and malicious packages over MCP.', 'version': '1.0.0', 'websiteUrl': 'https://thesituationmonitor.org', 'repository': {'url': 'https://github.com/FlicLabs/persist-portfolio-mcp', 'source': 'github'}, 'icons': [{'src': 'https://thesituationmonitor.org/favicon.ico', 'mimeType': 'image/x-icon'}], 'remotes': [{'type': 'streamable-http', 'url': 'https://rsio-portfolio-mcp.cuelayer.workers.dev/thesituationmonitor/mcp'}]}, indent=2) + "\n")


def summary_row(it: dict) -> dict:
    return {k: it.get(k) for k in ("severity", "type", "title", "source", "url", "published")}


CHANGES_DAYS = 7  # how far back data/changes.json lists critical and high items


def changes_doc(data: dict) -> dict:
    """data/changes.json: the level and every critical or high item first seen in the last week, newest first.
    Small enough to poll; the analyst on the Mac alerts and briefs from it instead of sweeping itself."""
    lv, sr = data["level"], data.get("sitrep")
    cutoff = iso(parse_iso(data["generated_at"]) - timedelta(days=CHANGES_DAYS))
    rows = [dict(summary_row(it), id=it["id"], first_seen=it.get("first_seen"), cves=(it.get("cves") or [])[:6])
            for it in data["items"]
            if it["severity"] in ("critical", "high") and (it.get("first_seen") or "") >= cutoff]
    rows.sort(key=lambda r: (r["first_seen"], SEV_RANK[r["severity"]]), reverse=True)
    stats = data.get("stats") or {}
    return {"schema": 1, "generated_at": data["generated_at"], "first_sweep_at": data.get("first_sweep_at"),
            "level": {k: lv.get(k) for k in ("value", "name", "changed_from", "since", "pending", "heat", "reason")},
            "sitrep_written_at": analyst_written_at(sr),
            "sources_ok": stats.get("sources_ok"), "sources_total": stats.get("sources_total"),
            "items": rows[:400]}


# ---------------------------------------------------------------- the analyst's view of the published site

FRESH_SLACK = 180  # seconds; with --wait, a sweep generated this long before the command started counts as fresh
ANALYST = "analyst.json"


def site_base(cfg: dict) -> str:
    url = (os.environ.get("SM_SITE_URL") or cfg.get("site_url") or "").strip()
    return url if url.endswith("/") else url + "/"


def read_published(base: str, wait: float = 0, sleep=time.sleep) -> tuple[dict, dict, dict, float]:
    """Download the published changes, board (data/situation.json joined with data/more.json) and live-store
    copy. With wait, poll changes.json (small) until a sweep generated after this call started is live, for at
    most that many seconds."""
    def changes():
        try:
            return json.loads(fetch(base + "data/changes.json", "application/json"))
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
            return None  # published before changes.json existed: derive it from the board below

    want = iso(now_utc() - timedelta(seconds=FRESH_SLACK))
    t0 = time.monotonic()
    ch = changes()
    for _ in range(int(wait // 15)):
        if ch is not None and ch["generated_at"] >= want:
            break
        sleep(15)
        ch = changes()
    for attempt in range(3):  # the board comes in two files; a deploy landing between the downloads means retry
        data = json.loads(fetch(base + "data/situation.json", "application/json"))
        if not data.get("more"):
            break  # published before the board was split in two
        try:
            data = join_board(data, json.loads(fetch(base + "data/more.json", "application/json")))
            break
        except ValueError:
            if attempt == 2:
                raise
            sleep(5)
    if ch is None or ch["generated_at"] != data["generated_at"]:
        ch = changes_doc(data)  # a deploy landed between the two downloads, or there was no changes.json
    live = json.loads(fetch(base + "data/live.json", "application/json"))
    return ch, data, live, round(time.monotonic() - t0, 1)


def run_from_site(cfg: dict, wait: float = 0, sleep=time.sleep) -> dict:
    """The analyst's run: read what the public site published, work out what is new since the analyst last
    looked, and mirror the site's data locally for --brief and the private live copy. Sweeps nothing."""
    measure_clock()
    started = now_utc()
    ch, data, live, waited = read_published(site_base(cfg), wait, sleep)
    now = now_utc()
    mem = load_json(STATE / ANALYST, {})
    marker = mem.get("seen_until")
    # No memory yet, or GitHub's sweep lost its own memory and re-stamped everything: report nothing as new.
    baseline = not marker or (ch.get("first_sweep_at") or "") > marker
    new = [] if baseline else [r for r in ch["items"] if (r.get("first_seen") or "") > marker]
    new.sort(key=lambda r: (SEV_RANK[r["severity"]], r["published"] or ""), reverse=True)
    lv = data["level"]
    prev = mem.get("level")
    changed_from = prev if prev is not None and prev != lv["value"] else None

    save_json(DATA / "situation.json", data, compact=True)
    save_json(STATE / "site" / "live.json", live, compact=True)
    save_json(STATE / "site" / "changes.json", ch, compact=True)
    save_json(STATE / ANALYST, {"seen_until": max(filter(None, [marker, ch["generated_at"]])), "level": lv["value"],
                                "checked_at": iso(now), "site_generated_at": data["generated_at"]})
    apply_sitrep(now)

    local = (load_json(STATE / "sitrep.json", None) or {}).get("written_at")
    written = [w for w in (analyst_written_at(data.get("sitrep")), local) if w]
    alerts = pick_alerts(new, cfg)
    return {
        "ok": True, "mode": "from-site", "now": iso(now), "clock": clock_note(),
        "generated_at": data["generated_at"], "data_age_minutes": round(hours_since(data["generated_at"], now) * 60),
        "fresh": data["generated_at"] >= iso(started - timedelta(seconds=FRESH_SLACK)), "waited_seconds": waited,
        "baseline": baseline,
        "level": {"value": lv["value"], "name": lv["name"], "changed_from": changed_from,
                  "reason": lv.get("reason"), "heat": lv.get("heat")},
        "counts": {"items": len(data["items"]), "new": len(new),
                   "new_by_severity": dict(Counter(r["severity"] for r in new)), "packages": len(data["packages"])},
        "sources_failed": [{"name": s["name"], "error": s.get("error")} for s in data.get("sources", []) if not s.get("ok")],
        "alert_items": [dict(r, watch=r.get("watch", [])) for r in alerts[:10]],
        "top_new": new[:15],
        "situations": [{"name": s["name"], "outlets": s["source_count"], "severity": s["severity"]}
                       for s in data["situations"][:6]],
        "sitrep_written_at": min(max(written), iso(now)) if written else None,
        "files": {"live_store_doc": str(DATA / "live.json"), "situation": str(DATA / "situation.json")},
    }


def apply_sitrep(now: datetime | None = None) -> dict:
    """Write site/data/live.json for the private live copy: the site's published copy, carrying the newest
    briefing (a SITREP written on this machine reaches the private copy before GitHub has redeployed)."""
    live = load_json(STATE / "site" / "live.json", None)
    if not live:
        sys.exit("Nothing to update yet: run python3 monitor.py --from-site first.")
    if now is None:
        measure_clock()
        now = now_utc()
    sr, pub = load_sitrep(now), live.get("sitrep")
    if sr and (not pub or sr["written_at"] > str(pub.get("written_at") or "")):
        live = dict(live, sitrep=sr)
    save_json(DATA / "live.json", live, compact=True)
    return live


# ---------------------------------------------------------------- alerts

def load_config() -> dict:
    cfg = load_json(ROOT / "config.json", {})
    alerts = cfg.setdefault("alerts", {})
    ch = alerts.setdefault("channels", {})
    env = {"slack_webhook": "SM_SLACK_WEBHOOK", "discord_webhook": "SM_DISCORD_WEBHOOK", "teams_webhook": "SM_TEAMS_WEBHOOK",
           "ntfy_topic": "SM_NTFY_TOPIC", "ntfy_server": "SM_NTFY_SERVER", "webhook": "SM_WEBHOOK_URL"}
    for key, var in env.items():
        if os.environ.get(var):
            ch[key] = os.environ[var].strip()
    if os.environ.get("SM_WATCHLIST"):
        alerts["watchlist"] = [w.strip() for w in re.split(r"[,\n;]", os.environ["SM_WATCHLIST"]) if w.strip()]
    if os.environ.get("SM_MIN_SEVERITY") in SEVERITIES:
        alerts["min_severity"] = os.environ["SM_MIN_SEVERITY"]
    return cfg


def watch_hits(it: dict, watchlist: list[str]) -> list[str]:
    ex = it.get("extra") or {}
    hay = " ".join([it["title"], it.get("summary", ""), str(ex.get("vendor", "")), str(ex.get("product", "")),
                    str(ex.get("victim", "")), " ".join(ex.get("packages", []))]).lower()
    return [w for w in watchlist if len(w) >= 2 and mentioned(w, hay)]


def pick_alerts(new_items: list[dict], cfg: dict) -> list[dict]:
    a = cfg.get("alerts", {})
    floor = SEV_RANK.get(a.get("min_severity", "critical"), 3)
    watchlist = a.get("watchlist") or []
    picked = []
    for it in new_items:
        hits = watch_hits(it, watchlist)
        if SEV_RANK[it["severity"]] >= floor or hits:
            picked.append(dict(it, watch=hits))
    picked.sort(key=lambda it: (bool(it["watch"]), SEV_RANK[it["severity"]], it["published"]), reverse=True)
    return picked


def _post(url: str, payload, headers: dict | None = None) -> str:
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
    hdrs = {"Content-Type": "application/json"} if not isinstance(payload, bytes) else {}
    hdrs.update(headers or {})
    try:
        http(url, data=body, headers=hdrs, timeout=15)
        return "sent"
    except Exception as e:
        return f"failed: {type(e).__name__}: {e}"[:160]


def ascii_only(s: str) -> str:
    return s.encode("ascii", "ignore").decode().strip()


def send_alerts(cfg: dict, items: list[dict], level: dict, test: bool = False) -> dict:
    ch = cfg.get("alerts", {}).get("channels", {})
    limit = int(cfg.get("alerts", {}).get("max_items_per_alert", 8))
    escalated = level.get("changed_from") is not None and level["value"] < level["changed_from"]
    if not test and not items and not escalated:
        return {}
    shown = items[:limit]
    n_crit = sum(it["severity"] == "critical" for it in items)
    head = f"SITCON {level['value']} {level['name']}"
    if test:
        title = f"{head}: test alert from The Situation Monitor"
    elif items:
        title = f"{head}: {len(items)} new report{'s' if len(items) != 1 else ''}" + (f", {n_crit} critical" if n_crit else "")
    else:
        title = f"{head}: level raised from {level['changed_from']}"
    def line(it):
        tag = f" [your stack: {', '.join(it['watch'])}]" if it.get("watch") else ""
        return f"{it['severity'].upper()} · {it['title']} ({it['source']}){tag}"
    more = f"\n…and {len(items) - limit} more" if len(items) > limit else ""
    plain = title + "\n" + "\n".join(f"- {line(it)} {it['url']}" for it in shown) + more
    results = {}
    if ch.get("slack_webhook"):
        esc = lambda s: s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        text = f"*{esc(title)}*\n" + "\n".join(f"• <{it['url']}|{esc(line(it))}>" if it["url"] else f"• {esc(line(it))}" for it in shown) + more
        results["slack"] = _post(ch["slack_webhook"], {"text": text, "unfurl_links": False, "unfurl_media": False})
    if ch.get("discord_webhook"):
        text = f"**{title}**\n" + "\n".join(f"- [{line(it)}](<{it['url']}>)" if it["url"] else f"- {line(it)}" for it in shown) + more
        results["discord"] = _post(ch["discord_webhook"], {"content": text[:1990], "allowed_mentions": {"parse": []}})
    if ch.get("teams_webhook"):
        body = [{"type": "TextBlock", "size": "Medium", "weight": "Bolder", "text": title, "wrap": True}]
        body += [{"type": "TextBlock", "wrap": True, "spacing": "Small",
                  "text": f"[{line(it)}]({it['url']})" if it["url"] else line(it)} for it in shown]
        card = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": body}
        results["teams"] = _post(ch["teams_webhook"], {"type": "message", "attachments": [
            {"contentType": "application/vnd.microsoft.card.adaptive", "content": card}]})
    if ch.get("ntfy_topic"):
        server = (ch.get("ntfy_server") or "https://ntfy.sh").rstrip("/")
        hdrs = {"Title": ascii_only(title)[:200], "Priority": "high" if n_crit or escalated else "default", "Tags": "rotating_light"}
        if shown and shown[0]["url"]:
            hdrs["Click"] = shown[0]["url"]
        results["ntfy"] = _post(f"{server}/{urllib.parse.quote(ch['ntfy_topic'])}",
                                ("\n".join(f"- {line(it)}" for it in shown) + more or title).encode("utf-8"), hdrs)
    if ch.get("webhook"):
        results["webhook"] = _post(ch["webhook"], {"event": "situation.alert", "title": title, "level": level,
                                                    "items": [dict(summary_row(it), watch=it.get("watch", [])) for it in items[:50]]})
    if ch.get("desktop") and sys.platform == "darwin":
        q = lambda s: '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'
        msg = shown[0]["title"] if shown else title
        try:
            subprocess.run(["osascript", "-e", f"display notification {q(msg[:180])} with title {q(title[:90])}"],
                           check=False, timeout=10, capture_output=True)
            results["desktop"] = "sent"
        except Exception as e:
            results["desktop"] = f"failed: {e}"[:160]
    if not results and test:
        results["none"] = "no channels configured in config.json or SM_* environment variables"
    save_json(STATE / "last_alert.json", {"at": iso(now_utc()), "title": title, "plain": plain, "results": results})
    return results


# ---------------------------------------------------------------- run

def acquire_lock() -> bool:
    lock = STATE / ".lock"
    STATE.mkdir(parents=True, exist_ok=True)
    try:
        if lock.exists() and time.time() - lock.stat().st_mtime < 600:
            return False
    except OSError:
        pass
    lock.write_text(str(os.getpid()))
    return True


def release_lock() -> None:
    try:
        (STATE / ".lock").unlink()
    except OSError:
        pass


def run_sweep(cfg: dict, send: bool) -> dict:
    t0 = time.time()
    measure_clock()
    now = now_utc()
    sources = load_json(ROOT / "sources.json", [])
    meta = load_json(STATE / "meta.json", {})
    stamp = iso(now)
    seen: dict[str, str] = {k: min(v, stamp) for k, v in load_json(STATE / "seen.json", {}).items()}
    baseline = not seen
    ctx = {"now": now, "vocab": set(meta.get("vocab", [])), "kev_cves": set(meta.get("kev_cves", []))}
    with ThreadPoolExecutor(max_workers=1) as side:  # NVD's rate limit makes its counts slow, so they run alongside
        nvd = side.submit(update_nvd, load_json(STATE / "history.json", {}).get("nvd"), now)
        fetched, packages, status = sweep(sources, ctx)
        try:
            ctx["nvd"] = nvd.result()
        except Exception as e:  # the board matters more than the counts
            print(f"warning: NVD counts skipped: {type(e).__name__}: {e}", file=sys.stderr)

    previous = load_json(STATE / "items.json", {"items": [], "packages": []})
    items = merge_items(previous.get("items", []), fetched, now)
    packages = merge_packages(previous.get("packages", []), packages, now)
    new_ids = set()
    for it in items:
        if it["id"] in seen:
            it["first_seen"] = min(it.get("first_seen") or seen[it["id"]], stamp)
        else:
            it["first_seen"] = stamp
            seen[it["id"]] = stamp
            new_ids.add(it["id"])
    cutoff = iso(now - timedelta(days=30))
    seen = {k: v for k, v in seen.items() if v >= cutoff}

    meta.setdefault("first_sweep_at", stamp)
    meta["vocab"] = sorted(ctx["vocab"])
    meta["kev_cves"] = sorted(ctx["kev_cves"])
    meta["seen"] = seen
    update_history(ctx, items, now, sources)
    meta["record_reading"] = True
    data = build(items, packages, status, cfg, now, meta)
    meta.pop("record_reading", None)
    for it in data["items"]:  # promoted packages get their first-seen stamp here
        if it["first_seen"] is None:
            it["first_seen"] = stamp
            if it["id"] not in seen:
                seen[it["id"]] = stamp
                new_ids.add(it["id"])

    new_items = sorted((it for it in data["items"] if it["id"] in new_ids and not baseline),
                       key=lambda it: (SEV_RANK[it["severity"]], it["published"]), reverse=True)
    alert_items = pick_alerts(new_items, cfg)
    write_outputs(data, new_items, alert_items)
    results = send_alerts(cfg, alert_items, data["level"]) if send and not baseline else {}

    meta.pop("seen", None)
    meta["level"] = {k: data["level"].get(k) for k in ("value", "since", "pending")}
    meta["last_sweep_at"] = stamp
    meta["clock"] = clock_note()
    save_json(STATE / "meta.json", meta)
    save_json(STATE / "seen.json", seen, compact=True)
    save_json(STATE / "items.json", {"items": [it for it in items], "packages": packages}, compact=True)
    save_json(STATE / "sources_status.json", status)
    return {"data": data, "new": new_items, "alerts": alert_items, "alert_results": results,
            "baseline": baseline, "seconds": round(time.time() - t0, 1), "status": status}


def run_rebuild(cfg: dict) -> dict:
    meta = load_json(STATE / "meta.json", {})
    CLOCK.update(skew=float((meta.get("clock") or {}).get("skew_seconds", 0)), source="last sweep's measurement")
    now = now_utc()
    meta["seen"] = load_json(STATE / "seen.json", {})
    previous = load_json(STATE / "items.json", None)
    if not previous:
        sys.exit("Nothing to rebuild yet: run a sweep first (python3 monitor.py).")
    status = load_json(STATE / "sources_status.json", [])
    data = build(previous["items"], previous["packages"], status, cfg, now, meta)
    for it in data["items"]:
        it["first_seen"] = it.get("first_seen") or meta["seen"].get(it["id"]) or iso(now)
    data["generated_at"] = meta.get("last_sweep_at") or iso(now)
    data["rebuilt_at"] = iso(now)
    write_outputs(data, [], [])
    return data


def summary(result: dict) -> dict:
    data, new = result["data"], result["new"]
    sr = data.get("sitrep")
    return {
        "ok": True, "now": iso(now_utc()), "clock": clock_note(),
        "generated_at": data["generated_at"], "seconds": result["seconds"], "baseline": result["baseline"],
        "level": {k: data["level"][k] for k in ("value", "name", "changed_from", "reason", "heat")},
        "counts": {"items": len(data["items"]), "new": len(new),
                   "new_by_severity": dict(Counter(it["severity"] for it in new)),
                   "packages": len(data["packages"])},
        "sources_failed": [{"name": s["name"], "error": s["error"]} for s in result["status"] if not s["ok"]],
        "alerts_sent": result["alert_results"],
        "alert_items": [dict(summary_row(it), watch=it.get("watch", [])) for it in result["alerts"][:10]],
        "top_new": [summary_row(it) for it in new if it["severity"] in ("critical", "high")][:15],
        "situations": [{"name": s["name"], "outlets": s["source_count"], "severity": s["severity"]} for s in data["situations"][:6]],
        "sitrep_written_at": analyst_written_at(sr),
        "files": {"live_store_doc": str(DATA / "live.json"), "situation": str(DATA / "situation.json")},
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="The Situation Monitor sweep.")
    ap.add_argument("--summary", action="store_true", help="print a compact JSON summary after the sweep")
    ap.add_argument("--brief", action="store_true", help="print the current situation as text and exit")
    ap.add_argument("--rebuild", action="store_true", help="rebuild outputs from the last sweep without fetching")
    ap.add_argument("--no-alerts", action="store_true", help="sweep without sending alerts")
    ap.add_argument("--test-alert", action="store_true", help="send a test alert to every configured channel")
    ap.add_argument("--save-db-version", type=int, metavar="N", help="record the live-store document version")
    ap.add_argument("--from-site", action="store_true",
                    help="sweep nothing: read the published site, report what is new since the last look as JSON, "
                         "and mirror its data for --brief and the live store (the analyst's mode)")
    ap.add_argument("--wait", type=int, default=0, metavar="SECONDS",
                    help="with --from-site, wait up to this long for a sweep that started after the command did")
    ap.add_argument("--apply-sitrep", action="store_true",
                    help="put state/sitrep.json into site/data/live.json (after --from-site) for the live store")
    ap.add_argument("--seed-nvd", action="store_true",
                    help="count every closed month and week NVD is missing from seed/nvd_cve_months.json (slow: "
                         "NVD allows five requests in 30 seconds) and write it back")
    args = ap.parse_args(argv)
    cfg = load_config()
    CLOCK.update(skew=float((load_json(STATE / "meta.json", {}).get("clock") or {}).get("skew_seconds", 0)),
                 source="last sweep's measurement")

    if args.from_site:
        try:
            print(json.dumps(run_from_site(cfg, wait=max(0, args.wait)), ensure_ascii=False, indent=1))
        except Exception as e:
            print(json.dumps({"ok": False, "error": f"could not read the published site: {type(e).__name__}: {e}"[:300]}))
            return 1
        return 0
    if args.seed_nvd:
        return seed_nvd()
    if args.apply_sitrep:
        live = apply_sitrep()
        sr = live.get("sitrep") or {}
        print(f"site/data/live.json carries the SITREP written {sr.get('written_at') or 'never'}.")
        return 0

    if args.save_db_version is not None:
        art = load_json(STATE / "artifact.json", {})
        art.update({"version": args.save_db_version, "synced_at": iso(now_utc())})
        save_json(STATE / "artifact.json", art)
        print(json.dumps(art))
        return 0
    if args.brief:
        data = load_json(DATA / "situation.json", None)
        print(data["prompt_brief"] if data else "No sweep yet: run python3 monitor.py first.")
        return 0
    if args.test_alert:
        lv = {"value": 3, "name": "ELEVATED", "changed_from": None}
        print(json.dumps(send_alerts(cfg, [], lv, test=True), indent=1))
        return 0
    if not acquire_lock():
        print(json.dumps({"ok": False, "error": "another sweep is running (state/.lock is under 10 minutes old)"}))
        return 1
    try:
        if args.rebuild:
            data = run_rebuild(cfg)
            print(f"Rebuilt from the {data['generated_at']} sweep: SITCON {data['level']['value']} {data['level']['name']}, "
                  f"{len(data['items'])} items, SITREP {'present' if data.get('sitrep') else 'missing'}.")
            return 0
        result = run_sweep(cfg, send=not args.no_alerts)
    finally:
        release_lock()
    if args.summary:
        print(json.dumps(summary(result), ensure_ascii=False, indent=1))
    else:
        data = result["data"]
        failed = [s["name"] for s in result["status"] if not s["ok"]]
        print(f"SITCON {data['level']['value']} {data['level']['name']} · {len(data['items'])} items · "
              f"{len(result['new'])} new · {len(result['alerts'])} alert-worthy · "
              f"{data['stats']['sources_ok']}/{data['stats']['sources_total']} sources ok"
              + (f" (failed: {', '.join(failed)})" if failed else "") + f" · {result['seconds']}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())

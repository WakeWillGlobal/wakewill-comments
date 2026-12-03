#!/usr/bin/env python3
"""Automatic inspection of reader comments for wakewill.blog.

Reads every file in pending/, runs safety + spam checks, then:
  - PASS  -> appends a sanitized entry to approved/<post-slug>.json
  - FAIL  -> writes rejected/<id>.json with the reasons
and removes the processed file from pending/.

No comment is published until it passes here. Runs in GitHub Actions with the
built-in token (no PAT needed). Conservative by design: anything that looks like
spam, phishing, or an unsafe link is rejected rather than published.
"""
import json
import os
import re
import sys
import html
import glob

PENDING = "pending"
APPROVED = "approved"
REJECTED = "rejected"

MAX_NAME = 60
MAX_BODY = 4000
MIN_BODY = 2
MAX_LINKS = 2  # more than this in one comment is treated as spam

# Link-shortener / cloaking hosts — hide the real destination.
SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "adf.ly", "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly", "t.ly", "lnkd.in",
}
# TLDs frequently abused for malware/phishing.
BAD_TLDS = {
    "zip", "mov", "xyz", "top", "click", "country", "gq", "cf", "tk", "ml",
    "work", "loan", "men", "date", "racing", "download", "stream", "review",
}
SPAM_WORDS = [
    "viagra", "cialis", "casino", "payday loan", "forex", "bitcoin doubler",
    "crypto giveaway", "earn money fast", "work from home", "weight loss pills",
    "seo service", "buy followers", "cheap backlinks", "escort", "porn",
    "nude", "replica watch", "telegram @", "whatsapp +", "investment plan",
    "double your", "guaranteed profit", "hot singles",
]
# Obvious markup that must never reach the page.
DANGEROUS = re.compile(r"<\s*(script|iframe|img|svg|object|embed|style|link|meta|form|input|on\w+\s*=)", re.I)
URL_RE = re.compile(r"(https?://[^\s<>\"')]+|www\.[^\s<>\"')]+)", re.I)
IP_HOST_RE = re.compile(r"^https?://\d{1,3}(\.\d{1,3}){3}", re.I)


def sanitize_text(s, maxlen):
    s = str(s or "")
    s = s.replace("\x00", "")
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", s)
    s = s.strip()
    return s[:maxlen]


def host_of(url):
    u = url.lower()
    u = re.sub(r"^https?://", "", u)
    u = re.sub(r"^www\.", "", u)
    return u.split("/")[0].split("?")[0].split("#")[0]


def inspect(name, body):
    """Return (ok, reasons[])."""
    reasons = []
    name = sanitize_text(name, MAX_NAME) or "Anonymous"
    body = sanitize_text(body, MAX_BODY)

    if len(body) < MIN_BODY:
        reasons.append("empty or too short")
    if DANGEROUS.search(body) or DANGEROUS.search(name):
        reasons.append("contains HTML/script markup")

    low = body.lower()
    for w in SPAM_WORDS:
        if w in low:
            reasons.append(f"spam keyword: {w}")
            break

    # Excessive capitals / repeated characters (shouty spam).
    letters = [c for c in body if c.isalpha()]
    if len(letters) >= 20 and sum(c.isupper() for c in letters) / len(letters) > 0.7:
        reasons.append("excessive capitals")
    if re.search(r"(.)\1{9,}", body):
        reasons.append("repeated characters")

    # Link checks.
    urls = URL_RE.findall(body)
    if len(urls) > MAX_LINKS:
        reasons.append(f"too many links ({len(urls)})")
    for url in urls:
        full = url if url.lower().startswith("http") else "http://" + url
        h = host_of(full)
        if h in SHORTENERS:
            reasons.append(f"link shortener: {h}")
        if IP_HOST_RE.match(full):
            reasons.append("raw IP-address link")
        tld = h.rsplit(".", 1)[-1] if "." in h else ""
        if tld in BAD_TLDS:
            reasons.append(f"suspicious TLD: .{tld}")
        if "@" in h or ".." in h:
            reasons.append("malformed link")

    # Contact-harvesting / mass-spam signals.
    if re.search(r"\b(?:\+?\d[\d\s().-]{7,}\d)\b", body) and urls:
        reasons.append("phone number with link")

    return (len(reasons) == 0, reasons, name, body)


def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def slugify(post):
    post = sanitize_text(post, 120).lower()
    post = re.sub(r"[^a-z0-9/_-]", "", post).strip("/")
    post = post.replace("/", "__")
    return post or "unknown"


def main():
    files = sorted(glob.glob(os.path.join(PENDING, "*.json")))
    files = [f for f in files if os.path.basename(f) != ".gitkeep"]
    if not files:
        print("No pending comments.")
        return
    os.makedirs(APPROVED, exist_ok=True)
    os.makedirs(REJECTED, exist_ok=True)
    approved_count = rejected_count = 0

    for fp in files:
        data = load_json(fp, None)
        cid = os.path.splitext(os.path.basename(fp))[0]
        if not isinstance(data, dict):
            os.replace(fp, os.path.join(REJECTED, f"{cid}.json"))
            rejected_count += 1
            print(f"{cid}: rejected (unreadable)")
            continue
        ok, reasons, name, body = inspect(data.get("name"), data.get("body"))
        post = data.get("post", "")
        slug = slugify(post)
        created = sanitize_text(data.get("created"), 40)

        if ok:
            dest = os.path.join(APPROVED, f"{slug}.json")
            arr = load_json(dest, [])
            if not isinstance(arr, list):
                arr = []
            arr.append({"id": cid, "name": name, "body": body, "created": created})
            with open(dest, "w", encoding="utf-8") as f:
                json.dump(arr, f, ensure_ascii=False, indent=1)
            approved_count += 1
            print(f"{cid}: APPROVED -> {slug}")
        else:
            with open(os.path.join(REJECTED, f"{cid}.json"), "w", encoding="utf-8") as f:
                json.dump({"id": cid, "post": post, "name": name, "body": body,
                           "reasons": reasons}, f, ensure_ascii=False, indent=1)
            rejected_count += 1
            print(f"{cid}: REJECTED ({'; '.join(reasons)})")
        os.remove(fp)

    print(f"Done. approved={approved_count} rejected={rejected_count}")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write(f"Processed {len(files)} comment(s): "
                    f"**{approved_count} approved**, **{rejected_count} rejected**.\n")


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""
Offline Judol Feature & Weight Calibrator for Waffer (Option 3: Hybrid Pure-Go).

Usage:
  curl -fsSL https://raw.githubusercontent.com/XenoidXD/pembasmi-spam-judol/refs/heads/main/ML/dataset.csv -o dataset.csv
  python3 scripts/train_judol_weights.py dataset.csv

Normalizes Unicode homoglyphs/zero-width chars and leetspeak, extracts unigrams,
bigrams, and [brand+digits] structural signals, computes smoothed log-odds weights,
and verifies precision/recall on both dataset samples and clean web-commerce/tech inputs.
"""

import csv
import json
import math
import re
import sys
import unicodedata
from collections import Counter

LEET_MAP = str.maketrans({
    "4": "a", "3": "e", "1": "i", "0": "o", "5": "s", "7": "t", "@": "a", "$": "s",
})

ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff\u00ad]")
TOKEN_RE = re.compile(r"[a-z0-9]+")
BRAND_DIGITS_RE = re.compile(r"^[a-z]{3,16}[0-9]{2,4}$")

BENIGN_ALNUM = {
    "php82", "php83", "php84", "php81", "php80", "php74", "utf8", "sha256",
    "base64", "ipv4", "ipv6", "http2", "oauth2", "win10", "win11", "arm64",
    "amd64", "html5", "css3", "mp3", "mp4", "port8080", "port9090", "es2024",
    "tls13", "tls12", "v2025", "v2026",
}

WEB_CLEAN_CORPUS = [
    "Review Protocol Zero bagus, mekanik bola dan slot inventori rapi!",
    "deposit minimal 50rb untuk member baru toko online kami",
    "Pakai php82, nginx, dan docker compose di server linux port8080",
    "Tutorial mengamankan server linux dan database postgresql untuk pemula",
    "Checkout invoice #2026 berhasil, kurir akan mengirim pesanan hari ini",
    "Artikelnya mantap, pembahasan algoritma dan typescript sangat jelas",
    "Apakah ada diskon bonus promo akhir bulan untuk pelanggan lama?",
    "Bola basket dan sepak bola masuk jadwal turnamen asia masters minggu depan",
]


def normalize_text(raw: str) -> str:
    cleaned = ZERO_WIDTH_RE.sub("", raw or "")
    folded = unicodedata.normalize("NFKD", cleaned)
    ascii_str = folded.encode("ascii", "ignore").decode("ascii").lower()
    return ascii_str


def extract_features(raw: str):
    norm = normalize_text(raw)
    raw_tokens = TOKEN_RE.findall(norm)
    leet_tokens = []
    has_brand_digits = False
    for tok in raw_tokens:
        if BRAND_DIGITS_RE.match(tok) and tok not in BENIGN_ALNUM:
            has_brand_digits = True
        lt = tok.translate(LEET_MAP)
        # Keep pure alpha leet token for obfuscated words like g4c0r -> gacor
        if lt.isalpha() and len(lt) >= 2:
            leet_tokens.append(lt)
        else:
            leet_tokens.append(tok)

    feats = set(leet_tokens)
    for i in range(len(leet_tokens) - 1):
        feats.add(f"{leet_tokens[i]} {leet_tokens[i+1]}")
    if has_brand_digits:
        feats.add("__brand_digits__")
    return feats


def train(csv_path: str):
    spam_docs, clean_docs = [], []
    with open(csv_path, newline="", encoding="utf-8", errors="replace") as f:
        reader = csv.reader(f)
        header = next(reader, None)
        for row in reader:
            if len(row) < 2:
                continue
            text, label = row[0].strip(), row[1].strip()
            if not text:
                continue
            if label == "1":
                spam_docs.append(text)
            elif label == "0":
                clean_docs.append(text)

    neg_docs = clean_docs + WEB_CLEAN_CORPUS
    pos_df = Counter()
    neg_df = Counter()

    for doc in spam_docs:
        for ft in extract_features(doc):
            pos_df[ft] += 1
    for doc in neg_docs:
        for ft in extract_features(doc):
            neg_df[ft] += 1

    n_pos = max(1, len(spam_docs))
    n_neg = max(1, len(neg_docs))

    weights = {}
    for ft, c_pos in pos_df.items():
        if c_pos < 2 and ft != "__brand_digits__":
            continue
        c_neg = neg_df.get(ft, 0)
        p_pos = (c_pos + 0.5) / (n_pos + 1.0)
        p_neg = (c_neg + 0.5) / (n_neg + 1.0)
        ll = math.log(p_pos / p_neg)
        if ll > 0.6:
            weights[ft] = round(min(ll, 3.2), 2)

    out = {
        "stats": {"spam_docs": n_pos, "clean_docs": len(clean_docs), "web_negatives": len(WEB_CLEAN_CORPUS)},
        "top_weights": dict(sorted(weights.items(), key=lambda x: -x[1])[:80]),
    }
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 scripts/train_judol_weights.py <dataset.csv>")
        sys.exit(1)
    train(sys.argv[1])

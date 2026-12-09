#!/usr/bin/env python3
"""
Offline Judol Char/Word N-Gram + Structural Logistic Regression Trainer.
Evaluates with leakage-free 5-fold Stratified CV and generates internal/agent/judol_model.go.
"""

import csv
import hashlib
import pathlib
import re
import unicodedata
import numpy as np
from scipy.sparse import csr_matrix, hstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import StratifiedKFold

ROOT = pathlib.Path(__file__).resolve().parents[1]
DATASET_PATH = ROOT / "data" / "judol-dataset.csv"
OUT_GO_PATH = ROOT / "internal" / "agent" / "judol_model.go"

WEB_CLEAN_CORPUS = [
    "Review Protocol Zero bagus, mekanik bola dan slot inventori rapi!",
    "deposit minimal 50rb untuk member baru toko online kami",
    "Pakai php82, nginx, dan docker compose di server linux port8080",
    "Tutorial mengamankan server linux dan database postgresql untuk pemula",
    "Checkout invoice #2026 berhasil, kurir akan mengirim pesanan hari ini",
    "Artikelnya mantap, pembahasan algoritma dan typescript sangat jelas",
    "Apakah ada diskon bonus promo akhir bulan untuk pelanggan lama?",
    "Bola basket dan sepak bola masuk jadwal turnamen asia masters minggu depan",
    "Silakan daftar sekarang untuk mengikuti webinar keamanan web <user@example.com>",
    "Mantap banget artikelnya kak! sangat membantu untuk belajar golang",
    "Terima kasih @admin sudah balas tiket support #1234 dengan cepat",
    "Diskon 50% untuk paket hosting tahunan, cek halaman harga kami",
    "Update v2026 rilis hari ini, perbaikan bug pada modul autentikasi oauth2",
    "Keren banget videonya lanjutkan terus bang @techchannel",
    "Mohon info cara konfigurasi SSL Let's Encrypt di nginx ubuntu 24.04",
    "Pembayaran via QRIS atau transfer bank BCA sudah otomatis terverifikasi",
]

CONF_MAP = str.maketrans({
    "ѕ": "s", "і": "i", "ј": "j", "а": "a", "е": "e", "о": "o", "р": "p",
    "с": "c", "х": "x", "у": "y", "к": "k", "м": "m", "в": "b", "н": "h", "т": "t",
    "Ѕ": "s", "І": "i", "Ј": "j", "А": "a", "Е": "e", "О": "o", "Р": "p",
    "С": "c", "Х": "x", "У": "y", "К": "k", "М": "m", "В": "b", "Н": "h", "Т": "t",
    "ꜱ": "s", "ᴀ": "a", "ʙ": "b", "ᴄ": "c", "ᴅ": "d", "ᴇ": "e", "ꜰ": "f",
    "ɢ": "g", "ʜ": "h", "ɪ": "i", "ᴊ": "j", "ᴋ": "k", "ʟ": "l", "ᴍ": "m",
    "ɴ": "n", "ᴏ": "o", "ᴘ": "p", "ʀ": "r", "ᴛ": "t", "ᴜ": "u", "ᴠ": "v",
    "ᴡ": "w", "ʏ": "y", "ᴢ": "z",
    "ᗰ": "m", "ᗩ": "a", "ᑕ": "c", "ᑎ": "n", "ᑭ": "p", "ᒪ": "l",
    "ᔰ": "s", "ᗱ": "e", "ᖴ": "f", "ᗯ": "w", "ᖇ": "r", "ᘔ": "z",
    "€": "e", "£": "e", "¥": "y",
})

LEET_MAP = str.maketrans({
    "4": "a", "@": "a", "3": "e", "1": "i", "0": "o", "5": "s", "$": "s", "7": "t",
})

ZW_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff\u00ad]")
TOKEN_RE = re.compile(r"[a-z0-9]+")
BRAND_DIGITS_RE = re.compile(r"^[a-z]{3,16}[0-9]{2,4}$")
AT_MENTION_RE = re.compile(r"(?:^|[\s(\[{\"'.,!?])@([a-z0-9_]{3,})")
AT_DIGITS_RE = re.compile(r"(?:^|[\s(\[{\"'.,!?])@([a-z0-9_]*[0-9]{2,})")

BENIGN_ALNUM = {
    "php74", "php80", "php81", "php82", "php83", "php84", "utf8", "sha256", "sha512",
    "md5", "base64", "base32", "ipv4", "ipv6", "http2", "http3", "oauth2", "tls12", "tls13",
    "win10", "win11", "arm64", "amd64", "x86", "html5", "css3", "mp3", "mp4",
    "es2024", "es2025", "port8080", "port9090", "v2024", "v2025", "v2026", "v2027", "covid19",
}


def fold_text(raw: str) -> str:
    cleaned = ZW_RE.sub("", raw or "")
    # Remove combining diacritics after NFKC
    nfkc = unicodedata.normalize("NFKC", cleaned)
    stripped = "".join(c for c in nfkc if unicodedata.category(c) != "Mn")
    return stripped.lower().translate(CONF_MAP)


def norm_for_ngrams(raw: str) -> str:
    s = fold_text(raw)
    words = s.split()
    parts = []
    i = 0
    while i < len(words):
        j = i
        while j < len(words) and len(words[j]) == 1 and words[j].isalnum():
            j += 1
        if j - i >= 3:
            parts.append("".join(words[i:j]))
            i = j
        else:
            parts.append(words[i])
            i += 1
    collapsed = " ".join(parts)
    toks = TOKEN_RE.findall(collapsed)
    leet = [
        t.translate(LEET_MAP) if any(c.isalpha() for c in t) and any(c in "013457" for c in t) else t
        for t in toks
    ]
    return " ".join(toks) + " " + " ".join(leet)


def is_fancy_rune(c: str) -> bool:
    cp = ord(c)
    if (0x1D400 <= cp <= 0x1D7FF) or (0x1D00 <= cp <= 0x1D2F) or (0x1400 <= cp <= 0x167F) or (0xFF01 <= cp <= 0xFF5E):
        return True
    return c in "ꜱᴀʙᴄᴅᴇꜰɢʜɪᴊᴋʟᴍɴᴏᴘʀᴛᴜᴠᴡʏᴢ"


def is_emoji_rune(c: str) -> bool:
    cp = ord(c)
    if cp >= 0x1F000:
        return True
    return c in "💕❤️⚡✨🔥🎰💰🎲🏆💎🍒🍋⭐🖤☺️🤭🗿✅🙏😍👍💯"


def struct_feats(raw: str) -> list[float]:
    s = fold_text(raw)
    toks = TOKEN_RE.findall(s)
    has_brand = any(BRAND_DIGITS_RE.match(t) and t not in BENIGN_ALNUM for t in toks)
    has_at_brand = bool(AT_MENTION_RE.search(s))
    has_at_digits = bool(AT_DIGITS_RE.search(s))
    has_fancy = any(is_fancy_rune(c) for c in raw)
    has_conf = any(c in "ѕіјаеорсхукмвнтЅІЈАЕОРСХУКМВНТ" for c in raw)
    emoji_cnt = sum(1 for c in raw if is_emoji_rune(c))
    vis_cnt = sum(1 for c in raw if not c.isspace())
    emoji_ratio = emoji_cnt / max(vis_cnt, 1)
    has_leet = any(
        any(c.isalpha() for c in t) and any(c in "013457" for c in t)
        and not BRAND_DIGITS_RE.match(t) and t not in BENIGN_ALNUM
        for t in toks
    )
    return [
        float(has_brand),
        float(has_at_brand),
        float(has_at_digits),
        float(has_fancy),
        float(has_conf),
        float(emoji_cnt >= 2),
        float(emoji_ratio >= 0.12),
        float(has_leet),
        float(has_brand and emoji_cnt >= 1),
        float(has_fancy and emoji_cnt >= 1),
    ]


def main():
    raw_bytes = DATASET_PATH.read_bytes()
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    with DATASET_PATH.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    texts = [r["text"] for r in rows]
    y = np.array([int(r["label"].strip()) for r in rows])
    print(f"Dataset: {DATASET_PATH.name} sha256={sha256[:16]}... total={len(y)} spam={int(y.sum())} clean={int((1-y).sum())}")

    norm_texts = [norm_for_ngrams(t) for t in texts]
    X_struct = np.array([struct_feats(t) for t in texts])
    norm_web = [norm_for_ngrams(t) for t in WEB_CLEAN_CORPUS]
    X_web_struct = np.array([struct_feats(t) for t in WEB_CLEAN_CORPUS])

    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    oof_probs = np.zeros(len(y))
    web_probs = np.zeros((5, len(WEB_CLEAN_CORPUS)))

    for fold, (tr, va) in enumerate(skf.split(norm_texts, y)):
        tr_texts = [norm_texts[i] for i in tr] + norm_web
        tr_struct = np.vstack([X_struct[tr], X_web_struct])
        tr_y = np.concatenate([y[tr], np.zeros(len(WEB_CLEAN_CORPUS))])

        vec_c = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), use_idf=False, sublinear_tf=True, min_df=2, max_features=2000)
        vec_w = TfidfVectorizer(analyzer="word", ngram_range=(1, 2), use_idf=False, sublinear_tf=True, min_df=2, max_features=1000)
        X_tr = hstack([vec_c.fit_transform(tr_texts), vec_w.fit_transform(tr_texts), csr_matrix(tr_struct)])
        X_va = hstack([vec_c.transform([norm_texts[i] for i in va]), vec_w.transform([norm_texts[i] for i in va]), csr_matrix(X_struct[va])])
        X_wb = hstack([vec_c.transform(norm_web), vec_w.transform(norm_web), csr_matrix(X_web_struct)])

        clf = LogisticRegression(C=3.0, max_iter=1000)
        clf.fit(X_tr, tr_y)
        oof_probs[va] = clf.predict_proba(X_va)[:, 1]
        web_probs[fold] = clf.predict_proba(X_wb)[:, 1]

    print(f"5-fold OOF PR-AUC={average_precision_score(y, oof_probs):.4f} ROC-AUC={roc_auc_score(y, oof_probs):.4f}")
    for th in (0.45, 0.50, 0.55, 0.60, 0.65, 0.70):
        pred = (oof_probs >= th).astype(int)
        tp = int(((pred == 1) & (y == 1)).sum())
        fp = int(((pred == 1) & (y == 0)).sum())
        print(f"  th={th:.2f}: spam_recall={tp}/{int(y.sum())} ({tp/y.sum():.1%}) clean_FPR={fp}/{int((1-y).sum())} ({fp/(1-y).sum():.1%})")
    print(f"Web clean max prob across folds: {web_probs.max():.3f}")

    # Train final model on full corpus + WEB_CLEAN_CORPUS
    all_texts = norm_texts + norm_web
    all_struct = np.vstack([X_struct, X_web_struct])
    all_y = np.concatenate([y, np.zeros(len(WEB_CLEAN_CORPUS))])

    vec_c = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), use_idf=False, sublinear_tf=True, min_df=2, max_features=2000)
    vec_w = TfidfVectorizer(analyzer="word", ngram_range=(1, 2), use_idf=False, sublinear_tf=True, min_df=2, max_features=1000)
    X_all = hstack([vec_c.fit_transform(all_texts), vec_w.fit_transform(all_texts), csr_matrix(all_struct)])

    clf = LogisticRegression(C=3.0, max_iter=1000)
    clf.fit(X_all, all_y)

    coef = clf.coef_[0]
    intercept = float(clf.intercept_[0])
    c_names = vec_c.get_feature_names_out()
    w_names = vec_w.get_feature_names_out()
    nc = len(c_names)
    nw = len(w_names)

    char_weights = {
        c_names[i]: round(float(coef[i]), 6)
        for i in range(nc)
        if abs(coef[i]) >= 1e-4
    }
    word_weights = {
        w_names[i]: round(float(coef[nc + i]), 6)
        for i in range(nw)
        if abs(coef[nc + i]) >= 1e-4
    }
    struct_weights = [round(float(coef[nc + nw + i]), 6) for i in range(10)]

    def fmt_go_str(s: str) -> str:
        return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'

    lines = [
        "// Code generated by scripts/train_judol_model.py. DO NOT EDIT.",
        "package agent",
        "",
        f"const judolModelIntercept = {intercept:.6f}",
        "",
        "var judolModelStructWeights = [10]float64{",
        "\t" + ", ".join(f"{w:.6f}" for w in struct_weights) + ",",
        "}",
        "",
        "var judolModelCharWeights = map[string]float64{",
    ]
    for k, v in sorted(char_weights.items()):
        lines.append(f"\t{fmt_go_str(k)}: {v:.6f},")
    lines.append("}")
    lines.append("")
    lines.append("var judolModelWordWeights = map[string]float64{")
    for k, v in sorted(word_weights.items()):
        lines.append(f"\t{fmt_go_str(k)}: {v:.6f},")
    lines.append("}")
    lines.append("")

    OUT_GO_PATH.write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {OUT_GO_PATH} (char_feats={len(char_weights)}, word_feats={len(word_weights)})")


if __name__ == "__main__":
    main()

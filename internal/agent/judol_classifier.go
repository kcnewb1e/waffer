package agent

import (
	"regexp"
	"strings"
	"unicode"
)

type JudolScoreResult struct {
	Score      float64
	Signals    []string
	Verdict    string // "block", "monitor", or "clean"
	Normalized string
}

var (
	rxAlnumTokens    = regexp.MustCompile(`[a-z0-9]+`)
	rxBrandDigits    = regexp.MustCompile(`^[a-z]{3,16}[0-9]{2,4}$`)
	rxPrefixDigits   = regexp.MustCompile(`^([a-z0-9@$]{3,16}?)([0-9]{2,4})$`)
	rxSpacedSingle   = regexp.MustCompile(`(?:^|\s)([a-z0-9](?:\s+[a-z0-9]){2,})(?:\s|$)`)
	rxMultiSpaceSep  = regexp.MustCompile(`(?:\s{2,}|[=&])+`)
	rxDigitToLetter  = regexp.MustCompile(`([0-9])([a-z])`)
	judolSubKeywords = []string{
		"gacor", "maxwin", "rungkad", "scatter", "rollingan", "freebet",
		"sbobet", "ibcbet", "judol", "togel", "parlay", "slot", "bonus",
		"member", "new", "anti", "cuan", "deposit", "daftar", "auto", "pola",
		"server", "thailand", "klik", "link", "bio", "jp",
	}
)

var benignAlnumTokens = map[string]bool{
	"php74": true, "php80": true, "php81": true, "php82": true, "php83": true, "php84": true,
	"utf8": true, "sha256": true, "sha512": true, "md5": true, "base64": true, "base32": true,
	"ipv4": true, "ipv6": true, "http2": true, "http3": true, "oauth2": true, "tls12": true, "tls13": true,
	"win10": true, "win11": true, "arm64": true, "amd64": true, "x86": true, "html5": true, "css3": true,
	"mp3": true, "mp4": true, "es2024": true, "es2025": true, "port8080": true, "port9090": true,
	"v2024": true, "v2025": true, "v2026": true, "v2027": true, "covid19": true,
}

var judolBigramWeights = map[string]float64{
	"anti rungkad":     3.2,
	"scatter hitam":    3.5,
	"bonus rollingan":  3.0,
	"bocoran pola":     2.8,
	"pola gacor":       2.8,
	"server thailand":  2.5,
	"server kamboja":   2.5,
	"auto jp":          2.8,
	"modal receh":      2.2,
	"cuan jutaan":      2.4,
	"bonus new member": 2.4,
	"new member":       1.2,
	"tanpa deposit":    2.4,
	"langsung cair":    2.0,
	"min wd":           2.2,
	"gampang menang":   2.2,
	"link alternatif":  2.0,
	"link vip":         2.0,
	"rejekinya nular":  2.4,
	"rezekinya nular":  2.4,
	"semoga rejekinya": 2.0,
	"semoga rezekinya": 2.0,
	"modal tipis":      2.0,
	"hasil manis":      1.8,
	"pilih yang":       1.0,
	"yang tengah":      1.2,
	"sat set":          1.6,
	"klik bio":         1.7,
	"link di bio":      1.8,
	"daftar via wa":    1.8,
	"daftar sekarang":  1.2,
	"slot gacor":       3.5,
	"judi bola":        3.5,
	"taruhan bola":     3.5,
	"mix parlay":       3.5,
	"depo pulsa":       2.4,
	"tanpa potongan":   1.8,
	"rtp live":         2.6,
	"rtp tinggi":       2.4,
	"gacor parah":      2.8,
	"gacor hari":       2.6,
	"berani coba":      1.2,
	"gas gaskeun":      1.8,
	"main di":          1.1,
}

var judolUnigramWeights = map[string]float64{
	"judol":     3.2,
	"sbobet":    3.2,
	"ibcbet":    3.2,
	"nova88":    3.0,
	"cmd368":    3.0,
	"rungkad":   2.6,
	"maxwin":    2.6,
	"freebet":   2.6,
	"togel":     2.6,
	"gacor":     2.6,
	"rollingan": 2.4,
	"parlay":    2.4,
	"scatter":   2.0,
	"bandar":    1.6,
	"jp":        1.5,
	"depo":      1.4,
	"rtp":       1.4,
	"nular":     1.4,
	"pragmatic": 1.4,
	"wd":        1.2,
	"hoki":      1.2,
	"cuan":      1.1,
	"olympus":   1.1,
	"bosku":     1.0,
	"rejekinya": 1.0,
	"rezekinya": 1.0,
	"cair":      0.8,
	"zeus":      0.8,
	"boss":      0.6,
	"bos":       0.6,
	"menang":    0.6,
	"bonus":     0.5,
	"deposit":   0.5,
	"member":    0.4,
}

var benignWebDampeners = map[string]bool{
	"docker": true, "nginx": true, "apache": true, "golang": true, "javascript": true,
	"typescript": true, "python": true, "laravel": true, "wordpress": true, "protocol": true,
	"inventory": true, "inventori": true, "checkout": true, "invoice": true, "shipping": true,
	"kurir": true, "ongkir": true, "tutorial": true, "algoritma": true, "integral": true,
	"database": true, "sqlite": true, "postgres": true, "github": true, "localhost": true,
}

func foldHomoglyphRune(r rune) rune {
	switch r {
	case '\u200B', '\u200C', '\u200D', '\u200E', '\u200F', '\u202A', '\u202B', '\u202C', '\u202D', '\u202E', '\u2060', '\uFEFF', '\u00AD':
		return -1
	case '\u210E': // Planck constant (math italic h)
		return 'h'
	}
	if unicode.Is(unicode.Mn, r) {
		return -1
	}
	if r >= 0xFF01 && r <= 0xFF5E {
		return r - 0xFEE0
	}
	// Contiguous Unicode Mathematical Alphanumeric symbol blocks -> ASCII
	switch {
	case r >= 0x1D400 && r <= 0x1D419:
		return 'A' + (r - 0x1D400)
	case r >= 0x1D41A && r <= 0x1D433:
		return 'a' + (r - 0x1D41A)
	case r >= 0x1D434 && r <= 0x1D44D:
		return 'A' + (r - 0x1D434)
	case r >= 0x1D44E && r <= 0x1D467:
		return 'a' + (r - 0x1D44E)
	case r >= 0x1D468 && r <= 0x1D481:
		return 'A' + (r - 0x1D468)
	case r >= 0x1D482 && r <= 0x1D49B:
		return 'a' + (r - 0x1D482)
	case r >= 0x1D5A0 && r <= 0x1D5B9:
		return 'A' + (r - 0x1D5A0)
	case r >= 0x1D5BA && r <= 0x1D5D3:
		return 'a' + (r - 0x1D5BA)
	case r >= 0x1D5D4 && r <= 0x1D5ED:
		return 'A' + (r - 0x1D5D4)
	case r >= 0x1D5EE && r <= 0x1D607:
		return 'a' + (r - 0x1D5EE)
	case r >= 0x1D608 && r <= 0x1D621:
		return 'A' + (r - 0x1D608)
	case r >= 0x1D622 && r <= 0x1D63B:
		return 'a' + (r - 0x1D622)
	case r >= 0x1D63C && r <= 0x1D655:
		return 'A' + (r - 0x1D63C)
	case r >= 0x1D656 && r <= 0x1D66F:
		return 'a' + (r - 0x1D656)
	case r >= 0x1D670 && r <= 0x1D689:
		return 'A' + (r - 0x1D670)
	case r >= 0x1D68A && r <= 0x1D6A3:
		return 'a' + (r - 0x1D68A)
	case r >= 0x1D7CE && r <= 0x1D7FF:
		return '0' + ((r - 0x1D7CE) % 10)
	}
	// Common accented Latin, Cyrillic & Greek homoglyphs
	switch r {
	case 'à', 'á', 'â', 'ã', 'ä', 'å', 'а', 'А', 'Α', 'À', 'Á', 'Â', 'Ã', 'Ä', 'Å':
		return 'a'
	case 'в', 'В', 'Β':
		return 'b'
	case 'è', 'é', 'ê', 'ë', 'е', 'Е', 'Ε', 'È', 'É', 'Ê', 'Ë':
		return 'e'
	case 'н', 'Н', 'Η':
		return 'h'
	case 'ì', 'í', 'î', 'ï', 'і', 'І', 'Ì', 'Í', 'Î', 'Ï':
		return 'i'
	case 'ј', 'Ј':
		return 'j'
	case 'к', 'К', 'Κ':
		return 'k'
	case 'м', 'М', 'Μ':
		return 'm'
	case 'ò', 'ó', 'ô', 'õ', 'ö', 'о', 'О', 'Ο', 'Ò', 'Ó', 'Ô', 'Õ', 'Ö':
		return 'o'
	case 'ù', 'ú', 'û', 'ü', 'Ù', 'Ú', 'Û', 'Ü':
		return 'u'
	case 'р', 'Р', 'Ρ':
		return 'p'
	case 'ѕ', 'Ѕ':
		return 's'
	case 'с', 'С', 'Ϲ':
		return 'c'
	case 'т', 'Т', 'Τ':
		return 't'
	case 'х', 'Х', 'Χ':
		return 'x'
	case 'у', 'У':
		return 'y'
	}
	return r
}

func leetFoldToken(tok string) string {
	return leetFoldWithOne(tok, 'i')
}

func leetFoldAltL(tok string) string {
	return leetFoldWithOne(tok, 'l')
}

func leetFoldWithOne(tok string, oneChar byte) string {
	var b strings.Builder
	b.Grow(len(tok))
	for i := 0; i < len(tok); i++ {
		switch tok[i] {
		case '4', '@':
			b.WriteByte('a')
		case '3':
			b.WriteByte('e')
		case '1':
			b.WriteByte(oneChar)
		case '0':
			b.WriteByte('o')
		case '5', '$':
			b.WriteByte('s')
		case '7':
			b.WriteByte('t')
		default:
			b.WriteByte(tok[i])
		}
	}
	return b.String()
}

func foldToASCIILower(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		mapped := foldHomoglyphRune(r)
		if mapped < 0 {
			continue
		}
		if mapped < 128 {
			b.WriteByte(byte(unicode.ToLower(mapped)))
		} else {
			b.WriteByte(' ')
		}
	}
	return b.String()
}

// collapseSpacedRuns merges obfuscated single-letter spaced spam such as "G A C O R 7 7  b o n u s".
func collapseSpacedRuns(asciiLower string) string {
	// Collapse per multi-space group first so word boundaries marked with double spaces stay intact
	chunks := rxMultiSpaceSep.Split(asciiLower, -1)
	var out []string
	for _, ch := range chunks {
		// Treat form/query delimiters (e.g. "comment=G A C O R") as token boundaries
		ch = strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '@' || r == '$' || r == ' ' || r == '\t' || r == '\n' || r == '\r' {
				return r
			}
			return ' '
		}, ch)
		ch = strings.TrimSpace(ch)
		if ch == "" {
			continue
		}
		fields := strings.Fields(ch)
		if len(fields) == 0 {
			continue
		}
		var i int
		for i < len(fields) {
			if len(fields[i]) == 1 {
				j := i
				for j < len(fields) && len(fields[j]) == 1 {
					j++
				}
				if j-i >= 3 {
					merged := strings.Join(fields[i:j], "")
					merged = rxDigitToLetter.ReplaceAllString(merged, "$1 $2")
					out = append(out, merged)
					// Surface embedded gambling keywords in positional order if multiple spaced words ran together
					type kwHit struct {
						idx int
						kw  string
					}
					var hits []kwHit
					for _, kw := range judolSubKeywords {
						if merged != kw {
							if pos := strings.Index(merged, kw); pos >= 0 {
								hits = append(hits, kwHit{idx: pos, kw: kw})
							}
						}
					}
					for a := 1; a < len(hits); a++ {
						for b := a; b > 0 && hits[b].idx < hits[b-1].idx; b-- {
							hits[b], hits[b-1] = hits[b-1], hits[b]
						}
					}
					for _, h := range hits {
						out = append(out, h.kw)
					}
					i = j
					continue
				}
			}
			out = append(out, fields[i])
			i++
		}
	}
	return strings.Join(out, " ")
}

func isAllASCIIAlpha(s string) bool {
	if len(s) < 2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 'a' || s[i] > 'z' {
			return false
		}
	}
	return true
}

func tokenizeWithLeet(asciiLower string) (rawTokens []string, leetTokens []string, brandHits []string) {
	return tokenizeCollapsedWithLeet(collapseSpacedRuns(asciiLower))
}

func tokenizeCollapsedWithLeet(collapsed string) (rawTokens []string, leetTokens []string, brandHits []string) {
	rawTokens = rxAlnumTokens.FindAllString(collapsed, -1)
	if len(rawTokens) == 0 {
		return nil, nil, nil
	}
	leetTokens = make([]string, 0, len(rawTokens)*2)
	for _, tok := range rawTokens {
		if m := rxPrefixDigits.FindStringSubmatch(tok); len(m) == 3 {
			prefix := leetFoldToken(m[1])
			normBrand := prefix + m[2]
			if rxBrandDigits.MatchString(normBrand) && !benignAlnumTokens[normBrand] {
				brandHits = append(brandHits, normBrand)
			}
			if isAllASCIIAlpha(prefix) {
				leetTokens = append(leetTokens, prefix)
			}
		}

		lt := leetFoldToken(tok)
		if isAllASCIIAlpha(lt) {
			leetTokens = append(leetTokens, lt)
		} else {
			leetTokens = append(leetTokens, tok)
		}
		if strings.ContainsRune(tok, '1') {
			alt := leetFoldAltL(tok)
			if isAllASCIIAlpha(alt) && alt != lt {
				if _, isGambling := judolUnigramWeights[alt]; isGambling || alt == "klik" || alt == "link" {
					leetTokens = append(leetTokens, alt)
				}
			}
		}
	}
	return rawTokens, leetTokens, brandHits
}

// NormalizeJudolText strips zero-width bypasses, collapses spaced letters, folds Unicode/homoglyphs to ASCII, and appends leetspeak-normalized tokens.
func NormalizeJudolText(raw string) string {
	if raw == "" {
		return ""
	}
	asciiLower := foldToASCIILower(raw)
	collapsed := collapseSpacedRuns(asciiLower)
	_, leetTokens, brandHits := tokenizeCollapsedWithLeet(collapsed)
	parts := []string{asciiLower}
	if collapsed != asciiLower {
		parts = append(parts, collapsed)
	}
	if len(leetTokens) > 0 {
		parts = append(parts, strings.Join(leetTokens, " "))
	}
	if len(brandHits) > 0 {
		parts = append(parts, strings.Join(brandHits, " "))
	}
	return strings.Join(parts, " ")
}

// EvaluateJudolScore runs Pure-Go multi-signal classification on normalized text.
func EvaluateJudolScore(raw string) JudolScoreResult {
	asciiLower := foldToASCIILower(raw)
	rawTokens, leetTokens, brandHits := tokenizeWithLeet(asciiLower)
	if len(rawTokens) == 0 {
		return JudolScoreResult{Verdict: "clean", Normalized: asciiLower}
	}

	var score float64
	var signals []string
	seenSig := map[string]bool{}
	addSig := func(name string, w float64) {
		if seenSig[name] {
			return
		}
		seenSig[name] = true
		score += w
		signals = append(signals, name)
	}

	if len(brandHits) > 0 {
		addSig("brand:"+brandHits[0], 1.45)
	}

	for i := 0; i < len(leetTokens); i++ {
		if i+2 < len(leetTokens) {
			tri := leetTokens[i] + " " + leetTokens[i+1] + " " + leetTokens[i+2]
			if w, ok := judolBigramWeights[tri]; ok {
				addSig(tri, w)
			}
		}
		if i+1 < len(leetTokens) {
			bi := leetTokens[i] + " " + leetTokens[i+1]
			if w, ok := judolBigramWeights[bi]; ok {
				addSig(bi, w)
			}
		}
	}

	dampTotal := 0.0
	for _, rTok := range rawTokens {
		if lt := leetFoldToken(rTok); (lt == "daftar" || lt == "sekarang") && rTok != lt {
			addSig("leet:"+lt, 2.5)
		}
	}
	for _, tok := range leetTokens {
		if w, ok := judolUnigramWeights[tok]; ok {
			addSig(tok, w)
		}
		if benignWebDampeners[tok] && !seenSig["damp:"+tok] {
			seenSig["damp:"+tok] = true
			dampTotal += 0.8
			if dampTotal > 2.4 {
				dampTotal = 2.4
			}
		}
	}
	score -= dampTotal

	verdict := "clean"
	if score >= 4.5 && len(signals) >= 2 {
		verdict = "block"
	} else if score >= 3.2 && len(signals) >= 2 {
		verdict = "monitor"
	}
	return JudolScoreResult{
		Score:      score,
		Signals:    signals,
		Verdict:    verdict,
		Normalized: strings.Join(leetTokens, " "),
	}
}

package agent

import (
	"math"
	"net/url"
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
	// Small Caps, Canadian Syllabics & currency confusables seen in brand spam
	case 'ꜱ':
		return 's'
	case 'ᴀ':
		return 'a'
	case 'ʙ':
		return 'b'
	case 'ᴄ':
		return 'c'
	case 'ᴅ':
		return 'd'
	case 'ᴇ':
		return 'e'
	case 'ꜰ':
		return 'f'
	case 'ɢ':
		return 'g'
	case 'ʜ':
		return 'h'
	case 'ɪ':
		return 'i'
	case 'ᴊ':
		return 'j'
	case 'ᴋ':
		return 'k'
	case 'ʟ':
		return 'l'
	case 'ᴍ', 'ᗰ':
		return 'm'
	case 'ɴ', 'ᑎ':
		return 'n'
	case 'ᴏ':
		return 'o'
	case 'ᴘ', 'ᑭ':
		return 'p'
	case 'ʀ', 'ᖇ':
		return 'r'
	case 'ᴛ':
		return 't'
	case 'ᴜ':
		return 'u'
	case 'ᴠ':
		return 'v'
	case 'ᴡ', 'ᗯ':
		return 'w'
	case 'ʏ':
		return 'y'
	case 'ᴢ', 'ᘔ':
		return 'z'
	case 'ᗩ':
		return 'a'
	case 'ᑕ':
		return 'c'
	case 'ᒪ':
		return 'l'
	case 'ᔰ':
		return 's'
	case 'ᗱ', '€', '£':
		return 'e'
	case '¥':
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

// EvaluateJudolScore runs Pure-Go multi-signal classification (heuristic + generalized n-gram ML) on normalized text.
func EvaluateJudolScore(raw string) JudolScoreResult {
	candidates := extractJudolCandidates(raw)
	best := evaluateJudolCandidate(raw)
	if len(candidates) > 0 {
		for _, c := range candidates {
			res := evaluateJudolCandidate(c)
			if verdictRank(res.Verdict) > verdictRank(best.Verdict) ||
				(verdictRank(res.Verdict) == verdictRank(best.Verdict) && res.Score > best.Score) {
				best = res
			}
		}
	}
	return best
}

func verdictRank(v string) int {
	switch v {
	case "block":
		return 2
	case "monitor":
		return 1
	default:
		return 0
	}
}

var ignoredFormFields = map[string]bool{
	"email": true, "mail": true, "e-mail": true,
	"comment_post_id": true, "comment_parent": true,
	"wp_http_referer": true, "redirect_to": true,
	"nonce": true, "_wpnonce": true, "submit": true,
	"action": true, "id": true, "page": true,
}

func extractJudolCandidates(raw string) []string {
	if !strings.Contains(raw, "=") {
		return nil
	}
	vals, err := url.ParseQuery(raw)
	if err != nil || len(vals) == 0 {
		return nil
	}
	var out []string
	for k, vs := range vals {
		if ignoredFormFields[strings.ToLower(strings.TrimSpace(k))] {
			continue
		}
		for _, v := range vs {
			v = strings.TrimSpace(v)
			if v != "" {
				out = append(out, v)
			}
		}
	}
	return out
}

func evaluateJudolCandidate(raw string) JudolScoreResult {
	asciiLower := foldToASCIILower(raw)
	rawTokens, leetTokens, brandHits := tokenizeWithLeet(asciiLower)
	mlProb := scoreJudolML(raw)
	if len(rawTokens) == 0 && mlProb < 0.38 {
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
	} else if mlProb >= 0.50 {
		verdict = "block"
		addSig("ml:judol", 0)
		if score < 4.5 {
			score = 4.5 + (mlProb-0.50)*4.0
		}
	} else if score >= 3.2 && len(signals) >= 2 {
		verdict = "monitor"
	} else if mlProb >= 0.38 {
		verdict = "monitor"
		addSig("ml:judol_suspect", 0)
		if score < 3.2 {
			score = 3.2 + (mlProb-0.38)*5.0
		}
	}
	return JudolScoreResult{
		Score:      score,
		Signals:    signals,
		Verdict:    verdict,
		Normalized: strings.Join(leetTokens, " "),
	}
}

var (
	rxAtMention = regexp.MustCompile(`(?:^|[\s(\[{"'.,!?])@([a-z0-9_]{3,})`)
	rxAtDigits  = regexp.MustCompile(`(?:^|[\s(\[{"'.,!?])@([a-z0-9_]*[0-9]{2,})`)
)

func isFancyJudolRune(r rune) bool {
	if (r >= 0x1D400 && r <= 0x1D7FF) || (r >= 0x1D00 && r <= 0x1D2F) || (r >= 0x1400 && r <= 0x167F) || (r >= 0xFF01 && r <= 0xFF5E) {
		return true
	}
	switch r {
	case 'ꜱ', 'ᴀ', 'ʙ', 'ᴄ', 'ᴅ', 'ᴇ', 'ꜰ', 'ɢ', 'ʜ', 'ɪ', 'ᴊ', 'ᴋ', 'ʟ', 'ᴍ', 'ɴ', 'ᴏ', 'ᴘ', 'ʀ', 'ᴛ', 'ᴜ', 'ᴠ', 'ᴡ', 'ʏ', 'ᴢ':
		return true
	}
	return false
}

func isConfusableCyrillicRune(r rune) bool {
	switch r {
	case 'ѕ', 'і', 'ј', 'а', 'е', 'о', 'р', 'с', 'х', 'у', 'к', 'м', 'в', 'н', 'т',
		'Ѕ', 'І', 'Ј', 'А', 'Е', 'О', 'Р', 'С', 'Х', 'У', 'К', 'М', 'В', 'Н', 'Т':
		return true
	}
	return false
}

func isEmojiJudolRune(r rune) bool {
	if r >= 0x1F000 {
		return true
	}
	switch r {
	case '💕', '❤', '⚡', '✨', '🔥', '🎰', '💰', '🎲', '🏆', '💎', '🍒', '🍋', '⭐', '🖤', '☺', '🤭', '🗿', '✅', '🙏', '😍', '👍', '💯':
		return true
	}
	return false
}

func hasAlphaAndLeetDigit(tok string) bool {
	hasAlpha, hasLeetDigit := false, false
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if c >= 'a' && c <= 'z' {
			hasAlpha = true
		} else if c == '0' || c == '1' || c == '3' || c == '4' || c == '5' || c == '7' {
			hasLeetDigit = true
		}
	}
	return hasAlpha && hasLeetDigit
}

func scoreJudolML(raw string) float64 {
	if raw == "" {
		return 0
	}
	asciiLower := foldToASCIILower(raw)
	collapsed := collapseSpacedRuns(asciiLower)
	rawTokens := rxAlnumTokens.FindAllString(collapsed, -1)

	// Structural features (matches scripts/train_judol_model.py struct_feats)
	var hasBrand, hasLeet bool
	for _, tok := range rxAlnumTokens.FindAllString(asciiLower, -1) {
		isBrand := rxBrandDigits.MatchString(tok) && !benignAlnumTokens[tok]
		if isBrand {
			hasBrand = true
		}
		if hasAlphaAndLeetDigit(tok) && !isBrand && !benignAlnumTokens[tok] {
			hasLeet = true
		}
	}
	hasAtBrand := rxAtMention.MatchString(asciiLower)
	hasAtDigits := rxAtDigits.MatchString(asciiLower)

	var hasFancy, hasConf bool
	var emojiCnt, visCnt int
	for _, r := range raw {
		if isFancyJudolRune(r) {
			hasFancy = true
		}
		if isConfusableCyrillicRune(r) {
			hasConf = true
		}
		if isEmojiJudolRune(r) {
			emojiCnt++
		}
		if !unicode.IsSpace(r) {
			visCnt++
		}
	}
	emojiRatio := 0.0
	if visCnt > 0 {
		emojiRatio = float64(emojiCnt) / float64(visCnt)
	}

	b2f := func(b bool) float64 {
		if b {
			return 1.0
		}
		return 0.0
	}
	sf := [10]float64{
		b2f(hasBrand),
		b2f(hasAtBrand),
		b2f(hasAtDigits),
		b2f(hasFancy),
		b2f(hasConf),
		b2f(emojiCnt >= 2),
		b2f(emojiRatio >= 0.12),
		b2f(hasLeet),
		b2f(hasBrand && emojiCnt >= 1),
		b2f(hasFancy && emojiCnt >= 1),
	}

	// Build normalized + leet token stream
	allToks := make([]string, 0, len(rawTokens)*2)
	allToks = append(allToks, rawTokens...)
	for _, tok := range rawTokens {
		if hasAlphaAndLeetDigit(tok) {
			allToks = append(allToks, leetFoldToken(tok))
		} else {
			allToks = append(allToks, tok)
		}
	}

	// Char wb n-grams (3..5) with sublinear TF + L2 norm
	charCounts := make(map[string]int, len(allToks)*6)
	for _, tok := range allToks {
		padded := " " + tok + " "
		for n := 3; n <= 5; n++ {
			for i := 0; i+n <= len(padded); i++ {
				gram := padded[i : i+n]
				if _, ok := judolModelCharWeights[gram]; ok {
					charCounts[gram]++
				}
			}
		}
	}
	var charNormSq, charDot float64
	for gram, cnt := range charCounts {
		tf := 1.0 + math.Log(float64(cnt))
		charNormSq += tf * tf
		charDot += tf * judolModelCharWeights[gram]
	}

	// Word 1..2-grams (len >= 2) with sublinear TF + L2 norm
	wordToks := make([]string, 0, len(allToks))
	for _, tok := range allToks {
		if len(tok) >= 2 {
			wordToks = append(wordToks, tok)
		}
	}
	wordCounts := make(map[string]int, len(wordToks)*2)
	for i, w := range wordToks {
		if _, ok := judolModelWordWeights[w]; ok {
			wordCounts[w]++
		}
		if i+1 < len(wordToks) {
			bi := w + " " + wordToks[i+1]
			if _, ok := judolModelWordWeights[bi]; ok {
				wordCounts[bi]++
			}
		}
	}
	var wordNormSq, wordDot float64
	for gram, cnt := range wordCounts {
		tf := 1.0 + math.Log(float64(cnt))
		wordNormSq += tf * tf
		wordDot += tf * judolModelWordWeights[gram]
	}

	logit := judolModelIntercept
	if charNormSq > 0 {
		logit += charDot / math.Sqrt(charNormSq)
	}
	if wordNormSq > 0 {
		logit += wordDot / math.Sqrt(wordNormSq)
	}
	for i := 0; i < 10; i++ {
		logit += sf[i] * judolModelStructWeights[i]
	}
	return 1.0 / (1.0 + math.Exp(-logit))
}

// Package vless parses vless:// share links and runs an in-process Xray
// client that exposes each server as a localhost SOCKS5 inbound.
package vless

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// Params is the VLESS client description stored in config.json.
// Empty optional fields are omitted so older configs stay small.
type Params struct {
	UUID          string `json:"uuid"`
	Encryption    string `json:"encryption,omitempty"`
	Flow          string `json:"flow,omitempty"`
	Network       string `json:"network"`
	Security      string `json:"security"`
	SNI           string `json:"sni,omitempty"`
	Fingerprint   string `json:"fp,omitempty"`
	PublicKey     string `json:"pbk,omitempty"`
	ShortID       string `json:"sid,omitempty"`
	SpiderX       string `json:"spx,omitempty"`
	Path          string `json:"path,omitempty"`
	Host          string `json:"host,omitempty"`
	ServiceName   string `json:"serviceName,omitempty"`
	Mode          string `json:"mode,omitempty"`
	Authority     string `json:"authority,omitempty"`
	ALPN          string `json:"alpn,omitempty"`
	HeaderType    string `json:"headerType,omitempty"`
	AllowInsecure bool   `json:"allowInsecure,omitempty"`
	// PinnedSHA256 is the server certificate's SHA-256 for TLS ("pcs" in
	// share links), comma-separated hex. Xray replaced allowInsecure with it.
	PinnedSHA256 string          `json:"pcs,omitempty"`
	Extra        json.RawMessage `json:"extra,omitempty"`
}

// Parsed is a share link broken into the fields the proxy dialog shows.
type Parsed struct {
	Name    string `json:"name,omitempty"`
	Address string `json:"address"`
	Params  Params `json:"vless"`
}

// ParseLink reads a vless:// link exported by 3x-ui or v2rayN.
// The display name is the URL fragment, sanitized to an Ashgate proxy name.
func ParseLink(raw string) (Parsed, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Parsed{}, badLink("")
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "vless") {
		return Parsed{}, badLink("")
	}
	id, err := normalizeUUID(u.User.Username())
	if err != nil {
		return Parsed{}, err
	}
	host := u.Hostname()
	if host == "" {
		return Parsed{}, badLink("в ссылке нет адреса сервера")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if n, err := net.LookupPort("tcp", port); err != nil || n < 1 || n > 65535 {
		return Parsed{}, badLink("неверный порт")
	}
	q := u.Query()
	spider := q.Get("spx")
	if spider == "" {
		spider = q.Get("spiderX")
	}
	p := Params{
		UUID:         id,
		Encryption:   strings.ToLower(strings.TrimSpace(q.Get("encryption"))),
		Flow:         strings.TrimSpace(q.Get("flow")),
		Network:      canonicalNetwork(q.Get("type")),
		Security:     canonicalSecurity(q.Get("security")),
		SNI:          first(q.Get("sni"), q.Get("serverName")),
		Fingerprint:  strings.TrimSpace(q.Get("fp")),
		PublicKey:    strings.TrimSpace(first(q.Get("pbk"), q.Get("publicKey"))),
		ShortID:      strings.TrimSpace(first(q.Get("sid"), q.Get("shortId"))),
		SpiderX:      spider,
		Path:         strings.TrimSpace(q.Get("path")),
		Host:         strings.TrimSpace(q.Get("host")),
		ServiceName:  strings.TrimSpace(first(q.Get("serviceName"), q.Get("service"))),
		Mode:         strings.TrimSpace(q.Get("mode")),
		Authority:    strings.TrimSpace(q.Get("authority")),
		ALPN:         strings.TrimSpace(q.Get("alpn")),
		HeaderType:   strings.TrimSpace(q.Get("headerType")),
		PinnedSHA256: strings.TrimSpace(first(q.Get("pcs"), q.Get("pinnedPeerCertSha256"))),
	}
	if p.Network == "tcp" && p.Flow != "" && !visionFlow(p.Flow) {
		// Dropping it would connect without the flow the server requires,
		// and the server would refuse without saying why.
		return Parsed{}, badLink("flow " + p.Flow + " не поддерживается (нужен xtls-rprx-vision)")
	}
	if v := strings.TrimSpace(q.Get("allowInsecure")); v == "1" || strings.EqualFold(v, "true") {
		p.AllowInsecure = true
	}
	if v := strings.TrimSpace(q.Get("insecure")); v == "1" || strings.EqualFold(v, "true") {
		p.AllowInsecure = true
	}
	if extra := strings.TrimSpace(q.Get("extra")); extra != "" {
		if !json.Valid([]byte(extra)) {
			return Parsed{}, badLink("поле extra не является JSON")
		}
		p.Extra = json.RawMessage(extra)
	}
	// canonicalSecurity already turned a missing value into "none", so look
	// at the raw parameter: a public key without security= means REALITY.
	if strings.TrimSpace(q.Get("security")) == "" && p.PublicKey != "" {
		p.Security = "reality"
	}
	if p.Network == "grpc" && p.ServiceName == "" && p.Path != "" {
		p.ServiceName = strings.Trim(p.Path, "/")
		p.Path = ""
	}
	if err := p.Normalize(); err != nil {
		return Parsed{}, err
	}
	addr := net.JoinHostPort(host, port)
	return Parsed{Name: SuggestName(u.Fragment), Address: addr, Params: p}, nil
}

// SuggestName turns a share-link fragment into a proxy name that passes
// config's name check: letters and digits of any script, spaces, '.', '_'
// and '-'. Anything else (emoji flags, punctuation) is dropped. An empty
// result means the window picks a name itself.
func SuggestName(fragment string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(fragment) {
		switch {
		case unicode.IsLetter(r), unicode.IsDigit(r), r == '_', r == '.', r == '-':
			b.WriteRune(r)
		case r == ' ' || r == '+':
			b.WriteByte(' ')
		case r == '/':
			b.WriteByte('-')
		}
	}
	s := strings.Join(strings.Fields(b.String()), " ")
	for strings.Contains(s, "--") {
		s = strings.ReplaceAll(s, "--", "-")
	}
	if r := []rune(s); len(r) > 64 {
		s = string(r[:64])
	}
	return strings.Trim(s, "_.- ")
}

// Normalize fills defaults and checks fields the user may have edited by hand.
func (p *Params) Normalize() error {
	if p == nil {
		return badLink("")
	}
	id, err := normalizeUUID(p.UUID)
	if err != nil {
		return err
	}
	p.UUID = id
	if p.Encryption == "" {
		p.Encryption = "none"
	}
	if p.Encryption != "none" {
		return badLink("шифрование должно быть none")
	}
	p.Network = canonicalNetwork(p.Network)
	if p.Network == "" {
		p.Network = "tcp"
	}
	if !supportedNetwork(p.Network) {
		return badLink("транспорт " + p.Network + " не поддерживается (нужен tcp/raw, xhttp, ws, grpc или httpupgrade)")
	}
	p.Security = canonicalSecurity(p.Security)
	if p.Security == "" {
		p.Security = "none"
	}
	switch p.Security {
	case "reality", "tls", "none":
	default:
		return badLink("защита " + p.Security + " не поддерживается")
	}
	p.Flow = strings.TrimSpace(p.Flow)
	if p.Flow != "" && !visionFlow(p.Flow) {
		// 3x-ui sometimes copies an old flow onto transports that reject it.
		// A new link with one on TCP is refused in ParseLink; a saved config
		// must still load, so it is dropped here.
		p.Flow = ""
	}
	if p.Security == "reality" || p.Security == "tls" {
		// Firefox by default. "randomized" builds a ClientHello no real
		// browser sends, which stands out; Ashgate uses Firefox instead.
		// "random" stays: Xray picks one real browser per run, so the
		// fingerprint changes only between sessions.
		switch fp := strings.ToLower(strings.TrimSpace(p.Fingerprint)); fp {
		case "", "randomized", "randomizednoalpn":
			p.Fingerprint = "firefox"
		default:
			p.Fingerprint = fp
		}
	}
	if p.SpiderX != "" {
		if len(p.SpiderX) > 2048 || !strings.HasPrefix(p.SpiderX, "/") ||
			strings.HasPrefix(p.SpiderX, "//") || strings.ContainsAny(p.SpiderX, "#\\") ||
			strings.IndexFunc(p.SpiderX, unicode.IsControl) >= 0 {
			return badLink("недопустимый путь REALITY spiderX")
		}
		u, err := url.Parse(p.SpiderX)
		if err != nil || strings.IndexFunc(u.Path, unicode.IsControl) >= 0 {
			return badLink("недопустимый путь REALITY spiderX")
		}
	}
	if p.Security == "reality" {
		key, err := normalizeKey(p.PublicKey)
		if err != nil {
			return err
		}
		p.PublicKey = key
		if err := normalizeShortID(p.ShortID); err != nil {
			return err
		}
		if strings.TrimSpace(p.SNI) == "" {
			return badLink("для REALITY укажите SNI")
		}
		if p.SpiderX == "" {
			p.SpiderX = "/"
		}
	}
	if p.PinnedSHA256 != "" {
		pins, err := normalizePins(p.PinnedSHA256)
		if err != nil {
			return err
		}
		p.PinnedSHA256 = pins
	}
	if p.Network == "grpc" && strings.TrimSpace(p.ServiceName) == "" {
		return badLink("для gRPC укажите serviceName")
	}
	if p.Network != "xhttp" {
		p.Extra = nil
	} else if len(p.Extra) > 0 {
		clean, err := sanitizeExtra(p.Extra, p.Mode)
		if err != nil {
			return err
		}
		p.Extra = clean
	}
	return nil
}

const (
	maxExtraBytes         = 4096
	maxExtraBufferedPosts = 1024
	maxExtraPaddingBytes  = 65536
	maxExtraPostBytes     = 10485760
	maxExtraHeaders       = 32
	maxPaddingTokenBytes  = 128
)

// allowedExtraKeys are the XHTTP tuning keys permitted in vless:// ?extra=.
// downloadSettings (arbitrary StreamConfig / masterKeyLog / cert files / sockopt),
// nested extra, h2Params (server-only), and sessionIDTable/sessionIDLength (roomSize DoS) are forbidden.
var allowedExtraKeys = map[string]bool{
	"mode":                 true,
	"headers":              true,
	"xPaddingBytes":        true,
	"xPaddingObfsMode":     true,
	"xPaddingKey":          true,
	"xPaddingHeader":       true,
	"xPaddingPlacement":    true,
	"xPaddingMethod":       true,
	"uplinkHTTPMethod":     true,
	"noGRPCHeader":         true,
	"noSSEHeader":          true,
	"scMaxEachPostBytes":   true,
	"scMinPostsIntervalMs": true,
	"scMaxBufferedPosts":   true,
	"scStreamUpServerSecs": true,
	"xmux":                 true,
}

// allowedXmuxKeys are the tuning keys permitted inside extra.xmux.
var allowedXmuxKeys = map[string]bool{
	"maxConcurrency":   true,
	"maxConnections":   true,
	"cMaxReuseTimes":   true,
	"hMaxRequestTimes": true,
	"hMaxReusableSecs": true,
	"hKeepAlivePeriod": true,
}

var xmuxRangeBounds = map[string][2]int64{
	"maxConcurrency":   {0, 1024},
	"maxConnections":   {0, 128},
	"cMaxReuseTimes":   {0, 100000},
	"hMaxRequestTimes": {0, 100000},
	"hMaxReusableSecs": {0, 86400},
}

func sanitizeExtra(raw json.RawMessage, mode string) (json.RawMessage, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, nil
	}
	if len(raw) > maxExtraBytes {
		return nil, badLink("поле extra слишком велико")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, badLink("поле extra должно быть JSON-объектом")
	}
	for k, v := range obj {
		v = bytes.TrimSpace(v)
		if k == "h2Params" {
			return nil, badLink("параметр extra.h2Params используется только на сервере Xray и не применяется на клиенте")
		}
		if (k == "downloadSettings" || k == "extra") && bytes.Equal(v, []byte("null")) {
			// Real 3x-ui XHTTP exports often include "downloadSettings": null.
			// Omit null no-ops while continuing to reject any non-null value.
			delete(obj, k)
			continue
		}
		if !allowedExtraKeys[k] {
			return nil, badLink("недопустимый параметр extra: " + k)
		}
		if k == "xmux" {
			if bytes.Equal(v, []byte("null")) {
				delete(obj, k)
				continue
			}
			cleanXmux, err := sanitizeXmux(v)
			if err != nil {
				return nil, err
			}
			if len(cleanXmux) == 0 {
				delete(obj, k)
				continue
			}
			obj[k] = cleanXmux
			continue
		}
		if !bytes.Equal(v, []byte("null")) {
			if err := validateExtraField(k, v, mode); err != nil {
				return nil, err
			}
		}
		obj[k] = v
	}
	if len(obj) == 0 {
		return nil, nil
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return nil, badLink("поле extra не является JSON")
	}
	if len(out) > maxExtraBytes {
		return nil, badLink("поле extra слишком велико")
	}
	return json.RawMessage(out), nil
}

func validateExtraField(k string, v json.RawMessage, mode string) error {
	switch k {
	case "mode":
		return validateExtraEnum(k, v, "", "auto", "packet-up", "stream-up", "stream-one")
	case "xPaddingPlacement":
		return validateExtraEnum(k, v, "", "cookie", "header", "query", "queryInHeader")
	case "xPaddingMethod":
		return validateExtraEnum(k, v, "", "repeat-x", "tokenish")
	case "xPaddingKey", "xPaddingHeader":
		var s string
		if err := json.Unmarshal(v, &s); err != nil || !validPaddingToken(s) {
			return badLink("неверное значение extra." + k)
		}
	case "uplinkHTTPMethod":
		var s string
		if err := json.Unmarshal(v, &s); err != nil {
			return badLink("неверное значение extra.uplinkHTTPMethod")
		}
		switch strings.ToUpper(s) {
		case "", "POST", "PUT", "PATCH":
		case "GET":
			if strings.TrimSpace(mode) != "packet-up" {
				return badLink("extra.uplinkHTTPMethod=GET допустим только в режиме packet-up")
			}
		default:
			return badLink("неверное значение extra.uplinkHTTPMethod")
		}
	case "xPaddingObfsMode", "noGRPCHeader", "noSSEHeader":
		var b bool
		if err := json.Unmarshal(v, &b); err != nil {
			return badLink("неверное значение extra." + k)
		}
	case "scMaxBufferedPosts":
		var n int64
		if err := json.Unmarshal(v, &n); err != nil || n < 0 || n > maxExtraBufferedPosts {
			return badLink("неверное значение extra.scMaxBufferedPosts")
		}
	case "xPaddingBytes":
		if _, _, err := parseExtraRangeChecked(v, 1, maxExtraPaddingBytes); err != nil {
			return badLink("неверное значение extra.xPaddingBytes")
		}
	case "scMaxEachPostBytes":
		if _, _, err := parseExtraRangeChecked(v, 1, maxExtraPostBytes); err != nil {
			return badLink("неверное значение extra.scMaxEachPostBytes")
		}
	case "scMinPostsIntervalMs":
		if _, _, err := parseExtraRangeChecked(v, 0, 60000); err != nil {
			return badLink("неверное значение extra.scMinPostsIntervalMs")
		}
	case "scStreamUpServerSecs":
		if _, _, err := parseExtraRangeChecked(v, 0, 3600); err != nil {
			return badLink("неверное значение extra.scStreamUpServerSecs")
		}
	case "headers":
		if err := validateExtraHeaders(v); err != nil {
			return err
		}
	}
	return nil
}

func validateExtraEnum(k string, v json.RawMessage, allowed ...string) error {
	var s string
	if err := json.Unmarshal(v, &s); err != nil {
		return badLink("неверное значение extra." + k)
	}
	for _, a := range allowed {
		if s == a {
			return nil
		}
	}
	return badLink("неверное значение extra." + k)
}

func validPaddingToken(s string) bool {
	if len(s) > maxPaddingTokenBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func validateExtraHeaders(v json.RawMessage) error {
	var hdrs map[string]json.RawMessage
	if err := json.Unmarshal(v, &hdrs); err != nil || hdrs == nil {
		return badLink("неверное значение extra.headers")
	}
	if len(hdrs) > maxExtraHeaders {
		return badLink("неверное значение extra.headers: слишком много заголовков")
	}
	for hk, hv := range hdrs {
		if hk == "" || hasControlChars(hk) {
			return badLink("неверное имя заголовка в extra.headers")
		}
		if strings.EqualFold(hk, "host") {
			return badLink("в extra.headers нельзя переопределять заголовок Host")
		}
		var val string
		if bytes.Equal(bytes.TrimSpace(hv), []byte("null")) {
			return badLink("неверное значение заголовка в extra.headers")
		}
		if err := json.Unmarshal(hv, &val); err != nil || hasControlChars(val) {
			return badLink("неверное значение заголовка в extra.headers")
		}
	}
	return nil
}

func sanitizeXmux(raw json.RawMessage) (json.RawMessage, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return nil, badLink("поле extra.xmux должно быть JSON-объектом")
	}
	var maxConnUpper, maxConcUpper int64
	for k, v := range obj {
		if !allowedXmuxKeys[k] {
			return nil, badLink("недопустимый параметр extra.xmux: " + k)
		}
		v = bytes.TrimSpace(v)
		if bytes.Equal(v, []byte("null")) {
			delete(obj, k)
			continue
		}
		if bounds, ok := xmuxRangeBounds[k]; ok {
			_, hi, err := parseExtraRangeChecked(v, bounds[0], bounds[1])
			if err != nil {
				return nil, badLink("неверное значение extra.xmux." + k)
			}
			switch k {
			case "maxConnections":
				maxConnUpper = hi
			case "maxConcurrency":
				maxConcUpper = hi
			}
		} else if k == "hKeepAlivePeriod" {
			var n int64
			if err := json.Unmarshal(v, &n); err != nil || n < -1 || n > 3600 {
				return nil, badLink("неверное значение extra.xmux.hKeepAlivePeriod")
			}
		}
		obj[k] = v
	}
	if maxConnUpper > 0 && maxConcUpper > 0 {
		return nil, badLink("в extra.xmux нельзя указывать maxConnections и maxConcurrency одновременно")
	}
	if len(obj) == 0 {
		return nil, nil
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return nil, badLink("неверное значение extra.xmux")
	}
	return json.RawMessage(out), nil
}

func parseExtraRangeChecked(raw json.RawMessage, minVal, maxVal int64) (int64, int64, error) {
	lo, hi, err := parseExtraRange(raw)
	if err != nil {
		return 0, 0, err
	}
	if lo < minVal || hi < minVal || lo > maxVal || hi > maxVal {
		return 0, 0, errors.New("range out of bounds")
	}
	return lo, hi, nil
}

func parseExtraRange(raw json.RawMessage) (int64, int64, error) {
	var n int64
	if err := json.Unmarshal(raw, &n); err == nil {
		return n, n, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return 0, 0, err
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, 0, errors.New("empty range")
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n, n, nil
	}
	left, right, ok := strings.Cut(s, "-")
	if !ok || left == "" || right == "" {
		return 0, 0, errors.New("bad range")
	}
	a, err := strconv.ParseInt(left, 10, 64)
	if err != nil {
		return 0, 0, err
	}
	b, err := strconv.ParseInt(right, 10, 64)
	if err != nil {
		return 0, 0, err
	}
	if a > b {
		a, b = b, a
	}
	return a, b, nil
}

// DialFlow is the flow Xray will accept for this transport.
// Vision is only valid on TCP. Share links often copy it onto XHTTP anyway.
func (p Params) DialFlow() string {
	if p.Network != "tcp" {
		return ""
	}
	if visionFlow(p.Flow) {
		return p.Flow
	}
	return ""
}

// visionFlow reports the XTLS Vision flows Xray accepts on RAW (TCP).
func visionFlow(f string) bool {
	return f == "xtls-rprx-vision" || f == "xtls-rprx-vision-udp443"
}

func badLink(detail string) error {
	if detail == "" {
		return errors.New("Не удалось разобрать ссылку VLESS")
	}
	return errors.New("Не удалось разобрать ссылку VLESS: " + detail)
}

func normalizeUUID(s string) (string, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if len(s) == 36 && s[8] == '-' && s[13] == '-' && s[18] == '-' && s[23] == '-' &&
		isHex(s[:8]) && isHex(s[9:13]) && isHex(s[14:18]) && isHex(s[19:23]) && isHex(s[24:]) {
		// The username may be a substring of the entire link.
		return strings.Clone(s), nil
	}
	hexOnly := strings.ReplaceAll(s, "-", "")
	if len(hexOnly) != 32 || !isHex(hexOnly) {
		return "", badLink("неверный UUID")
	}
	return hexOnly[0:8] + "-" + hexOnly[8:12] + "-" + hexOnly[12:16] + "-" + hexOnly[16:20] + "-" + hexOnly[20:], nil
}

func normalizeKey(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", badLink("для REALITY нужен публичный ключ (pbk)")
	}
	var raw []byte
	var err error
	switch {
	case strings.ContainsAny(s, "+/="):
		raw, err = base64.StdEncoding.DecodeString(s)
	default:
		raw, err = base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			raw, err = base64.URLEncoding.DecodeString(s)
		}
		if err != nil {
			raw, err = base64.StdEncoding.DecodeString(s)
		}
	}
	if err != nil || len(raw) != 32 {
		return "", badLink("неверный публичный ключ (pbk)")
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// normalizePins checks pinned certificate hashes: 64 hex digits each,
// OpenSSL-style colons allowed, separated by commas.
func normalizePins(s string) (string, error) {
	var out []string
	for _, v := range strings.Split(s, ",") {
		v = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(v), ":", ""))
		if v == "" {
			continue
		}
		if len(v) != 64 || !isHex(v) {
			return "", badLink("неверный отпечаток сертификата (pcs): нужен SHA-256 из 64 шестнадцатеричных цифр")
		}
		out = append(out, v)
	}
	return strings.Join(out, ","), nil
}

func normalizeShortID(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if len(s) > 16 || len(s)%2 != 0 || !isHex(s) {
		return badLink("неверный short id (sid)")
	}
	return nil
}

func canonicalNetwork(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "tcp", "raw":
		return "tcp"
	case "ws", "websocket":
		return "ws"
	case "grpc", "gun":
		return "grpc"
	case "xhttp", "splithttp":
		return "xhttp"
	case "httpupgrade":
		return "httpupgrade"
	default:
		return strings.ToLower(strings.TrimSpace(s))
	}
}

func supportedNetwork(s string) bool {
	switch s {
	case "tcp", "ws", "grpc", "xhttp", "httpupgrade":
		return true
	default:
		return false
	}
}

func canonicalSecurity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "none":
		return "none"
	case "reality":
		return "reality"
	case "tls":
		return "tls"
	default:
		return strings.ToLower(strings.TrimSpace(s))
	}
}

func first(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}

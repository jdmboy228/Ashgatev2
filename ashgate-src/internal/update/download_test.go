package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"testing"
)

// Public RFC 8032 Section 7.1 Ed25519 synthetic test vectors (no private key generation).
const (
	rfc8032Vector1SeedHex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
	rfc8032Vector1PubHex  = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"

	rfc8032Vector2SeedHex = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
	rfc8032Vector2PubHex  = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
)

const testReleaseBase = "https://github.com/jdmboy228/Ashgatev2/releases/download"

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func rfc8032KeyPair(t *testing.T, seedHex, wantPubHex string) (ed25519.PrivateKey, ed25519.PublicKey, string) {
	t.Helper()
	seed, err := hex.DecodeString(seedHex)
	if err != nil {
		t.Fatalf("decode RFC 8032 seed: %v", err)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	if got := hex.EncodeToString(pub); got != wantPubHex {
		t.Fatalf("RFC 8032 public key = %s, want %s", got, wantPubHex)
	}
	return priv, pub, base64.StdEncoding.EncodeToString(pub)
}

func setTestPublicKey(t *testing.T, pubB64 string) {
	t.Helper()
	orig := PublicKey
	PublicKey = pubB64
	t.Cleanup(func() {
		PublicKey = orig
	})
}

func releaseAssetURLs(ver string) (exeURL, shaURL, sigURL string) {
	prefix := fmt.Sprintf("%s/v%s/ashgate.exe", testReleaseBase, ver)
	return prefix, prefix + ".sha256", prefix + ".sig"
}

func sha256HexLower(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func signReleaseDigest(priv ed25519.PrivateKey, ver, digestHex string) string {
	msg := fmt.Sprintf("Ashgate windows-amd64 v%s\n%s  ashgate.exe\n", ver, digestHex)
	sig := ed25519.Sign(priv, []byte(msg))
	return base64.StdEncoding.EncodeToString(sig) + "\n"
}

func bytesResponse(req *http.Request, status int, data []byte) *http.Response {
	h := make(http.Header)
	h.Set("Content-Length", strconv.Itoa(len(data)))
	return &http.Response{
		StatusCode:    status,
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Header:        h,
		Body:          io.NopCloser(bytes.NewReader(data)),
		ContentLength: int64(len(data)),
		Request:       req,
	}
}

func syntheticPayload() []byte {
	return bytes.Repeat([]byte("MZ-synthetic-ashgate-test-image-"), 2048) // 64 KiB
}

type failingReader struct {
	prefix []byte
	err    error
	sent   bool
}

func (r *failingReader) Read(p []byte) (int, error) {
	if !r.sent && len(r.prefix) > 0 {
		n := copy(p, r.prefix)
		r.prefix = r.prefix[n:]
		if len(r.prefix) == 0 {
			r.sent = true
		}
		return n, nil
	}
	return 0, r.err
}

type cancelAfterChunkReader struct {
	chunk  []byte
	cancel context.CancelFunc
	ctx    context.Context
	sent   bool
}

func (r *cancelAfterChunkReader) Read(p []byte) (int, error) {
	if !r.sent && len(r.chunk) > 0 {
		n := copy(p, r.chunk)
		r.chunk = r.chunk[n:]
		if len(r.chunk) == 0 {
			r.sent = true
			r.cancel()
		}
		return n, nil
	}
	<-r.ctx.Done()
	return 0, r.ctx.Err()
}

func TestDownloadSuccess(t *testing.T) {
	priv, _, pubB64 := rfc8032KeyPair(t, rfc8032Vector1SeedHex, rfc8032Vector1PubHex)
	setTestPublicKey(t, pubB64)

	const ver = "1.2.3"
	payload := syntheticPayload()
	digest := sha256HexLower(payload)
	shaBody := []byte(digest + "  ashgate.exe\n")
	sigBody := []byte(signReleaseDigest(priv, ver, digest))
	exeURL, shaURL, sigURL := releaseAssetURLs(ver)

	var mu sync.Mutex
	seen := map[string]int{}
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodGet {
			t.Errorf("unexpected method %s for %s", req.Method, req.URL)
		}
		u := req.URL.String()
		mu.Lock()
		seen[u]++
		mu.Unlock()
		switch u {
		case exeURL:
			return bytesResponse(req, http.StatusOK, payload), nil
		case shaURL:
			return bytesResponse(req, http.StatusOK, shaBody), nil
		case sigURL:
			return bytesResponse(req, http.StatusOK, sigBody), nil
		default:
			t.Errorf("unexpected URL requested: %s", u)
			return bytesResponse(req, http.StatusNotFound, nil), nil
		}
	})

	client := &http.Client{Transport: rt}
	var dst bytes.Buffer
	var progMu sync.Mutex
	var calls [][2]int64
	progress := func(done, total int64) {
		progMu.Lock()
		calls = append(calls, [2]int64{done, total})
		progMu.Unlock()
	}

	if err := download(context.Background(), client, ver, &dst, progress); err != nil {
		t.Fatalf("download failed: %v", err)
	}
	if !bytes.Equal(dst.Bytes(), payload) {
		t.Fatalf("downloaded payload mismatch: got %d bytes, want %d bytes", dst.Len(), len(payload))
	}
	for _, wantURL := range []string{exeURL, shaURL, sigURL} {
		if seen[wantURL] != 1 {
			t.Errorf("request count for %s = %d, want 1", wantURL, seen[wantURL])
		}
	}
	if len(calls) == 0 {
		t.Fatal("progress callback was never called")
	}
	var prev int64
	for i, c := range calls {
		done, total := c[0], c[1]
		if done < prev || done < 0 || done > int64(len(payload)) {
			t.Fatalf("progress call %d out of order/range: done=%d prev=%d max=%d", i, done, prev, len(payload))
		}
		if total > 0 && total != int64(len(payload)) {
			t.Fatalf("progress call %d total=%d, want %d", i, total, len(payload))
		}
		prev = done
	}
	if last := calls[len(calls)-1]; last[0] != int64(len(payload)) {
		t.Fatalf("final progress done=%d, want %d", last[0], len(payload))
	}

	// Nil progress callback must also succeed without panicking.
	var dstNil bytes.Buffer
	if err := download(context.Background(), client, ver, &dstNil, nil); err != nil {
		t.Fatalf("download with nil progress failed: %v", err)
	}
	if !bytes.Equal(dstNil.Bytes(), payload) {
		t.Fatalf("downloaded payload mismatch with nil progress")
	}
}

func TestDownloadBadHash(t *testing.T) {
	priv, _, pubB64 := rfc8032KeyPair(t, rfc8032Vector1SeedHex, rfc8032Vector1PubHex)
	setTestPublicKey(t, pubB64)

	const ver = "1.2.3"
	payload := syntheticPayload()
	digest := sha256HexLower(payload)
	tampered := append([]byte(nil), payload...)
	tampered[len(tampered)/2] ^= 0xff
	tamperedDigest := sha256HexLower(tampered)
	exeURL, shaURL, sigURL := releaseAssetURLs(ver)

	cases := []struct {
		name    string
		exeBody []byte
		shaBody []byte
		sigBody []byte
	}{
		{
			// .sha256 and .sig are validly signed for payload, but ashgate.exe bytes differ.
			name:    "mismatched_binary_with_valid_sig",
			exeBody: tampered,
			shaBody: []byte(digest + "  ashgate.exe\n"),
			sigBody: []byte(signReleaseDigest(priv, ver, digest)),
		},
		{
			// .sha256 carries a different valid digest than the binary and signature.
			name:    "tampered_sha256_file",
			exeBody: payload,
			shaBody: []byte(tamperedDigest + "  ashgate.exe\n"),
			sigBody: []byte(signReleaseDigest(priv, ver, digest)),
		},
		{
			name:    "malformed_sha256_file",
			exeBody: payload,
			shaBody: []byte("not-a-valid-hex-digest  ashgate.exe\n"),
			sigBody: []byte(signReleaseDigest(priv, ver, digest)),
		},
		{
			name:    "empty_sha256_file",
			exeBody: payload,
			shaBody: []byte(""),
			sigBody: []byte(signReleaseDigest(priv, ver, digest)),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					switch req.URL.String() {
					case exeURL:
						return bytesResponse(req, http.StatusOK, tc.exeBody), nil
					case shaURL:
						return bytesResponse(req, http.StatusOK, tc.shaBody), nil
					case sigURL:
						return bytesResponse(req, http.StatusOK, tc.sigBody), nil
					default:
						return bytesResponse(req, http.StatusNotFound, nil), nil
					}
				}),
			}
			var dst bytes.Buffer
			if err := download(context.Background(), client, ver, &dst, nil); err == nil {
				t.Fatalf("%s: download succeeded, want error", tc.name)
			}
		})
	}
}

func TestDownloadBadSignature(t *testing.T) {
	priv1, _, pub1B64 := rfc8032KeyPair(t, rfc8032Vector1SeedHex, rfc8032Vector1PubHex)
	priv2, _, _ := rfc8032KeyPair(t, rfc8032Vector2SeedHex, rfc8032Vector2PubHex)

	const ver = "1.2.3"
	payload := syntheticPayload()
	digest := sha256HexLower(payload)
	shaBody := []byte(digest + "  ashgate.exe\n")
	exeURL, shaURL, sigURL := releaseAssetURLs(ver)

	validMsg := fmt.Sprintf("Ashgate windows-amd64 v%s\n%s  ashgate.exe\n", ver, digest)
	validSigRaw := ed25519.Sign(priv1, []byte(validMsg))
	flippedSigRaw := append([]byte(nil), validSigRaw...)
	flippedSigRaw[0] ^= 0x01

	cases := []struct {
		name    string
		pubKey  string
		sigBody []byte
	}{
		{
			name:    "corrupted_signature_bit_flip",
			pubKey:  pub1B64,
			sigBody: []byte(base64.StdEncoding.EncodeToString(flippedSigRaw) + "\n"),
		},
		{
			name:    "signed_by_wrong_key",
			pubKey:  pub1B64,
			sigBody: []byte(signReleaseDigest(priv2, ver, digest)),
		},
		{
			name:    "signed_for_wrong_version",
			pubKey:  pub1B64,
			sigBody: []byte(signReleaseDigest(priv1, "9.9.9", digest)),
		},
		{
			name:    "invalid_base64_signature",
			pubKey:  pub1B64,
			sigBody: []byte("!!!not-valid-base64!!!\n"),
		},
		{
			name:    "truncated_signature",
			pubKey:  pub1B64,
			sigBody: []byte(base64.StdEncoding.EncodeToString(validSigRaw[:32]) + "\n"),
		},
		{
			name:    "empty_public_key",
			pubKey:  "",
			sigBody: []byte(base64.StdEncoding.EncodeToString(validSigRaw) + "\n"),
		},
		{
			name:    "malformed_public_key",
			pubKey:  "!!!not-base64-pubkey!!!",
			sigBody: []byte(base64.StdEncoding.EncodeToString(validSigRaw) + "\n"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setTestPublicKey(t, tc.pubKey)
			client := &http.Client{
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					switch req.URL.String() {
					case exeURL:
						return bytesResponse(req, http.StatusOK, payload), nil
					case shaURL:
						return bytesResponse(req, http.StatusOK, shaBody), nil
					case sigURL:
						return bytesResponse(req, http.StatusOK, tc.sigBody), nil
					default:
						return bytesResponse(req, http.StatusNotFound, nil), nil
					}
				}),
			}
			var dst bytes.Buffer
			if err := download(context.Background(), client, ver, &dst, nil); err == nil {
				t.Fatalf("%s: download succeeded, want error", tc.name)
			}
		})
	}
}

func TestDownloadInterrupted(t *testing.T) {
	priv, _, pubB64 := rfc8032KeyPair(t, rfc8032Vector1SeedHex, rfc8032Vector1PubHex)
	setTestPublicKey(t, pubB64)

	const ver = "1.2.3"
	payload := syntheticPayload()
	digest := sha256HexLower(payload)
	shaBody := []byte(digest + "  ashgate.exe\n")
	sigBody := []byte(signReleaseDigest(priv, ver, digest))
	exeURL, shaURL, sigURL := releaseAssetURLs(ver)

	t.Run("mid_stream_read_error", func(t *testing.T) {
		client := &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				switch req.URL.String() {
				case exeURL:
					h := make(http.Header)
					h.Set("Content-Length", strconv.Itoa(len(payload)))
					return &http.Response{
						StatusCode:    http.StatusOK,
						Status:        "200 OK",
						Header:        h,
						Body:          io.NopCloser(&failingReader{prefix: payload[:8192], err: io.ErrUnexpectedEOF}),
						ContentLength: int64(len(payload)),
						Request:       req,
					}, nil
				case shaURL:
					return bytesResponse(req, http.StatusOK, shaBody), nil
				case sigURL:
					return bytesResponse(req, http.StatusOK, sigBody), nil
				default:
					return bytesResponse(req, http.StatusNotFound, nil), nil
				}
			}),
		}
		var dst bytes.Buffer
		if err := download(context.Background(), client, ver, &dst, nil); err == nil {
			t.Fatal("mid_stream_read_error: download succeeded, want error")
		}
	})

	t.Run("truncated_eof", func(t *testing.T) {
		half := payload[:len(payload)/2]
		client := &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				switch req.URL.String() {
				case exeURL:
					h := make(http.Header)
					h.Set("Content-Length", strconv.Itoa(len(payload)))
					return &http.Response{
						StatusCode:    http.StatusOK,
						Status:        "200 OK",
						Header:        h,
						Body:          io.NopCloser(bytes.NewReader(half)),
						ContentLength: int64(len(payload)),
						Request:       req,
					}, nil
				case shaURL:
					return bytesResponse(req, http.StatusOK, shaBody), nil
				case sigURL:
					return bytesResponse(req, http.StatusOK, sigBody), nil
				default:
					return bytesResponse(req, http.StatusNotFound, nil), nil
				}
			}),
		}
		var dst bytes.Buffer
		if err := download(context.Background(), client, ver, &dst, nil); err == nil {
			t.Fatal("truncated_eof: download succeeded, want error")
		}
	})

	t.Run("context_canceled_mid_stream", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		client := &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				switch req.URL.String() {
				case exeURL:
					h := make(http.Header)
					h.Set("Content-Length", strconv.Itoa(len(payload)))
					return &http.Response{
						StatusCode: http.StatusOK,
						Status:     "200 OK",
						Header:     h,
						Body: io.NopCloser(&cancelAfterChunkReader{
							chunk:  payload[:4096],
							cancel: cancel,
							ctx:    req.Context(),
						}),
						ContentLength: int64(len(payload)),
						Request:       req,
					}, nil
				case shaURL:
					return bytesResponse(req, http.StatusOK, shaBody), nil
				case sigURL:
					return bytesResponse(req, http.StatusOK, sigBody), nil
				default:
					return bytesResponse(req, http.StatusNotFound, nil), nil
				}
			}),
		}
		var dst bytes.Buffer
		err := download(ctx, client, ver, &dst, nil)
		if err == nil {
			t.Fatal("context_canceled_mid_stream: download succeeded, want error")
		}
		if !errors.Is(err, context.Canceled) && ctx.Err() == nil {
			t.Fatalf("expected canceled context, got err=%v ctx.Err=%v", err, ctx.Err())
		}
	})

	for _, failing := range []struct {
		name string
		url  string
	}{
		{"exe_404", exeURL},
		{"sha256_404", shaURL},
		{"sig_404", sigURL},
	} {
		t.Run(failing.name, func(t *testing.T) {
			client := &http.Client{
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					u := req.URL.String()
					if u == failing.url {
						return bytesResponse(req, http.StatusNotFound, []byte("not found")), nil
					}
					switch u {
					case exeURL:
						return bytesResponse(req, http.StatusOK, payload), nil
					case shaURL:
						return bytesResponse(req, http.StatusOK, shaBody), nil
					case sigURL:
						return bytesResponse(req, http.StatusOK, sigBody), nil
					default:
						return bytesResponse(req, http.StatusNotFound, nil), nil
					}
				}),
			}
			var dst bytes.Buffer
			if err := download(context.Background(), client, ver, &dst, nil); err == nil {
				t.Fatalf("%s: download succeeded, want error", failing.name)
			}
		})
	}
}

func TestDefaultClientCheckRedirect(t *testing.T) {
	check := defaultClient().CheckRedirect
	if check == nil {
		t.Fatal("defaultClient().CheckRedirect is nil")
	}

	makeReq := func(rawURL string) *http.Request {
		req, err := http.NewRequest(http.MethodGet, rawURL, nil)
		if err != nil {
			t.Fatalf("NewRequest(%q): %v", rawURL, err)
		}
		return req
	}

	initial := makeReq(testReleaseBase + "/v1.2.3/ashgate.exe")

	// Foreign hosts, HTTP downgrades, and non-HTTPS schemes must be rejected.
	for _, bad := range []string{
		"https://evil.example/ashgate.exe",
		"https://github.com.evil.example/jdmboy228/Ashgatev2/releases/download/v1.2.3/ashgate.exe",
		"https://evil-githubusercontent.com/ashgate.exe",
		"https://attacker.invalid/objects.githubusercontent.com/ashgate.exe",
		"http://github.com/jdmboy228/Ashgatev2/releases/download/v1.2.3/ashgate.exe",
		"http://raw.githubusercontent.com/jdmboy228/Ashgatev2/main/version.json",
		"http://objects.githubusercontent.com/ashgate.exe",
		"file:///C:/Windows/System32/cmd.exe",
	} {
		if err := check(makeReq(bad), []*http.Request{initial}); err == nil {
			t.Errorf("CheckRedirect accepted forbidden target %q", bad)
		}
	}

	// Too many redirects must be rejected even on an allowed host.
	tooMany := []*http.Request{initial, initial, initial, initial, initial}
	if err := check(makeReq(testReleaseBase+"/v1.2.3/ashgate.exe"), tooMany); err == nil {
		t.Error("CheckRedirect accepted 5 prior redirects, want error")
	}

	// Legitimate HTTPS redirect on github.com within redirect limit is allowed.
	if err := check(makeReq(testReleaseBase+"/v1.2.3/ashgate.exe"), []*http.Request{initial}); err != nil {
		t.Errorf("CheckRedirect rejected valid github.com HTTPS redirect: %v", err)
	}

	// End-to-end: download using defaultClient().CheckRedirect refuses a 302 to a foreign host.
	priv, _, pubB64 := rfc8032KeyPair(t, rfc8032Vector1SeedHex, rfc8032Vector1PubHex)
	setTestPublicKey(t, pubB64)

	const ver = "1.2.3"
	payload := syntheticPayload()
	digest := sha256HexLower(payload)
	shaBody := []byte(digest + "  ashgate.exe\n")
	sigBody := []byte(signReleaseDigest(priv, ver, digest))
	exeURL, shaURL, sigURL := releaseAssetURLs(ver)

	for _, tc := range []struct {
		name     string
		location string
	}{
		{"foreign_https_host", "https://evil.example/ashgate.exe"},
		{"http_downgrade", "http://github.com/jdmboy228/Ashgatev2/releases/download/v1.2.3/ashgate.exe"},
	} {
		t.Run("download_rejects_"+tc.name, func(t *testing.T) {
			var mu sync.Mutex
			followedForeign := false
			client := &http.Client{
				CheckRedirect: defaultClient().CheckRedirect,
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					u := req.URL.String()
					if u == tc.location {
						mu.Lock()
						followedForeign = true
						mu.Unlock()
						return bytesResponse(req, http.StatusOK, payload), nil
					}
					switch u {
					case exeURL:
						h := make(http.Header)
						h.Set("Location", tc.location)
						return &http.Response{
							StatusCode: http.StatusFound,
							Status:     "302 Found",
							Header:     h,
							Body:       io.NopCloser(bytes.NewReader(nil)),
							Request:    req,
						}, nil
					case shaURL:
						return bytesResponse(req, http.StatusOK, shaBody), nil
					case sigURL:
						return bytesResponse(req, http.StatusOK, sigBody), nil
					default:
						return bytesResponse(req, http.StatusNotFound, nil), nil
					}
				}),
			}
			var dst bytes.Buffer
			if err := download(context.Background(), client, ver, &dst, nil); err == nil {
				t.Fatalf("%s: download succeeded across forbidden redirect, want error", tc.name)
			}
			mu.Lock()
			gotFollowed := followedForeign
			mu.Unlock()
			if gotFollowed {
				t.Fatalf("%s: client followed forbidden redirect to %s", tc.name, tc.location)
			}
		})
	}
}

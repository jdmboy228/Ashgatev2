package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
)

// PublicKey is the Ed25519 release key pinned in tools/update.bat too.
// Rotation requires updating both pins before publishing a new release.
var PublicKey = "URX78VZ2eFzqZltKcUl/HnmecBJtduJNjCPFLBaApCk="

const releases = "https://github.com/jdmboy228/Ashgatev2/releases/"
const maxBinary = 256 << 20

var stable = regexp.MustCompile(`^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}$`)

func enabled(v string) bool {
	key, err := base64.StdEncoding.DecodeString(PublicKey)
	return stable.MatchString(v) && err == nil && len(key) == ed25519.PublicKeySize
}

func download(ctx context.Context, client *http.Client, version string, dest io.Writer, progress func(int64, int64)) error {
	if !enabled(version) {
		return errors.New("нет доверенного ключа или версия не поддерживается")
	}
	base := releases + "download/v" + version + "/ashgate.exe"
	get := func(suffix string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+suffix, nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, errors.New("не удалось скачать обновление с GitHub")
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, fmt.Errorf("GitHub ответил %d", resp.StatusCode)
		}
		return resp, nil
	}
	read := func(s string) ([]byte, error) {
		resp, err := get(s)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(io.LimitReader(resp.Body, 1025))
		if err != nil || len(b) > 1024 {
			return nil, errors.New("повреждены данные проверки обновления")
		}
		return b, nil
	}
	sum, err := read(".sha256")
	if err != nil {
		return err
	}
	raw, err := read(".sig")
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	key, _ := base64.StdEncoding.DecodeString(PublicKey)
	if err != nil || !ed25519.Verify(key, append([]byte("Ashgate windows-amd64 v"+version+"\n"), sum...), sig) {
		return errors.New("неверная подпись обновления")
	}
	resp, err := get("")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.ContentLength > maxBinary {
		return errors.New("слишком большой файл обновления")
	}
	h := sha256.New()
	var n int64
	w := io.MultiWriter(dest, h)
	buf := make([]byte, 64<<10)
	for {
		k, e := resp.Body.Read(buf)
		n += int64(k)
		if n > maxBinary {
			return errors.New("слишком большой файл обновления")
		}
		if k > 0 {
			if _, err = w.Write(buf[:k]); err != nil {
				return errors.New("не удалось записать обновление")
			}
			if progress != nil {
				progress(n, resp.ContentLength)
			}
		}
		if e == io.EOF {
			break
		}
		if e != nil {
			return errors.New("скачивание прервано")
		}
	}
	if n == 0 || resp.ContentLength > 0 && n != resp.ContentLength {
		return errors.New("файл скачан не полностью")
	}
	if fmt.Sprintf("%x  ashgate.exe\n", h.Sum(nil)) != string(sum) {
		return errors.New("не совпадает SHA-256 обновления")
	}
	return ctx.Err()
}

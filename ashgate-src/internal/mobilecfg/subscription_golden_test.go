package mobilecfg

import (
	"testing"

	"ashgate/internal/golden"
)

func TestSubscriptionGoldenMobile(t *testing.T) {
	const base = "vless://00000000-0000-4000-8000-000000000001@vpn.example.test"
	const plain = base + "?type=xhttp"
	const secure = plain + "&security=tls"
	const named = secure + "#A%2FB"
	const tcp = base + "?security=tls"
	type result struct {
		Profiles []Profile `json:"profiles"`
		Error    string    `json:"error,omitempty"`
	}
	got := make(map[string]result)
	for name, link := range map[string]string{"invalid": "vless://broken",
		"tcp":     tcp,
		"plain":   plain,
		"unnamed": " " + secure + " "} {
		p, err := FromLink(link)
		if err != nil {
			got[name] = result{Error: err.Error()}
		} else {
			got[name] = result{Profiles: []Profile{p}}
		}
	}
	for name, body := range map[string]string{
		"filtered": tcp + "\n" + plain + "\nvless://broken",
		"mixed":    named + "\n" + tcp + "\n" + secure + "\n" + plain + "\n" + named,
	} {
		profiles, err := FromSubscription([]byte(body))
		r := result{Profiles: profiles}
		if err != nil {
			r.Error = err.Error()
		}
		got[name] = r
	}
	golden.Check(t, "subscription_mobile", got)
}

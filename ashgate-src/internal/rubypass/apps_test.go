package rubypass

import (
	"net/netip"
	"testing"
)

func TestIsRussianPublisher(t *testing.T) {
	positives := []string{
		"Yandex LLC",
		"OOO Yandex",
		"VK Company",
		"V Kontakte LLC",
		"Mail.Ru Group",
		"Sberbank of Russia",
		"Sber",
		"Tinkoff Bank",
		"T-Bank",
		"AO Kaspersky Lab",
		"Doctor Web, Ltd.",
		"Dr.Web",
		"OOO Crypto-Pro",
		"CryptoPro",
		"2GIS",
		"DoubleGIS",
		"Ozon",
		"Wildberries LLC",
		"Avito",
		"Alfa-Bank",
		"Alfabank",
		"VTB Bank",
		"Gosuslugi",
		"PJSC Rostelecom",
		"MTS PJSC",
		"VimpelCom",
		"Beeline",
		"MegaFon",
		"Positive Technologies",
		"1C-Bitrix",
		"1C LLC",
		"MoyOffice",
		"MyOffice",
		"RuStore",
	}
	for _, s := range positives {
		if !IsRussianPublisher(s) {
			t.Errorf("IsRussianPublisher(%q) = false, want true", s)
		}
	}

	negatives := []string{
		"",
		"Microsoft Corporation",
		"Google LLC",
		"Mozilla Corporation",
		"Samd LLC",
		"Positive Software Inc",
		"Cyber Security Solutions",
		"Ozone Corp",
		"Gravito Studio",
		"AVK Systems",
		"1C2 Technologies",
		"MyOfficeSpace LLC",
	}
	for _, s := range negatives {
		if IsRussianPublisher(s) {
			t.Errorf("IsRussianPublisher(%q) = true, want false", s)
		}
	}
}

func TestIsRussianAppAndWebView2(t *testing.T) {
	positives := []string{
		"yandex.exe",
		`C:\Users\u\AppData\Local\Yandex\YandexDisk2\YandexDisk2.exe`,
		"yandexmusic.exe",
		"yandextelemost.exe",
		"yandexupdate.exe",
		"yandexpack.exe",
		`C:\Users\u\AppData\Local\Yandex\YandexBrowser\Application\browser.exe`,
		"vk.exe",
		"vkcalls.exe",
		"vkmessenger.exe",
		"sberapp.exe",
		"tbank.exe",
		"tinkoff.exe",
		"cryptopro.exe",
		"cpverify.exe",
		"cades.exe",
		"gosuslugi.exe",
		"avp.exe",
		"avpui.exe",
		"kasperskyvpn.exe",
		"drweb32w.exe",
		"dwservice.exe",
		"2gis.exe",
		"ozon.exe",
		"wildberries.exe",
		`C:\Users\u\AppData\Local\VK\Max\max.exe`,
		`C:\Program Files\Max\max.exe`,
		"mailruagent.exe",
		"mygames.exe",
		`C:\Program Files (x86)\Microsoft\EdgeWebView\Application\120.0\msedgewebview2.exe`,
	}
	for _, app := range positives {
		if !IsRussianApp(app) {
			t.Errorf("IsRussianApp(%q) = false, want true", app)
		}
	}

	negatives := []string{
		"",
		"chrome.exe",
		"discord.exe",
		"browser.exe",
		`C:\Program Files\SomeBrowser\browser.exe`,
		"max.exe",
		`C:\Program Files\3ds Max\max.exe`,
		"yandex",
		"steam.exe",
	}
	for _, app := range negatives {
		if IsRussianApp(app) {
			t.Errorf("IsRussianApp(%q) = true, want false", app)
		}
	}

	if !IsWebView2(`C:\Program Files (x86)\Microsoft\EdgeWebView\Application\msedgewebview2.exe`) {
		t.Error("IsWebView2 returned false for msedgewebview2.exe")
	}
	if IsWebView2("msedge.exe") {
		t.Error("IsWebView2 returned true for msedge.exe")
	}
}

func TestIsBrowserApp(t *testing.T) {
	browsers := []string{
		"chrome.exe",
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
		"firefox.exe",
		"brave.exe",
		"opera.exe",
		"opera_gx.exe",
		"vivaldi.exe",
		"chromium.exe",
		"waterfox.exe",
		"librewolf.exe",
		"zen.exe",
		"yandex.exe",
		`C:\Users\u\AppData\Local\Yandex\YandexBrowser\Application\browser.exe`,
	}
	for _, b := range browsers {
		if !IsBrowserApp(b) {
			t.Errorf("IsBrowserApp(%q) = false, want true", b)
		}
	}

	nonBrowsers := []string{
		"",
		"browser.exe",
		"curl.exe",
		"discord.exe",
		"msedgewebview2.exe",
	}
	for _, b := range nonBrowsers {
		if IsBrowserApp(b) {
			t.Errorf("IsBrowserApp(%q) = true, want false", b)
		}
	}
}

func TestIsDownloadOrTempPath(t *testing.T) {
	positives := []string{
		`C:\Users\Alice\Downloads\installer.exe`,
		`C:/Users/Alice/Downloads/sub/setup.exe`,
		`D:\Temp\helper.exe`,
		`C:\Users\Alice\AppData\Local\Temp\unpacked\foo.exe`,
		`C:\Windows\Temp\svc.exe`,
		`\\?\C:\Users\Alice\AppData\Local\Microsoft\Windows\INetCache\IE\run.exe`,
	}
	for _, p := range positives {
		if !IsDownloadOrTempPath(p) {
			t.Errorf("IsDownloadOrTempPath(%q) = false, want true", p)
		}
	}

	negatives := []string{
		"",
		`C:\Program Files\App\app.exe`,
		`C:\Users\Alice\temp_data\app.exe`,
		`C:\Users\Alice\Downloads_old\app.exe`,
	}
	for _, p := range negatives {
		if IsDownloadOrTempPath(p) {
			t.Errorf("IsDownloadOrTempPath(%q) = true, want false", p)
		}
	}
}

func TestIsYandexDNSIP(t *testing.T) {
	positives := []string{
		"77.88.8.8",
		"77.88.8.1",
		"2a02:6b8::feed:0ff",
		"2a02:6b8:0:1::feed:0ff",
		"::ffff:77.88.8.8",
	}
	for _, s := range positives {
		if !IsYandexDNSIP(netip.MustParseAddr(s)) {
			t.Errorf("IsYandexDNSIP(%s) = false, want true", s)
		}
	}

	negatives := []netip.Addr{
		{},
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("77.88.8.2"),
		netip.MustParseAddr("2a02:6b8::1"),
	}
	for _, addr := range negatives {
		if IsYandexDNSIP(addr) {
			t.Errorf("IsYandexDNSIP(%v) = true, want false", addr)
		}
	}
}

package io.ashgate.android

import io.ashgate.android.ProfileInput.Kind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

// Fake servers only: documentation addresses and made-up ids.
class ProfileInputTest {
    @Test
    fun unchangedActiveImportSkipsReconnectButRoutingChangesDoNot() {
        val original = "vless://id@server.example:443?type=xhttp#old"
        var reconnects = 0
        fun save(link: String): Set<String> = ProfileInput.saveAndReconnect(
            mapOf("server" to listOf("active")), listOf("server"), null,
            persist = { assigned, _ ->
                ProfileInput.changedIds(
                    mapOf("active" to original), mapOf(requireNotNull(assigned.single()) to link),
                ) { ProfileInput.connection("vless", it, "", 0, "", "") }
            },
            activeSelection = { "active" },
            reconnect = { reconnects++ },
        )
        assertEquals(emptySet<String>(), save(original))
        assertEquals(emptySet<String>(), save(original.replace("#old", "#new")))
        assertEquals(0, reconnects)
        assertEquals(setOf("active"), save(original.replace("xhttp", "tcp")))
        assertEquals(1, reconnects)
        val proxy = ProfileInput.changedIds(mapOf("p" to "old"), mapOf("p" to "new")) {
            ProfileInput.connection("socks5", "", "proxy.example", 1080, "user", it)
        }
        assertEquals(setOf("p"), proxy)
    }

    @Test
    fun failedParseCannotApproveAnEditedLink() {
        val state = ProfileLinkState(accepted = true)
        state.edited()
        val value = "http://server.example/sub"
        assertEquals(Kind.INSECURE_SUBSCRIPTION, state.parse(value, fromVless = true))
        assertEquals(true, state.needsParse(true, value))
        val proxy = state.parse("https://proxy.example:443", fromVless = true) as ProfileInput.Proxy
        assertEquals(true, proxy.confirmPlainHttp)
        assertEquals(false, state.needsParse(false, ""))
    }

    @Test
    fun linkRequiresExplicitParsingAfterEachEditAndSurvivesRotation() {
        for (value in listOf(link, "https://server.example/sub")) {
            val state = ProfileLinkState()
            assertEquals(true, state.needsParse(true, value))
            state.parse(value, fromVless = true)
            val restored = ProfileLinkState(state.accepted)
            assertEquals(false, restored.needsParse(true, value))
            restored.edited()
            assertEquals(true, ProfileLinkState(restored.accepted).needsParse(true, value + "2"))
        }
    }

    @Test
    fun proxyDraftIsIndependentOfExistingVlessAndManualFields() {
        val state = ProfileLinkState(accepted = true)
        assertEquals(true, state.needsParse(false, "socks5://proxy.example:1080"))
        assertEquals(Kind.INVALID_PROXY, state.parse("broken", fromVless = false))
        assertEquals(true, state.needsParse(false, "broken"))
        assertEquals(false, state.needsParse(false, ""))
        assertEquals(false, state.needsParse(true, link))
        assertEquals(Kind.SUBSCRIPTION, state.parse("https://server.example/sub", fromVless = false))
        assertEquals(false, state.needsParse(true, "https://server.example/sub"))
    }

    private val uuid = "11111111-2222-4333-8444-555555555555"
    private val link = "vless://$uuid@server.example:8443?type=xhttp&security=reality&sid=ab12#Sweden"

    @Test
    fun socksAliasesDecodeEachComponentOnce() {
        for (scheme in listOf("SoCkS", "SOCKS5", "socks5H")) {
            val proxy = ProfileInput.kind("  $scheme://u+%40:p%3A%2520@proxy.example:1080/#%D0%AF+🚀\n") as ProfileInput.Proxy
            assertEquals("socks5", proxy.kind)
            assertEquals("proxy.example", proxy.host)
            assertEquals(1080, proxy.port)
            assertEquals("u+@", proxy.user)
            assertEquals("p:%20", proxy.pass)
            assertEquals("Я+🚀", proxy.name)
            assertEquals(false, proxy.confirmPlainHttp)
        }
    }

    @Test
    fun httpImportsResetMissingFieldsAndOnlyHttpsNeedsConfirmation() {
        val secure = ProfileInput.kind("HTTPS://alice@[2001:db8::1]:65535/") as ProfileInput.Proxy
        assertEquals("http", secure.kind)
        assertEquals(true, secure.confirmPlainHttp)
        assertEquals("2001:db8::1", secure.host)
        assertEquals("[2001:db8::1]:65535", secure.name)
        assertEquals("alice", secure.user)
        assertEquals("", secure.pass)
        val plain = ProfileInput.kind("hTTp://192.0.2.1:1") as ProfileInput.Proxy
        assertEquals("http", plain.kind)
        assertEquals(false, plain.confirmPlainHttp)
        assertEquals("192.0.2.1:1", plain.name)
        assertEquals("", plain.user)
        assertEquals("", plain.pass)
    }

    @Test
    fun telegramBeforeSubscriptions() {
        for (base in listOf("TG://socks", "https://T.ME/socks")) {
            for (host in listOf("2001:db8::1", "%5B2001%3Adb8%3A%3A1%5D")) {
                val input = "$base?port=1080&server=$host&user=a+b&pass=%2B%26%3D#A+B"
                val proxy = ProfileInput.kind(input) as ProfileInput.Proxy
                assertEquals("socks5", proxy.kind)
                assertEquals("2001:db8::1", proxy.host)
                assertEquals(1080, proxy.port)
                assertEquals("a b", proxy.user)
                assertEquals("+&=", proxy.pass)
                assertEquals("A+B", proxy.name)
                assertEquals(false, proxy.confirmPlainHttp)
            }
        }
    }

    @Test
    fun numericHostsRequireFourCanonicalOctets() {
        for (host in listOf("127", "127.1", "127.0.1", "192.00.2.1", "192.0.2.256", "192.0.2.1.", "1.2.3.4.5")) {
            assertEquals(Kind.INVALID_PROXY, ProfileInput.kind("socks://$host:80"))
            assertEquals(Kind.INVALID_PROXY, ProfileInput.kind("tg://socks?server=$host&port=80"))
        }
        for (host in listOf("192.0.2.255", "123.example")) {
            assertEquals(host, (ProfileInput.kind("http://$host:80") as ProfileInput.Proxy).host)
        }
    }

    @Test
    fun brokenCredentialsAndTelegramPortsCannotReachSubscriptionDownload() {
        for (target in listOf(
            "t.me:443/socks?server=x&port=1", "T.ME:8443/socks/extra?server=x&port=1",
            "user:12/34@host:80", "user:12?34@host:80", "user:#34@host:80", "user/part@host:80",
            "user:p\\q@host:80",
        )) assertEquals(Kind.INVALID_PROXY, ProfileInput.kind("https://$target"))
        val proxy = ProfileInput.kind("socks://user:p%5Cq@host:80") as ProfileInput.Proxy
        assertEquals("p\\q", proxy.pass)
    }

    @Test
    fun malformedTelegramUrlsCannotBecomeSubscriptions() {
        for (target in listOf(
            "t.me./socks", "t.me/%73ocks", "t.me//socks", "T.ME.:443/%2FSOCKS/extra",
            "t.me/other?pass=fake", "t.me./other?USER=fake", "other.example/sub?server=x&user=y",
            "other.example/sub?%70ass=fake%26SERVER%3Dx", "panel.example/sub@x", "panel.example/?q=a@b",
        )) assertEquals(Kind.INVALID_PROXY, ProfileInput.kind("https://$target"))
        for (target in listOf(
            "panel.example/sub?user=a%40b", "panel.example/sub?server=x", "t.me/socks-list",
            "t.me/%2573ocks", "panel.example/sub?server=x&%2570ass=fake",
        )) assertEquals(Kind.SUBSCRIPTION, ProfileInput.kind("https://$target"))
    }

    @Test
    fun malformedProxyIsNeverASubscription() {
        val telegram = "https://t.me/socks?server=proxy.example&port=1080"
        for (suffix in listOf("&server=x", "&p%6Frt=1", "&user=a&user=b", "&user=a&pass=p&pass=q",
            "&pass=x", "&user=", "&user=%00", "&pass=%FF", "&unknown=%")) {
            assertEquals(Kind.INVALID_PROXY, ProfileInput.kind(telegram + suffix))
        }
        for (input in listOf(
            "https://u:p@proxy.example", "https://u:p@proxy.example:443/path",
            "https://u:p@proxy.example:443?q", "https://u:p@@proxy.example:443",
            "https://:p@host:1", "https://@host:1", "https://host:bad", "https://host:",
            "https://t.me/socks?port=1", "https://t.me/socks/?server=x&port=1",
            "tg://socks?server=bad+host&port=1", "tg://socks?server=x",
            "http://host", "http://bad host:1", "socks://host:1//", "socks5://host:1?",
            "socks://2001:db8::1:80", "socks://[x]:1", "socks://[:::]:1", "socks://:1",
            "socks://bad..example:80", "socks://999.0.2.1:1", "socks://u%0A:p@host:1",
            "socks://user:%GG@host:1", "socks://u:%C0%AF@host:1", "socks://host:1#%E2%82",
            "socks://host:1#%0D", "socks://host:1#raw\tcontrol", "socks://host:1#%+1",
        )) assertEquals(Kind.INVALID_PROXY, ProfileInput.kind(input))
        for (port in listOf("", "0", "65536", "+1", "-1", "１", "1.0", "999999999999")) {
            assertEquals(Kind.INVALID_PROXY, ProfileInput.kind("socks5://host:$port"))
            assertEquals(Kind.INVALID_PROXY, ProfileInput.kind("tg://socks?server=x&port=$port"))
        }
    }

    @Test
    fun plainHttpSubscriptionIsRefused() {
        assertEquals(Kind.INSECURE_SUBSCRIPTION, ProfileInput.kind("http://panel.example:2096/sub/token"))
        assertEquals(Kind.INSECURE_SUBSCRIPTION, ProfileInput.kind("  HTTP://panel.example/sub/token\n"))
    }

    @Test
    fun httpsSubscriptionIsFetched() {
        assertEquals(Kind.SUBSCRIPTION, ProfileInput.kind("https://panel.example"))
        assertEquals(Kind.SUBSCRIPTION, ProfileInput.kind("https://panel.example:443?token=fake"))
        assertEquals(Kind.SUBSCRIPTION, ProfileInput.kind("https://panel.example:443/sub"))
        assertEquals(Kind.SUBSCRIPTION, ProfileInput.kind("https://panel.example/sub/token"))
        assertEquals(Kind.SUBSCRIPTION, ProfileInput.kind(" HTTPS://panel.example/sub/token "))
    }

    @Test
    fun formRejectsUnknownTextWithoutChangingLegacyLinkClassification() {
        for (text in listOf("plain text", "other://host:123", "vless:broken", "   ")) {
            assertEquals(Kind.LINK, ProfileInput.kind(text))
            assertEquals(Kind.INVALID_PROXY, ProfileInput.formInput(text))
        }
        assertEquals(Kind.LINK, ProfileInput.formInput("  ${link.replace("vless", "VlEsS")}  "))
        assertEquals(Kind.SUBSCRIPTION, ProfileInput.formInput("https://panel.example/sub"))
        val proxy = ProfileInput.formInput("https://proxy.example:443") as ProfileInput.Proxy
        assertEquals(true, proxy.confirmPlainHttp)
    }

    @Test
    fun anythingElseIsALink() {
        assertEquals(Kind.LINK, ProfileInput.kind(link))
        assertEquals(Kind.LINK, ProfileInput.kind("httpx://nope"))
        assertEquals(Kind.LINK, ProfileInput.kind(""))
    }

    @Test
    fun serverKeyIgnoresNameAndParameters() {
        val renamed = "vless://$uuid@server.example:8443?type=xhttp&security=reality&sid=cd34&path=%2Fnew#Other"
        assertEquals("$uuid@server.example:8443", ProfileInput.serverKey(link))
        assertEquals(ProfileInput.serverKey(link), ProfileInput.serverKey(renamed))
        assertEquals(ProfileInput.serverKey(link), ProfileInput.serverKey(" VLESS://${uuid.uppercase()}@SERVER.example:8443/?x=1"))
        assertEquals(
            "$uuid@server.example:443",
            ProfileInput.serverKey("vless://$uuid@server.example?type=xhttp&security=reality"),
        )
        assertEquals(
            "$uuid@[2001:db8::1]:443",
            ProfileInput.serverKey("vless://$uuid@[2001:db8::1]?type=xhttp&security=reality"),
        )
    }

    @Test
    fun differentServersHaveDifferentKeys() {
        val otherPort = link.replace(":8443", ":443")
        val otherUser = link.replace("5555-", "6666-").replace("555555555555", "666666666666")
        assertEquals(3, setOf(ProfileInput.serverKey(link), ProfileInput.serverKey(otherPort), ProfileInput.serverKey(otherUser)).size)
    }

    @Test
    fun notALinkHasNoKey() {
        assertNull(ProfileInput.serverKey(""))
        assertNull(ProfileInput.serverKey("https://panel.example/sub"))
        assertNull(ProfileInput.serverKey("vless://no-user-part"))
    }

    @Test
    fun reimportReusesIds() {
        val saved = mapOf("a@one:443" to listOf("id-1"), "b@two:443" to listOf("id-2"))
        // The same subscription again, with one new server: nothing is added twice.
        assertEquals(
            listOf("id-1", null, "id-2"),
            ProfileInput.ids(saved, listOf("a@one:443", "c@three:443", "b@two:443"), null),
        )
    }

    @Test
    fun aServerListedTwiceGetsOneId() {
        val saved = mapOf("a@one:443" to listOf("id-1"))
        assertEquals(listOf("id-1", null), ProfileInput.ids(saved, listOf("a@one:443", "a@one:443"), null))
    }

    @Test
    fun aServerListedTwiceDoesNotGrowOnReimport() {
        val saved = mapOf("a@one:443" to listOf("id-1", "id-2"))
        assertEquals(listOf("id-1", "id-2"), ProfileInput.ids(saved, listOf("a@one:443", "a@one:443"), null))
    }

    @Test
    fun editedProfileKeepsItsId() {
        val saved = mapOf("a@one:443" to listOf("id-1"), "b@two:443" to listOf("id-2"))
        assertEquals(
            listOf("id-9", "id-2"),
            ProfileInput.ids(saved, listOf("x@new:443", "b@two:443"), "id-9"),
        )
        // The edited id is never given to a second server.
        assertEquals(listOf("id-1", null), ProfileInput.ids(saved, listOf("a@one:443", null), "id-1"))
    }

    @Test
    fun proxiesWithoutKeysAreNew() {
        assertEquals(listOf(null), ProfileInput.ids(mapOf("a@one:443" to listOf("id-1")), listOf(null), null))
    }

    @Test
    fun editingProfileToExistingServerFindsDuplicateId() {
        val saved = mapOf("a@one:443" to listOf("id-1"), "b@two:443" to listOf("id-2"))
        val incoming = listOf("b@two:443")
        val assigned = ProfileInput.ids(saved, incoming, "id-1")
        assertEquals(listOf("id-1"), assigned)
        assertEquals("id-2", ProfileInput.duplicateOnEdit(saved, incoming, assigned, "id-1"))
        assertNull(ProfileInput.duplicateOnEdit(saved, listOf("a@one:443"), listOf("id-1"), "id-1"))
    }
}

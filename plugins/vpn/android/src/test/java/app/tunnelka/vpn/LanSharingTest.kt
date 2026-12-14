package app.tunnelka.vpn

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class LanSharingTest {
    private fun config() = JSONObject("""
        {"inbounds":[{"tag":"mixed-in","listen":"127.0.0.1"},
            {"tag":"lan-in","listen":"0.0.0.0","listen_port":2080}],
         "route":{"rules":[{"inbound":["lan-in"],"source_ip_is_private":false,"action":"reject"},
            {"action":"sniff"}]}}
    """)

    @Test fun sharingNeedsCurrentApprovalEvenForSavedProfiles() {
        val cfg = config()
        assertEquals(0, LanSharing.restrict(cfg, emptySet()))
        assertNull(LanSharing.restrict(cfg, emptySet()))
        assertFalse(cfg.toString().contains("lan-in"))
        assertEquals("mixed-in", cfg.getJSONArray("inbounds").getJSONObject(0).getString("tag"))
        assertEquals("sniff", cfg.getJSONObject("route").getJSONArray("rules").getJSONObject(0).getString("action"))
    }

    @Test fun approvedAddressesKeepSourceGuardUntilRevocation() {
        val cfg = config()
        val addresses = setOf(LanSharing.Address("ap0", 4, "192.168.43.1"),
            LanSharing.Address("usb0", 5, "192.168.42.1"))
        repeat(2) {
            assertEquals(2080, LanSharing.restrict(cfg, addresses))
            val inputs = cfg.getJSONArray("inbounds")
            assertEquals(3, inputs.length())
            val rule = cfg.getJSONObject("route").getJSONArray("rules").getJSONObject(0)
            assertEquals("reject", rule.getString("action"))
            assertFalse(rule.getBoolean("source_ip_is_private"))
            addresses.forEachIndexed { i, addr ->
                val listener = inputs.getJSONObject(i + 1)
                assertEquals(addr.ip, listener.getString("listen"))
                assertEquals(listener.getString("tag"), rule.getJSONArray("inbound").getString(i))
            }
        }
        assertEquals(0, LanSharing.restrict(cfg, emptySet()))
        assertFalse(cfg.toString().contains("lan-in"))
    }
}

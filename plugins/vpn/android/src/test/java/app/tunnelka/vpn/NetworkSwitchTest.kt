package app.tunnelka.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkSwitchTest {
    @Test
    fun validatedAndHigherBandwidthTransportsWin() {
        val validatedWifi = TunnelkaVpnService.physicalNetworkPriority(
            validated = true, ethernet = false, wifi = true, cellular = false
        )
        val validatedCell = TunnelkaVpnService.physicalNetworkPriority(
            validated = true, ethernet = false, wifi = false, cellular = true
        )
        val validatedEth = TunnelkaVpnService.physicalNetworkPriority(
            validated = true, ethernet = true, wifi = false, cellular = false
        )
        val unvalidatedWifi = TunnelkaVpnService.physicalNetworkPriority(
            validated = false, ethernet = false, wifi = true, cellular = false
        )
        assertTrue(validatedEth > validatedWifi)
        assertTrue(validatedWifi > validatedCell)
        assertTrue(validatedCell > unvalidatedWifi)
    }

    @Test
    fun retryBackoffStartsFastAndCapsAt30Seconds() {
        assertEquals(5_000L, TunnelkaVpnService.retryBackoffMs(1))
        assertEquals(10_000L, TunnelkaVpnService.retryBackoffMs(2))
        assertEquals(20_000L, TunnelkaVpnService.retryBackoffMs(3))
        assertEquals(30_000L, TunnelkaVpnService.retryBackoffMs(4))
        assertEquals(30_000L, TunnelkaVpnService.retryBackoffMs(10))
    }
}

package app.tunnelka.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.Inet4Address
import java.net.NetworkInterface
import java.util.Collections

/** Разрешение на раздачу действует только для выбранных локальных сетей
 * в этом процессе. Восстановление профиля само по себе разрешения не даёт. */
internal object LanSharing {
    data class Address(val name: String, val index: Int, val ip: String)
    private data class Scope(val addresses: Set<Address>, val networks: Set<Long>)
    private var approved: Scope? = null

    fun addresses(): Set<Address> {
        val result = mutableSetOf<Address>()
        val skip = listOf("tun", "rmnet", "ccmni", "dummy", "clat", "v4-", "ipsec", "p2p")
        for (ni in Collections.list(NetworkInterface.getNetworkInterfaces())) {
            if (!ni.isUp || ni.isLoopback || skip.any { ni.name.startsWith(it) }) continue
            for (a in Collections.list(ni.inetAddresses)) {
                if (a is Inet4Address && a.isSiteLocalAddress) {
                    result.add(Address(ni.name, ni.index, a.hostAddress ?: continue))
                }
            }
        }
        return result
    }

    @Suppress("DEPRECATION")
    private fun scope(ctx: Context): Scope? = try {
        val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val networks = cm.allNetworks.filter { network ->
            val caps = cm.getNetworkCapabilities(network) ?: return@filter false
            !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))
        }.map { it.networkHandle }.toSet()
        Scope(addresses(), networks).takeIf { it.addresses.isNotEmpty() }
    } catch (_: Exception) {
        null
    }

    @Synchronized
    fun approve(ctx: Context): Boolean {
        approved = scope(ctx)
        return approved != null
    }

    fun allowed(ctx: Context): Boolean = current(ctx).isNotEmpty()

    @Synchronized
    private fun current(ctx: Context): Set<Address> {
        val previous = approved ?: return emptySet()
        if (previous != scope(ctx)) approved = null
        return approved?.addresses.orEmpty()
    }

    /** Не запускаем сохранённый wildcard-вход, в том числе из старого профиля.
     * Привязываем его только к подтверждённым адресам. */
    fun prepare(ctx: Context, file: File): Int {
        val config = JSONObject(file.readText())
        val port = restrict(config, current(ctx)) ?: return 0
        val tmp = File(file.parentFile, "sharing.tmp")
        try {
            tmp.writeText(config.toString())
            check(tmp.renameTo(file)) { "Не удалось сохранить настройки раздачи" }
        } finally {
            tmp.delete()
        }
        return port
    }

    // null — профиль без раздачи, 0 — раздача отозвана.
    fun restrict(config: JSONObject, approvedAddresses: Set<Address>): Int? {
        val inbounds = config.getJSONArray("inbounds")
        val listeners = (0 until inbounds.length()).filter {
            inbounds.getJSONObject(it).optString("tag").startsWith("lan-in")
        }
        if (listeners.isEmpty()) return null
        val template = inbounds.getJSONObject(listeners.first())
        for (i in listeners.asReversed()) inbounds.remove(i)
        val ips = approvedAddresses.map { it.ip }.distinct()
        val tags = JSONArray()
        ips.forEachIndexed { i, ip ->
            val tag = "lan-in-$i"
            tags.put(tag)
            inbounds.put(JSONObject(template.toString()).put("tag", tag).put("listen", ip))
        }
        val rules = config.getJSONObject("route").getJSONArray("rules")
        val guard = (0 until rules.length()).first { i ->
            val rule = rules.getJSONObject(i)
            rule.optJSONArray("inbound")?.optString(0)?.startsWith("lan-in") == true &&
                rule.optString("action") == "reject" && !rule.optBoolean("source_ip_is_private", true)
        }
        if (ips.isEmpty()) rules.remove(guard) else rules.getJSONObject(guard).put("inbound", tags)
        return if (ips.isEmpty()) 0 else template.getInt("listen_port")
    }
}

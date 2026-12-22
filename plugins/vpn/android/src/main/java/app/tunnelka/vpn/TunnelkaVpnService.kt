package app.tunnelka.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.service.quicksettings.TileService
import android.util.Log
import androidx.core.app.NotificationCompat
import hev.htproxy.TProxyService
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.Executors

/**
 * VPN-сервис Tunnelka. Сам запускает ядра (sing-box и, если нужно, Xray) по профилю,
 * который подготовило приложение, создаёт TUN-интерфейс и передаёт его в
 * hev-socks5-tunnel. Поэтому VPN работает и без открытого приложения: после
 * закрытия из списка недавних, из плитки в шторке и при «Постоянной VPN».
 *
 * Процессы приложения исключены из VPN, поэтому ядра ходят к серверам напрямую.
 */
class TunnelkaVpnService : VpnService() {

    enum class State { STOPPED, STARTING, RUNNING, PAUSED }

    companion object {
        const val ACTION_START = "app.tunnelka.vpn.START"
        const val ACTION_STOP = "app.tunnelka.vpn.STOP"
        const val ACTION_PAUSE = "app.tunnelka.vpn.PAUSE"
        const val ACTION_RESUME = "app.tunnelka.vpn.RESUME"
        const val ACTION_REFRESH = "app.tunnelka.vpn.REFRESH"
        private const val ACTION_ALWAYS_ON = "android.net.VpnService"

        private const val TAG = "TunnelkaVpn"
        private const val CHANNEL_OLD = "vpn"
        private const val CHANNEL = "vpn_status"
        private const val CHANNEL_QUIET = "vpn_quiet"
        private const val NOTIFICATION_ID = 1

        private const val PREFS = "tunnelka_vpn"
        private const val KEY_PROFILE = "profile"
        private const val KEY_WANTED = "wanted"

        private const val TUN_IPV4 = "198.18.0.1"
        private const val TUN_DNS = "198.18.0.2"
        private const val TUN_IPV6 = "fc00::1"
        private const val MTU = 8500

        @Volatile
        var state: State = State.STOPPED
            private set

        @Volatile
        var lastError: String? = null
            private set

        /** Время подключения, секунды Unix. */
        @Volatile
        var startedAt: Long = 0
            private set

        @Volatile
        var sharingPort: Int = 0
            private set

        @Volatile
        private var hevRunning = false

        @Volatile
        private var activeService: TunnelkaVpnService? = null

        private val worker = Executors.newSingleThreadExecutor()

        /** Туннель поднят и библиотека туннеля работает. */
        fun alive(): Boolean = state == State.RUNNING && hevRunning && try {
            TProxyService.TProxyIsRunning()
        } catch (_: Throwable) {
            false
        }

        /** Вызывается перед запуском, чтобы не принять старую ошибку за новую. */
        fun markStarting() {
            lastError = null
            state = State.STARTING
        }

        fun intent(ctx: Context, action: String): Intent =
            Intent(ctx, TunnelkaVpnService::class.java).setAction(action)

        private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

        fun profilePath(ctx: Context): String? =
            prefs(ctx).getString(KEY_PROFILE, null)?.takeIf { File(it).exists() }

        fun setProfilePath(ctx: Context, path: String) {
            prefs(ctx).edit().putString(KEY_PROFILE, path).apply()
        }

        private fun setWanted(ctx: Context, on: Boolean) {
            prefs(ctx).edit().putBoolean(KEY_WANTED, on).apply()
        }

        private fun wanted(ctx: Context) = prefs(ctx).getBoolean(KEY_WANTED, false)

        /** Приоритет физической сети: валидированная выше невалидированной, Ethernet > Wi-Fi > мобильная. */
        internal fun physicalNetworkPriority(
            validated: Boolean,
            ethernet: Boolean,
            wifi: Boolean,
            cellular: Boolean,
        ): Int {
            val transport = when {
                ethernet -> 3
                wifi -> 2
                cellular -> 1
                else -> 0
            }
            return (if (validated) 10 else 0) + transport
        }

        /** Задержка перед повторной попыткой автовыбора при сбое: 5 → 10 → 20 → 30 с. */
        internal fun retryBackoffMs(failStreak: Int): Long = when {
            failStreak <= 1 -> 5_000L
            failStreak == 2 -> 10_000L
            failStreak == 3 -> 20_000L
            else -> 30_000L
        }
    }

    private val main = Handler(Looper.getMainLooper())
    private val procs = mutableListOf<Process>()
    private var tun: ParcelFileDescriptor? = null
    @Volatile
    private var profile: JSONObject? = null
    private var watchdog: Thread? = null
    private var monitor: Thread? = null
    private var restarts = 0
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private val networkLock = Any()
    private val physicalNetworks = LinkedHashMap<Long, Network>()
    @Volatile
    private var activeNetworkHandle: Long = -1L
    private val networkSwitchTask = Runnable { onPhysicalNetworkChanged() }

    @Volatile
    private var latestStartId = 0

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        activeService = this
        latestStartId = startId
        when (intent?.action) {
            ACTION_STOP -> worker.execute { stopAll(startId) }
            ACTION_PAUSE -> worker.execute { pause() }
            ACTION_REFRESH -> worker.execute {
                profile = readProfile()
                postNotification()
            }
            ACTION_START, ACTION_RESUME, ACTION_ALWAYS_ON -> {
                if (state != State.STARTING) markStarting()
                if (!foreground()) return START_NOT_STICKY
                worker.execute { start() }
            }
            else -> {
                // Система перезапустила сервис после нехватки памяти.
                if (!wanted(this) || profilePath(this) == null) {
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                markStarting()
                if (!foreground()) return START_NOT_STICKY
                worker.execute { start() }
            }
        }
        return START_STICKY
    }

    /** Закрытие приложения из списка недавних не отключает VPN. */
    override fun onTaskRemoved(rootIntent: Intent?) {
        super.onTaskRemoved(rootIntent)
    }

    private fun foreground(): Boolean = try {
        val n = buildNotification()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, n)
        }
        true
    } catch (e: Exception) {
        Log.e(TAG, "startForeground", e)
        lastError = "система не разрешила запустить VPN в фоне — откройте Tunnelka"
        state = State.STOPPED
        stopSelf()
        false
    }

    // ------------------------------------------------------------------
    // Запуск и остановка
    // ------------------------------------------------------------------

    private fun readProfile(): JSONObject? = profilePath(this)?.let {
        try {
            JSONObject(File(it).readText())
        } catch (e: Exception) {
            Log.e(TAG, "profile", e)
            null
        }
    }

    private fun start() {
        try {
            stopInternal()
            markStarting()
            updateUi()
            val p = readProfile() ?: error("нет сохранённого подключения — откройте Tunnelka и подключитесь")
            profile = p
            startCores(p)
            startTunnel(p)
            state = State.RUNNING
            startedAt = System.currentTimeMillis() / 1000
            setWanted(this, true)
            registerNetworkCallback()
            startWatchdog()
            startMonitor()
            updateUi()
        } catch (e: Exception) {
            Log.e(TAG, "start failed", e)
            lastError = e.message ?: e.toString()
            stopInternal()
            state = State.STOPPED
            setWanted(this, false)
            updateUi()
            main.post {
                stopForegroundCompat()
                stopSelf()
            }
        }
    }

    private fun startCores(p: JSONObject) {
        val workDir = File(p.getString("workDir"))
        val lanPort = LanSharing.prepare(this, File(workDir, "config.json"))
        val log = File(p.getString("log"))
        // Журнал ядер начинается заново при каждом подключении.
        log.writeText("")
        val env = p.optJSONObject("env")
        val list = p.getJSONArray("processes")
        for (i in 0 until list.length()) {
            val spec = list.getJSONObject(i)
            val cmd = mutableListOf(spec.getString("exe"))
            val args = spec.getJSONArray("args")
            for (j in 0 until args.length()) cmd.add(args.getString(j))
            val pb = ProcessBuilder(cmd)
                .directory(workDir)
                .redirectErrorStream(true)
            env?.keys()?.forEach { k -> pb.environment()[k] = env.getString(k) }
            val proc = pb.start()
            procs.add(proc)
            pipeToLog(proc, log)
        }
        // Ждём, пока sing-box (и Xray, если он запущен) откроют локальные порты.
        val port = p.getInt("socksPort")
        val xrayPort = p.optJSONObject("runtime")?.optJSONArray("xray_ports")?.optInt(0, 0) ?: 0
        val deadline = System.currentTimeMillis() + 10_000
        while (true) {
            procs.forEachIndexed { i, proc ->
                if (!isAlive(proc)) {
                    val name = list.getJSONObject(i).optString("name", "ядро")
                    error("$name завершилось при запуске${lastLine(log)}")
                }
            }
            if (portOpen(port) && (xrayPort <= 0 || portOpen(xrayPort))) break
            if (System.currentTimeMillis() > deadline) error("ядро не ответило за 10 секунд")
            Thread.sleep(50)
        }
        sharingPort = lanPort
    }

    /** Вывод ядра дописывается в журнал (его показывает приложение). */
    private fun pipeToLog(proc: Process, log: File) {
        val t = Thread {
            try {
                proc.inputStream.bufferedReader().useLines { lines ->
                    java.io.FileWriter(log, true).use { w ->
                        for (line in lines) {
                            // Журнал не растёт бесконечно при долгой работе.
                            if (log.length() > 2_000_000) log.writeText("")
                            w.write(line); w.write("\n"); w.flush()
                        }
                    }
                }
            } catch (_: Exception) {
            }
        }
        t.isDaemon = true
        t.start()
    }

    private fun portOpen(port: Int): Boolean = try {
        Socket().use { it.connect(InetSocketAddress("127.0.0.1", port), 200) }
        true
    } catch (_: Exception) {
        false
    }

    private fun isAlive(p: Process): Boolean = if (Build.VERSION.SDK_INT >= 26) p.isAlive else try {
        p.exitValue(); false
    } catch (_: IllegalThreadStateException) {
        true
    }

    private fun lastLine(log: File): String = try {
        log.readLines().lastOrNull { it.isNotBlank() }?.let { ": ${it.take(300)}" } ?: ""
    } catch (_: Exception) {
        ""
    }

    private var appRouter: AppRouter? = null

    private fun startTunnel(p: JSONObject) {
        val port = p.getInt("socksPort")
        val user = p.optString("socksUser")
        val pass = p.optString("socksPass")
        val appMode = p.optString("appMode", "off")
        val appsJson = p.optJSONArray("apps")
        val apps = (0 until (appsJson?.length() ?: 0)).map { appsJson!!.getString(it).trim() }
        val session = p.optString("session", "Tunnelka")

        val builder = Builder()
            .setSession(session)
            .setMtu(MTU)
            .addAddress(TUN_IPV4, 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer(TUN_DNS)
            // IPv6 тоже заворачиваем в туннель, чтобы он не утекал мимо VPN.
            // Если IPv6 выключен в настройках, ядро его блокирует.
            .addAddress(TUN_IPV6, 128)
            .addRoute("::", 0)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) builder.setMetered(false)
        packageManager.getLaunchIntentForPackage(packageName)?.let {
            builder.setConfigureIntent(
                PendingIntent.getActivity(this, 0, it, PendingIntent.FLAG_IMMUTABLE)
            )
        }

        val routes = p.optJSONArray("appRoutes") ?: JSONArray()
        val directPackages = mutableSetOf<String>()
        val tunPackages = mutableListOf<String>()
        for (i in 0 until routes.length()) {
            val r = routes.getJSONObject(i)
            val pkg = r.getString("app")
            require(pkg != packageName) { "Нельзя назначить правило самой Tunnelka" }
            if (!r.isNull("server") && r.getString("server") == "direct") {
                directPackages.add(pkg)
            } else {
                tunPackages.add(pkg)
            }
        }
        if (tunPackages.isNotEmpty()) {
            require(Build.VERSION.SDK_INT >= 29) { "Индивидуальные правила требуют Android 10 или новее" }
            appRouter = AppRouter(this, routes)
        }
        if (appMode == "include") {
            val selected = (apps + tunPackages)
                .filter { it !in directPackages }
                .distinct()
                .filter { it.isNotEmpty() && it != packageName }
            require(selected.isNotEmpty()) { "Все выбранные приложения исключены правилом «Без VPN»" }
            var added = 0
            for (a in selected) {
                try {
                    builder.addAllowedApplication(a); added++
                } catch (_: PackageManager.NameNotFoundException) {
                }
            }
            require(added > 0) { "ни одно из выбранных приложений не установлено" }
        } else {
            // Ядра работают в процессах этого приложения — исключаем его из VPN.
            builder.addDisallowedApplication(packageName)
            val disallowed = ((if (appMode == "exclude") apps.filter { appRouter?.covers(it) != true } else emptyList()) + directPackages)
                .distinct()
                .filter { it.isNotEmpty() && it != packageName }
            for (a in disallowed) {
                try {
                    builder.addDisallowedApplication(a)
                } catch (_: PackageManager.NameNotFoundException) {
                }
            }
        }

        val pfd = builder.establish() ?: error("нет разрешения на VPN — откройте Tunnelka")
        tun = pfd

        // Файл доступен только приложению. Библиотека читает его в своём потоке
        // уже после возврата из TProxyStartService, поэтому удаляется при отключении.
        val config = File(cacheDir, "tunnel.yml")
        config.writeText(
            """
            |tunnel:
            |  mtu: $MTU
            |  ipv4: $TUN_IPV4
            |  ipv6: '$TUN_IPV6'
            |socks5:
            |  port: $port
            |  address: 127.0.0.1
            |  udp: 'udp'
            |  username: '${yaml(user)}'
            |  password: '${yaml(pass)}'
            |misc:
            |  task-stack-size: 81920
            |  log-level: warn
            |""".trimMargin()
        )
        if (!TProxyService.TProxyStartService(config.absolutePath, pfd.fd, appRouter?.fd ?: -1)) {
            error("не удалось запустить туннель")
        }
        hevRunning = true
        val deadline = System.currentTimeMillis() + 1500
        while (!TProxyService.TProxyIsRunning()) {
            if (System.currentTimeMillis() > deadline) error("туннель остановился сразу после запуска")
            Thread.sleep(30)
        }
    }

    private fun yaml(s: String) = s.replace("'", "''")

    /** Останавливает туннель и ядра, сервис остаётся. */
    private fun stopInternal() {
        unregisterNetworkCallback()
        watchdog?.interrupt()
        watchdog = null
        monitor?.interrupt()
        monitor = null
        appRouter?.shutdown()
        if (hevRunning) {
            try {
                TProxyService.TProxyStopService()
            } catch (e: Throwable) {
                Log.w(TAG, "hev stop", e)
            }
            hevRunning = false
        }
        appRouter?.close()
        appRouter = null
        File(cacheDir, "tunnel.yml").delete()
        try {
            tun?.close()
        } catch (_: Exception) {
        }
        tun = null
        stopCores()
        startedAt = 0
    }

    private fun stopCores() {
        sharingPort = 0
        for (p in procs) {
            try {
                p.destroy()
            } catch (_: Exception) {
            }
        }
        for (p in procs) {
            try {
                if (Build.VERSION.SDK_INT >= 26) {
                    if (!p.waitFor(1, java.util.concurrent.TimeUnit.SECONDS)) p.destroyForcibly()
                } else {
                    p.waitFor()
                }
            } catch (_: Exception) {
            }
        }
        procs.clear()
    }

    private fun pause() {
        if (state != State.RUNNING) return
        stopInternal()
        state = State.PAUSED
        updateUi()
    }

    private fun stopAll(startId: Int) {
        stopInternal()
        state = State.STOPPED
        setWanted(this, false)
        updateUi()
        main.post {
            // Если за это время пришла команда запуска, сервис остаётся.
            if (latestStartId == startId) {
                stopForegroundCompat()
                stopSelf(startId)
            }
        }
    }

    /** Следит за ядрами: если одно упало, перезапускает подключение один раз. */
    private fun startWatchdog() {
        val t = Thread {
            try {
                var since = System.currentTimeMillis()
                while (!Thread.currentThread().isInterrupted) {
                    Thread.sleep(2000)
                    if (state != State.RUNNING) continue
                    if (sharingPort != 0 && !LanSharing.allowed(this)) {
                        // Оставляем интерфейс VPN поднятым при смене локальной сети.
                        val owner = Thread.currentThread()
                        worker.execute {
                            if (watchdog === owner && state == State.RUNNING) {
                                monitor?.interrupt()
                                stopCores()
                                try {
                                    startCores(requireNotNull(profile))
                                    startWatchdog()
                                    startMonitor()
                                    updateUi()
                                } catch (e: Exception) {
                                    Log.e(TAG, "restart without sharing", e)
                                    start()
                                }
                            }
                        }
                        return@Thread
                    }
                    val ok = procs.all { isAlive(it) } && TProxyService.TProxyIsRunning()
                    if (ok) {
                        if (System.currentTimeMillis() - since > 60_000) restarts = 0
                        continue
                    }
                    val log = profile?.optString("log")?.let { File(it) }
                    val reason = "ядро остановилось${log?.let { lastLine(it) } ?: ""}"
                    Log.w(TAG, reason)
                    if (restarts < 1) {
                        restarts++
                        since = System.currentTimeMillis()
                        worker.execute { start() }
                    } else {
                        worker.execute {
                            lastError = reason
                            stopInternal()
                            state = State.STOPPED
                            setWanted(this, false)
                            updateUi()
                            main.post {
                                stopForegroundCompat()
                                stopSelf()
                            }
                        }
                    }
                    return@Thread
                }
            } catch (_: InterruptedException) {
            }
        }
        t.isDaemon = true
        watchdog = t
        t.start()
    }

    // ------------------------------------------------------------------
    // Реакция на смену сети (Wi-Fi ↔ мобильная сеть)
    // ------------------------------------------------------------------

    /** Выбирает лучшую физическую (не-VPN) сеть: валидированная, затем Ethernet > Wi-Fi > мобильная. */
    @Suppress("DEPRECATION")
    private fun pickPhysicalNetwork(cm: ConnectivityManager): Network? {
        val candidates = synchronized(networkLock) {
            if (physicalNetworks.isNotEmpty()) physicalNetworks.values.toList() else cm.allNetworks.toList()
        }
        return candidates
            .mapNotNull { net ->
                val caps = try { cm.getNetworkCapabilities(net) } catch (_: Exception) { null }
                    ?: return@mapNotNull null
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                ) return@mapNotNull null
                val score = physicalNetworkPriority(
                    validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                    ethernet = caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET),
                    wifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
                    cellular = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR),
                )
                net to score
            }
            .maxByOrNull { it.second }
            ?.first
    }

    private fun registerNetworkCallback() {
        unregisterNetworkCallback()
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val initial = pickPhysicalNetwork(cm)
        activeNetworkHandle = initial?.networkHandle ?: -1L
        if (initial != null) {
            synchronized(networkLock) { physicalNetworks[initial.networkHandle] = initial }
            try {
                setUnderlyingNetworks(arrayOf(initial))
            } catch (_: Exception) {
            }
        }
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                synchronized(networkLock) { physicalNetworks[network.networkHandle] = network }
                scheduleNetworkSwitch()
            }

            override fun onLost(network: Network) {
                synchronized(networkLock) { physicalNetworks.remove(network.networkHandle) }
                scheduleNetworkSwitch()
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                ) {
                    synchronized(networkLock) { physicalNetworks[network.networkHandle] = network }
                    if (activeNetworkHandle == -1L ||
                        (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) &&
                            network.networkHandle != activeNetworkHandle)
                    ) {
                        scheduleNetworkSwitch()
                    }
                }
            }
        }
        try {
            cm.registerNetworkCallback(req, cb)
            networkCallback = cb
        } catch (e: Exception) {
            Log.w(TAG, "registerNetworkCallback", e)
        }
    }

    private fun unregisterNetworkCallback() {
        main.removeCallbacks(networkSwitchTask)
        val cb = networkCallback ?: return
        networkCallback = null
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            cm?.unregisterNetworkCallback(cb)
        } catch (_: Exception) {
        }
        synchronized(networkLock) { physicalNetworks.clear() }
        activeNetworkHandle = -1L
    }

    private fun scheduleNetworkSwitch() {
        main.removeCallbacks(networkSwitchTask)
        // Небольшая пауза схлопывает серию событий onLost/onAvailable при переходе Wi-Fi ↔ мобильная сеть.
        main.postDelayed(networkSwitchTask, 900L)
    }

    private fun onPhysicalNetworkChanged() {
        if (state != State.RUNNING) return
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val best = pickPhysicalNetwork(cm)
        val newHandle = best?.networkHandle ?: -1L
        if (newHandle == activeNetworkHandle) return
        activeNetworkHandle = newHandle
        if (best == null) {
            // Сеть полностью пропала (режим полёта / нет сигнала) — ждём восстановления.
            try {
                setUnderlyingNetworks(emptyArray())
            } catch (_: Exception) {
            }
            return
        }
        Log.i(TAG, "смена сети (handle=$newHandle): сброс ядер и быстрая проверка")
        worker.execute {
            if (state != State.RUNNING) return@execute
            val p = profile ?: return@execute
            try {
                setUnderlyingNetworks(arrayOf(best))
            } catch (_: Exception) {
            }
            watchdog?.interrupt()
            watchdog = null
            monitor?.interrupt()
            monitor = null
            stopCores()
            try {
                startCores(p)
                startWatchdog()
                startMonitor(immediate = true, preferForeign = true)
                updateUi()
            } catch (e: Exception) {
                Log.e(TAG, "restart on network change", e)
                start()
            }
        }
    }

    // ------------------------------------------------------------------
    // Наблюдение за связью
    // ------------------------------------------------------------------

    /**
     * Раз в 30 секунд (и сразу после смены Wi-Fi ↔ мобильная сеть) проверяет,
     * что через выбранный сервер есть интернет. Если сервер перестал отвечать,
     * а у телефона есть сеть: у автовыбора быстро перебирает группу, у сервера
     * с вариантами выбирает рабочий вариант, иначе (если разрешено) переходит
     * на похожий рабочий сервер. Работает и при закрытом приложении.
     */
    private fun startMonitor(immediate: Boolean = false, preferForeign: Boolean = false) {
        val t = Thread {
            try {
                // Первая проверка после запуска — через 8 с (при запуске из приложения
                // за это время успевает отработать Rust-подбор); при смене сети — сразу.
                var waitMs = if (immediate) 350L else 8_000L
                var fastCheck = immediate
                var tryForeign = preferForeign
                var failStreak = 0
                while (!Thread.currentThread().isInterrupted) {
                    Thread.sleep(waitMs)
                    if (state != State.RUNNING) {
                        waitMs = 30_000L
                        continue
                    }
                    val c = clash()
                    if (c == null) {
                        waitMs = 30_000L
                        continue
                    }
                    val ok = if (fastCheck) aliveFast(c) else alive(c)
                    if (ok) {
                        failStreak = 0
                        if (tryForeign) {
                            tryForeign = false
                            promoteForeignIfDomestic(c)
                        }
                        if (failureReported) {
                            failureReported = false
                            clearReport()
                        }
                        fastCheck = false
                        waitMs = 30_000L
                        continue
                    }
                    if (!fastCheck) {
                        Thread.sleep(1_500)
                        if (state != State.RUNNING) {
                            waitMs = 30_000L
                            continue
                        }
                        if (aliveFast(c)) {
                            failStreak = 0
                            waitMs = 30_000L
                            continue
                        }
                    }
                    fastCheck = false
                    tryForeign = false
                    // Пропала сеть у самого телефона — менять сервер бесполезно, ждём NetworkCallback.
                    if (!ownInternet()) {
                        waitMs = 15_000L
                        continue
                    }
                    Log.w(TAG, "сервер перестал отвечать")
                    if (recover(c)) {
                        failStreak = 0
                        waitMs = 30_000L
                    } else {
                        failStreak++
                        waitMs = retryBackoffMs(failStreak)
                    }
                }
            } catch (_: InterruptedException) {
            } catch (e: Exception) {
                Log.w(TAG, "monitor", e)
            }
        }
        t.isDaemon = true
        monitor = t
        t.start()
    }

    private class Clash(val port: Int, val secret: String)

    private fun clash(): Clash? {
        val rt = profile?.optJSONObject("runtime") ?: return null
        val port = rt.optInt("clash_port")
        return if (port > 0) Clash(port, rt.optString("secret")) else null
    }

    private fun enc(s: String) = java.net.URLEncoder.encode(s, "UTF-8").replace("+", "%20")

    /** Запрос к Clash API ядра. HTTP вручную: так не мешают правила сети Android. */
    private fun http(c: Clash, method: String, path: String, body: String?, timeoutMs: Int): Pair<Int, String>? = try {
        Socket().use { s ->
            s.connect(InetSocketAddress("127.0.0.1", c.port), 800)
            s.soTimeout = timeoutMs
            val b = (body ?: "").toByteArray()
            val head = "$method $path HTTP/1.0\r\nHost: 127.0.0.1\r\nAuthorization: Bearer ${c.secret}\r\n" +
                "Content-Type: application/json\r\nContent-Length: ${b.size}\r\nConnection: close\r\n\r\n"
            val out = s.getOutputStream()
            out.write(head.toByteArray()); out.write(b); out.flush()
            val text = s.getInputStream().readBytes().toString(Charsets.UTF_8)
            val code = text.substringAfter(" ", "").take(3).toIntOrNull() ?: 0
            code to text.substringAfter("\r\n\r\n", "")
        }
    } catch (_: Exception) {
        null
    }

    private val testUrl = "https://www.gstatic.com/generate_204"
    /** Запасной адрес: один сбойный адрес проверки ещё не значит, что сервер не работает. */
    private val testUrlAlt = "http://cp.cloudflare.com/generate_204"

    /** Задержка через сервер или группу, мс; 0 — нет ответа ни по одному адресу. */
    private fun delay(c: Clash, tag: String, timeoutMs: Int): Int {
        val ms = delayUrl(c, tag, timeoutMs, testUrl)
        return if (ms > 0) ms else delayUrl(c, tag, timeoutMs, testUrlAlt)
    }

    private fun delayUrl(c: Clash, tag: String, timeoutMs: Int, url: String): Int {
        val r = http(c, "GET", "/proxies/${enc(tag)}/delay?timeout=$timeoutMs&url=${enc(url)}", null, timeoutMs + 700)
            ?: return 0
        if (r.first != 200) return 0
        return try { JSONObject(r.second).optInt("delay", 0) } catch (_: Exception) { 0 }
    }

    /** Работает ли выбранный сервер. */
    private fun alive(c: Clash): Boolean = delay(c, "proxy", 4000) > 0

    /** Быстрая проверка (после смены сети или повторная). */
    private fun aliveFast(c: Clash): Boolean =
        delayUrl(c, "proxy", 2500, testUrl) > 0 || delayUrl(c, "proxy", 2000, testUrlAlt) > 0

    /** Текущий выбранный элемент группы по Clash API. */
    private fun currentNow(c: Clash, group: String): String? {
        val r = http(c, "GET", "/proxies/${enc(group)}", null, 1500) ?: return null
        if (r.first != 200) return null
        return try { JSONObject(r.second).optString("now", "").takeIf { it.isNotEmpty() } } catch (_: Exception) { null }
    }

    /** Закрывает зависшие соединения в sing-box после переключения сервера. */
    private fun closeConnections(c: Clash) {
        http(c, "DELETE", "/connections", null, 1500)
    }

    /** Сообщено ли приложению, что сервер не отвечает. */
    @Volatile private var failureReported = false

    /** Сообщает приложению, что сервер снова отвечает. */
    private fun clearReport() {
        val dir = profile?.optString("workDir")?.takeIf { it.isNotEmpty() } ?: return
        try {
            File(dir, "monitor.json").writeText(
                JSONObject().put("at", System.currentTimeMillis()).put("clear", true).toString()
            )
        } catch (_: Exception) {
        }
    }

    private fun select(c: Clash, group: String, tag: String): Boolean =
        http(c, "PUT", "/proxies/${enc(group)}", JSONObject().put("name", tag).toString(), 3000)?.first?.let { it in 200..299 } ?: false

    /**
     * Есть ли активная физическая сеть у телефона.
     * Проверяем через ConnectivityManager, а не только TCP к 1.1.1.1/8.8.8.8/77.88.8.8:
     * на мобильной сети с «белыми списками» эти адреса могут быть заблокированы,
     * хотя российские серверы подписки доступны.
     */
    private fun ownInternet(): Boolean {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        if (cm != null) {
            return pickPhysicalNetwork(cm) != null
        }
        return listOf("77.88.8.8" to 53, "1.1.1.1" to 443, "8.8.8.8" to 443).any { (h, p) ->
            try {
                Socket().use { it.connect(InetSocketAddress(h, p), 2500) }; true
            } catch (_: Exception) {
                false
            }
        }
    }

    /**
     * Первый ответивший вариант: (тег сервера, лучший вариант внутри, мс).
     * Два быстрых прохода: сначала основной URL по всем кандидатам параллельно,
     * запасной URL — только если по основному никто не ответил. Так мёртвые
     * серверы не тратят двойной таймаут подряд.
     */
    private fun testAll(c: Clash, ids: List<String>, groups: JSONObject?): Triple<String, String?, Int>? {
        val jobs = ids.flatMap { id ->
            val m = groups?.optJSONArray(id)
            if (m == null) listOf(id to id) else (0 until m.length()).map { id to m.getString(it) }
        }
        if (jobs.isEmpty()) return null
        for (url in listOf(testUrl, testUrlAlt)) {
            if (state != State.RUNNING || Thread.currentThread().isInterrupted) return null
            val pool = Executors.newFixedThreadPool(minOf(24, jobs.size))
            val found = try {
                val completed = java.util.concurrent.ExecutorCompletionService<Triple<String, String, Int>>(pool)
                for ((id, tag) in jobs) {
                    completed.submit(java.util.concurrent.Callable { Triple(id, tag, delayUrl(c, tag, 2500, url)) })
                }
                var winner: Triple<String, String?, Int>? = null
                for (i in jobs.indices) {
                    val res = try {
                        completed.take().get()
                    } catch (_: java.util.concurrent.ExecutionException) {
                        null
                    }
                    if (res != null && res.third > 0) {
                        winner = Triple(res.first, res.second.takeIf { it != res.first }, res.third)
                        break
                    }
                }
                winner
            } finally {
                pool.shutdownNow()
            }
            if (found != null) return found
        }
        return null
    }

    /**
     * Если при смене сети (например, с мобильной на Wi-Fi) автовыбор всё ещё
     * держится на российском сервере, пробуем вернуться на зарубежный.
     */
    private fun promoteForeignIfDomestic(c: Clash) {
        val p = profile ?: return
        val selected = p.optString("selected")
        if (!(selected == "auto" || selected.startsWith("auto-"))) return
        val dom = p.optJSONArray("domesticIds")
            ?.let { a -> (0 until a.length()).map { a.getString(it) }.toSet() } ?: return
        if (dom.isEmpty()) return
        val now = currentNow(c, selected) ?: return
        if (now !in dom) return
        val members = p.optJSONObject("autos")?.optJSONArray(selected)
            ?.let { a -> (0 until a.length()).map { a.getString(it) } } ?: return
        val foreign = members.filter { it !in dom }
        if (foreign.isEmpty()) return
        val groups = p.optJSONObject("groups")
        val names = p.optJSONObject("names")
        val best = testAll(c, foreign, groups) ?: return
        if (profile !== p || Thread.currentThread().isInterrupted) return
        if (best.second?.let { select(c, best.first, it) } == false) return
        if (!select(c, selected, best.first)) return
        select(c, "proxy", selected)
        closeConnections(c)
        val name = names?.optString(best.first)?.takeIf { it.isNotEmpty() } ?: best.first
        report(null, "Автовыбор вернулся на зарубежный «$name»", true)
    }

    private fun recover(c: Clash): Boolean {
        val p = profile ?: return false
        val selected = p.optString("selected")
        val names = p.optJSONObject("names")
        val groups = p.optJSONObject("groups")
        val old = names?.optString(selected)?.takeIf { it.isNotEmpty() } ?: p.optString("server", "сервер")
        if (selected == "auto" || selected.startsWith("auto-")) {
            // Серверы автовыбора проверяем сами: сначала зарубежные, российские —
            // только если не ответил ни один зарубежный («белые списки»).
            val members = p.optJSONObject("autos")?.optJSONArray(selected)
                ?.let { a -> (0 until a.length()).map { a.getString(it) } } ?: emptyList()
            val dom = p.optJSONArray("domesticIds")
                ?.let { a -> (0 until a.length()).map { a.getString(it) }.toSet() } ?: emptySet()
            for ((set, isDom) in listOf(members.filter { it !in dom } to false, members.filter { it in dom } to true)) {
                var remaining = set
                var attempts = 0
                while (remaining.isNotEmpty() && attempts < 3) {
                    attempts++
                    val best = testAll(c, remaining, groups) ?: break
                    if (profile !== p || Thread.currentThread().isInterrupted) return false
                    if (best.second?.let { select(c, best.first, it) } != false &&
                        select(c, selected, best.first) &&
                        select(c, "proxy", selected)
                    ) {
                        closeConnections(c)
                        if (aliveFast(c)) {
                            val name = names?.optString(best.first)?.takeIf { it.isNotEmpty() } ?: best.first
                            val msg = if (isDom) {
                                "Зарубежные серверы не отвечают — подключено через российский «$name». Сайты видят российский IP"
                            } else {
                                "Автовыбор переключился на «$name»"
                            }
                            report(null, msg, true)
                            return true
                        }
                    }
                    remaining = remaining.filter { it != best.first }
                }
            }
            report(null, "Ни один сервер автовыбора сейчас не отвечает", false)
            return false
        }
        if (groups?.has(selected) == true) {
            val best = testAll(c, listOf(selected), groups)
            if (best?.second != null && select(c, selected, best.second!!) && select(c, "proxy", selected)) {
                closeConnections(c)
                if (aliveFast(c)) return true
            }
        }
        if (!p.optBoolean("autoSwitch", true)) {
            report(null, "«$old» не отвечает — выберите другой сервер", false)
            return false
        }
        val tags = p.optJSONArray("tags")?.let { a -> (0 until a.length()).map { a.getString(it) }.toSet() } ?: emptySet()
        val tiers = p.optJSONArray("fallback") ?: JSONArray()
        for (i in 0 until tiers.length()) {
            if (state != State.RUNNING || Thread.currentThread().isInterrupted) return false
            val tier = tiers.getJSONArray(i)
            val ids = (0 until tier.length()).map { tier.getString(it) }.filter { it in tags }
            val best = testAll(c, ids, groups) ?: continue
            if (profile !== p || Thread.currentThread().isInterrupted) return false
            if (best.second?.let { select(c, best.first, it) } == false) continue
            if (!select(c, "proxy", best.first)) continue
            closeConnections(c)
            val name = names?.optString(best.first)?.takeIf { it.isNotEmpty() } ?: best.first
            p.put("selected", best.first)
            p.put("server", name)
            try {
                profilePath(this)?.let { File(it).writeText(p.toString()) }
            } catch (_: Exception) {
            }
            postNotification()
            report(best.first, "«$old» перестал отвечать — подключено через «$name»", true)
            return true
        }
        report(null, "«$old» не отвечает, похожих рабочих серверов сейчас нет", false)
        return false
    }

    /** Сообщает приложению о переключении (оно прочитает файл, когда откроется). */
    private fun report(selected: String?, notice: String, switched: Boolean) {
        Log.i(TAG, notice)
        failureReported = true
        val dir = profile?.optString("workDir")?.takeIf { it.isNotEmpty() } ?: return
        try {
            val o = JSONObject()
                .put("at", System.currentTimeMillis())
                .put("notice", notice)
                .put("switched", switched)
            if (selected != null) o.put("selected", selected)
            File(dir, "monitor.json").writeText(o.toString())
        } catch (_: Exception) {
        }
    }

    /** Пользователь отключил VPN в системе или включил другой VPN. */
    override fun onRevoke() {
        worker.execute {
            lastError = "VPN отключён системой"
            stopInternal()
            state = State.STOPPED
            setWanted(this, false)
            updateUi()
            main.post {
                stopForegroundCompat()
                stopSelf()
            }
        }
    }

    override fun onDestroy() {
        val self = this
        worker.execute {
            stopInternal()
            if (activeService === self) {
                activeService = null
                if (state != State.STOPPED) state = State.STOPPED
                updateTile()
            }
        }
        super.onDestroy()
    }

    // ------------------------------------------------------------------
    // Уведомление и плитка
    // ------------------------------------------------------------------

    private fun updateUi() {
        if (state != State.STOPPED) postNotification()
        updateTile()
    }

    private fun updateTile() {
        if (Build.VERSION.SDK_INT >= 24) {
            try {
                TileService.requestListeningState(
                    this, ComponentName(this, TunnelkaTileService::class.java)
                )
            } catch (_: Exception) {
            }
        }
    }

    private fun postNotification() {
        main.post {
            try {
                val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                nm.notify(NOTIFICATION_ID, buildNotification())
            } catch (e: Exception) {
                Log.w(TAG, "notify", e)
            }
        }
    }

    private fun channels(nm: NotificationManager) {
        if (Build.VERSION.SDK_INT < 26) return
        // Старый канал показывал счётчик на значке приложения.
        nm.deleteNotificationChannel(CHANNEL_OLD)
        val main = NotificationChannel(CHANNEL, "Состояние VPN", NotificationManager.IMPORTANCE_LOW).apply {
            setShowBadge(false)
            description = "Кнопки паузы и отключения VPN"
        }
        val quiet = NotificationChannel(CHANNEL_QUIET, "Состояние VPN (свёрнуто)", NotificationManager.IMPORTANCE_MIN).apply {
            setShowBadge(false)
            description = "Используется, когда уведомление выключено в настройках Tunnelka"
        }
        nm.createNotificationChannel(main)
        nm.createNotificationChannel(quiet)
    }

    private fun buildNotification(): Notification {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        channels(nm)
        val p = profile ?: readProfile().also { profile = it }
        val show = p?.optBoolean("notify", true) ?: true
        val server = p?.optString("server")?.takeIf { it.isNotBlank() }

        val title = when (state) {
            State.RUNNING -> if (sharingPort != 0) "VPN · раздача без пароля, порт $sharingPort" else "Подключено"
            State.PAUSED -> "Пауза"
            else -> "Подключение…"
        }
        val open = packageManager.getLaunchIntentForPackage(packageName)?.let {
            PendingIntent.getActivity(this, 0, it, PendingIntent.FLAG_IMMUTABLE)
        }
        val b = NotificationCompat.Builder(this, if (show) CHANNEL else CHANNEL_QUIET)
            .setSmallIcon(if (state == State.RUNNING) R.drawable.ic_tunnelka else R.drawable.ic_tunnelka_off)
            .setContentTitle(title)
            .setContentText(server ?: "Tunnelka")
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setSilent(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setBadgeIconType(NotificationCompat.BADGE_ICON_NONE)
            .setNumber(0)
            .setPriority(if (show) NotificationCompat.PRIORITY_LOW else NotificationCompat.PRIORITY_MIN)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setContentIntent(open)
        if (Build.VERSION.SDK_INT >= 31) {
            b.setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
        }
        when (state) {
            State.RUNNING -> b.addAction(0, "Пауза", action(ACTION_PAUSE, 1))
            State.PAUSED -> b.addAction(0, "Продолжить", action(ACTION_RESUME, 2))
            else -> {}
        }
        b.addAction(0, "Отключить", action(ACTION_STOP, 3))
        return b.build()
    }

    private fun action(name: String, code: Int): PendingIntent {
        val i = intent(this, name)
        val flags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        return if (name == ACTION_RESUME && Build.VERSION.SDK_INT >= 26) {
            PendingIntent.getForegroundService(this, code, i, flags)
        } else {
            PendingIntent.getService(this, code, i, flags)
        }
    }

    private fun stopForegroundCompat() {
        if (Build.VERSION.SDK_INT >= 24) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }
}

package com.example.dnsadblocker.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.ServiceCompat
import com.example.dnsadblocker.MainActivity
import com.example.dnsadblocker.data.BlocklistRepository
import com.example.dnsadblocker.data.Stats
import com.example.dnsadblocker.dns.DnsMessage
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

/**
 * A DNS-only VPN.
 *
 * Rather than capturing every packet on the device, the tunnel advertises a
 * single fake DNS server and routes only that one address. The upshot is that
 * the only traffic reaching this process is DNS, which keeps both the battery
 * cost and the blast radius small: if the service dies, normal traffic is
 * unaffected because it was never routed through here in the first place.
 */
class AdBlockVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.example.dnsadblocker.START"
        const val ACTION_STOP = "com.example.dnsadblocker.STOP"

        /** Addresses that only ever exist inside the tunnel. */
        private const val TUNNEL_ADDRESS = "10.111.222.2"
        private const val TUNNEL_DNS = "10.111.222.1"

        /** Where non-blocked queries go. Cloudflare; swap freely. */
        private const val UPSTREAM_DNS = "1.1.1.1"
        private const val DNS_PORT = 53

        private const val CHANNEL_ID = "protection_status"
        private const val NOTIFICATION_ID = 1

        private val _running = MutableStateFlow(false)
        val running: StateFlow<Boolean> = _running.asStateFlow()

        fun start(context: Context) {
            context.startService(Intent(context, AdBlockVpnService::class.java).setAction(ACTION_START))
        }

        fun stop(context: Context) {
            context.startService(Intent(context, AdBlockVpnService::class.java).setAction(ACTION_STOP))
        }
    }

    private var tunnel: ParcelFileDescriptor? = null
    private var scope: CoroutineScope? = null
    private val writeMutex = Mutex()
    private lateinit var blocklist: BlocklistRepository

    override fun onCreate() {
        super.onCreate()
        blocklist = BlocklistRepository.get(this)
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                teardown()
                stopSelf()
                return START_NOT_STICKY
            }
            else -> startTunnel()
        }
        return START_STICKY
    }

    private fun startTunnel() {
        if (tunnel != null) return

        val descriptor = establishTunnel() ?: run {
            // establish() returns null when consent was never granted or was
            // revoked, and throws if the manifest declaration is wrong.
            stopSelf()
            return
        }

        tunnel = descriptor
        _running.value = true

        ServiceCompat.startForeground(
            this,
            NOTIFICATION_ID,
            buildNotification(),
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            } else {
                0
            },
        )

        val serviceScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
        scope = serviceScope
        serviceScope.launch {
            // Filtering starts from whatever is already cached; a refresh is the
            // user's call, not something to block startup on.
            if (blocklist.domainCount.value == 0) {
                blocklist.loadCached()
            }
            readLoop(descriptor, serviceScope)
        }
    }

    private fun establishTunnel(): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession("DNS Ad Blocker")
            .setMtu(1500)
            .addAddress(TUNNEL_ADDRESS, 32)
            .addDnsServer(TUNNEL_DNS)
            .addRoute(TUNNEL_DNS, 32)
            .setBlocking(true)

        // Keep our own traffic out of the tunnel so the upstream lookups below
        // cannot loop back into it.
        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: PackageManager.NameNotFoundException) {
            // Cannot happen for our own package, but the API insists.
        }

        return try {
            builder.establish()
        } catch (_: IllegalStateException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    private suspend fun readLoop(descriptor: ParcelFileDescriptor, serviceScope: CoroutineScope) {
        val input = FileInputStream(descriptor.fileDescriptor)
        val output = FileOutputStream(descriptor.fileDescriptor)
        val buffer = ByteArray(32_767)

        try {
            while (serviceScope.isActive) {
                val read = try {
                    input.read(buffer)
                } catch (_: IOException) {
                    // Thrown when the descriptor is closed during teardown.
                    break
                }
                if (read <= 0) continue

                val datagram = PacketUtils.parseIpv4Udp(buffer, read) ?: continue
                if (datagram.destPort != DNS_PORT) continue

                // One coroutine per query so a slow upstream never stalls the
                // read loop. Queries are independent, so there is nothing to
                // serialise except the write back into the tunnel.
                serviceScope.launch { handleQuery(datagram, output) }
            }
        } finally {
            runCatching { input.close() }
            runCatching { output.close() }
        }
    }

    private suspend fun handleQuery(datagram: PacketUtils.UdpDatagram, output: FileOutputStream) {
        val host = DnsMessage.questionName(datagram.payload)

        if (host != null && blocklist.isBlocked(host)) {
            Stats.recordBlocked(host)
            DnsMessage.nxDomainResponse(datagram.payload)?.let { refusal ->
                writeBack(datagram, refusal, output)
            }
            return
        }

        val answer = forwardUpstream(datagram.payload) ?: return
        Stats.recordAllowed()
        writeBack(datagram, answer, output)
    }

    private suspend fun forwardUpstream(query: ByteArray): ByteArray? = withContext(Dispatchers.IO) {
        runCatching {
            DatagramSocket().use { socket ->
                // Without protect() this socket would be routed back into our
                // own tunnel and the lookup would never resolve.
                if (!protect(socket)) return@runCatching null
                socket.soTimeout = 5_000
                socket.send(
                    DatagramPacket(
                        query,
                        query.size,
                        InetAddress.getByName(UPSTREAM_DNS),
                        DNS_PORT,
                    ),
                )

                val buffer = ByteArray(4_096)
                val response = DatagramPacket(buffer, buffer.size)
                socket.receive(response)
                buffer.copyOf(response.length)
            }
        }.getOrNull()
    }

    private suspend fun writeBack(
        request: PacketUtils.UdpDatagram,
        dnsPayload: ByteArray,
        output: FileOutputStream,
    ) {
        val packet = PacketUtils.buildIpv4Udp(
            sourceIp = request.destIp,
            destIp = request.sourceIp,
            sourcePort = request.destPort,
            destPort = request.sourcePort,
            payload = dnsPayload,
        )
        writeMutex.withLock {
            runCatching {
                output.write(packet)
                output.flush()
            }
        }
    }

    private fun teardown() {
        _running.value = false
        scope?.cancel()
        scope = null
        runCatching { tunnel?.close() }
        tunnel = null
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
    }

    /** Called when the user revokes consent or starts another VPN. */
    override fun onRevoke() {
        teardown()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        teardown()
        super.onDestroy()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val channel = NotificationChannel(
            CHANNEL_ID,
            "Protection status",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "Shown while DNS filtering is active"
            setShowBadge(false)
        }
        getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
    }

    private fun buildNotification(): Notification {
        val openApp = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val stop = PendingIntent.getService(
            this,
            1,
            Intent(this, AdBlockVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE,
        )

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        @Suppress("DEPRECATION")
        return builder
            .setContentTitle("Ad blocking is on")
            .setContentText("Filtering DNS on this device")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(openApp)
            .setOngoing(true)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Turn off", stop)
            .build()
    }
}

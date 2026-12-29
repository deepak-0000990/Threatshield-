package com.threatshield.privacy

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream

/**
 * Local domain blocklist contract backed by `:local-threat-db` (Room).
 */
interface DomainBlocklistLookup {
    suspend fun isBlocked(normalizedDomain: String): Boolean
}

data class DnsVpnStats(
    val isActive: Boolean = false,
    val queriesInspected: Long = 0L,
    val domainsBlocked: Long = 0L,
    val lastBlockedDomain: String? = null,
)

/**
 * DNS-only [VpnService] implementation wiring [DnsPacketParser] for local domain blocking.
 *
 * Explicit privacy & platform-limitation statement:
 * - NO private HTTPS/TLS interception is performed.
 * - NO root CA certificates are installed and NO encrypted app payloads are decrypted.
 * - Respects Android sandboxing and never inspects private storage of other apps.
 * - Routes ONLY UDP DNS traffic targeting the virtual DNS endpoint (10.88.0.1/32);
 *   ordinary TCP/HTTPS packets bypass user-space entirely.
 * - Requires explicit user consent via [VpnService.prepare]. Only one active VPN
 *   service can run at a time on Android.
 */
class ThreatshieldVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var vpnInterface: ParcelFileDescriptor? = null
    private var packetLoopJob: Job? = null

    @Volatile
    var domainBlocklistLookup: DomainBlocklistLookup = NoOpDomainBlocklistLookup

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return when (intent?.action) {
            ACTION_STOP -> {
                stopDnsTunnel()
                stopSelf()
                START_NOT_STICKY
            }

            ACTION_START -> {
                establishDnsOnlyInterface()
                START_STICKY
            }

            else -> START_NOT_STICKY
        }
    }

    override fun onRevoke() {
        stopDnsTunnel()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopDnsTunnel()
        serviceScope.cancel()
        super.onDestroy()
    }

    /**
     * Establishes a minimal DNS-only TUN interface routed solely to the configured
     * virtual DNS endpoint so ordinary HTTPS/TCP streams bypass user-space inspection.
     */
    private fun establishDnsOnlyInterface() {
        if (vpnInterface != null) return

        val builder = Builder()
            .setSession(SESSION_NAME)
            .addAddress(VIRTUAL_TUN_ADDRESS, VIRTUAL_TUN_PREFIX)
            .addDnsServer(VIRTUAL_DNS_SERVER)
            .addRoute(VIRTUAL_DNS_SERVER, DNS_HOST_PREFIX)
            .setBlocking(false)

        // Ensure Threatshield's own traffic does not recurse into the DNS interface.
        runCatching { builder.addDisallowedApplication(packageName) }

        val pfd = builder.establish() ?: return
        vpnInterface = pfd
        _stats.update { it.copy(isActive = true) }
        startDnsLoop(pfd)
    }

    private fun startDnsLoop(pfd: ParcelFileDescriptor) {
        packetLoopJob?.cancel()
        packetLoopJob = serviceScope.launch {
            val buffer = ByteArray(MAX_PACKET_SIZE)
            FileInputStream(pfd.fileDescriptor).use { input ->
                FileOutputStream(pfd.fileDescriptor).use { output ->
                    while (isActive) {
                        val length = runCatching { input.read(buffer) }.getOrDefault(-1)
                        if (length <= 0) continue

                        val packet = buffer.copyOf(length)
                        val query = DnsPacketParser.parseQuery(packet) ?: continue
                        _stats.update { it.copy(queriesInspected = it.queriesInspected + 1L) }

                        val blocked = runCatching {
                            domainBlocklistLookup.isBlocked(query.domain)
                        }.getOrDefault(false)

                        if (blocked) {
                            val nxdomain = DnsPacketParser.buildNxdomainResponse(packet, query)
                            runCatching { output.write(nxdomain) }
                            _stats.update {
                                it.copy(
                                    domainsBlocked = it.domainsBlocked + 1L,
                                    lastBlockedDomain = query.domain,
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    private fun stopDnsTunnel() {
        packetLoopJob?.cancel()
        packetLoopJob = null
        runCatching { vpnInterface?.close() }
        vpnInterface = null
        _stats.update { it.copy(isActive = false) }
    }

    companion object {
        const val ACTION_START = "com.threatshield.privacy.action.START_DNS_VPN"
        const val ACTION_STOP = "com.threatshield.privacy.action.STOP_DNS_VPN"

        private const val SESSION_NAME = "Threatshield DNS Guard"
        private const val VIRTUAL_TUN_ADDRESS = "10.88.0.2"
        private const val VIRTUAL_TUN_PREFIX = 32
        private const val VIRTUAL_DNS_SERVER = "10.88.0.1"
        private const val DNS_HOST_PREFIX = 32
        private const val MAX_PACKET_SIZE = 2048

        private val _stats = MutableStateFlow(DnsVpnStats())
        val stats: StateFlow<DnsVpnStats> = _stats.asStateFlow()
    }
}

private object NoOpDomainBlocklistLookup : DomainBlocklistLookup {
    override suspend fun isBlocked(normalizedDomain: String): Boolean = false
}

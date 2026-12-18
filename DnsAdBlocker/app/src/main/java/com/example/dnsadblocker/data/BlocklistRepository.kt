package com.example.dnsadblocker.data

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

/**
 * Holds the set of blocked domains and keeps a copy on disk so the service can
 * start filtering immediately after a reboot without waiting on the network.
 */
class BlocklistRepository private constructor(private val context: Context) {

    companion object {
        /** Hosts-format lists. Both are plain `0.0.0.0 domain` text. */
        val DEFAULT_SOURCES = listOf(
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
            "https://adaway.org/hosts.txt",
        )

        private const val CACHE_FILE = "blocklist.txt"

        @Volatile
        private var instance: BlocklistRepository? = null

        fun get(context: Context): BlocklistRepository =
            instance ?: synchronized(this) {
                instance ?: BlocklistRepository(context.applicationContext).also { instance = it }
            }
    }

    @Volatile
    private var domains: Set<String> = emptySet()

    private val _domainCount = MutableStateFlow(0)
    val domainCount: StateFlow<Int> = _domainCount.asStateFlow()

    private val _refreshing = MutableStateFlow(false)
    val refreshing: StateFlow<Boolean> = _refreshing.asStateFlow()

    private fun cacheFile(): File = File(context.filesDir, CACHE_FILE)

    /** Loads the on-disk copy. Cheap enough to call on every service start. */
    suspend fun loadCached(): Int = withContext(Dispatchers.IO) {
        val file = cacheFile()
        if (!file.exists()) return@withContext 0

        val loaded = HashSet<String>(200_000)
        runCatching {
            file.bufferedReader().useLines { lines ->
                lines.forEach { line ->
                    val domain = line.trim()
                    if (domain.isNotEmpty()) loaded.add(domain)
                }
            }
        }
        publish(loaded)
        loaded.size
    }

    /** Downloads every source, merges them and replaces the cache. */
    suspend fun refresh(sources: List<String> = DEFAULT_SOURCES): Result<Int> =
        withContext(Dispatchers.IO) {
            _refreshing.value = true
            try {
                runCatching {
                    val collected = HashSet<String>(200_000)
                    for (source in sources) {
                        download(source, collected)
                    }
                    require(collected.isNotEmpty()) { "every source returned an empty list" }

                    // Write to a temp file first so a failure mid-write cannot
                    // leave a truncated cache behind.
                    val temp = File(context.filesDir, "$CACHE_FILE.tmp")
                    temp.bufferedWriter().use { writer ->
                        collected.forEach { domain ->
                            writer.append(domain)
                            writer.append('\n')
                        }
                    }
                    check(temp.renameTo(cacheFile())) { "could not replace the cached blocklist" }

                    publish(collected)
                    collected.size
                }
            } finally {
                _refreshing.value = false
            }
        }

    private fun download(source: String, into: MutableSet<String>) {
        val connection = (URL(source).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 15_000
            readTimeout = 30_000
            instanceFollowRedirects = true
            setRequestProperty("Accept", "text/plain")
        }
        try {
            if (connection.responseCode !in 200..299) {
                error("$source returned HTTP ${connection.responseCode}")
            }
            connection.inputStream.bufferedReader().useLines { lines ->
                lines.forEach { line ->
                    parseHostsLine(line)?.let(into::add)
                }
            }
        } finally {
            connection.disconnect()
        }
    }

    private fun publish(newDomains: Set<String>) {
        domains = newDomains
        _domainCount.value = newDomains.size
    }

    /**
     * True when [host] is blocked, either exactly or as a subdomain of a blocked
     * domain. Parent lookups stop before the bare TLD so a stray `com` entry in
     * some list can never take the whole internet down.
     */
    fun isBlocked(host: String): Boolean {
        val snapshot = domains
        if (snapshot.isEmpty()) return false

        var candidate = host
        while (true) {
            if (candidate in snapshot) return true
            val dot = candidate.indexOf('.')
            if (dot < 0) return false
            candidate = candidate.substring(dot + 1)
            if (!candidate.contains('.')) return false
        }
    }

    /**
     * Accepts both hosts-file lines (`0.0.0.0 ads.example.com`) and bare domain
     * lists. Returns null for comments, blanks and loopback housekeeping entries.
     */
    private fun parseHostsLine(rawLine: String): String? {
        val line = rawLine.substringBefore('#').trim()
        if (line.isEmpty()) return null

        val parts = line.split(' ', '\t').filter { it.isNotEmpty() }
        val domain = when {
            parts.size >= 2 && parts[0] in SINKHOLE_ADDRESSES -> parts[1]
            parts.size == 1 -> parts[0]
            else -> return null
        }.lowercase().trimEnd('.')

        if (domain.isEmpty()) return null
        if (domain in SKIP_DOMAINS) return null
        if (!domain.contains('.')) return null
        // Guard against a malformed line yielding something that is not a hostname.
        if (domain.any { it !in 'a'..'z' && it !in '0'..'9' && it != '.' && it != '-' && it != '_' }) {
            return null
        }
        return domain
    }

    private val SINKHOLE_ADDRESSES = setOf("0.0.0.0", "127.0.0.1", "::1", "::")

    private val SKIP_DOMAINS = setOf(
        "localhost",
        "localhost.localdomain",
        "local",
        "broadcasthost",
        "ip6-localhost",
        "ip6-loopback",
        "ip6-localnet",
        "ip6-mcastprefix",
        "ip6-allnodes",
        "ip6-allrouters",
        "ip6-allhosts",
    )
}

package com.example.dnsadblocker.data

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.concurrent.atomic.AtomicLong

/**
 * Live counters shared between the VPN service and the UI. Both run in the same
 * process, so a plain singleton is enough; nothing here is persisted.
 */
object Stats {

    private val blockedCounter = AtomicLong(0)
    private val allowedCounter = AtomicLong(0)

    private val _blocked = MutableStateFlow(0L)
    val blocked: StateFlow<Long> = _blocked.asStateFlow()

    private val _allowed = MutableStateFlow(0L)
    val allowed: StateFlow<Long> = _allowed.asStateFlow()

    private val _recentlyBlocked = MutableStateFlow<List<String>>(emptyList())
    val recentlyBlocked: StateFlow<List<String>> = _recentlyBlocked.asStateFlow()

    private const val RECENT_LIMIT = 20

    fun recordBlocked(host: String) {
        _blocked.value = blockedCounter.incrementAndGet()
        _recentlyBlocked.value = buildList {
            add(host)
            addAll(_recentlyBlocked.value.filterNot { it == host }.take(RECENT_LIMIT - 1))
        }
    }

    fun recordAllowed() {
        _allowed.value = allowedCounter.incrementAndGet()
    }

    fun reset() {
        blockedCounter.set(0)
        allowedCounter.set(0)
        _blocked.value = 0
        _allowed.value = 0
        _recentlyBlocked.value = emptyList()
    }
}

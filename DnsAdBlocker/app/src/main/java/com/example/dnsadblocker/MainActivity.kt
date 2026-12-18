package com.example.dnsadblocker

import android.Manifest
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.dnsadblocker.data.BlocklistRepository
import com.example.dnsadblocker.data.Stats
import com.example.dnsadblocker.vpn.AdBlockVpnService
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        setContent {
            val colors = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()
            MaterialTheme(colorScheme = colors) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background,
                ) {
                    HomeScreen()
                }
            }
        }
    }
}

@Composable
private fun HomeScreen() {
    val context = androidx.compose.ui.platform.LocalContext.current
    val scope = rememberCoroutineScope()
    val repository = BlocklistRepository.get(context)

    val running by AdBlockVpnService.running.collectAsStateWithLifecycle()
    val blocked by Stats.blocked.collectAsStateWithLifecycle()
    val allowed by Stats.allowed.collectAsStateWithLifecycle()
    val recent by Stats.recentlyBlocked.collectAsStateWithLifecycle()
    val domainCount by repository.domainCount.collectAsStateWithLifecycle()
    val refreshing by repository.refreshing.collectAsStateWithLifecycle()

    // VpnService.prepare() returns an Intent the first time; the system then
    // shows the "connection request" dialog. A null return means consent is
    // already on file.
    val consentLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == android.app.Activity.RESULT_OK) {
            AdBlockVpnService.start(context)
        }
    }

    val notificationLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { /* The service runs either way; without this there is just no notification. */ }

    androidx.compose.runtime.LaunchedEffect(Unit) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            notificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        if (domainCount == 0) {
            repository.loadCached()
        }
    }

    fun toggle(turnOn: Boolean) {
        if (turnOn) {
            val consentIntent: Intent? = VpnService.prepare(context)
            if (consentIntent != null) {
                consentLauncher.launch(consentIntent)
            } else {
                AdBlockVpnService.start(context)
            }
        } else {
            AdBlockVpnService.stop(context)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text(
            text = "DNS Ad Blocker",
            style = MaterialTheme.typography.headlineMedium,
        )

        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(
                containerColor = if (running) {
                    MaterialTheme.colorScheme.primaryContainer
                } else {
                    MaterialTheme.colorScheme.surfaceVariant
                },
            ),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(20.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = if (running) "Protection on" else "Protection off",
                        style = MaterialTheme.typography.titleLarge,
                    )
                    Text(
                        text = if (running) {
                            "Filtering DNS across every app"
                        } else {
                            "Ads are getting through"
                        },
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
                Switch(
                    checked = running,
                    onCheckedChange = { turnOn -> toggle(turnOn) },
                )
            }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            StatCard(
                label = "Blocked",
                value = blocked.toString(),
                modifier = Modifier.weight(1f),
            )
            StatCard(
                label = "Allowed",
                value = allowed.toString(),
                modifier = Modifier.weight(1f),
            )
        }

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    text = "Blocklist",
                    style = MaterialTheme.typography.titleMedium,
                )
                Text(
                    text = if (domainCount == 0) {
                        "No domains loaded yet. Update to download the lists."
                    } else {
                        "%,d domains loaded".format(domainCount)
                    },
                    style = MaterialTheme.typography.bodyMedium,
                )

                if (refreshing) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        CircularProgressIndicator(modifier = Modifier.height(20.dp))
                        Text("Downloading…", style = MaterialTheme.typography.bodySmall)
                    }
                } else {
                    Button(onClick = { scope.launch { repository.refresh() } }) {
                        Text("Update blocklist")
                    }
                }
            }
        }

        if (recent.isNotEmpty()) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(20.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        text = "Recently blocked",
                        style = MaterialTheme.typography.titleMedium,
                    )
                    recent.forEach { host ->
                        Text(
                            text = host,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
            }
        }

        OutlinedButton(onClick = { Stats.reset() }) {
            Text("Reset counters")
        }

        Spacer(modifier = Modifier.height(8.dp))

        Text(
            text = "Domain-level filtering only. Ads served from the same host " +
                "as the content they sit in — YouTube, Instagram, most in-app " +
                "banners — cannot be blocked this way.",
            style = MaterialTheme.typography.bodySmall,
            textAlign = TextAlign.Start,
        )
    }
}

@Composable
private fun StatCard(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
) {
    Card(modifier = modifier) {
        Column(modifier = Modifier.padding(20.dp)) {
            Text(
                text = value,
                style = MaterialTheme.typography.headlineSmall,
            )
            Text(
                text = label,
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

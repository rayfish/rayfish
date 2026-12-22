package xyz.rayfish.android.ui

import android.content.Intent
import android.net.VpnService
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import xyz.rayfish.android.NodeHolder
import xyz.rayfish.android.R
import xyz.rayfish.android.RayfishLink
import xyz.rayfish.android.RayfishVpnService
import xyz.rayfish.android.ui.components.SectionCard
import xyz.rayfish.android.ui.screens.*
import xyz.rayfish.android.ui.theme.Chakra
import xyz.rayfish.android.ui.theme.Rf

enum class Tab(val labelRes: Int, val icon: ImageVector) {
    NETWORKS(R.string.tab_networks, Icons.Filled.Hub),
    HOME(R.string.tab_home, Icons.Filled.Home),
    YOU(R.string.tab_you, Icons.Filled.AccountCircle),
}

@Composable
fun RayfishApp(initialLinkUri: String?, alreadyHandled: (String) -> Boolean, markHandled: (String) -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val snackbar = remember { SnackbarHostState() }
    val lifecycleOwner = LocalLifecycleOwner.current

    val screenState = rememberSaveableStateHolder()
    var tab by rememberSaveable { mutableStateOf(Tab.HOME) }
    var detailName by rememberSaveable { mutableStateOf<String?>(null) }
    var showGeneralFirewall by rememberSaveable { mutableStateOf(false) }
    var returnNetworkAfterFirewall by rememberSaveable { mutableStateOf<String?>(null) }
    BackHandler(enabled = showGeneralFirewall || detailName != null) {
        if (showGeneralFirewall) {
            showGeneralFirewall = false
            if (returnNetworkAfterFirewall != null) {
                detailName = returnNetworkAfterFirewall
                returnNetworkAfterFirewall = null
            }
        } else {
            detailName = null
        }
    }
    var restoringTunnel by remember { mutableStateOf(true) }

    // Null until the check completes, and everything below is composed only once
    // it is true. That ordering is the whole point: every path out of this
    // function starts the node, and the first start mints an identity, so a
    // first-run restore has to be offered in front of all of it. Null rather
    // than a default of false so an existing install never flashes the welcome
    // screen while a file is stat'ed.
    var hasIdentity by remember { mutableStateOf<Boolean?>(null) }
    LaunchedEffect(Unit) {
        hasIdentity = withContext(Dispatchers.IO) {
            // Treating a failure as "has one" keeps a reader that cannot answer
            // from offering to overwrite a key that may well be there.
            runCatching { NodeHolder.get(context).hasIdentity() }.getOrDefault(true)
        }
    }
    if (hasIdentity != true) {
        if (hasIdentity == false) WelcomeScreen(onDone = { hasIdentity = true })
        return
    }

    // Construct the observer only after the identity gate. A first-run restore
    // must remain in front of any operation that could create a new identity.
    val model: RayfishViewModel = viewModel()
    val snapshot by model.state.collectAsStateWithLifecycle()
    val status = snapshot.status
    val starting = restoringTunnel || !snapshot.loaded

    // On launch restore the tunnel only if the user left it enabled; otherwise
    // stay offline. Then poll every 2s while foregrounded; suspend in background.
    LaunchedEffect(Unit) {
        try {
            val enabled = NodeHolder.isEnabled(context)
            val restoreTunnel = enabled && VpnService.prepare(context) == null
            // Clear saved intent when another VPN has taken the service slot.
            if (enabled && !restoreTunnel) NodeHolder.setEnabled(context, false)
            if (restoreTunnel || !NodeHolder.isGoOfflineWhenDisabled(context)) {
                val intent = Intent(context, RayfishVpnService::class.java)
                if (!restoreTunnel) intent.action = RayfishVpnService.ACTION_STANDBY
                ContextCompat.startForegroundService(context, intent)
            }
            model.refresh()
        } catch (t: Throwable) { snackbar.showSnackbar(context.getString(R.string.error_failed_to_start, t.userMessage)) }
        finally { restoringTunnel = false }
    }
    LaunchedEffect(lifecycleOwner) {
        lifecycleOwner.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (true) {
                model.refresh()
                delay(2000)
            }
        }
    }

    LaunchedEffect(status?.networks, detailName) {
        if (detailName != null && status?.networks?.none { it.name == detailName } == true) {
            detailName = null
        }
    }

    fun toast(msg: String) { scope.launch { snackbar.showSnackbar(msg) } }

    // Any app or web page can open a rayfish:// link, so nothing runs until the
    // user has seen what it does and agreed. Saved, so that a rotation does not
    // drop the question.
    var confirmingUri by rememberSaveable { mutableStateOf<String?>(null) }
    val confirming = confirmingUri?.let(RayfishLink::parse)
    fun runLink(uri: String) {
        scope.launch {
            try {
                NodeHolder.ensureStarted(context)
                val action = withContext(Dispatchers.IO) { NodeHolder.get(context).handleLink(uri) }
                model.refresh()
                toast(context.messageForLinkAction(action, R.string.toast_paired))
            } catch (t: Throwable) { toast(context.getString(R.string.error_link_failed, t.userMessage)) }
        }
    }
    fun followLink(uri: String) {
        // A later link must not change the question already on screen.
        if (confirmingUri != null) return
        val link = RayfishLink.parse(uri)
        if (link == null) toast(context.getString(R.string.error_link_unknown)) else confirmingUri = link.uri
    }
    confirming?.let { link ->
        val pair = link.verb == RayfishLink.Verb.PAIR
        AlertDialog(
            onDismissRequest = { confirmingUri = null },
            containerColor = Rf.Sheet,
            title = {
                Text(
                    stringResource(if (pair) R.string.link_pair_title else R.string.link_join_title),
                    fontFamily = Chakra, fontWeight = FontWeight.Bold, color = Rf.Heading,
                )
            },
            text = {
                Text(
                    stringResource(if (pair) R.string.link_pair_body else R.string.link_join_body),
                    fontFamily = Chakra, fontSize = 14.sp, color = Rf.Body,
                )
            },
            confirmButton = {
                TextButton(onClick = { confirmingUri = null; runLink(link.uri) }) {
                    Text(
                        stringResource(if (pair) R.string.action_pair else R.string.action_join),
                        color = Rf.Rose400, fontFamily = Chakra, fontWeight = FontWeight.SemiBold,
                    )
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmingUri = null }) {
                    Text(stringResource(R.string.action_cancel), color = Rf.Body, fontFamily = Chakra)
                }
            },
        )
    }
    LaunchedEffect(initialLinkUri) {
        val uri = initialLinkUri
        if (uri != null && !alreadyHandled(uri)) { markHandled(uri); followLink(uri) }
    }
    val pending = xyz.rayfish.android.MainActivity.pendingLinkUri.value
    LaunchedEffect(pending) {
        if (pending != null) { followLink(pending); xyz.rayfish.android.MainActivity.pendingLinkUri.value = null }
    }

    Scaffold(
        containerColor = Rf.Bg,
        snackbarHost = { SnackbarHost(snackbar) },
        bottomBar = {
            if (detailName == null && !showGeneralFirewall) {
                NavigationBar(containerColor = Rf.Bg) {
                    Tab.entries.forEach { t ->
                        val label = stringResource(t.labelRes)
                        NavigationBarItem(
                            selected = tab == t,
                            onClick = { tab = t },
                            icon = { Icon(t.icon, contentDescription = label) },
                            label = { Text(label) },
                            colors = NavigationBarItemDefaults.colors(
                                selectedIconColor = Rf.Rose400, selectedTextColor = Rf.Rose400,
                                unselectedIconColor = Rf.Faint, unselectedTextColor = Rf.Faint,
                                indicatorColor = Rf.Card,
                            ),
                        )
                    }
                }
            }
        },
    ) { padding ->
        Column(Modifier.padding(padding)) {
            if (snapshot.refreshFailed) {
                SectionCard(Modifier.padding(horizontal = 20.dp, vertical = 8.dp)) {
                    Text(stringResource(R.string.error_status_refresh), fontFamily = Chakra, color = Rf.Muted)
                    TextButton(onClick = model::refresh) { Text(stringResource(R.string.action_retry)) }
                }
            }
            Box(Modifier.weight(1f)) {
                val d = status?.networks?.firstOrNull { it.name == detailName }
                val stateKey = when {
                    showGeneralFirewall -> "firewall"
                    detailName != null -> "network:$detailName"
                    else -> "tab:${tab.name}"
                }
                screenState.SaveableStateProvider(stateKey) {
                    when {
                        showGeneralFirewall -> FirewallScreen(
                            status = status,
                            onBack = {
                                showGeneralFirewall = false
                                if (returnNetworkAfterFirewall != null) {
                                    detailName = returnNetworkAfterFirewall
                                    returnNetworkAfterFirewall = null
                                }
                            },
                            onToast = ::toast,
                            onChanged = model::refresh,
                            onOpenNetwork = { netName ->
                                showGeneralFirewall = false
                                returnNetworkAfterFirewall = null
                                detailName = netName
                            },
                        )
                        d != null -> NetworkDetailScreen(
                            detail = d,
                            orderedGroups = remember(status) { orderedGroupNames(status) },
                            onBack = { detailName = null }, onToast = ::toast, onChanged = model::refresh,
                            onLeft = { screenState.removeState("network:${d.name}"); detailName = null; model.refresh() },
                            onOpenGeneralFirewall = {
                                returnNetworkAfterFirewall = d.name
                                showGeneralFirewall = true
                            },
                        )
                        tab == Tab.HOME -> HomeScreen(snapshot = snapshot, starting = starting, onToast = ::toast, onOpenNetworks = { tab = Tab.NETWORKS }, onRefresh = model::refresh)
                        tab == Tab.NETWORKS -> NetworksScreen(
                            status = status, starting = starting, onToast = ::toast,
                            onChanged = model::refresh, onOpen = { detailName = it.name },
                            onOpenFirewall = { returnNetworkAfterFirewall = null; showGeneralFirewall = true },
                        )
                        tab == Tab.YOU -> YouScreen(
                            status = status, onToast = ::toast, onChanged = model::refresh,
                            onOpenFirewall = { returnNetworkAfterFirewall = null; showGeneralFirewall = true },
                        )
                    }
                }
            }
        }
    }
}

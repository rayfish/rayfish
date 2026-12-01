package xyz.rayfish.android.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.CreateNewFolder
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.ray_mobile.NetworkConnState
import uniffi.ray_mobile.NetworkDetail
import uniffi.ray_mobile.Status
import xyz.rayfish.android.NodeHolder
import xyz.rayfish.android.R
import xyz.rayfish.android.isActive
import xyz.rayfish.android.ui.components.*
import xyz.rayfish.android.ui.qr.QrImage
import xyz.rayfish.android.ui.qr.rememberQrScanner
import xyz.rayfish.android.ui.theme.*
import xyz.rayfish.android.ui.userMessage

internal fun orderedGroupNames(status: Status?): List<String> {
    if (status == null) return emptyList()
    val names = mutableListOf<String>()
    val seen = mutableSetOf<String>()
    status.networkGroups.forEach { g ->
        val key = g.name.lowercase()
        if (seen.add(key)) names.add(g.name)
    }
    status.networks.forEach { net ->
        val g = net.group?.trim().orEmpty()
        if (g.isNotEmpty() && seen.add(g.lowercase())) {
            names.add(g)
        }
    }
    return names
}

internal fun sameGroupName(a: String?, b: String): Boolean =
    a != null && a.equals(b, ignoreCase = true)

private fun networkMatchesFilter(net: NetworkDetail, q: String): Boolean {
    if (q.isEmpty()) return true
    return net.name.contains(q, ignoreCase = true) ||
        (net.group ?: "ungrouped").contains(q, ignoreCase = true) ||
        net.hostname.contains(q, ignoreCase = true) ||
        net.ipv6.contains(q, ignoreCase = true) ||
        "${net.hostname}.${net.name}.ray".contains(q, ignoreCase = true) ||
        net.peers.any { p ->
            p.hostname.contains(q, ignoreCase = true) ||
                p.nodeId.contains(q, ignoreCase = true) ||
                p.ipv6.contains(q, ignoreCase = true)
        }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NetworksScreen(
    status: Status?, starting: Boolean, onToast: (String) -> Unit,
    onChanged: () -> Unit, onOpen: (NetworkDetail) -> Unit,
    onOpenFirewall: () -> Unit = {},
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var showAdd by rememberSaveable { mutableStateOf(false) }
    var filterQuery by rememberSaveable { mutableStateOf("") }
    var inviteCode by remember { mutableStateOf<String?>(null) }   // non-null -> show invite sheet
    var showCreateGroup by rememberSaveable { mutableStateOf(false) }
    var renamingGroup by rememberSaveable { mutableStateOf<String?>(null) }
    var assigningGroup by rememberSaveable { mutableStateOf<String?>(null) }
    var deletingGroup by rememberSaveable { mutableStateOf<String?>(null) }
    var movingNetworkName by rememberSaveable { mutableStateOf<String?>(null) }
    var collapsedGroups by remember { mutableStateOf(setOf<String>()) }

    fun <T> run(block: suspend () -> T, ok: (T) -> Unit, errRes: Int) {
        scope.launch {
            try { val r = withContext(Dispatchers.IO) { block() }; ok(r); onChanged() }
            catch (t: Throwable) { onToast(context.getString(errRes, t.userMessage)) }
        }
    }

    val nets = status?.networks ?: emptyList()
    val orderedGroups = remember(status) { orderedGroupNames(status) }
    val running = status?.running == true
    val q = filterQuery.trim()
    val showFilter = nets.size >= 3 || nets.sumOf { it.peers.size } >= 8 || orderedGroups.isNotEmpty() || filterQuery.isNotEmpty()
    val filteredNets = remember(nets, q) {
        if (q.isEmpty()) nets else nets.filter { networkMatchesFilter(it, q) }
    }
    val movingNetwork = movingNetworkName?.let { name -> nets.firstOrNull { it.name == name } }

    fun toggleCollapsed(key: String) {
        collapsedGroups = if (key in collapsedGroups) collapsedGroups - key else collapsedGroups + key
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        BrandHeader(title = stringResource(R.string.tab_networks)) {
            OutlinedIconButton(
                onClick = { showCreateGroup = true },
                modifier = Modifier.size(38.dp),
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(1.dp, Rf.CardBorder),
            ) {
                Icon(
                    Icons.Filled.CreateNewFolder,
                    contentDescription = stringResource(R.string.action_new_group),
                    tint = Rf.Body,
                    modifier = Modifier.size(18.dp),
                )
            }
            Spacer(Modifier.width(6.dp))
            OutlinePillButton(stringResource(R.string.label_firewall), onClick = onOpenFirewall)
            Spacer(Modifier.width(6.dp))
            PillButton(stringResource(R.string.action_add), onClick = { showAdd = true })
        }
        if (showFilter) {
            RayfishTextField(
                value = filterQuery,
                onValueChange = { filterQuery = it },
                label = stringResource(if (orderedGroups.isNotEmpty()) R.string.hint_filter_groups_networks else R.string.hint_filter_networks),
            )
        }
        if (nets.isEmpty() && orderedGroups.isEmpty()) {
            SectionCard {
                Text(
                    if (starting) stringResource(R.string.status_starting_ellipsis) else stringResource(R.string.networks_empty),
                    fontFamily = Chakra, fontSize = 14.sp, color = Rf.Muted,
                )
                if (!starting) PillButton(stringResource(R.string.home_join_network), onClick = { showAdd = true })
            }
        } else if (orderedGroups.isEmpty()) {
            if (filteredNets.isEmpty()) {
                SectionCard {
                    Text(stringResource(R.string.networks_no_matches), fontFamily = Chakra, fontSize = 14.sp, color = Rf.Muted)
                }
            } else {
                filteredNets.forEach { net ->
                    SectionCard {
                        NetworkRowContent(
                            net = net,
                            running = running,
                            onOpen = onOpen,
                            onMoveToGroup = { movingNetworkName = net.name },
                            onInvite = { run({ NodeHolder.get(context).invite(net.name) }, { inviteCode = it }, R.string.error_invite_failed) },
                            onCopyAddress = { addr ->
                                copyToClipboard(context, context.getString(R.string.clipboard_address), addr)
                                onToast(context.getString(R.string.toast_address_copied))
                            },
                            onOpenFirewall = onOpenFirewall,
                        )
                    }
                }
            }
        } else {
            var anyRendered = false
            orderedGroups.forEach { groupName ->
                val members = nets.filter { sameGroupName(it.group, groupName) }
                val groupMatches = q.isNotEmpty() && groupName.contains(q, ignoreCase = true)
                val visible = if (q.isEmpty() || groupMatches) members else members.filter { networkMatchesFilter(it, q) }
                if (q.isEmpty() || groupMatches || visible.isNotEmpty()) {
                    anyRendered = true
                    val collapseKey = "g:${groupName.lowercase()}"
                    val collapsed = q.isEmpty() && collapseKey in collapsedGroups
                    SectionCard {
                        Row(
                            Modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp)).clickable { toggleCollapsed(collapseKey) },
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Icon(
                                if (collapsed) Icons.AutoMirrored.Filled.KeyboardArrowRight else Icons.Filled.KeyboardArrowDown,
                                contentDescription = null,
                                tint = Rf.Muted,
                                modifier = Modifier.size(18.dp),
                            )
                            Spacer(Modifier.width(4.dp))
                            Icon(
                                Icons.Filled.Folder,
                                contentDescription = null,
                                tint = Rf.Rose400,
                                modifier = Modifier.size(16.dp),
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                groupName,
                                fontFamily = Chakra, fontWeight = FontWeight.SemiBold, fontSize = 14.sp, color = Rf.Heading,
                                modifier = Modifier.weight(1f),
                            )
                            Text(
                                "${members.size}",
                                fontFamily = PlexMono, fontSize = 12.sp, color = Rf.Muted,
                            )
                            OverflowMenu(
                                items = listOf(
                                    MenuItem(stringResource(R.string.menu_assign_networks)) { assigningGroup = groupName },
                                    MenuItem(stringResource(R.string.menu_rename_group)) { renamingGroup = groupName },
                                    MenuItem(stringResource(R.string.menu_delete_group), destructive = true) { deletingGroup = groupName },
                                ),
                            )
                        }
                        if (!collapsed) {
                            if (visible.isEmpty()) {
                                HorizontalDivider(color = Rf.CardBorder, modifier = Modifier.padding(vertical = 8.dp))
                                Row(
                                    Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Text(
                                        stringResource(R.string.groups_empty_folder),
                                        fontFamily = PlexMono, fontSize = 12.sp, color = Rf.Faint,
                                        modifier = Modifier.weight(1f),
                                    )
                                    if (q.isEmpty() && nets.isNotEmpty()) {
                                        TextButton(
                                            onClick = { assigningGroup = groupName },
                                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                                        ) {
                                            Text(stringResource(R.string.menu_assign_networks), fontFamily = PlexMono, fontSize = 12.sp, color = Rf.Rose400)
                                        }
                                    }
                                }
                            } else {
                                visible.forEach { net ->
                                    HorizontalDivider(color = Rf.CardBorder, modifier = Modifier.padding(vertical = 8.dp))
                                    NetworkRowContent(
                                        net = net,
                                        running = running,
                                        onOpen = onOpen,
                                        onMoveToGroup = { movingNetworkName = net.name },
                                        onInvite = { run({ NodeHolder.get(context).invite(net.name) }, { inviteCode = it }, R.string.error_invite_failed) },
                                        onCopyAddress = { addr ->
                                            copyToClipboard(context, context.getString(R.string.clipboard_address), addr)
                                            onToast(context.getString(R.string.toast_address_copied))
                                        },
                                        onOpenFirewall = onOpenFirewall,
                                    )
                                }
                            }
                        }
                    }
                }
            }
            val ungroupedAll = nets.filter { it.group.isNullOrBlank() }
            val ungroupedLabel = stringResource(R.string.label_ungrouped)
            val ungroupedMatches = q.isNotEmpty() && ungroupedLabel.contains(q, ignoreCase = true)
            val visibleUngrouped = if (q.isEmpty() || ungroupedMatches) ungroupedAll else ungroupedAll.filter { networkMatchesFilter(it, q) }
            if (visibleUngrouped.isNotEmpty()) {
                anyRendered = true
                val collapseKey = "__ungrouped__"
                val collapsed = q.isEmpty() && collapseKey in collapsedGroups
                SectionCard {
                    Row(
                        Modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp)).clickable { toggleCollapsed(collapseKey) }.padding(vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            if (collapsed) Icons.AutoMirrored.Filled.KeyboardArrowRight else Icons.Filled.KeyboardArrowDown,
                            contentDescription = null,
                            tint = Rf.Muted,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(
                            ungroupedLabel,
                            fontFamily = Chakra, fontWeight = FontWeight.SemiBold, fontSize = 14.sp, color = Rf.Muted,
                            modifier = Modifier.weight(1f),
                        )
                        Text(
                            "${ungroupedAll.size}",
                            fontFamily = PlexMono, fontSize = 12.sp, color = Rf.Muted,
                        )
                    }
                    if (!collapsed) {
                        visibleUngrouped.forEach { net ->
                            HorizontalDivider(color = Rf.CardBorder, modifier = Modifier.padding(vertical = 8.dp))
                            NetworkRowContent(
                                net = net,
                                running = running,
                                onOpen = onOpen,
                                onMoveToGroup = { movingNetworkName = net.name },
                                onInvite = { run({ NodeHolder.get(context).invite(net.name) }, { inviteCode = it }, R.string.error_invite_failed) },
                                onCopyAddress = { addr ->
                                    copyToClipboard(context, context.getString(R.string.clipboard_address), addr)
                                    onToast(context.getString(R.string.toast_address_copied))
                                },
                                onOpenFirewall = onOpenFirewall,
                            )
                        }
                    }
                }
            }
            if (!anyRendered && q.isNotEmpty()) {
                SectionCard {
                    Text(stringResource(R.string.networks_no_matches), fontFamily = Chakra, fontSize = 14.sp, color = Rf.Muted)
                }
            }
        }
        val pending = status?.pendingNetworks ?: emptyList()
        pending.forEach { name ->
            SectionCard {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.size(8.dp).clip(RoundedCornerShape(4.dp)).background(Rf.Faint))
                    Spacer(Modifier.width(10.dp))
                    Column(Modifier.weight(1f)) {
                        Text(name, fontFamily = Chakra, fontWeight = FontWeight.SemiBold, fontSize = 14.sp, color = Rf.Heading)
                        Text(stringResource(R.string.networks_waiting_approval), fontFamily = PlexMono, fontSize = 12.sp, color = Rf.Muted)
                    }
                }
            }
        }
    }

    if (showAdd) {
        AddNetworkSheet(
            orderedGroups = orderedGroups,
            onDismiss = { showAdd = false },
            onCreate = { name, group ->
                showAdd = false
                run({
                    val created = NodeHolder.get(context).create(name)
                    if (!group.isNullOrBlank()) {
                        NodeHolder.get(context).setNetworkGroup(created.name, group)
                    }
                    created
                }, { onToast(context.getString(R.string.toast_created, it.name)) }, R.string.error_create_failed)
            },
            onSubmitCode = { code ->
                showAdd = false
                run({ NodeHolder.get(context).submitCode(code) }, { action ->
                    onToast(context.messageForLinkAction(action))
                }, R.string.error_failed)
            },
            onToast = onToast,
        )
    }
    if (showCreateGroup) {
        GroupEditSheet(
            initialName = "",
            isRename = false,
            networks = nets,
            onDismiss = { showCreateGroup = false },
            onSubmit = { name, selectedNetworks ->
                showCreateGroup = false
                run({
                    val node = NodeHolder.get(context)
                    node.createNetworkGroup(name)
                    selectedNetworks.forEach { netName ->
                        node.setNetworkGroup(netName, name)
                    }
                }, { onToast(context.getString(R.string.toast_group_created, name)) }, R.string.error_failed)
            },
        )
    }
    renamingGroup?.let { currentName ->
        GroupEditSheet(
            initialName = currentName,
            isRename = true,
            networks = emptyList(),
            onDismiss = { renamingGroup = null },
            onSubmit = { newName, _ ->
                renamingGroup = null
                run({
                    NodeHolder.get(context).renameNetworkGroup(currentName, newName)
                }, { onToast(context.getString(R.string.toast_group_renamed, newName)) }, R.string.error_failed)
            },
        )
    }
    assigningGroup?.let { groupName ->
        GroupAssignSheet(
            groupName = groupName,
            networks = nets,
            onDismiss = { assigningGroup = null },
            onSave = { selected ->
                assigningGroup = null
                run({
                    val node = NodeHolder.get(context)
                    nets.forEach { net ->
                        val wasIn = sameGroupName(net.group, groupName)
                        val nowIn = net.name in selected
                        if (!wasIn && nowIn) {
                            node.setNetworkGroup(net.name, groupName)
                        } else if (wasIn && !nowIn) {
                            node.setNetworkGroup(net.name, null)
                        }
                    }
                }, { onToast(context.getString(R.string.toast_group_updated, groupName)) }, R.string.error_failed)
            },
        )
    }
    movingNetwork?.let { net ->
        MoveNetworkGroupSheet(
            network = net,
            orderedGroups = orderedGroups,
            onDismiss = { movingNetworkName = null },
            onSelectGroup = { targetGroup ->
                movingNetworkName = null
                run({
                    NodeHolder.get(context).setNetworkGroup(net.name, targetGroup)
                }, {
                    if (targetGroup == null) onToast(context.getString(R.string.toast_network_ungrouped, net.name))
                    else onToast(context.getString(R.string.toast_network_moved, net.name, targetGroup))
                }, R.string.error_failed)
            },
            onCreateAndMove = { newGroup ->
                movingNetworkName = null
                run({
                    val node = NodeHolder.get(context)
                    node.createNetworkGroup(newGroup)
                    node.setNetworkGroup(net.name, newGroup)
                }, { onToast(context.getString(R.string.toast_network_moved, net.name, newGroup)) }, R.string.error_failed)
            },
        )
    }
    deletingGroup?.let { groupName ->
        val hasMembers = nets.any { sameGroupName(it.group, groupName) }
        AlertDialog(
            onDismissRequest = { deletingGroup = null },
            containerColor = Rf.Sheet,
            title = {
                Text(
                    stringResource(R.string.dialog_delete_group_title, groupName),
                    fontFamily = Chakra, fontWeight = FontWeight.Bold, color = Rf.Heading,
                )
            },
            text = {
                Text(
                    stringResource(if (hasMembers) R.string.dialog_delete_group_unassign else R.string.dialog_delete_group_empty),
                    fontFamily = Chakra, fontSize = 14.sp, color = Rf.Muted,
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    deletingGroup = null
                    run({
                        NodeHolder.get(context).deleteNetworkGroup(groupName)
                    }, { onToast(context.getString(R.string.toast_group_deleted, groupName)) }, R.string.error_failed)
                }) {
                    Text(stringResource(R.string.action_delete), color = Rf.Rose400, fontFamily = Chakra, fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = { deletingGroup = null }) {
                    Text(stringResource(R.string.action_cancel), color = Rf.Body, fontFamily = Chakra)
                }
            },
        )
    }
    inviteCode?.let { code ->
        QrCodeSheet(title = stringResource(R.string.invite_sheet_title), code = code, context = context) { inviteCode = null }
    }
}

@Composable
private fun NetworkRowContent(
    net: NetworkDetail,
    running: Boolean,
    onOpen: (NetworkDetail) -> Unit,
    onMoveToGroup: () -> Unit,
    onInvite: () -> Unit,
    onCopyAddress: (String) -> Unit,
    onOpenFirewall: () -> Unit,
) {
    Row(Modifier.fillMaxWidth().clickable { onOpen(net) }, verticalAlignment = Alignment.CenterVertically) {
        // Amber while a saved network is still being restored, red
        // when its restore failed or the tunnel is off, green once a
        // peer is reachable, grey when up but nobody's connected.
        val dot = when {
            net.state == NetworkConnState.CONNECTING -> Rf.Amber
            net.state == NetworkConnState.NOT_CONNECTED || !running -> Rf.Rose500
            net.peers.any { it.isActive } -> Rf.Emerald
            else -> Rf.Faint
        }
        Box(Modifier.size(8.dp).clip(RoundedCornerShape(4.dp)).background(dot))
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f)) {
            Text(net.name, fontFamily = Chakra, fontWeight = FontWeight.SemiBold, fontSize = 14.sp, color = Rf.Heading)
            // A network the daemon has not registered has no peer
            // count worth printing. Say what it is doing instead, and
            // why, when the daemon has recorded a reason.
            val peersOnline = net.peers.count { it.isActive }
            val line = when (net.state) {
                NetworkConnState.CONNECTING -> stringResource(R.string.status_connecting_ellipsis)
                NetworkConnState.NOT_CONNECTED ->
                    net.reason?.let { stringResource(R.string.status_not_connected_reason, it) }
                        ?: stringResource(R.string.status_not_connected)
                NetworkConnState.CONNECTED ->
                    if (running) pluralStringResource(R.plurals.network_peers_online, peersOnline, peersOnline)
                    else stringResource(R.string.status_offline)
            }
            Text(
                stringResource(R.string.network_row_subtitle, net.hostname.ifEmpty { stringResource(R.string.peer_unknown) }, line),
                fontFamily = PlexMono, fontSize = 12.sp, color = Rf.Muted,
            )
        }
        if (net.pendingSuggestions > 0u) {
            Text(
                pluralStringResource(R.plurals.fw_pending_badge, net.pendingSuggestions.toInt(), net.pendingSuggestions.toInt()),
                fontFamily = PlexMono, fontSize = 11.sp, color = Rf.Amber,
                modifier = Modifier
                    .padding(end = 4.dp)
                    .clip(RoundedCornerShape(6.dp))
                    .background(Rf.Amber.copy(alpha = 0.14f))
                    .padding(horizontal = 6.dp, vertical = 2.dp),
            )
        }
        // The device's stable .ray DNS name in this network. Prefer
        // it over the IP for "copy address": the hostname is what
        // peers use and it does not change if the IP is reassigned.
        val dns = net.hostname.takeIf { it.isNotEmpty() }?.let { "$it.${net.name}.ray" }
        OverflowMenu(
            header = dns,
            items = listOf(
                MenuItem(stringResource(R.string.menu_move_to_group), onClick = onMoveToGroup),
                MenuItem(stringResource(R.string.menu_invite), onClick = onInvite),
                MenuItem(stringResource(R.string.menu_copy_address)) { onCopyAddress(dns ?: net.ipv6) },
                MenuItem(stringResource(R.string.label_firewall), onClick = onOpenFirewall),
            ),
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun GroupEditSheet(
    initialName: String,
    isRename: Boolean,
    networks: List<NetworkDetail>,
    onDismiss: () -> Unit,
    onSubmit: (String, Set<String>) -> Unit,
) {
    var name by rememberSaveable(initialName, isRename) { mutableStateOf(initialName) }
    var selected by remember { mutableStateOf(setOf<String>()) }
    ModalBottomSheet(
        onDismissRequest = onDismiss, containerColor = Rf.Sheet,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
    ) {
        Column(
            Modifier.fillMaxWidth().imePadding().verticalScroll(rememberScrollState()).padding(20.dp).padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            SectionLabel(stringResource(if (isRename) R.string.dialog_rename_group else R.string.dialog_new_group))
            RayfishTextField(name, { name = it }, stringResource(R.string.hint_group_name))
            if (!isRename && networks.isNotEmpty()) {
                SectionLabel(stringResource(R.string.groups_assign_optional))
                networks.forEach { net ->
                    val checked = net.name in selected
                    Row(
                        Modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp)).clickable {
                            selected = if (checked) selected - net.name else selected + net.name
                        }.padding(vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Checkbox(
                            checked = checked,
                            onCheckedChange = { on -> selected = if (on) selected + net.name else selected - net.name },
                            colors = CheckboxDefaults.colors(checkedColor = Rf.Rose500, uncheckedColor = Rf.Faint),
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(net.name, fontFamily = Chakra, fontSize = 14.sp, color = Rf.Heading, modifier = Modifier.weight(1f))
                        net.group?.takeIf { it.isNotBlank() }?.let { g ->
                            Text(stringResource(R.string.groups_in_group, g), fontFamily = PlexMono, fontSize = 11.sp, color = Rf.Faint)
                        }
                    }
                }
            }
            val trimmed = name.trim()
            PillButton(
                stringResource(if (isRename) R.string.action_rename else R.string.action_create_group),
                onClick = { if (trimmed.isNotEmpty()) onSubmit(trimmed, selected) },
                enabled = trimmed.isNotEmpty() && (!isRename || trimmed != initialName),
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun GroupAssignSheet(
    groupName: String,
    networks: List<NetworkDetail>,
    onDismiss: () -> Unit,
    onSave: (Set<String>) -> Unit,
) {
    var selected by remember(groupName, networks) {
        mutableStateOf(networks.filter { sameGroupName(it.group, groupName) }.map { it.name }.toSet())
    }
    ModalBottomSheet(
        onDismissRequest = onDismiss, containerColor = Rf.Sheet,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
    ) {
        Column(
            Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(20.dp).padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            SectionLabel(stringResource(R.string.dialog_assign_networks, groupName))
            if (networks.isEmpty()) {
                Text(stringResource(R.string.groups_no_networks_yet), fontFamily = PlexMono, fontSize = 13.sp, color = Rf.Muted)
            } else {
                networks.forEach { net ->
                    val checked = net.name in selected
                    Row(
                        Modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp)).clickable {
                            selected = if (checked) selected - net.name else selected + net.name
                        }.padding(vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Checkbox(
                            checked = checked,
                            onCheckedChange = { on -> selected = if (on) selected + net.name else selected - net.name },
                            colors = CheckboxDefaults.colors(checkedColor = Rf.Rose500, uncheckedColor = Rf.Faint),
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(net.name, fontFamily = Chakra, fontSize = 14.sp, color = Rf.Heading, modifier = Modifier.weight(1f))
                        val currentGroup = net.group?.takeIf { it.isNotBlank() && !sameGroupName(it, groupName) }
                        if (currentGroup != null) {
                            Text(stringResource(R.string.groups_in_group, currentGroup), fontFamily = PlexMono, fontSize = 11.sp, color = Rf.Faint)
                        }
                    }
                }
            }
            PillButton(
                stringResource(R.string.action_save),
                onClick = { onSave(selected) },
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun MoveNetworkGroupSheet(
    network: NetworkDetail,
    orderedGroups: List<String>,
    onDismiss: () -> Unit,
    onSelectGroup: (String?) -> Unit,
    onCreateAndMove: (String) -> Unit,
) {
    var newGroupName by rememberSaveable { mutableStateOf("") }
    val ungroupedSelected = network.group.isNullOrBlank()
    ModalBottomSheet(
        onDismissRequest = onDismiss, containerColor = Rf.Sheet,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
    ) {
        Column(
            Modifier.fillMaxWidth().imePadding().verticalScroll(rememberScrollState()).padding(20.dp).padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            SectionLabel(stringResource(R.string.dialog_move_network, network.name))
            Row(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).clickable { onSelectGroup(null) }.padding(horizontal = 8.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(stringResource(R.string.label_ungrouped), fontFamily = Chakra, fontSize = 15.sp, color = Rf.Body, modifier = Modifier.weight(1f))
                if (ungroupedSelected) {
                    Icon(Icons.Filled.Check, contentDescription = null, tint = Rf.Rose400, modifier = Modifier.size(18.dp))
                }
            }
            orderedGroups.forEach { groupName ->
                val active = sameGroupName(network.group, groupName)
                Row(
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).clickable { onSelectGroup(groupName) }.padding(horizontal = 8.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(Icons.Filled.Folder, contentDescription = null, tint = Rf.Rose400, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(groupName, fontFamily = Chakra, fontSize = 15.sp, color = Rf.Heading, modifier = Modifier.weight(1f))
                    if (active) {
                        Icon(Icons.Filled.Check, contentDescription = null, tint = Rf.Rose400, modifier = Modifier.size(18.dp))
                    }
                }
            }
            HorizontalDivider(color = Rf.CardBorder, modifier = Modifier.padding(vertical = 4.dp))
            RayfishTextField(newGroupName, { newGroupName = it }, stringResource(R.string.hint_new_group_name))
            val trimmed = newGroupName.trim()
            OutlinePillButton(
                stringResource(R.string.action_create_and_move),
                onClick = { if (trimmed.isNotEmpty()) onCreateAndMove(trimmed) },
                enabled = trimmed.isNotEmpty(),
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AddNetworkSheet(
    orderedGroups: List<String>,
    onDismiss: () -> Unit,
    onCreate: (String?, String?) -> Unit,
    onSubmitCode: (String) -> Unit,
    onToast: (String) -> Unit,
) {
    var name by rememberSaveable { mutableStateOf("") }
    var code by rememberSaveable { mutableStateOf("") }
    val ungroupedLabel = stringResource(R.string.label_ungrouped)
    var selectedGroup by rememberSaveable { mutableStateOf("") }
    val context = LocalContext.current
    val scan = rememberQrScanner { result -> if (result != null) onSubmitCode(result.trim()) }
    ModalBottomSheet(onDismissRequest = onDismiss, containerColor = Rf.Sheet,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)) {
        Column(Modifier.fillMaxWidth().imePadding().verticalScroll(rememberScrollState()).padding(20.dp).padding(bottom = 20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            SectionLabel(stringResource(R.string.label_join_or_pair))
            RayfishTextField(code, { code = it }, stringResource(R.string.hint_invite_or_pairing_code))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                PillButton(stringResource(R.string.action_continue), onClick = { if (code.isNotBlank()) onSubmitCode(code.trim()) else onToast(context.getString(R.string.toast_enter_code)) }, modifier = Modifier.weight(1f))
                OutlinePillButton(stringResource(R.string.action_scan), onClick = scan, modifier = Modifier.weight(1f))
            }
            Spacer(Modifier.height(6.dp))
            SectionLabel(stringResource(R.string.label_create_a_network))
            RayfishTextField(name, { name = it }, stringResource(R.string.hint_network_name_optional))
            if (orderedGroups.isNotEmpty()) {
                val options = remember(orderedGroups, ungroupedLabel) { listOf(ungroupedLabel) + orderedGroups }
                RayfishDropdown(
                    value = selectedGroup.ifEmpty { ungroupedLabel },
                    options = options,
                    onValueChange = { picked -> selectedGroup = if (picked == ungroupedLabel) "" else picked },
                    label = stringResource(R.string.label_group),
                )
            }
            PillButton(
                stringResource(R.string.action_create_network),
                onClick = { onCreate(name.trim().ifEmpty { null }, selectedGroup.ifEmpty { null }) },
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun QrCodeSheet(title: String, code: String, context: android.content.Context, onDismiss: () -> Unit) {
    ModalBottomSheet(onDismissRequest = onDismiss, containerColor = Rf.Sheet,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)) {
        // The sheet has its own window, drawn above the Scaffold that hosts the
        // snackbar, so a snackbar confirmation would be hidden behind it and the
        // copy would look like it did nothing. Confirm in the button instead.
        var taps by remember { mutableStateOf(0) }
        var copied by remember { mutableStateOf(false) }
        LaunchedEffect(taps) {
            if (taps > 0) {
                delay(2000)
                taps = 0
            }
        }
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(20.dp).padding(bottom = 24.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(14.dp)) {
            SectionLabel(title)
            QrImage(code, size = 200.dp)
            Text(code, fontFamily = PlexMono, fontSize = 12.sp, color = Rf.Muted, modifier = Modifier.fillMaxWidth())
            PillButton(
                if (taps == 0) stringResource(R.string.action_copy_code) else if (copied) stringResource(R.string.action_copied) else stringResource(R.string.action_copy_failed),
                onClick = {
                    copied = copyToClipboard(context, context.getString(R.string.clipboard_code), code)
                    taps++
                },
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

/** Returns false when the platform refused the write, so the caller can say so
 *  rather than claim a copy that never landed. */
fun copyToClipboard(context: android.content.Context, label: String, text: String): Boolean {
    val cm = context.getSystemService(android.content.Context.CLIPBOARD_SERVICE) as? android.content.ClipboardManager
        ?: return false
    return try {
        cm.setPrimaryClip(android.content.ClipData.newPlainText(label, text))
        true
    } catch (t: Throwable) {
        android.util.Log.w("rayfish", "clipboard write failed", t)
        false
    }
}

fun android.content.Context.messageForLinkAction(
    action: uniffi.ray_mobile.LinkAction,
    pairedRes: Int = R.string.toast_device_paired,
): String = when (action) {
    is uniffi.ray_mobile.LinkAction.Joined ->
        if (action.v1.pending) getString(R.string.toast_join_requested, action.v1.name)
        else getString(R.string.toast_joined, action.v1.name)
    is uniffi.ray_mobile.LinkAction.Paired -> getString(pairedRes)
}

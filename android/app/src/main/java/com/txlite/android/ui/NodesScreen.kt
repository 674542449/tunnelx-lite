package com.txlite.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.ui.res.painterResource
import com.txlite.android.R
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.txlite.android.core.EngineStatus
import com.txlite.android.core.ProbeResultItem
import com.txlite.android.core.ServerItem
import com.txlite.android.core.formatBytes
import com.txlite.android.vpn.VpnRuntimeEvent

private fun canBeChainLanding(s: ServerItem): Boolean = s.protocol != "hysteria2" && s.protocol != "tuic"

private fun isProxyExitProto(s: ServerItem): Boolean = s.protocol == "socks5" || s.protocol == "http"

private fun chainProtoLabel(proto: String): String = when (proto) {
    "txwarp" -> "TXWarp"
    "vless" -> "REALITY"
    "hysteria2" -> "Hysteria 2"
    "tuic" -> "TUIC v5"
    "anytls" -> "AnyTLS"
    "socks5" -> "SOCKS5"
    "http" -> "HTTP"
    else -> proto.uppercase()
}

private fun wouldChainCycle(servers: List<ServerItem>, landingId: String, frontId: String): Boolean {
    if (landingId.isEmpty() || frontId.isEmpty()) return false
    val seen = mutableSetOf(landingId)
    var cur = frontId
    while (cur.isNotEmpty()) {
        if (!seen.add(cur) || seen.size > 4) return true
        cur = servers.find { it.id == cur }?.dialerProxyId.orEmpty()
    }
    return false
}

private fun pickBestChainFront(servers: List<ServerItem>, excludeId: String): ServerItem? {
    return servers.firstOrNull { it.id != excludeId && !isProxyExitProto(it) }
        ?: servers.firstOrNull { it.id != excludeId }
}

private fun pickChainDefaults(
    servers: List<ServerItem>,
    activeNode: ServerItem?,
    hintNode: ServerItem?,
): Pair<String, String> {
    if (hintNode != null) {
        if (!canBeChainLanding(hintNode)) {
            val landing = servers.firstOrNull {
                it.id != hintNode.id && canBeChainLanding(it) && isProxyExitProto(it) && !wouldChainCycle(servers, it.id, hintNode.id)
            } ?: servers.firstOrNull {
                it.id != hintNode.id && canBeChainLanding(it) && !wouldChainCycle(servers, it.id, hintNode.id)
            }
            return hintNode.id to landing?.id.orEmpty()
        }
        val existingFront = hintNode.dialerProxyId.takeIf { id -> id.isNotEmpty() && servers.any { it.id == id } }.orEmpty()
        val frontId = existingFront.ifEmpty { pickBestChainFront(servers, hintNode.id)?.id.orEmpty() }
        return frontId to hintNode.id
    }
    if (activeNode != null && activeNode.dialerProxyId.isNotEmpty() && canBeChainLanding(activeNode)) {
        return activeNode.dialerProxyId to activeNode.id
    }
    val chained = servers.firstOrNull { it.dialerProxyId.isNotEmpty() && canBeChainLanding(it) }
    if (chained != null) {
        return chained.dialerProxyId to chained.id
    }
    val exitNode = servers.firstOrNull { isProxyExitProto(it) && canBeChainLanding(it) }
    if (exitNode != null) {
        return pickBestChainFront(servers, exitNode.id)?.id.orEmpty() to exitNode.id
    }
    val front = servers.firstOrNull()
    val landing = servers.firstOrNull { it.id != front?.id && canBeChainLanding(it) }
    return front?.id.orEmpty() to landing?.id.orEmpty()
}

@Composable
fun NodesScreen(
    status: EngineStatus,
    vpnEvent: VpnRuntimeEvent,
    servers: List<ServerItem>,
    selectedId: String,
    probes: Map<String, ProbeResultItem>,
    probingIds: Set<String>,
    busy: Boolean,
    onSelect: (String) -> Unit,
    onToggleConnect: () -> Unit,
    onSwitchMode: (String) -> Unit,
    onScanQr: () -> Unit,
    onImportClipboard: () -> Unit,
    onImportManual: (String) -> Unit,
    onProbeOne: (String) -> Unit,
    onProbeAll: () -> Unit,
    onCopyLink: (String) -> Unit,
    onRename: (String, String) -> Unit,
    onRemove: (String) -> Unit,
    onApplyChain: (String, String, Boolean) -> Unit,
) {
    var showManualDialog by remember { mutableStateOf(false) }
    var manualText by remember { mutableStateOf("") }
    var renameTarget by remember { mutableStateOf<ServerItem?>(null) }
    var renameText by remember { mutableStateOf("") }
    var showChainDialog by remember { mutableStateOf(false) }
    var showChainGuideDialog by remember { mutableStateOf(false) }
    var chainFrontId by remember { mutableStateOf("") }
    var chainLandingId by remember { mutableStateOf("") }

    val isConnected = vpnEvent.running || status.connected
    val isDegraded = isConnected && (status.connectionState == "degraded" || status.connectionStage == "degraded")
    val isConnecting = vpnEvent.connecting || status.connectionState == "connecting"
    val targetNodeId = when {
        status.nodeId.isNotEmpty() && (isConnected || isConnecting) -> status.nodeId
        else -> selectedId
    }
    val activeNode = servers.find { it.id == targetNodeId }
    val dark = isSystemInDarkTheme()

    fun openChainWizard(hint: ServerItem?) {
        if (servers.size < 2 || servers.none { canBeChainLanding(it) }) {
            showChainGuideDialog = true
            return
        }
        val (fId, lId) = pickChainDefaults(servers, activeNode, hint)
        chainFrontId = fId
        chainLandingId = lId
        showChainDialog = true
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Header
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column {
                    Text(
                        text = "txlite",
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(
                        text = "${status.version} · 入站支持 IPv4/IPv6 · 出站仅限 IPv4",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = if (isConnected) MaterialTheme.colorScheme.secondaryContainer else MaterialTheme.colorScheme.surfaceVariant,
                ) {
                    val protoKey = if (isConnected) status.activeTransport else (activeNode?.protocol ?: "txwarp")
                    val protoText = when (protoKey) {
                        "txwarp" -> "TXWARP"
                        "vless" -> "REALITY"
                        "hysteria2" -> "HY2"
                        "tuic" -> "TUIC"
                        "anytls" -> "ANYTLS"
                        "socks5" -> "SOCKS5"
                        "http" -> "HTTP"
                        else -> "TXWARP"
                    }
                    val chainedHeader = if (isConnected) status.chainNames.size > 1 else !activeNode?.dialerProxyId.isNullOrEmpty()
                    Text(
                        text = if (chainedHeader) "链式·$protoText" else protoText,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = if (isConnected) MaterialTheme.colorScheme.onSecondaryContainer else MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }

        // Hero Connect + Mode Card
        item {
            Card(
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                            Box(
                                modifier = Modifier
                                    .size(10.dp)
                                    .clip(CircleShape)
                                    .background(
                                        when {
                                            isDegraded -> Color(0xFFEF4444)
                                            isConnected -> Color(0xFF10B981)
                                            isConnecting -> Color(0xFFF59E0B)
                                            else -> MaterialTheme.colorScheme.outline
                                        }
                                    )
                            )
                            Spacer(Modifier.width(8.dp))
                            Column {
                                Text(
                                    text = when {
                                        isConnecting -> "正在建立安全连接…"
                                        isDegraded -> "连接异常 · ${if (status.proxyMode == "global") "全局代理" else "绕过大陆"}"
                                        isConnected -> "已启用 · ${if (status.proxyMode == "global") "全局代理" else "绕过大陆"}"
                                        else -> "未连接"
                                    },
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                val heroNodeText = when {
                                    isConnected && status.chainNames.size > 1 -> status.chainNames.joinToString(" → ")
                                    activeNode != null && activeNode.dialerProxyName.isNotEmpty() -> "${activeNode.dialerProxyName} → ${activeNode.name} (${activeNode.host}:${activeNode.port})"
                                    activeNode != null -> "${activeNode.name} (${activeNode.host}:${activeNode.port})"
                                    else -> "未选择服务器节点"
                                }
                                Text(
                                    text = heroNodeText,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                    }

                    // Live telemetry strip
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(MaterialTheme.colorScheme.surfaceVariant)
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column {
                            Text("实时上传", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Text(
                                "${formatBytes(if (isConnected) status.uploadRate else 0)}/s",
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.SemiBold,
                                style = MaterialTheme.typography.bodyMedium,
                            )
                        }
                        Column {
                            Text("实时下载", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Text(
                                "${formatBytes(if (isConnected) status.downloadRate else 0)}/s",
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.SemiBold,
                                style = MaterialTheme.typography.bodyMedium,
                            )
                        }
                        Column(horizontalAlignment = Alignment.End) {
                            Text("累计流量", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Text(
                                formatBytes(if (isConnected) status.upload + status.download else 0),
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.SemiBold,
                                style = MaterialTheme.typography.bodyMedium,
                            )
                        }
                    }

                    // Orthogonal live-switchable routing mode
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(MaterialTheme.colorScheme.surfaceVariant)
                            .padding(4.dp),
                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        val modes = listOf("bypass_cn" to "绕过大陆", "global" to "全局代理")
                        modes.forEach { (key, label) ->
                            val selected = status.proxyMode == key
                            Surface(
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(RoundedCornerShape(9.dp))
                                    .clickable(enabled = !isConnecting) {
                                        if (!selected) onSwitchMode(key)
                                    },
                                color = if (selected) MaterialTheme.colorScheme.surface else Color.Transparent,
                                tonalElevation = if (selected) 2.dp else 0.dp,
                            ) {
                                Text(
                                    text = label,
                                    modifier = Modifier.padding(vertical = 8.dp, horizontal = 6.dp),
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                                    color = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                    }

                    // Main connect / disconnect CTA
                    Button(
                        onClick = onToggleConnect,
                        enabled = !busy && (isConnected || isConnecting || selectedId.isNotEmpty()),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp),
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (isConnected || isConnecting) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
                        ),
                    ) {
                        Icon(painterResource(R.drawable.ic_power), contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = when {
                                isConnecting -> "取消连接"
                                isConnected -> "断开 VPN 连接"
                                else -> "连接 VPN"
                            },
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                }
            }
        }

        // Import & Probe action row
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                FilledTonalButton(
                    onClick = onScanQr,
                    modifier = Modifier.weight(1f),
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 10.dp),
                ) {
                    Icon(painterResource(R.drawable.ic_qr_scan), contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("扫码", maxLines = 1)
                }
                FilledTonalButton(
                    onClick = onImportClipboard,
                    modifier = Modifier.weight(1f),
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 10.dp),
                ) {
                    Icon(painterResource(R.drawable.ic_paste), contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("剪贴板", maxLines = 1)
                }
                OutlinedButton(
                    onClick = { showManualDialog = true },
                    modifier = Modifier.weight(1f),
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 10.dp),
                ) {
                    Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("添加", maxLines = 1)
                }
                OutlinedButton(
                    onClick = onProbeAll,
                    enabled = servers.isNotEmpty() && probingIds.isEmpty(),
                    modifier = Modifier.weight(1f),
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 10.dp),
                ) {
                    Icon(painterResource(R.drawable.ic_speed), contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("延迟", maxLines = 1)
                }
            }
        }

        // Chain proxy quick card for beginners
        if (servers.size >= 2 && servers.any { canBeChainLanding(it) }) {
            item {
                val displayChained = activeNode?.takeIf { it.dialerProxyId.isNotEmpty() }
                    ?: servers.firstOrNull { it.dialerProxyId.isNotEmpty() }
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                    colors = CardDefaults.cardColors(
                        containerColor = if (displayChained != null) {
                            MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.4f)
                        } else {
                            MaterialTheme.colorScheme.surface
                        }
                    ),
                    border = BorderStroke(
                        1.dp,
                        if (displayChained != null) MaterialTheme.colorScheme.primary.copy(alpha = 0.6f)
                        else MaterialTheme.colorScheme.outlineVariant,
                    ),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                text = if (displayChained != null) {
                                    "链式已开启：${displayChained.dialerProxyName} → ${displayChained.name}"
                                } else {
                                    "链式代理（前置中转 → 落地出口）"
                                },
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = if (displayChained != null) {
                                    "网站看到的是「${displayChained.name}」的 IP"
                                } else {
                                    "可一键组合两个节点（如 TXWarp + SOCKS5）"
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        if (displayChained != null) {
                            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                FilledTonalButton(
                                    onClick = { openChainWizard(displayChained) },
                                    enabled = !busy,
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                ) { Text("修改", style = MaterialTheme.typography.labelMedium) }
                                TextButton(
                                    onClick = { onApplyChain(displayChained.id, "", false) },
                                    enabled = !busy,
                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                                ) { Text("关闭", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.labelMedium) }
                            }
                        } else {
                            FilledTonalButton(
                                onClick = { openChainWizard(activeNode) },
                                enabled = !busy,
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                            ) { Text("一键配置", style = MaterialTheme.typography.labelMedium) }
                        }
                    }
                }
            }
        }

        item {
            Text(
                text = "服务器节点 (${servers.size})",
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        if (servers.isEmpty()) {
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(24.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text("尚未添加服务器节点", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                        Text(
                            "请点击上方「扫码」扫描服务器管理面板二维码，或复制 txwarp://、vless://、hysteria2://、tuic://、anytls://、socks5://、http(s):// 链接后点击「剪贴板」完成导入。",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        } else {
            items(servers, key = { it.id }) { srv ->
                val isSelected = srv.id == selectedId
                val isLiveNode = isConnected && status.nodeId == srv.id
                val probe = probes[srv.id]
                val probing = srv.id in probingIds
                var menuOpen by remember { mutableStateOf(false) }

                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onSelect(srv.id) },
                    shape = RoundedCornerShape(14.dp),
                    colors = CardDefaults.cardColors(
                        containerColor = if (isSelected) MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f)
                        else MaterialTheme.colorScheme.surface
                    ),
                    border = BorderStroke(
                        width = if (isSelected || isLiveNode) 1.5.dp else 1.dp,
                        color = if (isLiveNode) MaterialTheme.colorScheme.secondary
                        else if (isSelected) MaterialTheme.colorScheme.primary
                        else MaterialTheme.colorScheme.outlineVariant,
                    ),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 14.dp, top = 12.dp, bottom = 12.dp, end = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                if (isLiveNode) {
                                    Box(
                                        modifier = Modifier
                                            .size(8.dp)
                                            .clip(CircleShape)
                                            .background(Color(0xFF10B981))
                                    )
                                }
                                Text(
                                    text = srv.name,
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text(
                                    text = "${srv.host}:${srv.port}",
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f, fill = false),
                                )
                                Surface(
                                    shape = RoundedCornerShape(6.dp),
                                    color = when (srv.protocol) {
                                        "txwarp" -> Color(0x26F59E0B)
                                        "vless" -> Color(0x247C3AED)
                                        "hysteria2" -> Color(0x2410B981)
                                        "tuic" -> Color(0x240EA5E9)
                                        "anytls" -> Color(0x24F43F5E)
                                        "socks5" -> Color(0x2414B8A6)
                                        "http" -> Color(0x246366F1)
                                        else -> MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.6f)
                                    },
                                ) {
                                    Text(
                                        text = when (srv.protocol) {
                                            "txwarp" -> "TXWarp"
                                            "vless" -> "REALITY"
                                            "hysteria2" -> "Hysteria 2"
                                            "tuic" -> "TUIC v5"
                                            "anytls" -> "AnyTLS"
                                            "socks5" -> "SOCKS5"
                                            "http" -> "HTTP"
                                            else -> "TXWarp"
                                        },
                                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                        style = MaterialTheme.typography.labelSmall,
                                        fontWeight = FontWeight.SemiBold,
                                        color = when (srv.protocol) {
                                            "txwarp" -> if (dark) Color(0xFFFBBF24) else Color(0xFFD97706)
                                            "vless" -> if (dark) Color(0xFFC4B5FD) else Color(0xFF7C3AED)
                                            "hysteria2" -> if (dark) Color(0xFF34D399) else Color(0xFF047857)
                                            "tuic" -> if (dark) Color(0xFF38BDF8) else Color(0xFF0369A1)
                                            "anytls" -> if (dark) Color(0xFFFDA4AF) else Color(0xFFBE123C)
                                            "socks5" -> if (dark) Color(0xFF5EEAD4) else Color(0xFF0F766E)
                                            "http" -> if (dark) Color(0xFFA5B4FC) else Color(0xFF4338CA)
                                            else -> MaterialTheme.colorScheme.primary
                                        },
                                    )
                                }
                                if (srv.dialerProxyName.isNotEmpty()) {
                                    Surface(
                                        modifier = Modifier.clickable(enabled = !busy) { openChainWizard(srv) },
                                        shape = RoundedCornerShape(6.dp),
                                        color = MaterialTheme.colorScheme.primaryContainer,
                                    ) {
                                        Text(
                                            text = "前置: ${srv.dialerProxyName} →",
                                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onPrimaryContainer,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                }
                                Surface(
                                    shape = RoundedCornerShape(6.dp),
                                    color = MaterialTheme.colorScheme.surfaceVariant,
                                ) {
                                    Text(
                                        text = srv.family,
                                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                        }

                        // Latency pill
                        val latencyText = when {
                            probing -> "测试中"
                            probe == null -> "—"
                            probe.error.isNotEmpty() -> probe.error.take(12)
                            else -> "${probe.ms} ms"
                        }
                        val latencyColor = when {
                            probing || probe == null -> MaterialTheme.colorScheme.onSurfaceVariant
                            probe.error.isNotEmpty() || probe.ms >= 450 -> MaterialTheme.colorScheme.error
                            probe.ms < 180 -> MaterialTheme.colorScheme.secondary
                            else -> Color(0xFFD97706)
                        }
                        Text(
                            text = latencyText,
                            style = MaterialTheme.typography.labelMedium,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.SemiBold,
                            color = latencyColor,
                            modifier = Modifier.padding(horizontal = 6.dp),
                        )

                        Box {
                            IconButton(onClick = { menuOpen = true }) {
                                Icon(Icons.Rounded.MoreVert, contentDescription = "节点操作")
                            }
                            DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                                DropdownMenuItem(
                                    text = { Text("测试延迟") },
                                    onClick = { menuOpen = false; onProbeOne(srv.id) },
                                )
                                DropdownMenuItem(
                                    text = { Text("链式代理设置（前置 → 落地）") },
                                    onClick = {
                                        menuOpen = false
                                        openChainWizard(srv)
                                    },
                                )
                                DropdownMenuItem(
                                    text = { Text("复制分享链接") },
                                    onClick = { menuOpen = false; onCopyLink(srv.id) },
                                )
                                DropdownMenuItem(
                                    text = { Text("重命名") },
                                    onClick = {
                                        menuOpen = false
                                        renameTarget = srv
                                        renameText = srv.name
                                    },
                                )
                                DropdownMenuItem(
                                    text = { Text("删除节点", color = MaterialTheme.colorScheme.error) },
                                    onClick = { menuOpen = false; onRemove(srv.id) },
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    if (showManualDialog) {
        AlertDialog(
            onDismissRequest = { showManualDialog = false },
            title = { Text("添加分享链接") },
            text = {
                OutlinedTextField(
                    value = manualText,
                    onValueChange = { manualText = it },
                    label = { Text("txwarp://、vless://、hysteria2://、tuic://、anytls://、socks5:// 或 http(s):// 链接") },
                    minLines = 3,
                    maxLines = 6,
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    val v = manualText
                    manualText = ""
                    showManualDialog = false
                    onImportManual(v)
                }) { Text("导入") }
            },
            dismissButton = {
                TextButton(onClick = { showManualDialog = false }) { Text("取消") }
            },
        )
    }

    renameTarget?.let { srv ->
        AlertDialog(
            onDismissRequest = { renameTarget = null },
            title = { Text("重命名节点") },
            text = {
                OutlinedTextField(
                    value = renameText,
                    onValueChange = { renameText = it },
                    label = { Text("节点名称") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    val name = renameText.trim()
                    renameTarget = null
                    if (name.isNotEmpty()) onRename(srv.id, name)
                }) { Text("保存") }
            },
            dismissButton = {
                TextButton(onClick = { renameTarget = null }) { Text("取消") }
            },
        )
    }

    if (showChainGuideDialog) {
        val noLandingOnly = servers.size >= 2 && servers.none { canBeChainLanding(it) }
        AlertDialog(
            onDismissRequest = { showChainGuideDialog = false },
            title = { Text("链式代理配置") },
            text = {
                Text(
                    text = if (noLandingOnly) {
                        "当前列表仅有 Hysteria 2 / TUIC 节点（它们仅可作为前置代理），请再添加 1 个 SOCKS5、HTTP、TXWarp、REALITY 或 AnyTLS 节点作为落地出口。"
                    } else {
                        "链式代理需要至少 2 个节点：先经「① 前置节点」中转，再由「② 落地节点（如 SOCKS5 / HTTP）」访问网站。请先添加节点。"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    showChainGuideDialog = false
                    showManualDialog = true
                }) { Text("去添加节点") }
            },
            dismissButton = {
                TextButton(onClick = { showChainGuideDialog = false }) { Text("取消") }
            },
        )
    }

    if (showChainDialog) {
        val validLandings = servers.filter { canBeChainLanding(it) }
        val resolvedLandingId = if (validLandings.any { it.id == chainLandingId }) {
            chainLandingId
        } else {
            validLandings.firstOrNull()?.id.orEmpty()
        }
        val validFronts = servers.filter { it.id != resolvedLandingId && !wouldChainCycle(servers, resolvedLandingId, it.id) }
        val resolvedFrontId = if (validFronts.any { it.id == chainFrontId }) {
            chainFrontId
        } else {
            val saved = servers.find { it.id == resolvedLandingId }?.dialerProxyId.orEmpty()
            validFronts.find { it.id == saved }?.id
                ?: validFronts.firstOrNull { !isProxyExitProto(it) }?.id
                ?: validFronts.firstOrNull()?.id.orEmpty()
        }
        val frontObj = servers.find { it.id == resolvedFrontId }
        val landingObj = servers.find { it.id == resolvedLandingId }
        val canSwap = frontObj != null &&
            landingObj != null &&
            canBeChainLanding(frontObj) &&
            frontObj.id != landingObj.id &&
            !wouldChainCycle(servers, frontObj.id, landingObj.id)

        AlertDialog(
            onDismissRequest = { showChainDialog = false },
            title = { Text("链式代理设置（两步搞定）") },
            text = {
                Column(
                    modifier = Modifier
                        .heightIn(max = 380.dp)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant,
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Text(
                                text = "本机 → ① ${frontObj?.name ?: "未选"} → ② ${landingObj?.name ?: "未选"}",
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = "说明：网站最终看到的是「② 落地节点」的 IP，保存时会自动平滑切换。",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }

                    Text(
                        text = "① 选择前置节点（负责连出去）",
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.SemiBold,
                    )
                    validFronts.forEach { cand ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { chainFrontId = cand.id }
                                .padding(vertical = 2.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(
                                selected = resolvedFrontId == cand.id,
                                onClick = { chainFrontId = cand.id },
                            )
                            Text(
                                text = "${cand.name} (${chainProtoLabel(cand.protocol)})",
                                style = MaterialTheme.typography.bodyMedium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "② 选择落地节点（最终出口 IP）",
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.SemiBold,
                        )
                        TextButton(
                            onClick = {
                                chainFrontId = resolvedLandingId
                                chainLandingId = resolvedFrontId
                            },
                            enabled = canSwap,
                            contentPadding = PaddingValues(horizontal = 6.dp, vertical = 2.dp),
                        ) { Text("互换", style = MaterialTheme.typography.labelMedium) }
                    }
                    validLandings.forEach { cand ->
                        val rec = if (isProxyExitProto(cand)) " · 推荐落地" else ""
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    chainLandingId = cand.id
                                    if (cand.dialerProxyId.isNotEmpty()) {
                                        chainFrontId = cand.dialerProxyId
                                    }
                                }
                                .padding(vertical = 2.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(
                                selected = resolvedLandingId == cand.id,
                                onClick = {
                                    chainLandingId = cand.id
                                    if (cand.dialerProxyId.isNotEmpty()) {
                                        chainFrontId = cand.dialerProxyId
                                    }
                                },
                            )
                            Text(
                                text = "${cand.name} (${chainProtoLabel(cand.protocol)}$rec)",
                                style = MaterialTheme.typography.bodyMedium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                }
            },
            confirmButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    TextButton(
                        enabled = resolvedFrontId.isNotEmpty() && resolvedLandingId.isNotEmpty(),
                        onClick = {
                            showChainDialog = false
                            onApplyChain(resolvedLandingId, resolvedFrontId, false)
                        },
                    ) { Text("仅保存") }
                    Button(
                        enabled = resolvedFrontId.isNotEmpty() && resolvedLandingId.isNotEmpty(),
                        onClick = {
                            showChainDialog = false
                            onApplyChain(resolvedLandingId, resolvedFrontId, true)
                        },
                    ) { Text("保存并连接") }
                }
            },
            dismissButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (landingObj?.dialerProxyId?.isNotEmpty() == true) {
                        TextButton(onClick = {
                            showChainDialog = false
                            onApplyChain(resolvedLandingId, "", false)
                        }) { Text("关闭链式", color = MaterialTheme.colorScheme.error) }
                    }
                    TextButton(onClick = { showChainDialog = false }) { Text("取消") }
                }
            },
        )
    }
}

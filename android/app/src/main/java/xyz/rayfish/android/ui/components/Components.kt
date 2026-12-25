package xyz.rayfish.android.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import xyz.rayfish.android.ui.theme.Chakra
import xyz.rayfish.android.ui.theme.PlexMono
import xyz.rayfish.android.ui.theme.PressStart
import xyz.rayfish.android.ui.theme.Rf

@Composable
fun BrandHeader(title: String? = null, actions: @Composable RowScope.() -> Unit = {}) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(bottom = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (title == null) {
            Image(
                painter = painterResource(xyz.rayfish.android.R.mipmap.ic_brand),
                contentDescription = stringResource(xyz.rayfish.android.R.string.cd_rayfish),
                modifier = Modifier.size(26.dp).clip(RoundedCornerShape(7.dp)),
            )
            Spacer(Modifier.width(9.dp))
            Text(stringResource(xyz.rayfish.android.R.string.app_name), fontFamily = PressStart, fontSize = 14.sp, color = Rf.Heading)
        } else {
            Text(title, fontFamily = Chakra, fontWeight = FontWeight.Bold, fontSize = 20.sp, color = Rf.Heading)
        }
        Spacer(Modifier.weight(1f))
        actions()
    }
}

@Composable
fun StatusEyebrow(connected: Boolean, text: String, transitioning: Boolean = false) {
    val c = if (transitioning) Rf.Amber else if (connected) Rf.Emerald else Rf.Muted
    Row(
        Modifier.fillMaxWidth().padding(bottom = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(Modifier.size(6.dp).clip(RoundedCornerShape(3.dp)).background(c))
        Spacer(Modifier.width(7.dp))
        Text(text.uppercase(), fontFamily = PlexMono, fontSize = 12.sp, letterSpacing = 2.sp, color = c)
    }
}

@Composable
fun SectionCard(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        color = Rf.Card,
        shape = RoundedCornerShape(15.dp),
        border = BorderStroke(1.dp, Rf.CardBorder),
    ) { Column(Modifier.padding(14.dp), content = content) }
}

@Composable
fun SectionLabel(text: String) {
    Text(
        text.uppercase(), fontFamily = PlexMono, fontSize = 12.sp, letterSpacing = 2.sp,
        color = Rf.Faint, modifier = Modifier.padding(bottom = 8.dp),
    )
}

@Composable
fun KeyValueRow(key: String, value: String, onClick: (() -> Unit)? = null) {
    val base = Modifier.fillMaxWidth().padding(top = 6.dp)
    val rowMod = if (onClick != null) base.heightIn(min = 48.dp).clip(RoundedCornerShape(6.dp)).clickable(onClick = onClick) else base
    Row(rowMod, verticalAlignment = Alignment.CenterVertically) {
        Text(key, fontFamily = Chakra, fontSize = 14.sp, color = Rf.Muted)
        Spacer(Modifier.width(12.dp))
        // Long device names and .ray domains can wrap without shrinking the text.
        Text(
            value, fontFamily = PlexMono, fontSize = 14.sp, color = Rf.Body,
            maxLines = 2, overflow = TextOverflow.Ellipsis, textAlign = TextAlign.End,
            modifier = Modifier.weight(1f),
        )
        if (onClick != null) {
            Spacer(Modifier.width(6.dp))
            Icon(Icons.Filled.ContentCopy, stringResource(xyz.rayfish.android.R.string.cd_copy), tint = Rf.Faint, modifier = Modifier.size(13.dp))
        }
    }
}

@Composable
fun PillButton(text: String, onClick: () -> Unit, modifier: Modifier = Modifier, enabled: Boolean = true) {
    Button(
        onClick = onClick, enabled = enabled, modifier = modifier,
        shape = RoundedCornerShape(999.dp),
        colors = ButtonDefaults.buttonColors(containerColor = Rf.Primary, contentColor = Rf.OnPrimary),
    ) { Text(text, fontFamily = Chakra, fontWeight = FontWeight.SemiBold, fontSize = 14.sp) }
}

@Composable
fun OutlinePillButton(text: String, onClick: () -> Unit, modifier: Modifier = Modifier, enabled: Boolean = true) {
    OutlinedButton(
        onClick = onClick, enabled = enabled, modifier = modifier,
        shape = RoundedCornerShape(999.dp),
        border = BorderStroke(1.dp, Rf.CardBorder),
        colors = ButtonDefaults.outlinedButtonColors(contentColor = Rf.Body),
    ) { Text(text, fontFamily = Chakra, fontWeight = FontWeight.SemiBold, fontSize = 14.sp) }
}

@Composable
fun RayfishSwitch(checked: Boolean, onCheckedChange: (Boolean) -> Unit) {
    Switch(
        checked = checked, onCheckedChange = onCheckedChange,
        colors = SwitchDefaults.colors(
            checkedThumbColor = Color.White, checkedTrackColor = Rf.Emerald,
            uncheckedThumbColor = Color.White, uncheckedTrackColor = Rf.Faint,
            checkedBorderColor = Color.Transparent, uncheckedBorderColor = Color.Transparent,
        ),
    )
}

@Composable
fun RayfishTextField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    modifier: Modifier = Modifier,
    password: Boolean = false,
) {
    OutlinedTextField(
        value = value, onValueChange = onValueChange, label = { Text(label, fontFamily = PlexMono, fontSize = 14.sp) },
        singleLine = true, modifier = modifier.fillMaxWidth(),
        visualTransformation = if (password) PasswordVisualTransformation() else VisualTransformation.None,
        keyboardOptions = if (password) {
            KeyboardOptions(keyboardType = KeyboardType.Password)
        } else {
            KeyboardOptions.Default
        },
        shape = RoundedCornerShape(11.dp),
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = Rf.Rose500, unfocusedBorderColor = Rf.CardBorder,
            focusedTextColor = Rf.Body, unfocusedTextColor = Rf.Body,
            focusedLabelColor = Rf.Rose400, unfocusedLabelColor = Rf.Faint,
            cursorColor = Rf.Rose500,
        ),
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RayfishDropdown(
    value: String,
    options: List<String>,
    onValueChange: (String) -> Unit,
    label: String,
    modifier: Modifier = Modifier,
) {
    var expanded by remember { mutableStateOf(false) }
    ExposedDropdownMenuBox(expanded = expanded, onExpandedChange = { expanded = it }, modifier = modifier) {
        OutlinedTextField(
            value = value, onValueChange = {}, readOnly = true,
            label = { Text(label, fontFamily = PlexMono, fontSize = 14.sp) },
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = expanded) },
            singleLine = true,
            modifier = Modifier.menuAnchor(MenuAnchorType.PrimaryNotEditable).fillMaxWidth(),
            shape = RoundedCornerShape(11.dp),
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = Rf.Rose500, unfocusedBorderColor = Rf.CardBorder,
                focusedTextColor = Rf.Body, unfocusedTextColor = Rf.Body,
                focusedLabelColor = Rf.Rose400, unfocusedLabelColor = Rf.Faint,
                focusedTrailingIconColor = Rf.Rose400, unfocusedTrailingIconColor = Rf.Faint,
            ),
        )
        ExposedDropdownMenu(
            expanded = expanded, onDismissRequest = { expanded = false },
            containerColor = Color(0xFF27272A),
        ) {
            options.forEach { opt ->
                DropdownMenuItem(
                    text = { Text(opt, fontFamily = PlexMono, fontSize = 14.sp, color = Rf.Body) },
                    onClick = { onValueChange(opt); expanded = false },
                )
            }
        }
    }
}

/**
 * A dialog with a confirm and a Cancel button. Cancel and a tap outside both run
 * [onDismiss]; while [busy], neither does anything and confirm is disabled too.
 */
@Composable
fun RayfishDialog(
    title: String,
    confirmLabel: String,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
    confirmEnabled: Boolean = true,
    busy: Boolean = false,
    content: @Composable () -> Unit,
) {
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        containerColor = Rf.Sheet,
        title = { Text(title, fontFamily = Chakra, fontWeight = FontWeight.Bold, color = Rf.Heading) },
        text = content,
        confirmButton = {
            TextButton(enabled = confirmEnabled && !busy, onClick = onConfirm) {
                Text(confirmLabel, color = Rf.Rose400, fontFamily = Chakra, fontWeight = FontWeight.SemiBold)
            }
        },
        dismissButton = {
            TextButton(enabled = !busy, onClick = onDismiss) {
                Text(stringResource(xyz.rayfish.android.R.string.action_cancel), color = Rf.Body, fontFamily = Chakra)
            }
        },
    )
}

@Composable
fun SwitchRow(
    title: String, subtitle: String, checked: Boolean, onCheckedChange: (Boolean) -> Unit,
    topPadding: Dp = 0.dp, titleSize: TextUnit = 14.sp, subtitleSize: TextUnit = 12.sp, gap: Dp = 2.dp,
) {
    Row(
        Modifier.fillMaxWidth().padding(top = topPadding),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        // weight(1f) lets a long subtitle wrap within the available space
        // instead of pushing the Switch off the card's right edge; the
        // end padding keeps the wrapped text off the Switch.
        Column(Modifier.weight(1f).padding(end = 12.dp)) {
            Text(title, fontFamily = Chakra, fontWeight = FontWeight.SemiBold, fontSize = titleSize, color = Rf.Heading)
            Text(subtitle, fontFamily = PlexMono, fontSize = subtitleSize, color = Rf.Muted, modifier = Modifier.padding(top = gap))
        }
        RayfishSwitch(checked = checked, onCheckedChange = onCheckedChange)
    }
}

@Composable
fun ToggleCard(title: String, subtitle: String, checked: Boolean, onCheckedChange: (Boolean) -> Unit) {
    SectionCard { SwitchRow(title, subtitle, checked, onCheckedChange, gap = 3.dp) }
}

data class MenuItem(val label: String, val destructive: Boolean = false, val onClick: () -> Unit)

@Composable
fun OverflowMenu(items: List<MenuItem>, header: String? = null) {
    var open by remember { mutableStateOf(false) }
    Box {
        IconButton(onClick = { open = true }) {
            Icon(Icons.Filled.MoreVert, contentDescription = stringResource(xyz.rayfish.android.R.string.cd_more), tint = Rf.Muted)
        }
        DropdownMenu(expanded = open, onDismissRequest = { open = false }, containerColor = Color(0xFF27272A)) {
            if (header != null) {
                Text(
                    header, fontFamily = PlexMono, fontSize = 12.sp, color = Rf.Muted,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                )
                HorizontalDivider(color = Rf.Faint.copy(alpha = 0.2f))
            }
            items.forEach { item ->
                DropdownMenuItem(
                    text = { Text(item.label, fontFamily = Chakra, fontSize = 14.sp, color = if (item.destructive) Rf.Rose400 else Rf.Body) },
                    onClick = { open = false; item.onClick() },
                )
            }
        }
    }
}

@androidx.compose.ui.tooling.preview.Preview(backgroundColor = 0xFF18181B, showBackground = true)
@Composable
private fun ComponentsPreview() {
    xyz.rayfish.android.ui.theme.RayfishTheme {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            BrandHeader()
            StatusEyebrow(connected = true, text = "Connected · 3 networks")
            ToggleCard("Tunnel", "running · 3 networks", checked = true, onCheckedChange = {})
            SectionCard { SectionLabel("Status"); KeyValueRow("IPv6", "2a1:4f0c:9b3e:7d21:5c68:e04a:12bf:9d") }
            PillButton("Create network", onClick = {}, modifier = Modifier.fillMaxWidth())
            OutlinePillButton("Join", onClick = {}, modifier = Modifier.fillMaxWidth())
        }
    }
}

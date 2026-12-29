package com.threatshield.app.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.threatshield.app.ui.theme.ThreatshieldColors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ThreatshieldScreenScaffold(
    title: String,
    onBack: (() -> Unit)? = null,
    isOfflineMode: Boolean = false,
    content: @Composable (Modifier) -> Unit,
) {
    Scaffold(
        containerColor = ThreatshieldColors.BackgroundNavy,
        topBar = {
            TopAppBar(
                title = {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(text = title, style = MaterialTheme.typography.titleLarge)
                        if (isOfflineMode) {
                            StatusPill(
                                label = "OFFLINE",
                                color = ThreatshieldColors.SuspiciousAmber,
                                background = ThreatshieldColors.SuspiciousAmberContainer,
                            )
                        }
                    }
                },
                navigationIcon = {
                    if (onBack != null) {
                        IconButton(onClick = onBack) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                                contentDescription = "Back",
                                tint = ThreatshieldColors.TextPrimary,
                            )
                        }
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = ThreatshieldColors.SurfaceNavy,
                    titleContentColor = ThreatshieldColors.TextPrimary,
                ),
            )
        },
    ) { innerPadding ->
        content(Modifier.padding(innerPadding))
    }
}

@Composable
fun StatusPill(
    label: String,
    color: Color,
    background: Color,
) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(6.dp))
            .background(background)
            .padding(horizontal = 8.dp, vertical = 2.dp),
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = color,
            fontWeight = FontWeight.SemiBold,
        )
    }
}

@Composable
fun riskPalette(riskLevel: String): Pair<Color, Color> = when (riskLevel.uppercase()) {
    "HIGH" -> ThreatshieldColors.ThreatRed to ThreatshieldColors.ThreatRedContainer
    "SUSPICIOUS" -> ThreatshieldColors.SuspiciousAmber to ThreatshieldColors.SuspiciousAmberContainer
    else -> ThreatshieldColors.ProtectedGreen to ThreatshieldColors.ProtectedGreenContainer
}

@Composable
fun StatusBannerCard(
    title: String,
    description: String,
    accentColor: Color,
    containerColor: Color,
    icon: ImageVector = Icons.Filled.Info,
    badgeLabel: String? = null,
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = containerColor),
        border = BorderStroke(1.dp, accentColor.copy(alpha = 0.45f)),
    ) {
        Row(
            modifier = Modifier.padding(16.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalAlignment = Alignment.Top,
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = accentColor,
                modifier = Modifier.size(22.dp),
            )
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = title,
                        style = MaterialTheme.typography.titleMedium,
                        color = accentColor,
                        modifier = Modifier.weight(1f, fill = false),
                    )
                    if (!badgeLabel.isNullOrBlank()) {
                        StatusPill(label = badgeLabel, color = accentColor, background = ThreatshieldColors.BackgroundNavy.copy(alpha = 0.6f))
                    }
                }
                Text(
                    text = description,
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        }
    }
}

@Composable
fun LimitationBanner(text: String) {
    StatusBannerCard(
        title = "Android Platform Limitations",
        description = text,
        accentColor = ThreatshieldColors.ThreatRed,
        containerColor = ThreatshieldColors.ThreatRedContainer,
        icon = Icons.Filled.Warning,
    )
}

@Composable
fun DarkCard(
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null,
    content: @Composable () -> Unit,
) {
    val cardModifier = if (onClick != null) {
        modifier.fillMaxWidth().clickable(onClick = onClick)
    } else {
        modifier.fillMaxWidth()
    }
    Card(
        modifier = cardModifier,
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = ThreatshieldColors.SurfaceNavy),
        border = BorderStroke(1.dp, ThreatshieldColors.BorderSlate),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            content()
        }
    }
}

@Composable
fun MetricTile(
    label: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier,
) {
    Card(
        modifier = modifier,
        shape = RoundedCornerShape(12.dp),
        colors = CardDefaults.cardColors(containerColor = ThreatshieldColors.SurfaceElevated),
        border = BorderStroke(1.dp, ThreatshieldColors.BorderSlate),
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Text(
                text = value,
                style = MaterialTheme.typography.headlineMedium,
                color = accent,
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                color = ThreatshieldColors.TextSecondary,
            )
        }
    }
}

@Composable
fun PrimaryActionButton(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = ThreatshieldColors.AccentCyan,
            contentColor = ThreatshieldColors.BackgroundNavy,
        ),
    ) {
        Text(
            text = label,
            modifier = Modifier.padding(vertical = 4.dp),
            style = MaterialTheme.typography.titleMedium,
            color = ThreatshieldColors.BackgroundNavy,
        )
    }
}

@Composable
fun SecondaryActionButton(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    tint: Color = ThreatshieldColors.AccentCyan,
) {
    OutlinedButton(
        onClick = onClick,
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, tint.copy(alpha = 0.7f)),
    ) {
        Text(
            text = label,
            modifier = Modifier.padding(vertical = 4.dp),
            style = MaterialTheme.typography.titleMedium,
            color = tint,
        )
    }
}

@Composable
fun ThreatshieldTextField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    modifier: Modifier = Modifier,
    singleLine: Boolean = true,
    placeholder: String? = null,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label) },
        placeholder = if (placeholder != null) {
            { Text(placeholder, color = ThreatshieldColors.TextSecondary.copy(alpha = 0.6f)) }
        } else {
            null
        },
        singleLine = singleLine,
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = ThreatshieldColors.AccentCyan,
            unfocusedBorderColor = ThreatshieldColors.BorderSlate,
            focusedTextColor = ThreatshieldColors.TextPrimary,
            unfocusedTextColor = ThreatshieldColors.TextPrimary,
            focusedLabelColor = ThreatshieldColors.AccentCyan,
            unfocusedLabelColor = ThreatshieldColors.TextSecondary,
            cursorColor = ThreatshieldColors.AccentCyan,
        ),
    )
}

@Composable
fun SettingToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(
            modifier = Modifier
                .weight(1f)
                .padding(end = 12.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Text(text = title, style = MaterialTheme.typography.titleMedium)
            Text(text = subtitle, style = MaterialTheme.typography.bodyMedium)
        }
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = ThreatshieldColors.BackgroundNavy,
                checkedTrackColor = ThreatshieldColors.ProtectedGreen,
                uncheckedThumbColor = ThreatshieldColors.TextSecondary,
                uncheckedTrackColor = ThreatshieldColors.SurfaceElevated,
            ),
        )
    }
}

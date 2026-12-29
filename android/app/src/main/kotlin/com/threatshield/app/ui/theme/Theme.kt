package com.threatshield.app.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

/**
 * Threatshield dark navy cybersecurity color palette with semantic protection indicators.
 */
object ThreatshieldColors {
    val BackgroundNavy = Color(0xFF070D1A)
    val SurfaceNavy = Color(0xFF0F1A2E)
    val SurfaceElevated = Color(0xFF16243D)
    val BorderSlate = Color(0xFF243654)

    val AccentCyan = Color(0xFF38BDF8)
    val AccentCyanContainer = Color(0xFF0C2B40)

    val ProtectedGreen = Color(0xFF22C55E)
    val ProtectedGreenContainer = Color(0xFF0B2E1E)

    val SuspiciousAmber = Color(0xFFF59E0B)
    val SuspiciousAmberContainer = Color(0xFF332408)

    val ThreatRed = Color(0xFFEF4444)
    val ThreatRedContainer = Color(0xFF3A1114)

    val TextPrimary = Color(0xFFE2E8F0)
    val TextSecondary = Color(0xFF94A3B8)
}

private val ThreatshieldDarkColorScheme = darkColorScheme(
    primary = ThreatshieldColors.AccentCyan,
    onPrimary = ThreatshieldColors.BackgroundNavy,
    primaryContainer = ThreatshieldColors.AccentCyanContainer,
    onPrimaryContainer = ThreatshieldColors.TextPrimary,
    secondary = ThreatshieldColors.ProtectedGreen,
    onSecondary = ThreatshieldColors.BackgroundNavy,
    secondaryContainer = ThreatshieldColors.ProtectedGreenContainer,
    onSecondaryContainer = ThreatshieldColors.ProtectedGreen,
    tertiary = ThreatshieldColors.SuspiciousAmber,
    onTertiary = ThreatshieldColors.BackgroundNavy,
    tertiaryContainer = ThreatshieldColors.SuspiciousAmberContainer,
    onTertiaryContainer = ThreatshieldColors.SuspiciousAmber,
    background = ThreatshieldColors.BackgroundNavy,
    onBackground = ThreatshieldColors.TextPrimary,
    surface = ThreatshieldColors.SurfaceNavy,
    onSurface = ThreatshieldColors.TextPrimary,
    surfaceVariant = ThreatshieldColors.SurfaceElevated,
    onSurfaceVariant = ThreatshieldColors.TextSecondary,
    error = ThreatshieldColors.ThreatRed,
    onError = ThreatshieldColors.BackgroundNavy,
    errorContainer = ThreatshieldColors.ThreatRedContainer,
    onErrorContainer = ThreatshieldColors.ThreatRed,
    outline = ThreatshieldColors.BorderSlate,
)

private val ThreatshieldTypography = Typography(
    headlineMedium = TextStyle(
        fontSize = 24.sp,
        lineHeight = 32.sp,
        fontWeight = FontWeight.Bold,
        color = ThreatshieldColors.TextPrimary,
    ),
    titleLarge = TextStyle(
        fontSize = 20.sp,
        lineHeight = 28.sp,
        fontWeight = FontWeight.SemiBold,
        color = ThreatshieldColors.TextPrimary,
    ),
    titleMedium = TextStyle(
        fontSize = 16.sp,
        lineHeight = 24.sp,
        fontWeight = FontWeight.SemiBold,
        color = ThreatshieldColors.TextPrimary,
    ),
    bodyMedium = TextStyle(
        fontSize = 14.sp,
        lineHeight = 20.sp,
        color = ThreatshieldColors.TextSecondary,
    ),
    labelMedium = TextStyle(
        fontSize = 12.sp,
        lineHeight = 16.sp,
        fontWeight = FontWeight.Medium,
        color = ThreatshieldColors.TextPrimary,
    ),
)

@Composable
fun ThreatshieldTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = ThreatshieldDarkColorScheme,
        typography = ThreatshieldTypography,
        content = content,
    )
}

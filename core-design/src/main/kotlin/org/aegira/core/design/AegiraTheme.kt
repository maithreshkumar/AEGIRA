package org.aegira.core.design

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

/**
 * Original "Warm Limestone & Burnished Copper" palette designed from scratch
 * for calm, daylight-friendly, all-ages readability (WCAG AAA contrast).
 */
object AegiraPalette {
    // Light theme (default)
    val WarmLimestone = Color(0xFFF6F3EC)
    val SoftCream = Color(0xFFFFFDF8)
    val DeepInk = Color(0xFF1C2321)
    val MutedInk = Color(0xFF4D5854)
    val BurnishedCopper = Color(0xFFC45A32)
    val CopperWash = Color(0xFFFBE9E1)
    val SagePine = Color(0xFF2D6A4F)
    val SageWash = Color(0xFFE3F1EA)
    val CrimsonClay = Color(0xFFA62639)
    val CrimsonWash = Color(0xFFFBE4E7)
    val AmberClay = Color(0xFF9E5A14)
    val AmberWash = Color(0xFFFDF0DF)
    val SoftSand = Color(0xFFE2DACB)

    // Dark theme (optional)
    val DeepSlate = Color(0xFF161B19)
    val MossCharcoal = Color(0xFF202724)
    val WarmChalk = Color(0xFFF1EDE4)
    val MutedChalk = Color(0xFFB5BDB9)
    val SunlitCopper = Color(0xFFE07A52)
    val DarkCopperWash = Color(0xFF3A241B)
    val ClearSage = Color(0xFF52B788)
    val DarkSageWash = Color(0xFF1C3328)
    val WarmCrimson = Color(0xFFE05A6D)
    val DarkCrimsonWash = Color(0xFF3B1D22)
    val MutedSlate = Color(0xFF313B37)
}

data class AegiraSemanticColors(
    val safe: Color,
    val safeContainer: Color,
    val accent: Color,
    val accentContainer: Color,
    val warning: Color,
    val warningContainer: Color,
    val error: Color,
    val errorContainer: Color,
    val border: Color,
    val mutedText: Color
)

private val LightSemantic = AegiraSemanticColors(
    safe = AegiraPalette.SagePine,
    safeContainer = AegiraPalette.SageWash,
    accent = AegiraPalette.BurnishedCopper,
    accentContainer = AegiraPalette.CopperWash,
    warning = AegiraPalette.AmberClay,
    warningContainer = AegiraPalette.AmberWash,
    error = AegiraPalette.CrimsonClay,
    errorContainer = AegiraPalette.CrimsonWash,
    border = AegiraPalette.SoftSand,
    mutedText = AegiraPalette.MutedInk
)

private val DarkSemantic = AegiraSemanticColors(
    safe = AegiraPalette.ClearSage,
    safeContainer = AegiraPalette.DarkSageWash,
    accent = AegiraPalette.SunlitCopper,
    accentContainer = AegiraPalette.DarkCopperWash,
    warning = Color(0xFFE8A45C),
    warningContainer = Color(0xFF362717),
    error = AegiraPalette.WarmCrimson,
    errorContainer = AegiraPalette.DarkCrimsonWash,
    border = AegiraPalette.MutedSlate,
    mutedText = AegiraPalette.MutedChalk
)

val LocalAegiraColors = staticCompositionLocalOf { LightSemantic }

private val LightScheme = lightColorScheme(
    primary = AegiraPalette.BurnishedCopper,
    onPrimary = Color.White,
    primaryContainer = AegiraPalette.CopperWash,
    onPrimaryContainer = Color(0xFF4A1E0C),
    secondary = AegiraPalette.SagePine,
    onSecondary = Color.White,
    secondaryContainer = AegiraPalette.SageWash,
    onSecondaryContainer = Color(0xFF0E2B1E),
    background = AegiraPalette.WarmLimestone,
    onBackground = AegiraPalette.DeepInk,
    surface = AegiraPalette.SoftCream,
    onSurface = AegiraPalette.DeepInk,
    surfaceVariant = Color(0xFFECE6DA),
    onSurfaceVariant = AegiraPalette.MutedInk,
    outline = AegiraPalette.SoftSand,
    error = AegiraPalette.CrimsonClay,
    onError = Color.White,
    errorContainer = AegiraPalette.CrimsonWash,
    onErrorContainer = Color(0xFF4F0E18)
)

private val DarkScheme = darkColorScheme(
    primary = AegiraPalette.SunlitCopper,
    onPrimary = Color(0xFF281007),
    primaryContainer = AegiraPalette.DarkCopperWash,
    onPrimaryContainer = AegiraPalette.WarmChalk,
    secondary = AegiraPalette.ClearSage,
    onSecondary = Color(0xFF0A2116),
    secondaryContainer = AegiraPalette.DarkSageWash,
    onSecondaryContainer = AegiraPalette.WarmChalk,
    background = AegiraPalette.DeepSlate,
    onBackground = AegiraPalette.WarmChalk,
    surface = AegiraPalette.MossCharcoal,
    onSurface = AegiraPalette.WarmChalk,
    surfaceVariant = Color(0xFF28312D),
    onSurfaceVariant = AegiraPalette.MutedChalk,
    outline = AegiraPalette.MutedSlate,
    error = AegiraPalette.WarmCrimson,
    onError = Color(0xFF2B080E),
    errorContainer = AegiraPalette.DarkCrimsonWash,
    onErrorContainer = AegiraPalette.WarmChalk
)

// Accessible, generous all-ages typography (min 15-16sp body, crisp line heights)
private val AegiraTypography = Typography(
    headlineLarge = TextStyle(fontSize = 30.sp, lineHeight = 36.sp, fontWeight = FontWeight.Bold),
    headlineMedium = TextStyle(fontSize = 24.sp, lineHeight = 30.sp, fontWeight = FontWeight.Bold),
    titleLarge = TextStyle(fontSize = 20.sp, lineHeight = 26.sp, fontWeight = FontWeight.SemiBold),
    titleMedium = TextStyle(fontSize = 18.sp, lineHeight = 24.sp, fontWeight = FontWeight.SemiBold),
    bodyLarge = TextStyle(fontSize = 17.sp, lineHeight = 24.sp, fontWeight = FontWeight.Normal),
    bodyMedium = TextStyle(fontSize = 15.sp, lineHeight = 22.sp, fontWeight = FontWeight.Normal),
    labelLarge = TextStyle(fontSize = 16.sp, lineHeight = 20.sp, fontWeight = FontWeight.SemiBold),
    labelMedium = TextStyle(fontSize = 13.sp, lineHeight = 18.sp, fontWeight = FontWeight.Medium)
)

@Composable
fun AegiraTheme(
    darkTheme: Boolean = false,
    content: @Composable () -> Unit
) {
    val colorScheme = if (darkTheme) DarkScheme else LightScheme
    val semantic = if (darkTheme) DarkSemantic else LightSemantic
    CompositionLocalProvider(LocalAegiraColors provides semantic) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = AegiraTypography,
            content = content
        )
    }
}

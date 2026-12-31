package org.aegira.app

import android.Manifest
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.provider.Settings
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.platform.LocalView
import androidx.core.view.WindowCompat
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Call
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Contacts
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.FlashlightOn
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.ImageSearch
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.LocationOn
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.People
import androidx.compose.material.icons.rounded.PhoneAndroid
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.SignalCellularAlt
import androidx.compose.material.icons.rounded.Sms
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.aegira.core.design.AegiraPrimaryButton
import org.aegira.core.design.AegiraSecondaryButton
import org.aegira.core.design.AegiraTheme
import org.aegira.core.design.BigToggleRow
import org.aegira.core.design.LocalAegiraColors
import org.aegira.core.design.SectionCard
import org.aegira.core.design.ShieldStatusHero
import org.aegira.core.design.TwoLineErrorCard
import org.aegira.core.model.ActivityEntry
import org.aegira.core.model.ActivityOutcome
import org.aegira.core.model.AnchorRole
import org.aegira.core.model.ContactCapability
import org.aegira.core.model.IconAnchor
import org.aegira.core.model.PhoneContact
import org.aegira.core.model.SkillConfig
import org.aegira.core.model.TrustedContact
import org.aegira.layer3.executor.AegiraAccessibilityBridge
import java.io.File
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID

enum class AegiraTab(val label: String, val icon: ImageVector) {
    SHIELD("Shield", Icons.Rounded.Shield),
    PEOPLE("People", Icons.Rounded.People),
    SKILLS("Skills", Icons.Rounded.Tune),
    ACTIVITY("Activity", Icons.Rounded.History)
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val runtime = (application as AegiraApplication).runtime
        setContent {
            val config by runtime.vault.observeSkillConfig().collectAsState(initial = SkillConfig())
            AegiraTheme(darkTheme = config.darkThemeEnabled) {
                val view = LocalView.current
                SideEffect {
                    val controller = WindowCompat.getInsetsController(window, view)
                    controller.isAppearanceLightStatusBars = !config.darkThemeEnabled
                    controller.isAppearanceLightNavigationBars = !config.darkThemeEnabled
                }
                AegiraRootScreen(runtime = runtime, config = config)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AegiraRootScreen(runtime: AegiraRuntime, config: SkillConfig) {
    var selectedTab by remember { mutableStateOf(AegiraTab.SHIELD) }
    val contacts by runtime.vault.observeContacts().collectAsState(initial = emptyList())
    val anchors by runtime.vault.observeAnchors().collectAsState(initial = emptyList())
    val activity by runtime.vault.observeActivity().collectAsState(initial = emptyList())
    val lastError by runtime.lastError.collectAsState()
    val activeBanner by runtime.activeBanner.collectAsState()
    val emergencyStopLatched by runtime.emergencyStopLatched.collectAsState()
    val importedModel by runtime.importedModel.collectAsState()
    val keystoreStatus by runtime.keystoreStatus.collectAsState()
    val cipherWarning by runtime.vault.cipherIntegrityWarning.collectAsState()

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background
                ),
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Icon(
                            imageVector = Icons.Rounded.Shield,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary
                        )
                        Text(
                            text = "AEGIRA",
                            style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold)
                        )
                    }
                },
                actions = {
                    Surface(
                        shape = RoundedCornerShape(100.dp),
                        color = LocalAegiraColors.current.safeContainer,
                        modifier = Modifier.padding(end = 14.dp)
                    ) {
                        Text(
                            text = "Offline Only",
                            style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
                            color = LocalAegiraColors.current.safe,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
                        )
                    }
                }
            )
        },
        bottomBar = {
            NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                AegiraTab.entries.forEach { tab ->
                    NavigationBarItem(
                        selected = selectedTab == tab,
                        onClick = { selectedTab = tab },
                        icon = { Icon(tab.icon, contentDescription = tab.label) },
                        label = { Text(tab.label, style = MaterialTheme.typography.labelMedium) }
                    )
                }
            }
        }
    ) { padding ->
        AnimatedContent(
            targetState = selectedTab,
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
            label = "tabTransition"
        ) { tab ->
            when (tab) {
                AegiraTab.SHIELD -> ShieldTab(
                    runtime = runtime,
                    config = config,
                    contactsCount = contacts.size,
                    hasModel = importedModel != null,
                    keystoreStatus = keystoreStatus,
                    cipherIntegrityWarning = cipherWarning,
                    lastError = lastError,
                    activeBanner = activeBanner,
                    emergencyStopLatched = emergencyStopLatched,
                    onGoToPeople = { selectedTab = AegiraTab.PEOPLE }
                )
                AegiraTab.PEOPLE -> PeopleTab(runtime = runtime, contacts = contacts)
                AegiraTab.SKILLS -> SkillsTab(
                    runtime = runtime,
                    config = config,
                    anchors = anchors,
                    importedModelName = importedModel?.fileName,
                    importedModelSizeMb = importedModel?.let { it.sizeBytes / (1024 * 1024) }
                )
                AegiraTab.ACTIVITY -> ActivityTab(runtime = runtime, entries = activity)
            }
        }
    }
}

@Composable
private fun ShieldTab(
    runtime: AegiraRuntime,
    config: SkillConfig,
    contactsCount: Int,
    hasModel: Boolean,
    keystoreStatus: org.aegira.core.security.KeystoreSecurityStatus,
    cipherIntegrityWarning: String?,
    lastError: org.aegira.core.model.AegiraError?,
    activeBanner: String?,
    emergencyStopLatched: Boolean,
    onGoToPeople: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val colors = LocalAegiraColors.current

    val notifOk = runtime.isNotificationAccessEnabled()
    val accOk = runtime.isAccessibilityEnabled()
    val ready = notifOk && accOk && contactsCount > 0

    var testMessage by remember { mutableStateOf("Hey AEGIRA, turn on flashlight and send location") }
    var testSender by remember { mutableStateOf("Mother") }
    var pendingDiagnosticRecipient by remember { mutableStateOf<TrustedContact?>(null) }

    val permLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            ShieldStatusHero(
                isReady = ready && !emergencyStopLatched,
                headline = when {
                    emergencyStopLatched -> "Emergency STOP Active"
                    ready -> "Ready & Listening"
                    else -> "Finish Setup"
                },
                subtitle = when {
                    emergencyStopLatched -> "Automation is paused. Pre-stop notifications stay blocked until you resume here."
                    ready -> "Lives strictly inside your phone. Steps in only when you are away."
                    else -> "Turn on the switches below so AEGIRA can help trusted family safely."
                },
                badgeText = if (hasModel) "Gemma 4 E2B · Zero Memory" else "Dry-Run Planner Ready · No Internet"
            )
        }

        if (emergencyStopLatched) {
            item {
                SectionCard(containerColor = colors.errorContainer, borderColor = colors.error.copy(alpha = 0.55f)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Icon(Icons.Rounded.Stop, null, tint = colors.error)
                        Text(
                            "Emergency STOP is active. New and queued requests are blocked until you resume manually.",
                            style = MaterialTheme.typography.titleMedium,
                            modifier = Modifier.weight(1f)
                        )
                    }
                    AegiraPrimaryButton(
                        text = "Resume Protection",
                        icon = Icons.Rounded.PlayArrow,
                        containerColor = colors.accent,
                        onClick = { runtime.resumeAfterEmergencyStop() }
                    )
                }
            }
        }

        if (activeBanner != null) {
            item {
                SectionCard(containerColor = colors.accentContainer, borderColor = colors.accent) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Icon(Icons.Rounded.PlayArrow, null, tint = colors.accent)
                        Text(activeBanner, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                    }
                    AegiraPrimaryButton(
                        text = "Emergency STOP",
                        icon = Icons.Rounded.Stop,
                        containerColor = colors.error,
                        onClick = { AegiraAccessibilityBridge.requestEmergencyStop() }
                    )
                }
            }
        }

        if (cipherIntegrityWarning != null) {
            item {
                SectionCard(containerColor = colors.errorContainer, borderColor = colors.error.copy(alpha = 0.45f)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Icon(Icons.Rounded.WarningAmber, null, tint = colors.error)
                        Text("Vault Integrity Warning", style = MaterialTheme.typography.titleMedium, color = colors.error)
                    }
                    Text(cipherIntegrityWarning, style = MaterialTheme.typography.bodyMedium)
                }
            }
        }

        item {
            val hwOk = keystoreStatus.isVerifiedHardwareBacked && !keystoreStatus.keyInvalidated
            val ksBg = if (keystoreStatus.keyInvalidated) colors.errorContainer else if (hwOk) colors.safeContainer else colors.warningContainer
            val ksFg = if (keystoreStatus.keyInvalidated) colors.error else if (hwOk) colors.safe else colors.warning
            SectionCard(containerColor = ksBg, borderColor = ksFg.copy(alpha = 0.35f)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Icon(Icons.Rounded.Security, null, tint = ksFg)
                    Text(keystoreStatus.summary, style = MaterialTheme.typography.titleMedium, color = ksFg)
                }
                keystoreStatus.warningMessage?.let { warn ->
                    Text(warn, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurface)
                }
            }
        }

        if (lastError != null) {
            item {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    TwoLineErrorCard(error = lastError)
                    TextButton(onClick = { runtime.clearLastError() }) {
                        Text("Dismiss message")
                    }
                }
            }
        }

        item {
            SectionCard {
                Text("Setup Checklist", style = MaterialTheme.typography.titleLarge)
                ChecklistRow(
                    title = "1. Trusted Message Listener",
                    subtitle = if (notifOk) "Watching SMS, chat, and email quietly" else "Required to notice \"Hey AEGIRA\"",
                    done = notifOk,
                    onClick = { context.startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)) }
                )
                ChecklistRow(
                    title = "2. Visible Touch Guard",
                    subtitle = if (accOk) "Reads icon labels only — no recording" else "Required to tap buttons & show copper marker",
                    done = accOk,
                    onClick = { context.startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) }
                )
                ChecklistRow(
                    title = "3. Trusted People Added",
                    subtitle = if (contactsCount > 0) "$contactsCount trusted contact(s) saved" else "Add parents/family in the People tab",
                    done = contactsCount > 0,
                    onClick = onGoToPeople
                )
                AegiraSecondaryButton(
                    text = "Allow Contacts, Location & SMS",
                    icon = Icons.Rounded.LocationOn,
                    onClick = {
                        val perms = mutableListOf(
                            Manifest.permission.READ_CONTACTS,
                            Manifest.permission.ACCESS_COARSE_LOCATION,
                            Manifest.permission.ACCESS_FINE_LOCATION,
                            Manifest.permission.SEND_SMS
                        )
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                            perms += Manifest.permission.POST_NOTIFICATIONS
                        }
                        permLauncher.launch(perms.toTypedArray())
                    }
                )
            }
        }

        item {
            SectionCard(containerColor = colors.warningContainer, borderColor = colors.warning.copy(alpha = 0.35f)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Icon(Icons.Rounded.PhoneAndroid, null, tint = colors.warning)
                    Text("Vivo & Android 13–16 Quick Tip", style = MaterialTheme.typography.titleMedium)
                }
                Text(
                    "If Android greys out a switch saying \"Restricted setting\": open App Info → tap ⋮ (top right) → Allow restricted settings.\n" +
                        "On Vivo (Funtouch OS): allow Autostart and set Battery to Unrestricted so the low-power listener stays awake.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
                AegiraSecondaryButton(
                    text = "Open AEGIRA App Info",
                    onClick = {
                        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                            data = Uri.fromParts("package", context.packageName, null)
                        }
                        context.startActivity(intent)
                    }
                )
            }
        }

        item {
            SectionCard {
                Text("Test Safely (Dry Run)", style = MaterialTheme.typography.titleLarge)
                Text(
                    "Try a fake trusted message right now to see AEGIRA's safety gate and step plan in action.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.mutedText
                )
                OutlinedTextField(
                    value = testSender,
                    onValueChange = { testSender = it },
                    label = { Text("Sender name (must match People tab)") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true
                )
                OutlinedTextField(
                    value = testMessage,
                    onValueChange = { testMessage = it },
                    label = { Text("Sample message") },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 2
                )
                AegiraPrimaryButton(
                    text = "Run Safe Test",
                    icon = Icons.Rounded.PlayArrow,
                    onClick = {
                        scope.launch {
                            runtime.runDryRun(testSender, testMessage, bypassIdleCheck = true)
                        }
                    }
                )
                AegiraSecondaryButton(
                    text = "Send Test SMS (Status + Location)",
                    icon = Icons.Rounded.LocationOn,
                    onClick = {
                        scope.launch {
                            val resolved = runtime.resolveDiagnosticSmsRecipient(testSender)
                            if (resolved == null) {
                                runtime.sendTestStatusSmsToTrustedContact(testSender)
                            } else {
                                pendingDiagnosticRecipient = resolved
                            }
                        }
                    }
                )
            }
        }
    }

    pendingDiagnosticRecipient?.let { target ->
        AlertDialog(
            onDismissRequest = { pendingDiagnosticRecipient = null },
            title = { Text("Confirm Diagnostic SMS") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("AEGIRA will send a one-time offline status + GPS location SMS directly from this phone:")
                    Text("Recipient: ${target.displayName}", style = MaterialTheme.typography.titleMedium)
                    Text("Number: ${target.phoneOrEmail}", style = MaterialTheme.typography.bodyMedium, color = colors.mutedText)
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        val recipient = target
                        pendingDiagnosticRecipient = null
                        scope.launch {
                            runtime.sendTestStatusSmsToTrustedContact(recipient.displayName, confirmedContactId = recipient.id)
                        }
                    }
                ) { Text("Confirm & Send SMS") }
            },
            dismissButton = {
                TextButton(onClick = { pendingDiagnosticRecipient = null }) { Text("Cancel") }
            }
        )
    }
}

@Composable
private fun ChecklistRow(title: String, subtitle: String, done: Boolean, onClick: () -> Unit) {
    val colors = LocalAegiraColors.current
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(16.dp),
        color = if (done) colors.safeContainer else MaterialTheme.colorScheme.background,
        border = BorderStroke(1.dp, if (done) colors.safe.copy(alpha = 0.35f) else colors.border)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Icon(
                imageVector = if (done) Icons.Rounded.CheckCircle else Icons.Rounded.WarningAmber,
                contentDescription = null,
                tint = if (done) colors.safe else colors.warning,
                modifier = Modifier.size(26.dp)
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(title, style = MaterialTheme.typography.titleMedium)
                Text(subtitle, style = MaterialTheme.typography.bodyMedium, color = colors.mutedText)
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PeopleTab(runtime: AegiraRuntime, contacts: List<TrustedContact>) {
    val scope = rememberCoroutineScope()
    val colors = LocalAegiraColors.current
    var showAddDialog by remember { mutableStateOf(false) }
    var editingContact by remember { mutableStateOf<TrustedContact?>(null) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            SectionCard {
                Text("Trusted People", style = MaterialTheme.typography.headlineMedium)
                Text(
                    "Only saved phone contacts can be added. Every permission defaults to OFF — check only what each person may ask for. Locked-device Emergency Access requires a secret code word and never unlocks your phone.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.mutedText
                )
                AegiraPrimaryButton(
                    text = "Add Trusted Contact",
                    icon = Icons.Rounded.Contacts,
                    onClick = { showAddDialog = true }
                )
            }
        }

        if (contacts.isEmpty()) {
            item {
                SectionCard {
                    Text(
                        "No trusted people yet. Add Mother, Father, or a caregiver so AEGIRA knows who to listen to.",
                        style = MaterialTheme.typography.bodyLarge,
                        color = colors.mutedText
                    )
                }
            }
        }

        items(contacts, key = { it.id }) { contact ->
            SectionCard {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(contact.displayName, style = MaterialTheme.typography.titleLarge)
                        Text(contact.phoneOrEmail.ifBlank { "Matched by contact name" }, style = MaterialTheme.typography.bodyMedium, color = colors.mutedText)
                    }
                    IconButton(onClick = { editingContact = contact }) {
                        Icon(Icons.Rounded.Edit, contentDescription = "Edit", tint = colors.accent)
                    }
                    IconButton(onClick = { scope.launch { runtime.vault.deleteContact(contact.id) } }) {
                        Icon(Icons.Rounded.DeleteOutline, contentDescription = "Remove", tint = colors.error)
                    }
                }
                if (contact.needsPermissionReview) {
                    Text(
                        text = "Security update: review and choose explicit permissions (tap Edit).",
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.warning
                    )
                } else if (contact.permissionNote.isNotBlank()) {
                    Text(
                        text = "Memo: ${contact.permissionNote}",
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.mutedText
                    )
                }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    if (contact.capabilities.isEmpty()) {
                        StatusPill("All permissions denied", colors.mutedText, MaterialTheme.colorScheme.surfaceVariant)
                    } else {
                        contact.capabilities.sortedBy { it.ordinal }.forEach { cap ->
                            val isEmergency = cap == ContactCapability.EMERGENCY_ACCESS
                            StatusPill(
                                text = capabilityLabel(cap),
                                fg = if (isEmergency) colors.warning else colors.safe,
                                bg = if (isEmergency) colors.warningContainer else colors.safeContainer
                            )
                        }
                    }
                    if (contact.hasCodeWord) StatusPill("Secret code word set", colors.safe, colors.safeContainer)
                    if (contact.allowSmsFallback) StatusPill("SMS fallback ON", colors.warning, colors.warningContainer)
                    if (!contact.enabled) StatusPill("Disabled", colors.error, colors.errorContainer)
                }
            }
        }
    }

    if (showAddDialog) {
        TrustedPersonDialog(
            runtime = runtime,
            existing = null,
            onDismiss = { showAddDialog = false },
            onSave = { contact, codeWord, keepExisting ->
                scope.launch {
                    runtime.vault.saveContact(contact, codeWord, keepExistingCodeWordIfBlank = keepExisting)
                    showAddDialog = false
                }
            }
        )
    }

    editingContact?.let { target ->
        TrustedPersonDialog(
            runtime = runtime,
            existing = target,
            onDismiss = { editingContact = null },
            onSave = { contact, codeWord, keepExisting ->
                scope.launch {
                    runtime.vault.saveContact(contact, codeWord, keepExistingCodeWordIfBlank = keepExisting)
                    editingContact = null
                }
            }
        )
    }
}

@Composable
private fun StatusPill(text: String, fg: Color, bg: Color) {
    Surface(shape = RoundedCornerShape(100.dp), color = bg) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelMedium,
            color = fg,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
        )
    }
}

@Composable
private fun TrustedPersonDialog(
    runtime: AegiraRuntime,
    existing: TrustedContact?,
    onDismiss: () -> Unit,
    onSave: (TrustedContact, String?, Boolean) -> Unit
) {
    val scope = rememberCoroutineScope()
    val colors = LocalAegiraColors.current

    var selectedContact by remember(existing?.id) {
        mutableStateOf(
            if (existing != null && existing.contactLookupKey.isNotBlank()) {
                PhoneContact(existing.contactLookupKey, existing.displayName, existing.phoneOrEmail)
            } else null
        )
    }
    var showContactPicker by remember { mutableStateOf(false) }
    var allContacts by remember { mutableStateOf<List<PhoneContact>>(emptyList()) }
    var searchQuery by remember { mutableStateOf("") }
    var permissionDeniedNote by remember { mutableStateOf(false) }

    var permissionNote by remember(existing?.id) { mutableStateOf(existing?.permissionNote.orEmpty()) }
    var codeWord by remember(existing?.id) { mutableStateOf("") }
    var selectedCapabilities by remember(existing?.id) {
        mutableStateOf(existing?.capabilities ?: emptySet())
    }
    var allowSmsFallback by remember(existing?.id) {
        mutableStateOf(existing?.allowSmsFallback ?: false)
    }

    fun loadContacts() {
        scope.launch {
            allContacts = withContext(Dispatchers.IO) { runtime.contactsRepo.loadAllPhoneContacts() }
            showContactPicker = true
        }
    }

    val contactsPermLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (granted) {
            permissionDeniedNote = false
            loadContacts()
        } else {
            permissionDeniedNote = true
        }
    }

    val hasAnyCodeWord = codeWord.isNotBlank() || (existing?.hasCodeWord == true)
    val emergencySelected = ContactCapability.EMERGENCY_ACCESS in selectedCapabilities
    val emergencyMissingCodeWord = emergencySelected && !hasAnyCodeWord

    if (showContactPicker) {
        val filtered = allContacts.filter { c ->
            val q = searchQuery.trim().lowercase()
            q.isEmpty() || c.displayName.lowercase().contains(q) || c.phoneNumber.contains(q)
        }
        AlertDialog(
            onDismissRequest = { showContactPicker = false },
            title = { Text("Pick a Saved Contact") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = searchQuery,
                        onValueChange = { searchQuery = it },
                        label = { Text("Search contacts") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    if (filtered.isEmpty()) {
                        Text(
                            if (allContacts.isEmpty()) {
                                "No contacts with phone numbers found on this phone."
                            } else {
                                "No contact matches \"$searchQuery\"."
                            },
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.mutedText
                        )
                    } else {
                        LazyColumn(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(280.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            items(filtered, key = { "${it.lookupKey}:${it.phoneNumber}" }) { c ->
                                Surface(
                                    onClick = {
                                        selectedContact = c
                                        showContactPicker = false
                                    },
                                    shape = RoundedCornerShape(12.dp),
                                    color = MaterialTheme.colorScheme.background,
                                    border = BorderStroke(1.dp, colors.border),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Column(modifier = Modifier.padding(12.dp)) {
                                        Text(c.displayName, style = MaterialTheme.typography.titleMedium)
                                        Text(c.phoneNumber, style = MaterialTheme.typography.bodyMedium, color = colors.mutedText)
                                    }
                                }
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showContactPicker = false }) { Text("Close") }
            }
        )
        return
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (existing == null) "Add Trusted Contact" else "Edit Trusted Contact") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                val chosen = selectedContact
                if (chosen != null) {
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = colors.safeContainer,
                        border = BorderStroke(1.dp, colors.safe.copy(alpha = 0.35f)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(12.dp)) {
                            Text(chosen.displayName, style = MaterialTheme.typography.titleMedium)
                            Text(chosen.phoneNumber, style = MaterialTheme.typography.bodyMedium, color = colors.mutedText)
                        }
                    }
                }
                AegiraSecondaryButton(
                    text = if (chosen == null) "Select Contact from Phone" else "Change Contact",
                    icon = Icons.Rounded.Contacts,
                    onClick = {
                        if (runtime.hasContactsPermission()) {
                            loadContacts()
                        } else {
                            contactsPermLauncher.launch(Manifest.permission.READ_CONTACTS)
                        }
                    }
                )
                if (permissionDeniedNote) {
                    Text(
                        "Contacts permission is required so only saved people can be trusted.",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.error
                    )
                }
                OutlinedTextField(
                    value = codeWord,
                    onValueChange = { codeWord = it },
                    label = {
                        Text(
                            if (existing?.hasCodeWord == true) {
                                "Secret code word (leave blank to keep)"
                            } else {
                                "Secret code word (required for Emergency Access)"
                            }
                        )
                    },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Text("Allowed Capabilities (default: all denied)", style = MaterialTheme.typography.titleMedium)
                ContactCapability.entries.forEach { cap ->
                    val checked = cap in selectedCapabilities
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Checkbox(
                            checked = checked,
                            onCheckedChange = { isChecked ->
                                selectedCapabilities = if (isChecked) {
                                    selectedCapabilities + cap
                                } else {
                                    selectedCapabilities - cap
                                }
                            }
                        )
                        Column {
                            Text(capabilityLabel(cap), style = MaterialTheme.typography.bodyMedium)
                            Text(capabilityDescription(cap), style = MaterialTheme.typography.labelMedium, color = colors.mutedText)
                        }
                    }
                }
                if (emergencyMissingCodeWord) {
                    Text(
                        "Add a secret code word above before enabling locked-device Emergency Access.",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.error
                    )
                }
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Checkbox(
                        checked = allowSmsFallback,
                        onCheckedChange = { allowSmsFallback = it }
                    )
                    Column {
                        Text("Allow carrier SMS fallback (off by default)", style = MaterialTheme.typography.bodyMedium)
                        Text(
                            "Permits SMS fallback only when Send Messages + Global Messaging + verified identity hold and in-app reply is unavailable or fails.",
                            style = MaterialTheme.typography.labelMedium,
                            color = colors.mutedText
                        )
                    }
                }
                OutlinedTextField(
                    value = permissionNote,
                    onValueChange = { permissionNote = it },
                    label = { Text("Personal note (memo only)") },
                    placeholder = { Text("Optional reminder for you only — permissions are enforced strictly from checkboxes above") },
                    minLines = 2,
                    maxLines = 4,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = {
            TextButton(
                enabled = selectedContact != null && !emergencyMissingCodeWord,
                onClick = {
                    val chosen = selectedContact ?: return@TextButton
                    onSave(
                        TrustedContact(
                            id = existing?.id ?: UUID.randomUUID().toString(),
                            contactLookupKey = chosen.lookupKey,
                            displayName = chosen.displayName,
                            phoneOrEmail = chosen.phoneNumber,
                            hasCodeWord = hasAnyCodeWord,
                            permissionNote = permissionNote.trim(),
                            capabilities = selectedCapabilities,
                            allowSmsFallback = allowSmsFallback,
                            needsPermissionReview = false,
                            enabled = existing?.enabled ?: true
                        ),
                        codeWord.trim().takeIf { it.isNotEmpty() },
                        existing != null && codeWord.isBlank()
                    )
                }
            ) { Text("Save") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}

@Composable
private fun SkillsTab(
    runtime: AegiraRuntime,
    config: SkillConfig,
    anchors: List<IconAnchor>,
    importedModelName: String?,
    importedModelSizeMb: Long?
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val colors = LocalAegiraColors.current

    var expectedSha by remember { mutableStateOf("") }
    var modelStatusMsg by remember { mutableStateOf<String?>(null) }

    // Screenshot Teach Mode state (raw bitmap discarded as soon as saved!)
    var teachBitmap by remember { mutableStateOf<Bitmap?>(null) }
    var teachTempFile by remember { mutableStateOf<File?>(null) }
    var teachRole by remember { mutableStateOf(AnchorRole.MOBILE_DATA_TILE) }
    var boxCenterX by remember { mutableFloatStateOf(0.5f) }
    var boxCenterY by remember { mutableFloatStateOf(0.3f) }
    var boxW by remember { mutableFloatStateOf(0.24f) }
    var boxH by remember { mutableFloatStateOf(0.11f) }
    var teachNote by remember { mutableStateOf<String?>(null) }

    val modelPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        uri ?: return@rememberLauncherForActivityResult
        scope.launch {
            modelStatusMsg = "Checking & importing model offline…"
            val displayName = queryFileName(context, uri) ?: "gemma4_e2b.litertlm"
            val result = runtime.modelStore.importFromUri(
                uri = uri,
                displayName = displayName,
                expectedSha256Hex = expectedSha.trim().takeIf { it.isNotEmpty() }
            )
            runtime.refreshModelMeta()
            modelStatusMsg = result.fold(
                onSuccess = { "Verified offline: ${it.fileName} (${it.sha256Hex.take(12)}…)" },
                onFailure = { "Import stopped: ${it.message ?: "File failed verification."}" }
            )
        }
    }

    val screenshotPicker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri: Uri? ->
        uri ?: return@rememberLauncherForActivityResult
        scope.launch {
            val loaded = withContext(Dispatchers.IO) {
                val tmp = File(context.cacheDir, "teach_once_${System.currentTimeMillis()}.png")
                context.contentResolver.openInputStream(uri)?.use { src ->
                    FileOutputStream(tmp).use { dst -> src.copyTo(dst) }
                } ?: return@withContext null
                tmp to BitmapFactory.decodeFile(tmp.absolutePath)
            } ?: return@launch

            teachTempFile?.delete()
            teachTempFile = loaded.first
            teachBitmap = loaded.second
            teachNote = "Asking offline AI to suggest the icon box…"

            val boxResult = runtime.suggestAnchorBoxOffline(loaded.first, teachRole)
            boxResult.onSuccess { b ->
                boxCenterX = b.xPct
                boxCenterY = b.yPct
                boxW = b.wPct
                boxH = b.hPct
                teachNote = "Tap anywhere on the screenshot to adjust, then press Confirm & Save."
            }.onFailure {
                teachNote = "Tap directly on the ${teachRole.name.replace('_', ' ').lowercase()} icon, then save."
            }
        }
    }

    fun updateConfig(transform: (SkillConfig) -> SkillConfig) {
        scope.launch { runtime.vault.updateSkillConfig(transform) }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            SectionCard {
                Text("Allowed Skills", style = MaterialTheme.typography.headlineMedium)
                BigToggleRow(
                    title = "Flashlight ON/OFF",
                    subtitle = "Instant & works even when phone is locked",
                    checked = config.flashlightEnabled,
                    onCheckedChange = { v -> updateConfig { it.copy(flashlightEnabled = v) } },
                    icon = Icons.Rounded.FlashlightOn,
                    accentColor = colors.accent
                )
                BigToggleRow(
                    title = "Mobile Data ON/OFF",
                    subtitle = "Uses visible copper touch marker in Quick Settings",
                    checked = config.mobileDataEnabled,
                    onCheckedChange = { v -> updateConfig { it.copy(mobileDataEnabled = v) } },
                    icon = Icons.Rounded.SignalCellularAlt,
                    accentColor = colors.accent
                )
                BigToggleRow(
                    title = "Status & Live Location",
                    subtitle = "Sends battery, last active time, and location",
                    checked = config.statusAndLocationEnabled,
                    onCheckedChange = { v -> updateConfig { it.copy(statusAndLocationEnabled = v) } },
                    icon = Icons.Rounded.LocationOn,
                    accentColor = colors.safe
                )
                BigToggleRow(
                    title = "Phone Navigation & Calling",
                    subtitle = "Navigates non-blocked apps & searches contacts visibly (dry run stops before dialing)",
                    checked = config.callingAndNavigationEnabled,
                    onCheckedChange = { v -> updateConfig { it.copy(callingAndNavigationEnabled = v) } },
                    icon = Icons.Rounded.Call,
                    accentColor = colors.accent
                )
                BigToggleRow(
                    title = "Automated Replies (Messaging · Opt-In)",
                    subtitle = "Off by default. Required globally before any trusted contact can receive automated status, location, or safe failure replies.",
                    checked = config.messagingEnabled,
                    onCheckedChange = { v -> updateConfig { it.copy(messagingEnabled = v) } },
                    icon = Icons.Rounded.Sms,
                    accentColor = colors.accent
                )
                BigToggleRow(
                    title = "Locked-Device Emergency Access (Opt-In)",
                    subtitle = "Off by default. Allows authorized emergency operations (e.g. Flashlight/Status) while locked with secret code word. Never unlocks your phone.",
                    checked = config.emergencyAccessEnabled,
                    onCheckedChange = { v -> updateConfig { it.copy(emergencyAccessEnabled = v) } },
                    icon = Icons.Rounded.Key,
                    accentColor = colors.warning
                )
                Text(
                    "Wait before stepping in: ${config.idleGraceSeconds}s untouched",
                    style = MaterialTheme.typography.labelLarge
                )
                Slider(
                    value = config.idleGraceSeconds.toFloat(),
                    onValueChange = { secs -> updateConfig { it.copy(idleGraceSeconds = secs.toInt()) } },
                    valueRange = 15f..120f
                )
                BigToggleRow(
                    title = "Dark Theme",
                    subtitle = "Deep Slate & Sunlit Copper",
                    checked = config.darkThemeEnabled,
                    onCheckedChange = { v -> updateConfig { it.copy(darkThemeEnabled = v) } }
                )
            }
        }

        item {
            SectionCard {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Icon(Icons.Rounded.Memory, null, tint = colors.safe)
                    Text("Offline Brain (Gemma 4 E2B)", style = MaterialTheme.typography.titleLarge)
                }
                Text(
                    if (importedModelName != null) {
                        "Loaded on phone: $importedModelName (${importedModelSizeMb ?: 0} MB). Unloads from RAM immediately after every task."
                    } else {
                        "No model file imported yet. AEGIRA uses the safe dry-run planner until you select a local .litertlm file from phone storage."
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.mutedText
                )
                OutlinedTextField(
                    value = expectedSha,
                    onValueChange = { expectedSha = it },
                    label = { Text("Optional SHA-256 checksum to verify") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true
                )
                AegiraPrimaryButton(
                    text = if (importedModelName != null) "Replace Offline Model File" else "Import .litertlm Model File",
                    icon = Icons.Rounded.Memory,
                    onClick = { modelPicker.launch(arrayOf("*/*")) }
                )
                if (importedModelName != null) {
                    AegiraSecondaryButton(
                        text = "Remove Model From Phone",
                        onClick = {
                            runtime.modelStore.removeModel()
                            runtime.refreshModelMeta()
                            modelStatusMsg = "Model removed. Switched back to dry-run planner."
                        }
                    )
                }
                modelStatusMsg?.let { Text(it, style = MaterialTheme.typography.bodyMedium, color = colors.safe) }
            }
        }

        item {
            SectionCard {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Icon(Icons.Rounded.ImageSearch, null, tint = colors.accent)
                    Text("Teach Screen (Icon Positions Only)", style = MaterialTheme.typography.titleLarge)
                }
                Text(
                    "Pick a one-time screenshot if an icon has no label. AEGIRA keeps ONLY the box coordinates and deletes the image right away.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.mutedText
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(AnchorRole.MOBILE_DATA_TILE, AnchorRole.FLASHLIGHT_TILE).forEach { role ->
                        FilterChip(
                            selected = teachRole == role,
                            onClick = { teachRole = role },
                            label = { Text(if (role == AnchorRole.MOBILE_DATA_TILE) "Mobile Data" else "Flashlight") }
                        )
                    }
                }
                AegiraSecondaryButton(
                    text = "Pick Setup Screenshot",
                    icon = Icons.Rounded.ImageSearch,
                    onClick = { screenshotPicker.launch("image/*") }
                )

                val bmp = teachBitmap
                if (bmp != null) {
                    teachNote?.let { Text(it, style = MaterialTheme.typography.bodyMedium, color = colors.accent) }
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .aspectRatio(bmp.width.toFloat() / bmp.height.coerceAtLeast(1).toFloat())
                            .pointerInput(bmp) {
                                detectTapGestures { offset ->
                                    boxCenterX = (offset.x / size.width).coerceIn(0.05f, 0.95f)
                                    boxCenterY = (offset.y / size.height).coerceIn(0.05f, 0.95f)
                                }
                            }
                    ) {
                        Image(
                            bitmap = bmp.asImageBitmap(),
                            contentDescription = "Setup screenshot",
                            modifier = Modifier.fillMaxSize(),
                            contentScale = ContentScale.FillBounds
                        )
                        Canvas(modifier = Modifier.fillMaxSize()) {
                            val left = (boxCenterX - boxW / 2f) * size.width
                            val top = (boxCenterY - boxH / 2f) * size.height
                            drawRect(
                                color = Color(0x55C45A32),
                                topLeft = Offset(left, top),
                                size = Size(boxW * size.width, boxH * size.height)
                            )
                            drawRect(
                                color = Color(0xFFC45A32),
                                topLeft = Offset(left, top),
                                size = Size(boxW * size.width, boxH * size.height),
                                style = Stroke(width = 6f)
                            )
                        }
                    }
                    AegiraPrimaryButton(
                        text = "Confirm Icon Position & Delete Image",
                        onClick = {
                            scope.launch {
                                runtime.vault.saveAnchor(
                                    IconAnchor(
                                        id = teachRole.name,
                                        screenFingerprint = "quick_settings_default",
                                        role = teachRole,
                                        label = teachRole.name.replace('_', ' '),
                                        xPct = boxCenterX,
                                        yPct = boxCenterY,
                                        wPct = boxW,
                                        hPct = boxH,
                                        verifiedByUser = true
                                    )
                                )
                                teachTempFile?.delete()
                                teachTempFile = null
                                teachBitmap = null
                                teachNote = "Saved icon position only. Screenshot deleted."
                            }
                        }
                    )
                }

                if (anchors.isNotEmpty()) {
                    Spacer(Modifier.height(4.dp))
                    Text("Saved Icon Positions (${anchors.size})", style = MaterialTheme.typography.labelLarge)
                    anchors.forEach { anchor ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                "${anchor.label} · (${(anchor.xPct * 100).toInt()}%, ${(anchor.yPct * 100).toInt()}%)",
                                style = MaterialTheme.typography.bodyMedium,
                                modifier = Modifier.weight(1f)
                            )
                            IconButton(onClick = { scope.launch { runtime.vault.deleteAnchor(anchor.id) } }) {
                                Icon(Icons.Rounded.DeleteOutline, contentDescription = "Delete icon position", tint = colors.error)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ActivityTab(runtime: AegiraRuntime, entries: List<ActivityEntry>) {
    val scope = rememberCoroutineScope()
    val colors = LocalAegiraColors.current
    val fmt = remember { SimpleDateFormat("dd MMM · HH:mm", Locale.getDefault()) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            SectionCard {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Activity & Errors", style = MaterialTheme.typography.headlineMedium)
                        Text(
                            "Never stores message contents or passcodes. Shows every error in 2 clear lines.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.mutedText
                        )
                    }
                    if (entries.isNotEmpty()) {
                        TextButton(onClick = { scope.launch { runtime.vault.clearActivity() } }) {
                            Text("Clear")
                        }
                    }
                }
            }
        }

        if (entries.isEmpty()) {
            item {
                SectionCard {
                    Text(
                        "No activity yet. Run a Safe Test on the Shield tab to see how AEGIRA logs plans and errors.",
                        style = MaterialTheme.typography.bodyLarge,
                        color = colors.mutedText
                    )
                }
            }
        }

        items(entries, key = { it.id }) { entry ->
            SectionCard {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(entry.contactLabel, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                    Text(fmt.format(Date(entry.timestampEpochMs)), style = MaterialTheme.typography.labelMedium, color = colors.mutedText)
                }
                Text(entry.planSummary, style = MaterialTheme.typography.bodyMedium)
                val (badgeLabel, fg, bg) = when (entry.outcome) {
                    ActivityOutcome.SUCCEEDED -> Triple("Done · ${entry.stepsCompleted}/${entry.totalSteps}", colors.safe, colors.safeContainer)
                    ActivityOutcome.SKIPPED_USER_ACTIVE -> Triple("Skipped · You were active", colors.warning, colors.warningContainer)
                    ActivityOutcome.BLOCKED_SAFETY -> Triple("Blocked for safety", colors.error, colors.errorContainer)
                    ActivityOutcome.STOPPED_ERROR -> Triple("Stopped · ${entry.stepsCompleted}/${entry.totalSteps}", colors.error, colors.errorContainer)
                }
                StatusPill(badgeLabel, fg, bg)
                entry.error?.let { TwoLineErrorCard(error = it) }
            }
        }
    }
}

private fun capabilityLabel(capability: ContactCapability): String = when (capability) {
    ContactCapability.READ_PHONE_STATUS -> "Read phone status"
    ContactCapability.SHARE_LOCATION -> "Share location"
    ContactCapability.TOGGLE_FLASHLIGHT -> "Toggle flashlight"
    ContactCapability.TOGGLE_MOBILE_DATA -> "Toggle mobile data"
    ContactCapability.OPEN_APPLICATIONS -> "Open applications"
    ContactCapability.NAVIGATE_APPLICATIONS -> "Navigate applications"
    ContactCapability.SEARCH_CONTACTS -> "Search contacts"
    ContactCapability.INITIATE_CALLS -> "Initiate calls"
    ContactCapability.SEND_MESSAGES -> "Send messages"
    ContactCapability.EMERGENCY_ACCESS -> "Emergency access (locked)"
}

private fun capabilityDescription(capability: ContactCapability): String = when (capability) {
    ContactCapability.READ_PHONE_STATUS -> "Battery, charging, lock state, idle time (no GPS)"
    ContactCapability.SHARE_LOCATION -> "Last-known GPS coordinates"
    ContactCapability.TOGGLE_FLASHLIGHT -> "Turn rear torch ON or OFF"
    ContactCapability.TOGGLE_MOBILE_DATA -> "Toggle Mobile Data in Quick Settings"
    ContactCapability.OPEN_APPLICATIONS -> "Open non-blocked apps"
    ContactCapability.NAVIGATE_APPLICATIONS -> "Multi-step screen navigation"
    ContactCapability.SEARCH_CONTACTS -> "Search contacts in Phone app"
    ContactCapability.INITIATE_CALLS -> "Place calls to found contacts"
    ContactCapability.SEND_MESSAGES -> "Send authorized status, location, and safe failure replies (requires Global Messaging skill)"
    ContactCapability.EMERGENCY_ACCESS -> "Run permitted locked-device actions (requires code word; never unlocks phone)"
}

private fun queryFileName(context: android.content.Context, uri: Uri): String? =
    context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
        if (cursor.moveToFirst()) cursor.getString(0) else null
    }

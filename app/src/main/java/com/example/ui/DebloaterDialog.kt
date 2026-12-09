package com.example.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Android
import androidx.compose.ui.layout.ContentScale
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.FolderDelete
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.example.R
import com.example.fwtool.DebloatAppItem
import com.example.fwtool.DebloatRisk
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.RiskCautionBgDark
import com.example.ui.theme.RiskCautionBgLight
import com.example.ui.theme.RiskCautionFgDark
import com.example.ui.theme.RiskCautionFgLight
import com.example.ui.theme.RiskCriticalBgDark
import com.example.ui.theme.RiskCriticalBgLight
import com.example.ui.theme.RiskCriticalFgDark
import com.example.ui.theme.RiskCriticalFgLight
import com.example.ui.theme.RiskSafeBgDark
import com.example.ui.theme.RiskSafeBgLight
import com.example.ui.theme.RiskSafeFgDark
import com.example.ui.theme.RiskSafeFgLight
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DebloaterDialog(
    state: DebloaterState,
    isDarkTheme: Boolean,
    onSelectFilter: (DebloatRisk?) -> Unit,
    onToggleAppSelected: (DebloatAppItem) -> Unit,
    onUnlockCriticalApp: (DebloatAppItem) -> Unit,
    onSelectAllSafe: () -> Unit,
    onClearSelection: () -> Unit,
    onCopyPackageName: (String) -> Unit,
    onOpenInApkEditor: (DebloatAppItem) -> Unit,
    onLaunchApkChain: (DebloatAppItem) -> Unit = {},
    disabledAppsCount: Int = 0,
    onOpenDisabledJournal: () -> Unit = {},
    onSafeDisableApp: (DebloatAppItem) -> Unit = {},
    onExportTerminalSh: () -> Unit,
    onExportManualGuideTxt: () -> Unit,
    onExportRemovalPathsTxt: () -> Unit,
    onDismiss: () -> Unit
) {
    var pendingCriticalUnlock by remember { mutableStateOf<DebloatAppItem?>(null) }
    var searchQuery by remember { mutableStateOf("") }

    BackHandler(enabled = !state.isScanning) { onDismiss() }

    val counts = remember(state.apps) {
        state.apps.groupingBy { it.risk }.eachCount()
    }
    val filteredApps = remember(state.apps, state.selectedFilter, searchQuery) {
        val q = searchQuery.trim().lowercase(Locale.US)
        state.apps.filter { app ->
            val filterOk = state.selectedFilter == null || app.risk == state.selectedFilter
            val searchOk = q.isEmpty() ||
                app.displayTitle.lowercase(Locale.US).contains(q) ||
                app.appName.lowercase(Locale.US).contains(q) ||
                app.packageName.lowercase(Locale.US).contains(q) ||
                app.description.lowercase(Locale.US).contains(q) ||
                app.ext4Entry.fullPath.lowercase(Locale.US).contains(q)
            filterOk && searchOk
        }
    }

    val selectedApps = remember(state.apps, state.selectedPaths) {
        state.apps.filter { it.ext4Entry.fullPath in state.selectedPaths }
    }
    val freedMb = remember(selectedApps) {
        selectedApps.sumOf { it.sizeBytes } / (1024.0 * 1024.0)
    }

    Dialog(
        onDismissRequest = { if (!state.isScanning) onDismiss() },
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Scaffold(
            contentWindowInsets = WindowInsets.safeDrawing,
            containerColor = MaterialTheme.colorScheme.background,
            topBar = {
                TopAppBar(
                    colors = TopAppBarDefaults.topAppBarColors(
                        containerColor = MaterialTheme.colorScheme.surface,
                        titleContentColor = MaterialTheme.colorScheme.onSurface
                    ),
                    navigationIcon = {
                        IconButton(
                            onClick = onDismiss,
                            enabled = !state.isScanning,
                            modifier = Modifier.testTag("debloat_back_button")
                        ) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                                contentDescription = stringResource(R.string.action_back)
                            )
                        }
                    },
                    title = {
                        Column {
                            Text(
                                text = stringResource(R.string.debloat_title),
                                style = MaterialTheme.typography.titleMedium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = "${state.imgTitle} • найдено APK: ${state.apps.size}",
                                fontFamily = JetBrainsMonoFontFamily,
                                fontSize = 11.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    },
                    actions = {
                        TextButton(
                            onClick = onOpenDisabledJournal,
                            enabled = !state.isScanning,
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("debloat_disabled_journal_button")
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Block,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(modifier = Modifier.width(4.dp))
                            Text(
                                text = "Отключённые ($disabledAppsCount)",
                                fontSize = 11.5.sp,
                                maxLines = 1
                            )
                        }
                        IconButton(
                            onClick = onDismiss,
                            enabled = !state.isScanning,
                            modifier = Modifier.testTag("debloat_close_button")
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Close,
                                contentDescription = stringResource(R.string.action_close)
                            )
                        }
                    }
                )
            }
        ) { innerPadding ->
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                when {
                    state.isScanning -> {
                        Box(
                            modifier = Modifier
                                .fillMaxSize()
                                .padding(24.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Column(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.spacedBy(12.dp)
                            ) {
                                CircularProgressIndicator()
                                Text(
                                    text = state.progressMessage ?: "Сканирование системных APK…",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                val p = state.progress
                                if (p != null) {
                                    LinearProgressIndicator(
                                        progress = { p.coerceIn(0f, 1f) },
                                        modifier = Modifier.fillMaxWidth()
                                    )
                                } else {
                                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                                }
                            }
                        }
                    }

                    state.error != null -> {
                        Box(
                            modifier = Modifier
                                .fillMaxSize()
                                .padding(20.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = state.error,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.error
                            )
                        }
                    }

                    else -> {
                        // Фильтры + Поиск
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 14.dp, vertical = 8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                FilterChip(
                                    selected = state.selectedFilter == null,
                                    onClick = { onSelectFilter(null) },
                                    label = { Text("${stringResource(R.string.filter_all)} (${state.apps.size})") },
                                    modifier = Modifier.testTag("debloat_filter_all")
                                )

                                DebloatRisk.entries.forEach { risk ->
                                    val count = counts[risk] ?: 0
                                    val style = debloatRiskStyle(risk, isDarkTheme)
                                    val selected = state.selectedFilter == risk
                                    val emoji = when (risk) {
                                        DebloatRisk.SAFE -> "🟢"
                                        DebloatRisk.CAUTION -> "🟡"
                                        DebloatRisk.CRITICAL -> "🔴"
                                    }
                                    FilterChip(
                                        selected = selected,
                                        onClick = { onSelectFilter(if (selected) null else risk) },
                                        label = { Text("$emoji ${risk.shortLabel} ($count)") },
                                        colors = FilterChipDefaults.filterChipColors(
                                            selectedContainerColor = style.bg,
                                            selectedLabelColor = style.fg
                                        ),
                                        modifier = Modifier.testTag("debloat_filter_${risk.name.lowercase(Locale.US)}")
                                    )
                                }
                            }

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                OutlinedTextField(
                                    value = searchQuery,
                                    onValueChange = { searchQuery = it },
                                    placeholder = { Text("Поиск по названию, packageName или пути…") },
                                    leadingIcon = {
                                        Icon(
                                            imageVector = Icons.Rounded.Search,
                                            contentDescription = null,
                                            modifier = Modifier.size(18.dp)
                                        )
                                    },
                                    singleLine = true,
                                    modifier = Modifier
                                        .weight(1f)
                                        .testTag("debloat_search_field")
                                )
                                TextButton(
                                    onClick = {
                                        if (selectedApps.isEmpty()) onSelectAllSafe() else onClearSelection()
                                    },
                                    modifier = Modifier.heightIn(min = 48.dp)
                                ) {
                                    Text(
                                        text = if (selectedApps.isEmpty()) "Все 🟢" else "Сброс",
                                        fontSize = 12.sp
                                    )
                                }
                            }
                        }

                        if (filteredApps.isEmpty()) {
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .weight(1f),
                                contentAlignment = Alignment.Center
                            ) {
                                Text(
                                    text = "В этой категории APK не найдены",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        } else {
                            LazyColumn(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .weight(1f)
                                    .padding(horizontal = 14.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                itemsIndexed(
                                    items = filteredApps,
                                    key = { idx, item -> "${item.ext4Entry.fullPath}_$idx" }
                                ) { index, app ->
                                    val isSelected = app.ext4Entry.fullPath in state.selectedPaths
                                    val isCriticalLocked = app.risk == DebloatRisk.CRITICAL &&
                                        app.ext4Entry.fullPath !in state.unlockedCriticalPaths

                                    DebloatAppCard(
                                        app = app,
                                        index = index,
                                        isDarkTheme = isDarkTheme,
                                        isSelected = isSelected,
                                        isCriticalLocked = isCriticalLocked,
                                        onToggleCheckbox = {
                                            if (isCriticalLocked) {
                                                pendingCriticalUnlock = app
                                            } else {
                                                onToggleAppSelected(app)
                                            }
                                        },
                                        onCopyPackageName = { onCopyPackageName(app.packageName) },
                                        onOpenInApkEditor = { onOpenInApkEditor(app) },
                                        onLaunchApkChain = { onLaunchApkChain(app) },
                                        onSafeDisable = { onSafeDisableApp(app) }
                                    )
                                }
                                item { Spacer(modifier = Modifier.size(8.dp)) }
                            }
                        }

                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                        // Нижняя панель действий для выбранных программ (БЕЗ ADB)
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(MaterialTheme.colorScheme.surfaceContainerLow)
                                .padding(horizontal = 14.dp, vertical = 10.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = "Выбрано: ${selectedApps.size} • Освободит: ${String.format(Locale.US, "%.2f МБ", freedMb)}",
                                    style = MaterialTheme.typography.labelLarge,
                                    fontWeight = FontWeight.Bold,
                                    color = if (selectedApps.isNotEmpty()) MaterialTheme.colorScheme.primary
                                    else MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }

                            Button(
                                onClick = onExportTerminalSh,
                                enabled = selectedApps.isNotEmpty(),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 48.dp)
                                    .testTag("debloat_export_sh_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Terminal,
                                    contentDescription = null,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(
                                    text = stringResource(R.string.debloat_export_sh),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                FilledTonalButton(
                                    onClick = onExportManualGuideTxt,
                                    enabled = selectedApps.isNotEmpty(),
                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 8.dp),
                                    modifier = Modifier
                                        .weight(1f)
                                        .heightIn(min = 48.dp)
                                        .testTag("debloat_export_manual_button")
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.Description,
                                        contentDescription = null,
                                        modifier = Modifier.size(16.dp)
                                    )
                                    Spacer(modifier = Modifier.width(4.dp))
                                    Text(
                                        text = stringResource(R.string.debloat_export_manual),
                                        fontSize = 11.sp,
                                        maxLines = 2,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }

                                OutlinedButton(
                                    onClick = onExportRemovalPathsTxt,
                                    enabled = selectedApps.isNotEmpty(),
                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 8.dp),
                                    modifier = Modifier
                                        .weight(1f)
                                        .heightIn(min = 48.dp)
                                        .testTag("debloat_export_paths_button")
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.FolderDelete,
                                        contentDescription = null,
                                        modifier = Modifier.size(16.dp)
                                    )
                                    Spacer(modifier = Modifier.width(4.dp))
                                    Text(
                                        text = stringResource(R.string.debloat_export_paths),
                                        fontSize = 11.sp,
                                        maxLines = 2,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    pendingCriticalUnlock?.let { critApp ->
        AlertDialog(
            onDismissRequest = { pendingCriticalUnlock = null },
            icon = {
                Icon(
                    imageVector = Icons.Rounded.WarningAmber,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.error
                )
            },
            title = { Text("Критичный компонент системы!") },
            text = {
                Text(
                    text = "Приложение «${critApp.appName}» (${critApp.packageName}) отмечено как критически важное. " +
                        "Его отключение или удаление может вызвать сбой интерфейса или циклическую перезагрузку ГУ. Разблокировать выбор?",
                    style = MaterialTheme.typography.bodyMedium
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        pendingCriticalUnlock = null
                        onUnlockCriticalApp(critApp)
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError
                    )
                ) {
                    Text("Разблокировать и выбрать")
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingCriticalUnlock = null }) {
                    Text(stringResource(R.string.action_cancel))
                }
            }
        )
    }
}

@Composable
private fun DebloatAppCard(
    app: DebloatAppItem,
    index: Int,
    isDarkTheme: Boolean,
    isSelected: Boolean,
    isCriticalLocked: Boolean,
    onToggleCheckbox: () -> Unit,
    onCopyPackageName: () -> Unit,
    onOpenInApkEditor: () -> Unit,
    onLaunchApkChain: () -> Unit,
    onSafeDisable: () -> Unit
) {
    val badge = debloatRiskStyle(app.risk, isDarkTheme)

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("debloat_app_card_$index"),
        shape = MaterialTheme.shapes.medium,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(
            width = if (isSelected) 1.5.dp else 1.dp,
            color = if (isSelected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outlineVariant
        )
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = badge.bg
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(5.dp)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(7.dp)
                                    .clip(CircleShape)
                                    .background(badge.dot)
                            )
                            Text(
                                text = app.risk.badgeLabel,
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = badge.fg
                            )
                        }
                    }

                    if (app.ext4Entry.isBak) {
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = MaterialTheme.colorScheme.errorContainer
                        ) {
                            Text(
                                text = "ОТКЛЮЧЕНО (.bak)",
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.onErrorContainer,
                                modifier = Modifier.padding(horizontal = 7.dp, vertical = 4.dp)
                            )
                        }
                    }
                }

                Text(
                    text = String.format(Locale.US, "%.2f МБ", app.sizeMb),
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 11.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.primary
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(48.dp)
                        .testTag("debloat_checkbox_$index"),
                    contentAlignment = Alignment.Center
                ) {
                    if (isCriticalLocked) {
                        IconButton(onClick = onToggleCheckbox) {
                            Icon(
                                imageVector = Icons.Rounded.Lock,
                                contentDescription = "Разблокировать критичный компонент",
                                tint = MaterialTheme.colorScheme.error,
                                modifier = Modifier.size(20.dp)
                            )
                        }
                    } else {
                        Checkbox(
                            checked = isSelected,
                            onCheckedChange = { onToggleCheckbox() }
                        )
                    }
                }

                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    modifier = Modifier.size(48.dp)
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        if (app.icon != null) {
                            Image(
                                bitmap = app.icon,
                                contentDescription = app.displayTitle,
                                contentScale = ContentScale.Fit,
                                modifier = Modifier
                                    .size(42.dp)
                                    .clip(RoundedCornerShape(10.dp))
                            )
                        } else {
                            Icon(
                                imageVector = Icons.Rounded.Android,
                                contentDescription = app.displayTitle,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(26.dp)
                            )
                        }
                    }
                }

                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        text = app.displayTitle.ifBlank { app.appName },
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = app.packageName,
                        fontFamily = JetBrainsMonoFontFamily,
                        fontSize = 11.5.sp,
                        color = MaterialTheme.colorScheme.primary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = app.ext4Entry.fullPath,
                        fontFamily = JetBrainsMonoFontFamily,
                        fontSize = 10.5.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            val summaryDesc = app.description.ifBlank { app.explanation }
            Text(
                text = summaryDesc,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            if (app.description.isNotBlank() && app.description != app.explanation) {
                Text(
                    text = app.explanation,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(
                    onClick = onCopyPackageName,
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp),
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = 48.dp)
                        .testTag("debloat_copy_pkg_$index")
                ) {
                    Icon(
                        imageVector = Icons.Rounded.ContentCopy,
                        contentDescription = null,
                        modifier = Modifier.size(15.dp)
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(
                        text = stringResource(R.string.debloat_copy_pkg),
                        fontSize = 11.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                FilledTonalButton(
                    onClick = onOpenInApkEditor,
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp),
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = 48.dp)
                        .testTag("debloat_open_apk_$index")
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Android,
                        contentDescription = null,
                        modifier = Modifier.size(15.dp)
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(
                        text = stringResource(R.string.debloat_open_apk),
                        fontSize = 11.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Button(
                    onClick = onLaunchApkChain,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = 48.dp)
                        .testTag("debloat_launch_chain_$index")
                ) {
                    Icon(
                        imageVector = Icons.Rounded.PlayArrow,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(
                        text = "Цепочка",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                FilledTonalButton(
                    onClick = onSafeDisable,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                    modifier = Modifier
                        .weight(1.25f)
                        .heightIn(min = 48.dp)
                        .testTag("debloat_safe_disable_$index")
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Block,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = stringResource(R.string.safe_disable_button),
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
    }
}

private fun debloatRiskStyle(risk: DebloatRisk, darkTheme: Boolean): RiskBadgeStyle = when (risk) {
    DebloatRisk.SAFE -> RiskBadgeStyle(
        dot = Color(0xFF22C55E),
        bg = if (darkTheme) RiskSafeBgDark else RiskSafeBgLight,
        fg = if (darkTheme) RiskSafeFgDark else RiskSafeFgLight
    )
    DebloatRisk.CAUTION -> RiskBadgeStyle(
        dot = Color(0xFFF59E0B),
        bg = if (darkTheme) RiskCautionBgDark else RiskCautionBgLight,
        fg = if (darkTheme) RiskCautionFgDark else RiskCautionFgLight
    )
    DebloatRisk.CRITICAL -> RiskBadgeStyle(
        dot = Color(0xFFEF4444),
        bg = if (darkTheme) RiskCriticalBgDark else RiskCriticalBgLight,
        fg = if (darkTheme) RiskCriticalFgDark else RiskCriticalFgLight
    )
}

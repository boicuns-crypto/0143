package com.example.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.Article
import androidx.compose.material.icons.rounded.AcUnit
import androidx.compose.material.icons.rounded.Android
import androidx.compose.material.icons.rounded.CleaningServices
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.DeveloperBoard
import androidx.compose.material.icons.rounded.DirectionsCar
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.FolderZip
import androidx.compose.material.icons.rounded.Image
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.UploadFile
import androidx.compose.material.icons.rounded.FileDownload
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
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
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.example.R
import com.example.fwtool.BatchImportResult
import com.example.fwtool.BootImgHeaderInfo
import com.example.fwtool.Ext4Entry
import com.example.fwtool.Ext4Superblock
import com.example.fwtool.RamdiskCpioEntry
import com.example.ui.theme.JetBrainsMonoFontFamily
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ImgViewerDialog(
    state: ImgViewerState,
    onNavigateExt4Path: (String) -> Unit,
    onNavigateExt4Up: () -> Unit,
    onToggleFindAllApks: () -> Unit,
    onOpenDebloater: () -> Unit,
    onOpenClimateFinder: () -> Unit = {},
    onOpenMcuCanFinder: () -> Unit = {},
    onOpenAssistants: () -> Unit = {},
    onBatchExportAudit: () -> Unit = {},
    onBatchImportAudit: () -> Unit = {},
    onCloseBatchImportResult: () -> Unit = {},
    onOpenExt4Entry: (Ext4Entry) -> Unit,
    onEditExt4Apk: (Ext4Entry) -> Unit,
    onExportExt4Entry: (Ext4Entry) -> Unit,
    onExportBootKernel: () -> Unit,
    onExportBootRamdisk: () -> Unit,
    onLoadBootRamdiskEntries: () -> Unit,
    onOpenRamdiskEntry: (RamdiskCpioEntry) -> Unit,
    onExportRamdiskEntry: (RamdiskCpioEntry) -> Unit,
    onSavePatchedImg: () -> Unit = {},
    onAutoRepackBin: () -> Unit = {},
    onCopyText: (String) -> Unit,
    onCloseTextPreview: () -> Unit,
    onCloseImagePreview: () -> Unit,
    onCloseBootAnimPreview: () -> Unit,
    onDismiss: () -> Unit
) {
    val canNavigateBackExt4 = state.ext4Superblock != null &&
        (state.showingAllApks || state.ext4CurrentPath != "/")
    val anyBusy = state.isLoading || state.isActionBusy || state.batchAuditBusy

    BackHandler(enabled = !anyBusy) {
        if (canNavigateBackExt4) {
            if (state.showingAllApks) onToggleFindAllApks() else onNavigateExt4Up()
        } else {
            onDismiss()
        }
    }

    Dialog(
        onDismissRequest = { if (!anyBusy) onDismiss() },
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
                            onClick = {
                                if (canNavigateBackExt4) {
                                    if (state.showingAllApks) onToggleFindAllApks() else onNavigateExt4Up()
                                } else {
                                    onDismiss()
                                }
                            },
                            enabled = !anyBusy,
                            modifier = Modifier.testTag("img_viewer_back_button")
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
                                text = stringResource(R.string.img_viewer_title),
                                style = MaterialTheme.typography.titleMedium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = state.title,
                                fontFamily = JetBrainsMonoFontFamily,
                                fontSize = 11.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    },
                    actions = {
                        IconButton(
                            onClick = onDismiss,
                            enabled = !anyBusy,
                            modifier = Modifier.testTag("img_viewer_close_button")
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
                if (anyBusy) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(MaterialTheme.colorScheme.surface)
                            .padding(horizontal = 16.dp, vertical = 6.dp)
                            .testTag("img_viewer_progress_banner"),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        val activeMsg = if (state.batchAuditBusy) state.batchAuditMessage else state.busyMessage
                        activeMsg?.let { msg ->
                            Text(
                                text = msg,
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.primary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        val pct = if (state.batchAuditBusy) state.batchAuditProgress else null
                        if (pct != null) {
                            LinearProgressIndicator(
                                progress = { pct.coerceIn(0f, 1f) },
                                modifier = Modifier.fillMaxWidth()
                            )
                        } else {
                            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                        }
                    }
                }

                when {
                    state.isLoading && state.ext4Superblock == null && state.bootHeader == null -> {
                        Box(
                            modifier = Modifier.fillMaxSize(),
                            contentAlignment = Alignment.Center
                        ) {
                            CircularProgressIndicator()
                        }
                    }

                    state.error != null && state.ext4Superblock == null && state.bootHeader == null -> {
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

                    state.ext4Superblock != null -> {
                        Ext4ExplorerContent(
                            state = state,
                            superblock = state.ext4Superblock,
                            onNavigatePath = onNavigateExt4Path,
                            onNavigateUp = onNavigateExt4Up,
                            onToggleFindAllApks = onToggleFindAllApks,
                            onOpenDebloater = onOpenDebloater,
                            onOpenClimateFinder = onOpenClimateFinder,
                            onOpenMcuCanFinder = onOpenMcuCanFinder,
                            onOpenAssistants = onOpenAssistants,
                            onBatchExportAudit = onBatchExportAudit,
                            onBatchImportAudit = onBatchImportAudit,
                            onOpenEntry = onOpenExt4Entry,
                            onEditApk = onEditExt4Apk,
                            onExportEntry = onExportExt4Entry,
                            onSavePatchedImg = onSavePatchedImg,
                            onAutoRepackBin = onAutoRepackBin
                        )
                    }

                    state.bootHeader != null -> {
                        AndroidBootContent(
                            state = state,
                            header = state.bootHeader,
                            onExportKernel = onExportBootKernel,
                            onExportRamdisk = onExportBootRamdisk,
                            onLoadRamdisk = onLoadBootRamdiskEntries,
                            onOpenRamdiskEntry = onOpenRamdiskEntry,
                            onExportRamdiskEntry = onExportRamdiskEntry
                        )
                    }
                }
            }
        }
    }

    state.textPreview?.let { txt ->
        ImgTextPreviewDialog(
            state = txt,
            onCopyText = onCopyText,
            onDismiss = onCloseTextPreview
        )
    }

    state.imagePreview?.let { img ->
        ImgImagePreviewDialog(
            state = img,
            onExport = { img.ext4Entry?.let(onExportExt4Entry) },
            onDismiss = onCloseImagePreview
        )
    }

    state.bootAnimPreview?.let { anim ->
        ImgBootAnimationPreviewDialog(
            state = anim,
            onCopyDesc = { onCopyText(anim.descText) },
            onExport = { onExportExt4Entry(anim.entry) },
            onDismiss = onCloseBootAnimPreview
        )
    }

    state.batchImportResult?.let { report ->
        BatchImportResultDialog(
            result = report,
            onCopyReport = {
                onCopyText(report.logLines.joinToString("\n"))
            },
            onDismiss = onCloseBatchImportResult
        )
    }
}

@Composable
private fun Ext4ExplorerContent(
    state: ImgViewerState,
    superblock: Ext4Superblock,
    onNavigatePath: (String) -> Unit,
    onNavigateUp: () -> Unit,
    onToggleFindAllApks: () -> Unit,
    onOpenDebloater: () -> Unit,
    onOpenClimateFinder: () -> Unit,
    onOpenMcuCanFinder: () -> Unit,
    onOpenAssistants: () -> Unit,
    onBatchExportAudit: () -> Unit,
    onBatchImportAudit: () -> Unit,
    onOpenEntry: (Ext4Entry) -> Unit,
    onEditApk: (Ext4Entry) -> Unit,
    onExportEntry: (Ext4Entry) -> Unit,
    onSavePatchedImg: () -> Unit,
    onAutoRepackBin: () -> Unit
) {
    var searchQuery by remember(state.ext4CurrentPath, state.showingAllApks) { mutableStateOf("") }
    val sourceItems = if (state.showingAllApks) state.allFoundApks else state.ext4Entries
    val filteredItems = remember(sourceItems, searchQuery) {
        val q = searchQuery.trim().lowercase(Locale.US)
        if (q.isEmpty()) sourceItems
        else sourceItems.filter {
            it.name.lowercase(Locale.US).contains(q) || it.fullPath.lowercase(Locale.US).contains(q)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        // Сводка EXT4
        Card(
            modifier = Modifier
                .fillMaxWidth()
                .testTag("ext4_summary_card"),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
        ) {
            Column(
                modifier = Modifier.padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                val vol = superblock.volumeName.ifBlank { "EXT4" }
                Text(
                    text = "Файловая система EXT4 ($vol)",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "Блок: ${superblock.blockSize} Б • Блоков: ${superblock.totalBlocks} • " +
                        "Размер: ${formatByteSize(superblock.imageSizeBytes)}",
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 11.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        // Кнопки быстрого анализа: «Найти все APK» и «Анализ программ (Debloat)»
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            FilledTonalButton(
                onClick = onToggleFindAllApks,
                enabled = !state.isActionBusy,
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                modifier = Modifier
                    .weight(1f)
                    .heightIn(min = 48.dp)
                    .testTag("ext4_find_apks_button")
            ) {
                Icon(
                    imageVector = Icons.Rounded.Android,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = if (state.showingAllApks) "К папкам" else stringResource(R.string.img_ext4_find_apks),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    fontSize = 12.sp
                )
            }

            Button(
                onClick = onOpenDebloater,
                enabled = !state.isActionBusy && !state.batchAuditBusy,
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                modifier = Modifier
                    .weight(1.2f)
                    .heightIn(min = 48.dp)
                    .testTag("ext4_debloat_button")
            ) {
                Icon(
                    imageVector = Icons.Rounded.CleaningServices,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = stringResource(R.string.img_ext4_debloat),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    fontSize = 12.sp
                )
            }
        }

        // Пакетный экспорт и импорт (Аудит + Перевод всей прошивки)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            FilledTonalButton(
                onClick = onBatchExportAudit,
                enabled = !state.isActionBusy && !state.batchAuditBusy,
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                modifier = Modifier
                    .weight(1.35f)
                    .heightIn(min = 48.dp)
                    .testTag("ext4_batch_export_button")
            ) {
                Icon(
                    imageVector = Icons.Rounded.FileDownload,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = stringResource(R.string.img_ext4_batch_export),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    fontSize = 11.5.sp
                )
            }

            OutlinedButton(
                onClick = onBatchImportAudit,
                enabled = !state.isActionBusy && !state.batchAuditBusy,
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                modifier = Modifier
                    .weight(0.95f)
                    .heightIn(min = 48.dp)
                    .testTag("ext4_batch_import_button")
            ) {
                Icon(
                    imageVector = Icons.Rounded.UploadFile,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = stringResource(R.string.img_ext4_batch_import),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    fontSize = 11.5.sp
                )
            }
        }

        // Автопоиск климата (HVAC) + Автопроверка MCU / CAN
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            FilledTonalButton(
                onClick = onOpenClimateFinder,
                enabled = !state.isActionBusy && !state.batchAuditBusy,
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                modifier = Modifier
                    .weight(1f)
                    .heightIn(min = 48.dp)
                    .testTag("ext4_find_climate_button")
            ) {
                Icon(
                    imageVector = Icons.Rounded.AcUnit,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = "Климат (HVAC)",
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    fontSize = 11.5.sp,
                    fontWeight = FontWeight.Medium
                )
            }

            FilledTonalButton(
                onClick = onOpenMcuCanFinder,
                enabled = !state.isActionBusy && !state.batchAuditBusy,
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                modifier = Modifier
                    .weight(1f)
                    .heightIn(min = 48.dp)
                    .testTag("ext4_find_mcu_can_button")
            ) {
                Icon(
                    imageVector = Icons.Rounded.DeveloperBoard,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = stringResource(R.string.img_ext4_find_mcu_can),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    fontSize = 11.5.sp,
                    fontWeight = FontWeight.Medium
                )
            }
        }

        // Переход в раздел «Ассистенты» (ADAS / Климат / CAN / MCU)
        Button(
            onClick = onOpenAssistants,
            enabled = !state.isActionBusy && !state.batchAuditBusy,
            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp)
                .testTag("ext4_assistants_button")
        ) {
            Icon(
                imageVector = Icons.Rounded.DirectionsCar,
                contentDescription = null,
                modifier = Modifier.size(18.dp)
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = stringResource(R.string.img_ext4_assistants),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold
            )
        }

        // Хлебные крошки пути + кнопка Вверх
        if (!state.showingAllApks) {
            val segments = remember(state.ext4CurrentPath) {
                if (state.ext4CurrentPath == "/") emptyList()
                else state.ext4CurrentPath.trim('/').split('/').filter { it.isNotEmpty() }
            }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                if (state.ext4CurrentPath != "/") {
                    OutlinedButton(
                        onClick = onNavigateUp,
                        enabled = !state.isActionBusy,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .testTag("ext4_up_button")
                    ) {
                        Text("..", fontFamily = JetBrainsMonoFontFamily, fontWeight = FontWeight.Bold)
                    }
                }
                FilterChip(
                    selected = state.ext4CurrentPath == "/",
                    onClick = { onNavigatePath("/") },
                    label = { Text("/", fontFamily = JetBrainsMonoFontFamily) }
                )
                var acc = ""
                segments.forEach { seg ->
                    acc += "/$seg"
                    val targetPath = acc
                    Text("/", color = MaterialTheme.colorScheme.onSurfaceVariant)
                    FilterChip(
                        selected = state.ext4CurrentPath == targetPath,
                        onClick = { onNavigatePath(targetPath) },
                        label = { Text(seg, fontFamily = JetBrainsMonoFontFamily, fontSize = 11.5.sp) }
                    )
                }
            }

            if (state.ext4QuickPaths.isNotEmpty()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    state.ext4QuickPaths.forEach { quickPath ->
                        FilterChip(
                            selected = state.ext4CurrentPath == quickPath,
                            onClick = {
                                if (quickPath.endsWith("build.prop")) {
                                    onNavigatePath(quickPath.substringBeforeLast('/').ifEmpty { "/" })
                                } else {
                                    onNavigatePath(quickPath)
                                }
                            },
                            label = {
                                Text(
                                    text = quickPath,
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 11.sp
                                )
                            }
                        )
                    }
                }
            }
        }

        OutlinedTextField(
            value = searchQuery,
            onValueChange = { searchQuery = it },
            placeholder = {
                Text(
                    if (state.showingAllApks) "Поиск среди найденных APK…" else "Поиск в текущей папке…"
                )
            },
            leadingIcon = {
                Icon(
                    imageVector = Icons.Rounded.Search,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
            },
            singleLine = true,
            modifier = Modifier
                .fillMaxWidth()
                .testTag("ext4_search_field")
        )

        if (state.error != null) {
            Text(
                text = state.error,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error
            )
        }

        if (filteredItems.isEmpty()) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = if (state.showingAllApks) "APK-файлы в образе не найдены" else "Папка пуста или совпадений нет",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                itemsIndexed(
                    items = filteredItems,
                    key = { idx, item -> "${item.fullPath}_$idx" }
                ) { index, entry ->
                    Ext4EntryCard(
                        entry = entry,
                        index = index,
                        showFullPath = state.showingAllApks,
                        isBusy = state.isActionBusy,
                        onOpen = { onOpenEntry(entry) },
                        onEditApk = { onEditApk(entry) },
                        onExport = { onExportEntry(entry) }
                    )
                }
            }
        }

        if (state.patchedEntries.isNotEmpty()) {
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                shape = MaterialTheme.shapes.medium,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.45f)),
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("ext4_patched_bottom_bar")
            ) {
                Column(
                    modifier = Modifier.padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = stringResource(R.string.img_patched_bar_title, state.patchedEntries.size),
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.primary
                    )
                    state.patchedEntries.lastOrNull()?.let { lastPatch ->
                        Text(
                            text = lastPatch.summary,
                            fontFamily = JetBrainsMonoFontFamily,
                            fontSize = 10.5.sp,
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
                            onClick = onSavePatchedImg,
                            enabled = !state.isActionBusy,
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                            modifier = Modifier
                                .weight(1f)
                                .heightIn(min = 48.dp)
                                .testTag("ext4_save_patched_img_button")
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Download,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = stringResource(R.string.img_save_patched_btn),
                                fontSize = 12.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }

                        Button(
                            onClick = onAutoRepackBin,
                            enabled = !state.isActionBusy,
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                            modifier = Modifier
                                .weight(1.35f)
                                .heightIn(min = 48.dp)
                                .testTag("ext4_auto_repack_bin_button")
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Memory,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = stringResource(R.string.img_auto_repack_bin_btn),
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun Ext4EntryCard(
    entry: Ext4Entry,
    index: Int,
    showFullPath: Boolean,
    isBusy: Boolean,
    onOpen: () -> Unit,
    onEditApk: () -> Unit,
    onExport: () -> Unit
) {
    val icon = when {
        entry.isDir -> Icons.Rounded.Folder
        entry.isSymlink -> Icons.Rounded.Link
        entry.isApkOrBak -> Icons.Rounded.Android
        entry.isImageCandidate -> Icons.Rounded.Image
        entry.isBootAnimationZip -> Icons.Rounded.FolderZip
        entry.isTextCandidate -> Icons.AutoMirrored.Rounded.Article
        else -> Icons.Rounded.Description
    }
    val iconTint = when {
        entry.isDir -> MaterialTheme.colorScheme.secondary
        entry.isBak -> MaterialTheme.colorScheme.error
        entry.isApk -> MaterialTheme.colorScheme.tertiary
        else -> MaterialTheme.colorScheme.primary
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(MaterialTheme.shapes.small)
            .background(MaterialTheme.colorScheme.surface)
            .clickable(enabled = !isBusy && !entry.isSymlink) {
                if (entry.isApkOrBak) onEditApk() else onOpen()
            }
            .padding(12.dp)
            .testTag("ext4_entry_$index"),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = iconTint,
                modifier = Modifier.size(22.dp)
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = if (showFullPath) entry.fullPath else entry.name,
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 12.sp,
                    fontWeight = if (entry.isDir || entry.isApkOrBak) FontWeight.SemiBold else FontWeight.Normal,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                val typeText = when {
                    entry.isDir -> "Папка"
                    entry.isSymlink -> "Симлинк"
                    entry.isBak -> "${formatByteSize(entry.size)} • ОТКЛЮЧЁН (.bak)"
                    else -> formatByteSize(entry.size)
                }
                Text(
                    text = "${entry.permissionsString} • $typeText",
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 10.5.sp,
                    color = if (entry.isBak) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        if (!entry.isDir && !entry.isSymlink) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                if (entry.isApkOrBak) {
                    FilledTonalButton(
                        onClick = onEditApk,
                        enabled = !isBusy,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = 48.dp)
                            .testTag("ext4_edit_apk_$index")
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Edit,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(if (entry.isBak) "Открыть (.bak)" else "Редактировать", fontSize = 12.sp)
                    }
                }
                OutlinedButton(
                    onClick = onExport,
                    enabled = !isBusy,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = 48.dp)
                        .testTag("ext4_export_entry_$index")
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Download,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(stringResource(R.string.parts_export), fontSize = 12.sp)
                }
            }
        }
    }
}

@Composable
private fun AndroidBootContent(
    state: ImgViewerState,
    header: BootImgHeaderInfo,
    onExportKernel: () -> Unit,
    onExportRamdisk: () -> Unit,
    onLoadRamdisk: () -> Unit,
    onOpenRamdiskEntry: (RamdiskCpioEntry) -> Unit,
    onExportRamdiskEntry: (RamdiskCpioEntry) -> Unit
) {
    var ramdiskQuery by remember { mutableStateOf("") }
    val filteredRamdisk = remember(state.ramdiskEntries, ramdiskQuery) {
        val q = ramdiskQuery.trim().lowercase(Locale.US)
        if (q.isEmpty()) state.ramdiskEntries
        else state.ramdiskEntries.filter { it.path.lowercase(Locale.US).contains(q) }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Card(
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("boot_header_card"),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Memory,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary
                        )
                        Text(
                            text = "Android Boot Image (v${header.headerVersion})",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    BootInfoLine("ОС / патч", header.osVersionLabel)
                    BootInfoLine("Page size", "${header.pageSize} Б")
                    BootInfoLine("Kernel", "${formatByteSize(header.kernelSize)} (0x%X)".format(Locale.US, header.kernelOffset))
                    BootInfoLine("Ramdisk", "${formatByteSize(header.ramdiskSize)} (0x%X)".format(Locale.US, header.ramdiskOffset))
                    if (header.secondSize > 0L) {
                        BootInfoLine("Second", formatByteSize(header.secondSize))
                    }
                    if (header.name.isNotBlank()) {
                        BootInfoLine("Name", header.name)
                    }
                    if (header.cmdline.isNotBlank()) {
                        BootInfoLine("cmdline", header.cmdline)
                    }
                }
            }
        }

        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(
                    onClick = onExportKernel,
                    enabled = !state.isActionBusy && header.kernelSize > 0L,
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = 48.dp)
                        .testTag("boot_export_kernel_button")
                ) {
                    Icon(Icons.Rounded.Download, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(stringResource(R.string.img_boot_export_kernel), fontSize = 11.5.sp, maxLines = 1)
                }
                OutlinedButton(
                    onClick = onExportRamdisk,
                    enabled = !state.isActionBusy && header.ramdiskSize > 0L,
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = 48.dp)
                        .testTag("boot_export_ramdisk_button")
                ) {
                    Icon(Icons.Rounded.Download, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(stringResource(R.string.img_boot_export_ramdisk), fontSize = 11.5.sp, maxLines = 1)
                }
            }
        }

        if (!state.ramdiskLoaded) {
            item {
                Button(
                    onClick = onLoadRamdisk,
                    enabled = !state.isActionBusy && header.ramdiskSize > 0L,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .testTag("boot_view_ramdisk_button")
                ) {
                    Icon(Icons.Rounded.FolderZip, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(stringResource(R.string.img_boot_view_ramdisk))
                }
            }
        } else {
            item {
                OutlinedTextField(
                    value = ramdiskQuery,
                    onValueChange = { ramdiskQuery = it },
                    placeholder = { Text("Поиск файлов в ramdisk (init.rc, default.prop…)") },
                    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, modifier = Modifier.size(18.dp)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            }
            if (filteredRamdisk.isEmpty()) {
                item {
                    Text(
                        text = "Файлы в ramdisk не найдены",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            } else {
                itemsIndexed(
                    items = filteredRamdisk,
                    key = { idx, item -> "${item.path}_$idx" }
                ) { index, cpio ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(MaterialTheme.shapes.small)
                            .background(MaterialTheme.colorScheme.surface)
                            .clickable(enabled = !state.isActionBusy && !cpio.isDir && !cpio.isSymlink) {
                                onOpenRamdiskEntry(cpio)
                            }
                            .padding(12.dp)
                            .testTag("boot_ramdisk_entry_$index"),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Icon(
                            imageVector = when {
                                cpio.isDir -> Icons.Rounded.Folder
                                cpio.isSymlink -> Icons.Rounded.Link
                                cpio.isTextCandidate -> Icons.AutoMirrored.Rounded.Article
                                else -> Icons.Rounded.Description
                            },
                            contentDescription = null,
                            tint = if (cpio.isDir) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(20.dp)
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = cpio.path,
                                fontFamily = JetBrainsMonoFontFamily,
                                fontSize = 11.5.sp,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = if (cpio.isDir) "Папка" else formatByteSize(cpio.size),
                                fontFamily = JetBrainsMonoFontFamily,
                                fontSize = 10.5.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        if (!cpio.isDir && !cpio.isSymlink) {
                            IconButton(
                                onClick = { onExportRamdiskEntry(cpio) },
                                enabled = !state.isActionBusy
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Download,
                                    contentDescription = stringResource(R.string.parts_export)
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun BootInfoLine(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.width(88.dp)
        )
        Text(
            text = value,
            fontFamily = JetBrainsMonoFontFamily,
            fontSize = 11.5.sp,
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.weight(1f)
        )
    }
}

@Composable
private fun ImgTextPreviewDialog(
    state: ImgTextPreviewState,
    onCopyText: (String) -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    text = state.title,
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 14.sp,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                if (state.isTruncated) {
                    Text(
                        text = "Показаны первые 512 КБ",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.secondary
                    )
                }
            }
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 140.dp, max = 320.dp)
                        .clip(MaterialTheme.shapes.small)
                        .background(MaterialTheme.colorScheme.background)
                        .verticalScroll(rememberScrollState())
                        .horizontalScroll(rememberScrollState())
                        .padding(10.dp)
                ) {
                    Text(
                        text = state.text.ifEmpty { "(Пустой файл)" },
                        fontFamily = JetBrainsMonoFontFamily,
                        fontSize = 11.5.sp,
                        lineHeight = 16.sp
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { onCopyText(state.text) }) {
                Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(modifier = Modifier.width(4.dp))
                Text(stringResource(R.string.zip_text_copy))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.action_close))
            }
        }
    )
}

@Composable
private fun ImgImagePreviewDialog(
    state: ImgImagePreviewState,
    onExport: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Column {
                Text(
                    text = state.title,
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 14.sp,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                if (state.width > 0 && state.height > 0) {
                    Text(
                        text = "${state.width} × ${state.height} px",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.secondary
                    )
                }
            }
        },
        text = {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 140.dp, max = 260.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(MaterialTheme.colorScheme.surfaceContainerHighest),
                contentAlignment = Alignment.Center
            ) {
                if (state.bitmap != null) {
                    Image(
                        bitmap = state.bitmap,
                        contentDescription = state.title,
                        contentScale = ContentScale.Fit,
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(12.dp)
                    )
                } else {
                    Text("Не удалось декодировать изображение")
                }
            }
        },
        confirmButton = {
            if (state.ext4Entry != null) {
                TextButton(onClick = onExport) {
                    Text(stringResource(R.string.parts_export))
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.action_close))
            }
        }
    )
}

@Composable
private fun ImgBootAnimationPreviewDialog(
    state: ImgBootAnimationPreviewState,
    onCopyDesc: () -> Unit,
    onExport: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(state.entry.name, fontFamily = JetBrainsMonoFontFamily, fontSize = 15.sp) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Кадров/записей: ${state.entries.size} • ${formatByteSize(state.entry.size)}",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary
                )
                if (state.descText.isNotBlank()) {
                    Text("desc.txt:", style = MaterialTheme.typography.labelSmall)
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(MaterialTheme.shapes.small)
                            .background(MaterialTheme.colorScheme.background)
                            .padding(8.dp)
                    ) {
                        Text(
                            text = state.descText,
                            fontFamily = JetBrainsMonoFontFamily,
                            fontSize = 11.5.sp
                        )
                    }
                }
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 180.dp)
                        .verticalScroll(rememberScrollState())
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        state.entries.take(80).forEach { e ->
                            Text(
                                text = "• ${e.fileName} (${formatByteSize(e.uncompressedSize)})",
                                fontFamily = JetBrainsMonoFontFamily,
                                fontSize = 10.5.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }
        },
        confirmButton = {
            if (state.descText.isNotBlank()) {
                TextButton(onClick = onCopyDesc) {
                    Text(stringResource(R.string.zip_text_copy))
                }
            }
            TextButton(onClick = onExport) {
                Text(stringResource(R.string.parts_export))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.action_close))
            }
        }
    )
}

@Composable
private fun BatchImportResultDialog(
    result: BatchImportResult,
    onCopyReport: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier.testTag("batch_import_result_dialog"),
        title = {
            Text(
                text = "Результат пакетного импорта",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
                ) {
                    Column(
                        modifier = Modifier.padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Text(
                            text = "Отключено в .img (.apk → .bak): ${result.disabledCount}",
                            style = MaterialTheme.typography.bodySmall,
                            fontWeight = FontWeight.Medium
                        )
                        Text(
                            text = "Включено в .img (.bak → .apk): ${result.enabledCount}",
                            style = MaterialTheme.typography.bodySmall
                        )
                        if (result.skippedCriticalCount > 0) {
                            Text(
                                text = "Пропущено защитой CRITICAL: ${result.skippedCriticalCount}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error
                            )
                        }
                        Text(
                            text = "Переведено и переподписано APK: ${result.translatedApkCount} (строк: ${result.translatedStringsApplied})",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.primary,
                            fontWeight = FontWeight.Medium
                        )
                        if (result.translatedApkCount > 0) {
                            Text(
                                text = "Папка: ${result.translatedOutDir}",
                                fontFamily = JetBrainsMonoFontFamily,
                                fontSize = 10.5.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }

                if (result.logLines.isNotEmpty()) {
                    Text(
                        text = "Журнал операций:",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 100.dp, max = 220.dp)
                            .clip(MaterialTheme.shapes.small)
                            .background(MaterialTheme.colorScheme.background)
                            .verticalScroll(rememberScrollState())
                            .padding(8.dp)
                    ) {
                        Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            result.logLines.take(200).forEach { line ->
                                Text(
                                    text = line,
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 10.5.sp,
                                    lineHeight = 14.sp,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                            }
                            if (result.logLines.size > 200) {
                                Text(
                                    text = "… и ещё ${result.logLines.size - 200} строк",
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 10.5.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            if (result.logLines.isNotEmpty()) {
                TextButton(
                    onClick = onCopyReport,
                    modifier = Modifier
                        .heightIn(min = 48.dp)
                        .testTag("batch_import_copy_button")
                ) {
                    Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(stringResource(R.string.zip_text_copy))
                }
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                modifier = Modifier
                    .heightIn(min = 48.dp)
                    .testTag("batch_import_close_button")
            ) {
                Text(stringResource(R.string.action_close))
            }
        }
    )
}


package com.example.ui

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
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Article
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Android
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.Image
import androidx.compose.material.icons.rounded.Save
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.SwapHoriz
import androidx.compose.material.icons.rounded.Translate
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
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
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.example.R
import com.example.fwtool.ApkResourceEntry
import com.example.fwtool.ApkSessionData
import com.example.fwtool.ArscStringItem
import com.example.fwtool.ArscTranslateSettings
import com.example.fwtool.ZipSectionEntry
import com.example.fwtool.ZipSectionReader
import com.example.ui.theme.JetBrainsMonoFontFamily
import java.util.Locale

@Composable
fun ApkEditorDialog(
    state: ApkEditorState,
    isDarkTheme: Boolean,
    onSelectTab: (ApkEditorTab) -> Unit,
    onOpenResourceImage: (ApkResourceEntry) -> Unit,
    onOpenEntryFile: (ZipSectionEntry, Boolean) -> Unit,
    onReplaceEntry: (ZipSectionEntry, Boolean) -> Unit,
    onAddFile: () -> Unit,
    onDeleteEntry: (ZipSectionEntry) -> Unit,
    onExportEntry: (ZipSectionEntry) -> Unit,
    onSignApk: () -> Unit,
    onSaveToWorkspace: () -> Unit,
    onExportApk: () -> Unit,
    onCopyText: (String) -> Unit,
    onCloseImagePreview: () -> Unit,
    onToggleFileHexMode: (Boolean) -> Unit,
    onStartEditFileText: () -> Unit,
    onEditFileTextChange: (String) -> Unit,
    onSaveFileText: () -> Unit,
    onCancelEditFileText: () -> Unit,
    onCloseFilePreview: () -> Unit,
    onLoadArscStrings: () -> Unit = {},
    onToggleArscOnlyUntranslated: (Boolean) -> Unit = {},
    onToggleArscOnlyUiStrings: (Boolean) -> Unit = {},
    onToggleArscOnlyChinese: (Boolean) -> Unit = {},
    onUpdateArscTranslation: (Int, String) -> Unit = { _, _ -> },
    onAutoTranslateArsc: (List<ArscStringItem>) -> Unit = {},
    onStopAutoTranslateArsc: () -> Unit = {},
    onUpdateArscSettings: (ArscTranslateSettings) -> Unit = {},
    onExportArscDictionary: () -> Unit = {},
    onImportArscDictionary: () -> Unit = {},
    onApplyArscTranslations: () -> Unit = {},
    onOpenSafeDisable: () -> Unit = {},
    onDismiss: () -> Unit
) {
    val session = state.session
    val actionBusy = state.isLoading || state.isMutating || state.isSigning
    var pendingDeleteEntry by remember { mutableStateOf<ZipSectionEntry?>(null) }

    Dialog(
        onDismissRequest = { if (!actionBusy) onDismiss() },
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 12.dp, vertical = 18.dp),
            shape = MaterialTheme.shapes.large,
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 4.dp
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                // Заголовок редактора APK
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 16.dp, end = 8.dp, top = 12.dp, bottom = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = MaterialTheme.colorScheme.primaryContainer,
                        modifier = Modifier.size(40.dp)
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            val iconBmp = session?.passport?.icon
                            if (iconBmp != null) {
                                Image(
                                    bitmap = iconBmp,
                                    contentDescription = null,
                                    contentScale = ContentScale.Fit,
                                    modifier = Modifier
                                        .size(34.dp)
                                        .clip(RoundedCornerShape(8.dp))
                                )
                            } else {
                                Icon(
                                    imageVector = Icons.Rounded.Android,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(22.dp)
                                )
                            }
                        }
                    }

                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = stringResource(R.string.apk_editor_title),
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = session?.displayName ?: "APK",
                            fontFamily = JetBrainsMonoFontFamily,
                            fontSize = 11.5.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }

                    IconButton(
                        onClick = onDismiss,
                        enabled = !actionBusy,
                        modifier = Modifier.testTag("apk_editor_close_button")
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Close,
                            contentDescription = stringResource(R.string.action_close)
                        )
                    }
                }

                if (actionBusy) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 4.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        state.busyMessage?.let { msg ->
                            Text(
                                text = msg,
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.primary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    }
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                when {
                    state.isLoading && session == null -> {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .weight(1f),
                            contentAlignment = Alignment.Center
                        ) {
                            CircularProgressIndicator()
                        }
                    }
                    state.error != null && session == null -> {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .weight(1f)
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
                    session != null -> {
                        // Баннер статуса подписи / изменений
                        val signRes = session.signResult
                        if (signRes != null && !state.isModifiedSinceSign) {
                            val okBg = if (isDarkTheme) Color(0xFF064E3B) else Color(0xFFD1FAE5)
                            val okFg = if (isDarkTheme) Color(0xFFA7F3D0) else Color(0xFF065F46)
                            Surface(
                                color = okBg,
                                shape = MaterialTheme.shapes.small,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 16.dp, vertical = 8.dp)
                                    .testTag("apk_signed_banner")
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.CheckCircle,
                                        contentDescription = null,
                                        tint = okFg,
                                        modifier = Modifier.size(18.dp)
                                    )
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = signRes.statusMessage,
                                            style = MaterialTheme.typography.labelLarge,
                                            fontWeight = FontWeight.Bold,
                                            color = okFg
                                        )
                                        Text(
                                            text = "SHA-256: ${signRes.sha256.take(24)}… • ${formatByteSize(signRes.signedSize)}",
                                            fontFamily = JetBrainsMonoFontFamily,
                                            fontSize = 11.sp,
                                            color = okFg
                                        )
                                    }
                                }
                            }
                        } else if (state.isModifiedSinceSign) {
                            val warnBg = if (isDarkTheme) Color(0xFF78350F) else Color(0xFFFEF3C7)
                            val warnFg = if (isDarkTheme) Color(0xFFFDE68A) else Color(0xFF92400E)
                            Surface(
                                color = warnBg,
                                shape = MaterialTheme.shapes.small,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 16.dp, vertical = 8.dp)
                                    .testTag("apk_modified_banner")
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.WarningAmber,
                                        contentDescription = null,
                                        tint = warnFg,
                                        modifier = Modifier.size(18.dp)
                                    )
                                    Text(
                                        text = stringResource(R.string.apk_modified_need_resign),
                                        style = MaterialTheme.typography.labelMedium,
                                        fontWeight = FontWeight.SemiBold,
                                        color = warnFg
                                    )
                                }
                            }
                        }

                        // Вкладки редактора
                        val tabs = listOf(
                            ApkEditorTab.INFO to R.string.apk_tab_info,
                            ApkEditorTab.RESOURCES to R.string.apk_tab_resources,
                            ApkEditorTab.FILES to R.string.apk_tab_files,
                            ApkEditorTab.TRANSLATE to R.string.apk_tab_translate
                        )
                        TabRow(selectedTabIndex = tabs.indexOfFirst { it.first == state.selectedTab }.coerceAtLeast(0)) {
                            tabs.forEach { (tab, titleRes) ->
                                Tab(
                                    selected = state.selectedTab == tab,
                                    onClick = { onSelectTab(tab) },
                                    text = {
                                        val suffix = when (tab) {
                                            ApkEditorTab.INFO -> ""
                                            ApkEditorTab.RESOURCES -> " (${session.resourceEntries.size})"
                                            ApkEditorTab.FILES -> " (${session.allEntries.size})"
                                            ApkEditorTab.TRANSLATE -> {
                                                val trCount = state.arscTranslator.items.count { it.translation.isNotBlank() }
                                                if (trCount > 0) " ($trCount)" else ""
                                            }
                                        }
                                        Text(
                                            text = stringResource(titleRes) + suffix,
                                            fontSize = 12.sp,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    },
                                    modifier = Modifier.testTag("apk_tab_${tab.name.lowercase(Locale.US)}")
                                )
                            }
                        }

                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .weight(1f)
                        ) {
                            when (state.selectedTab) {
                                ApkEditorTab.INFO -> ApkInfoTabContent(
                                    session = session,
                                    isModifiedSinceSign = state.isModifiedSinceSign,
                                    isBusy = actionBusy,
                                    onOpenSafeDisable = onOpenSafeDisable
                                )
                                ApkEditorTab.RESOURCES -> ApkResourcesTabContent(
                                    resources = session.resourceEntries,
                                    isBusy = actionBusy,
                                    onOpenImage = onOpenResourceImage,
                                    onOpenText = { entry -> onOpenEntryFile(entry, true) },
                                    onReplace = { res -> onReplaceEntry(res.entry, res.isImage) },
                                    onAddFile = onAddFile
                                )
                                ApkEditorTab.FILES -> ApkFilesTabContent(
                                    entries = session.allEntries,
                                    isBusy = actionBusy,
                                    onOpenEntry = { entry -> onOpenEntryFile(entry, false) },
                                    onReplace = { entry -> onReplaceEntry(entry, false) },
                                    onDelete = { entry -> pendingDeleteEntry = entry },
                                    onAddFile = onAddFile
                                )
                                ApkEditorTab.TRANSLATE -> ApkTranslateTabContent(
                                    state = state.arscTranslator,
                                    isBusy = actionBusy,
                                    onLoadStrings = onLoadArscStrings,
                                    onToggleOnlyUntranslated = onToggleArscOnlyUntranslated,
                                    onToggleOnlyUiStrings = onToggleArscOnlyUiStrings,
                                    onToggleOnlyChinese = onToggleArscOnlyChinese,
                                    onUpdateStringTranslation = onUpdateArscTranslation,
                                    onAutoTranslateVisible = onAutoTranslateArsc,
                                    onStopAutoTranslate = onStopAutoTranslateArsc,
                                    onUpdateTranslateSettings = onUpdateArscSettings,
                                    onExportDictionaryJson = onExportArscDictionary,
                                    onImportDictionaryJson = onImportArscDictionary,
                                    onApplyTranslations = onApplyArscTranslations,
                                    onCopyText = onCopyText
                                )
                            }
                        }

                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                        // Нижняя панель действий: Переподписать + Сохранить в секцию / Экспорт .apk
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(MaterialTheme.colorScheme.surfaceContainerLow)
                                .padding(horizontal = 14.dp, vertical = 10.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Button(
                                onClick = onSignApk,
                                enabled = !actionBusy,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 48.dp)
                                    .testTag("apk_sign_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.VerifiedUser,
                                    contentDescription = null,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(modifier = Modifier.width(8.dp))
                                Text(stringResource(R.string.apk_sign_button))
                            }

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                if (session.canSaveBackToWorkspace) {
                                    FilledTonalButton(
                                        onClick = onSaveToWorkspace,
                                        enabled = !actionBusy,
                                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                        modifier = Modifier
                                            .weight(1f)
                                            .heightIn(min = 48.dp)
                                            .testTag("apk_save_to_section_button")
                                    ) {
                                        Icon(
                                            imageVector = Icons.Rounded.Save,
                                            contentDescription = null,
                                            modifier = Modifier.size(16.dp)
                                        )
                                        Spacer(modifier = Modifier.width(6.dp))
                                        Text(
                                            text = stringResource(R.string.apk_save_to_section),
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                }
                                OutlinedButton(
                                    onClick = onExportApk,
                                    enabled = !actionBusy,
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                    modifier = Modifier
                                        .weight(1f)
                                        .heightIn(min = 48.dp)
                                        .testTag("apk_export_button")
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.Download,
                                        contentDescription = null,
                                        modifier = Modifier.size(16.dp)
                                    )
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text(
                                        text = stringResource(R.string.apk_export_file),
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
    }

    state.imagePreview?.let { imgState ->
        ApkImagePreviewDialog(
            state = imgState,
            isBusy = actionBusy,
            onReplaceImage = { onReplaceEntry(imgState.entry, true) },
            onExportEntry = { onExportEntry(imgState.entry) },
            onDeleteEntry = { pendingDeleteEntry = imgState.entry },
            onDismiss = onCloseImagePreview
        )
    }

    state.filePreview?.let { fileState ->
        ApkFilePreviewDialog(
            state = fileState,
            onToggleHexMode = onToggleFileHexMode,
            onCopyText = onCopyText,
            onStartEditText = onStartEditFileText,
            onEditTextChange = onEditFileTextChange,
            onSaveEditText = onSaveFileText,
            onCancelEditText = onCancelEditFileText,
            onExportEntry = { onExportEntry(fileState.entry) },
            onDismiss = onCloseFilePreview
        )
    }

    pendingDeleteEntry?.let { target ->
        AlertDialog(
            onDismissRequest = { pendingDeleteEntry = null },
            icon = {
                Icon(
                    imageVector = Icons.Rounded.Delete,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.error
                )
            },
            title = { Text(stringResource(R.string.zip_delete_confirm_title)) },
            text = {
                Text(
                    text = "Удалить «${target.fileName}» из APK?",
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 12.5.sp
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        pendingDeleteEntry = null
                        onDeleteEntry(target)
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError
                    )
                ) {
                    Text(stringResource(R.string.zip_delete_entry))
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingDeleteEntry = null }) {
                    Text(stringResource(R.string.action_cancel))
                }
            }
        )
    }
}

@Composable
private fun ApkInfoTabContent(
    session: ApkSessionData,
    isModifiedSinceSign: Boolean,
    isBusy: Boolean,
    onOpenSafeDisable: () -> Unit
) {
    val p = session.passport
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
        ) {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = p.appName,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface
                )
                PassportRow("Пакет", p.packageName)
                if (!p.sharedUserId.isNullOrBlank()) {
                    PassportRow("sharedUserId", p.sharedUserId)
                }
                PassportRow(
                    "Версия",
                    if (p.versionCode > 0L) "${p.versionName} (${p.versionCode})" else p.versionName
                )
                PassportRow(
                    "SDK",
                    "min ${p.minSdk?.toString() ?: "—"} / target ${p.targetSdk?.toString() ?: "—"}"
                )
                PassportRow("Размер", formatByteSize(p.fileSize))
                PassportRow(
                    "Подпись",
                    if (isModifiedSinceSign) "Изменён (требуется переподпись v1+v2)" else p.signatureStatus
                )
                PassportRow("Файлов в APK", session.allEntries.size.toString())
            }
        }

        FilledTonalButton(
            onClick = onOpenSafeDisable,
            enabled = !isBusy,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp)
                .testTag("apk_info_safe_disable_button")
        ) {
            Icon(
                imageVector = Icons.Rounded.Block,
                contentDescription = null,
                modifier = Modifier.size(18.dp)
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(stringResource(R.string.safe_disable_button))
        }

        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
        ) {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Text(
                    text = "${stringResource(R.string.apk_permissions_title)} (${p.permissions.size})",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold
                )
                if (p.permissions.isEmpty()) {
                    Text(
                        text = stringResource(R.string.apk_permissions_empty),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } else {
                    p.permissions.forEach { perm ->
                        Text(
                            text = "• $perm",
                            fontFamily = JetBrainsMonoFontFamily,
                            fontSize = 11.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun PassportRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.Top
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.width(104.dp)
        )
        Text(
            text = value,
            fontFamily = JetBrainsMonoFontFamily,
            fontSize = 12.sp,
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.weight(1f)
        )
    }
}

@Composable
private fun ApkResourcesTabContent(
    resources: List<ApkResourceEntry>,
    isBusy: Boolean,
    onOpenImage: (ApkResourceEntry) -> Unit,
    onOpenText: (ZipSectionEntry) -> Unit,
    onReplace: (ApkResourceEntry) -> Unit,
    onAddFile: () -> Unit
) {
    var query by remember { mutableStateOf("") }
    val filtered = remember(resources, query) {
        val q = query.trim().lowercase(Locale.US)
        if (q.isEmpty()) resources
        else resources.filter { it.entry.fileName.lowercase(Locale.US).contains(q) }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                placeholder = { Text("Фильтр ресурсов (png, xml, json…)") },
                leadingIcon = {
                    Icon(
                        imageVector = Icons.Rounded.Search,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp)
                    )
                },
                singleLine = true,
                modifier = Modifier.weight(1f)
            )
            FilledTonalButton(
                onClick = onAddFile,
                enabled = !isBusy,
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                modifier = Modifier
                    .heightIn(min = 48.dp)
                    .testTag("apk_resources_add_button")
            ) {
                Icon(
                    imageVector = Icons.Rounded.Add,
                    contentDescription = stringResource(R.string.zip_add_file),
                    modifier = Modifier.size(18.dp)
                )
            }
        }

        if (filtered.isEmpty()) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = stringResource(R.string.apk_resources_empty),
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
                    items = filtered,
                    key = { idx, item -> "${item.entry.fileName}_$idx" }
                ) { index, res ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(MaterialTheme.shapes.small)
                            .background(MaterialTheme.colorScheme.surfaceContainer)
                            .clickable(enabled = !isBusy) {
                                if (res.isImage) onOpenImage(res) else onOpenText(res.entry)
                            }
                            .padding(10.dp)
                            .testTag("apk_resource_item_$index"),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = MaterialTheme.colorScheme.surfaceContainerHigh,
                            modifier = Modifier.size(44.dp)
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                if (res.thumbnail != null) {
                                    Image(
                                        bitmap = res.thumbnail,
                                        contentDescription = res.entry.displayName,
                                        contentScale = ContentScale.Fit,
                                        modifier = Modifier.size(40.dp)
                                    )
                                } else {
                                    Icon(
                                        imageVector = if (res.isImage) Icons.Rounded.Image else Icons.AutoMirrored.Rounded.Article,
                                        contentDescription = null,
                                        tint = MaterialTheme.colorScheme.primary,
                                        modifier = Modifier.size(22.dp)
                                    )
                                }
                            }
                        }

                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = res.entry.fileName,
                                fontFamily = JetBrainsMonoFontFamily,
                                fontSize = 11.5.sp,
                                fontWeight = FontWeight.Medium,
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                            val dims = if (res.imageWidth != null && res.imageHeight != null && res.imageWidth > 0) {
                                "${res.imageWidth}×${res.imageHeight} • "
                            } else {
                                ""
                            }
                            Text(
                                text = "$dims${formatByteSize(res.entry.uncompressedSize)}",
                                fontFamily = JetBrainsMonoFontFamily,
                                fontSize = 11.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }

                        OutlinedButton(
                            onClick = { onReplace(res) },
                            enabled = !isBusy,
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("apk_resource_replace_$index")
                        ) {
                            Text(
                                text = stringResource(R.string.zip_replace_entry),
                                fontSize = 11.5.sp
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ApkFilesTabContent(
    entries: List<ZipSectionEntry>,
    isBusy: Boolean,
    onOpenEntry: (ZipSectionEntry) -> Unit,
    onReplace: (ZipSectionEntry) -> Unit,
    onDelete: (ZipSectionEntry) -> Unit,
    onAddFile: () -> Unit
) {
    var query by remember { mutableStateOf("") }
    val filtered = remember(entries, query) {
        val q = query.trim().lowercase(Locale.US)
        if (q.isEmpty()) entries
        else entries.filter { it.fileName.lowercase(Locale.US).contains(q) }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                placeholder = { Text("Поиск файла в APK…") },
                leadingIcon = {
                    Icon(
                        imageVector = Icons.Rounded.Search,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp)
                    )
                },
                singleLine = true,
                modifier = Modifier.weight(1f)
            )
            FilledTonalButton(
                onClick = onAddFile,
                enabled = !isBusy,
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                modifier = Modifier
                    .heightIn(min = 48.dp)
                    .testTag("apk_files_add_button")
            ) {
                Icon(
                    imageVector = Icons.Rounded.Add,
                    contentDescription = stringResource(R.string.zip_add_file),
                    modifier = Modifier.size(18.dp)
                )
            }
        }

        LazyColumn(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            itemsIndexed(
                items = filtered,
                key = { idx, item -> "${item.fileName}_$idx" }
            ) { index, entry ->
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(MaterialTheme.shapes.small)
                        .background(MaterialTheme.colorScheme.surfaceContainer)
                        .clickable(enabled = !isBusy) { onOpenEntry(entry) }
                        .padding(10.dp)
                        .testTag("apk_file_entry_$index"),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(
                            imageVector = if (entry.isTextPreviewable) Icons.AutoMirrored.Rounded.Article else Icons.Rounded.Description,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(18.dp)
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = entry.fileName,
                                fontFamily = JetBrainsMonoFontFamily,
                                fontSize = 11.5.sp,
                                fontWeight = FontWeight.Medium,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                            val methodLabel = if (entry.compressionMethod == 0) "STORE" else "DEFLATE"
                            Text(
                                text = "${entry.roleHint} • ${formatByteSize(entry.uncompressedSize)} • $methodLabel",
                                fontFamily = JetBrainsMonoFontFamily,
                                fontSize = 10.5.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedButton(
                            onClick = { onReplace(entry) },
                            enabled = !isBusy,
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                            modifier = Modifier
                                .weight(1f)
                                .heightIn(min = 48.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.SwapHoriz,
                                contentDescription = null,
                                modifier = Modifier.size(15.dp)
                            )
                            Spacer(modifier = Modifier.width(4.dp))
                            Text(stringResource(R.string.zip_replace_entry), fontSize = 11.5.sp)
                        }
                        OutlinedButton(
                            onClick = { onDelete(entry) },
                            enabled = !isBusy,
                            colors = ButtonDefaults.outlinedButtonColors(
                                contentColor = MaterialTheme.colorScheme.error
                            ),
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                            modifier = Modifier
                                .weight(1f)
                                .heightIn(min = 48.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Delete,
                                contentDescription = null,
                                modifier = Modifier.size(15.dp)
                            )
                            Spacer(modifier = Modifier.width(4.dp))
                            Text(stringResource(R.string.zip_delete_entry), fontSize = 11.5.sp)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ApkImagePreviewDialog(
    state: ApkImagePreviewState,
    isBusy: Boolean,
    onReplaceImage: () -> Unit,
    onExportEntry: () -> Unit,
    onDeleteEntry: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    text = state.entry.displayName,
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 15.sp,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = "${state.width}×${state.height} • ${formatByteSize(state.entry.uncompressedSize)}",
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 11.5.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(10.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 140.dp, max = 260.dp)
                        .clip(MaterialTheme.shapes.medium)
                        .background(MaterialTheme.colorScheme.background)
                        .padding(12.dp),
                    contentAlignment = Alignment.Center
                ) {
                    if (state.bitmap != null) {
                        Image(
                            bitmap = state.bitmap,
                            contentDescription = state.entry.displayName,
                            contentScale = ContentScale.Fit,
                            modifier = Modifier.fillMaxSize()
                        )
                    } else {
                        Text(
                            text = "Не удалось декодировать изображение (используйте Замену или Экспорт)",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                Button(
                    onClick = onReplaceImage,
                    enabled = !isBusy,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .testTag("apk_image_replace_button")
                ) {
                    Icon(
                        imageVector = Icons.Rounded.SwapHoriz,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(stringResource(R.string.apk_replace_image))
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedButton(
                        onClick = onExportEntry,
                        enabled = !isBusy,
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = 48.dp)
                    ) {
                        Text(stringResource(R.string.parts_export), fontSize = 12.sp)
                    }
                    OutlinedButton(
                        onClick = onDeleteEntry,
                        enabled = !isBusy,
                        colors = ButtonDefaults.outlinedButtonColors(
                            contentColor = MaterialTheme.colorScheme.error
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = 48.dp)
                    ) {
                        Text(stringResource(R.string.zip_delete_entry), fontSize = 12.sp)
                    }
                }
            }
        },
        confirmButton = {},
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.action_close))
            }
        }
    )
}

@Composable
private fun ApkFilePreviewDialog(
    state: ApkFilePreviewState,
    onToggleHexMode: (Boolean) -> Unit,
    onCopyText: (String) -> Unit,
    onStartEditText: () -> Unit,
    onEditTextChange: (String) -> Unit,
    onSaveEditText: () -> Unit,
    onCancelEditText: () -> Unit,
    onExportEntry: () -> Unit,
    onDismiss: () -> Unit
) {
    val preview = state.preview

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    text = state.entry.displayName,
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 15.sp,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = "${state.entry.roleHint} • ${formatByteSize(state.entry.uncompressedSize)}",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.secondary
                )
            }
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                when {
                    state.isLoading -> {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 24.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            CircularProgressIndicator()
                        }
                    }
                    state.error != null -> {
                        Text(
                            text = state.error,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                    state.isEditingText -> {
                        if (state.isSaving) {
                            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                        }
                        OutlinedTextField(
                            value = state.editableText,
                            onValueChange = onEditTextChange,
                            enabled = !state.isSaving,
                            textStyle = TextStyle(
                                fontFamily = JetBrainsMonoFontFamily,
                                fontSize = 11.5.sp,
                                lineHeight = 16.sp
                            ),
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 180.dp, max = 280.dp)
                                .testTag("apk_file_text_editor")
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            OutlinedButton(
                                onClick = onCancelEditText,
                                enabled = !state.isSaving,
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 48.dp)
                            ) {
                                Text(stringResource(R.string.action_cancel))
                            }
                            Button(
                                onClick = onSaveEditText,
                                enabled = !state.isSaving,
                                modifier = Modifier
                                    .weight(1.3f)
                                    .heightIn(min = 48.dp)
                                    .testTag("apk_file_save_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Save,
                                    contentDescription = null,
                                    modifier = Modifier.size(16.dp)
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Text("Сохранить в APK")
                            }
                        }
                    }
                    preview != null -> {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            FilterChip(
                                selected = !state.isHexMode,
                                onClick = { onToggleHexMode(false) },
                                label = { Text(stringResource(R.string.viewer_mode_text)) },
                                leadingIcon = {
                                    Icon(
                                        imageVector = Icons.AutoMirrored.Rounded.Article,
                                        contentDescription = null,
                                        modifier = Modifier.size(16.dp)
                                    )
                                },
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 48.dp)
                            )
                            FilterChip(
                                selected = state.isHexMode,
                                onClick = { onToggleHexMode(true) },
                                label = { Text(stringResource(R.string.viewer_mode_hex)) },
                                leadingIcon = {
                                    Icon(
                                        imageVector = Icons.Rounded.Code,
                                        contentDescription = null,
                                        modifier = Modifier.size(16.dp)
                                    )
                                },
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 48.dp)
                            )
                        }

                        if (!state.isHexMode) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = "UTF-8/ASCII • ${formatByteSize(preview.sampledBytes.toLong())}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                    if (state.isTextEditable) {
                                        TextButton(onClick = onStartEditText) {
                                            Icon(
                                                imageVector = Icons.Rounded.Edit,
                                                contentDescription = null,
                                                modifier = Modifier.size(15.dp)
                                            )
                                            Spacer(modifier = Modifier.width(4.dp))
                                            Text(stringResource(R.string.zip_edit_text))
                                        }
                                    }
                                    TextButton(
                                        onClick = { onCopyText(preview.textContent) },
                                        enabled = preview.textContent.isNotEmpty()
                                    ) {
                                        Icon(
                                            imageVector = Icons.Rounded.ContentCopy,
                                            contentDescription = null,
                                            modifier = Modifier.size(15.dp)
                                        )
                                        Spacer(modifier = Modifier.width(4.dp))
                                        Text(stringResource(R.string.zip_text_copy))
                                    }
                                }
                            }

                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 120.dp, max = 240.dp)
                                    .clip(MaterialTheme.shapes.small)
                                    .background(MaterialTheme.colorScheme.background)
                                    .verticalScroll(rememberScrollState())
                                    .horizontalScroll(rememberScrollState())
                                    .padding(10.dp)
                            ) {
                                Text(
                                    text = preview.textContent.ifEmpty { "(Пустой файл)" },
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 11.5.sp,
                                    lineHeight = 16.sp,
                                    color = MaterialTheme.colorScheme.onBackground
                                )
                            }
                        } else {
                            val hScroll = rememberScrollState()
                            LazyColumn(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 120.dp, max = 240.dp)
                                    .clip(MaterialTheme.shapes.small)
                                    .background(MaterialTheme.colorScheme.background)
                                    .horizontalScroll(hScroll)
                                    .padding(10.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                items(preview.hexRows.size, key = { preview.hexRows[it].offset }) { idx ->
                                    val row = preview.hexRows[idx]
                                    val leftHalf = row.hexBytes.take(8).joinToString(" ")
                                    val rightHalf = row.hexBytes.drop(8).joinToString(" ")
                                    val paddedHex = if (rightHalf.isNotEmpty()) "$leftHalf  $rightHalf" else leftHalf
                                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                        Text(
                                            text = "0x%04X:".format(Locale.US, row.offset),
                                            fontFamily = JetBrainsMonoFontFamily,
                                            fontSize = 11.sp,
                                            color = MaterialTheme.colorScheme.secondary
                                        )
                                        Text(
                                            text = paddedHex.padEnd(48, ' '),
                                            fontFamily = JetBrainsMonoFontFamily,
                                            fontSize = 11.sp,
                                            color = MaterialTheme.colorScheme.onBackground
                                        )
                                        Text(
                                            text = row.ascii,
                                            fontFamily = JetBrainsMonoFontFamily,
                                            fontSize = 11.sp,
                                            color = MaterialTheme.colorScheme.primary
                                        )
                                    }
                                }
                            }
                        }

                        OutlinedButton(
                            onClick = onExportEntry,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 48.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Download,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(stringResource(R.string.viewer_export_file))
                        }
                    }
                }
            }
        },
        confirmButton = {},
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                enabled = !state.isSaving
            ) {
                Text(stringResource(R.string.action_close))
            }
        }
    )
}

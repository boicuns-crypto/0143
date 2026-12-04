package com.example.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.Article
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Android
import androidx.compose.material.icons.rounded.Archive
import androidx.compose.material.icons.rounded.Build
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.FolderZip
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.Save
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.SwapHoriz
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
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
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.R
import com.example.fwtool.DeepScanHit
import com.example.fwtool.ManifestPart
import com.example.fwtool.PartCategory
import com.example.fwtool.PreBuildSummary
import com.example.fwtool.ZipEntryInfo
import com.example.fwtool.ZipSectionEntry
import com.example.fwtool.ZipSectionReader
import com.example.ui.theme.JetBrainsMonoFontFamily
import java.util.Locale

@Composable
fun ZipPasswordDialog(
    state: ZipDialogState.PasswordRequired,
    onConfirm: (String) -> Unit,
    onDismiss: () -> Unit
) {
    var password by remember(state.inspection.archiveName, state.inspection.suggestedPassword) {
        mutableStateOf(state.inspection.suggestedPassword.orEmpty())
    }
    var showPassword by remember { mutableStateOf(state.inspection.suggestedPassword != null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        icon = {
            Icon(
                imageVector = Icons.Rounded.Lock,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.secondary
            )
        },
        title = {
            Text(text = stringResource(R.string.zip_password_title))
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = state.inspection.archiveName,
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 12.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )

                if (state.inspection.suggestedPassword != null) {
                    Surface(
                        color = MaterialTheme.colorScheme.secondaryContainer,
                        shape = RoundedCornerShape(8.dp)
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 10.dp, vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Key,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onSecondaryContainer,
                                modifier = Modifier.size(16.dp)
                            )
                            Text(
                                text = stringResource(
                                    R.string.zip_password_hint_found,
                                    state.inspection.suggestedPassword
                                ),
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSecondaryContainer
                            )
                        }
                    }
                }

                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text(stringResource(R.string.zip_password_label)) },
                    singleLine = true,
                    isError = state.passwordError != null,
                    visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = {
                        IconButton(
                            onClick = { showPassword = !showPassword },
                            modifier = Modifier.testTag("zip_password_visibility_toggle")
                        ) {
                            Icon(
                                imageVector = if (showPassword) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                contentDescription = null
                            )
                        }
                    },
                    supportingText = state.passwordError?.let { err ->
                        { Text(text = err, color = MaterialTheme.colorScheme.error) }
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("zip_password_input")
                )
            }
        },
        confirmButton = {
            Button(
                onClick = { onConfirm(password) },
                enabled = password.isNotEmpty(),
                modifier = Modifier.testTag("zip_password_confirm_button")
            ) {
                Text(stringResource(R.string.zip_password_confirm))
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                modifier = Modifier.testTag("zip_password_cancel_button")
            ) {
                Text(stringResource(R.string.action_cancel))
            }
        }
    )
}

@Composable
fun ZipEntrySelectionDialog(
    state: ZipDialogState.SelectEntry,
    onSelectEntry: (ZipEntryInfo) -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        icon = {
            Icon(
                imageVector = Icons.Rounded.FolderZip,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary
            )
        },
        title = {
            Text(text = stringResource(R.string.zip_select_title))
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = stringResource(R.string.zip_select_subtitle, state.inspection.archiveName),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )

                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 320.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    itemsIndexed(
                        items = state.inspection.entries,
                        key = { idx, item -> "${item.fileName}_$idx" }
                    ) { index, entry ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(MaterialTheme.shapes.small)
                                .background(
                                    if (entry.isBinFile) {
                                        MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.4f)
                                    } else {
                                        MaterialTheme.colorScheme.surfaceContainer
                                    }
                                )
                                .clickable { onSelectEntry(entry) }
                                .padding(horizontal = 12.dp, vertical = 12.dp)
                                .testTag("zip_entry_item_$index"),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(
                                imageVector = if (entry.isBinFile) Icons.Rounded.Memory else Icons.Rounded.Description,
                                contentDescription = null,
                                tint = if (entry.isBinFile) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(20.dp)
                            )
                            Spacer(modifier = Modifier.width(10.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = entry.displayName,
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontWeight = if (entry.isBinFile) FontWeight.SemiBold else FontWeight.Normal,
                                    fontSize = 12.5.sp,
                                    color = MaterialTheme.colorScheme.onSurface,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = formatByteSize(entry.uncompressedSize),
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 11.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            if (entry.isEncrypted) {
                                Spacer(modifier = Modifier.width(6.dp))
                                Icon(
                                    imageVector = Icons.Rounded.Lock,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.secondary,
                                    modifier = Modifier.size(16.dp)
                                )
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {},
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                modifier = Modifier.testTag("zip_select_cancel_button")
            ) {
                Text(stringResource(R.string.action_cancel))
            }
        }
    )
}

@Composable
fun ZipSectionContentsDialog(
    state: ZipSectionViewerState,
    onSelectEntry: (ZipSectionEntry) -> Unit,
    onOpenApkEntry: (ZipSectionEntry) -> Unit = {},
    onParsePayload: (ZipSectionEntry) -> Unit = {},
    onAddFile: () -> Unit = {},
    onReplaceEntry: (ZipSectionEntry) -> Unit = {},
    onDeleteEntry: (ZipSectionEntry) -> Unit = {},
    onOpenFallbackHex: (DeepScanHit) -> Unit = {},
    onNavigateBack: () -> Unit,
    onDismiss: () -> Unit
) {
    val currentLevel = state.currentLevel
    val entries = currentLevel?.entries.orEmpty()
    var pendingDeleteEntry by remember { mutableStateOf<ZipSectionEntry?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        icon = {
            Icon(
                imageVector = Icons.Rounded.FolderZip,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary
            )
        },
        title = {
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    text = currentLevel?.title
                        ?: state.part.friendlyTitle.ifBlank { stringResource(R.string.zip_section_title) },
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = currentLevel?.subtitle ?: state.part.name,
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 12.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
        },
        text = {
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
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text(
                            text = state.error,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.error,
                            modifier = Modifier.testTag("zip_section_error_text")
                        )
                        state.hexFallbackHit?.let { hit ->
                            Text(
                                text = "Смещение: 0x%08X • %s".format(
                                    Locale.US,
                                    hit.absoluteOffset,
                                    formatByteSize(hit.estimatedSize)
                                ),
                                fontFamily = JetBrainsMonoFontFamily,
                                fontSize = 11.5.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
                else -> {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (state.isMutating) {
                            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                        }

                        if (state.isEditableWorkspaceSection) {
                            FilledTonalButton(
                                onClick = onAddFile,
                                enabled = !state.isMutating,
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 48.dp)
                                    .testTag("zip_add_file_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Add,
                                    contentDescription = null,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(stringResource(R.string.zip_add_file))
                            }
                        }

                        if (entries.isEmpty()) {
                            Text(
                                text = stringResource(R.string.zip_section_empty),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        } else {
                            LazyColumn(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(max = 360.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                itemsIndexed(
                                    items = entries,
                                    key = { idx, item -> "${item.fileName}_$idx" }
                                ) { index, entry ->
                                    val isPayloadBin = entry.displayName.equals("payload.bin", ignoreCase = true) &&
                                        !entry.isEncrypted
                                    val isApk = entry.fileName.endsWith(".apk", ignoreCase = true) &&
                                        !entry.isEncrypted
                                    Column(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clip(MaterialTheme.shapes.small)
                                            .background(MaterialTheme.colorScheme.surfaceContainer)
                                            .clickable(enabled = !state.isMutating) {
                                                if (isApk) onOpenApkEntry(entry) else onSelectEntry(entry)
                                            }
                                            .padding(horizontal = 12.dp, vertical = 10.dp)
                                            .testTag("zip_section_entry_$index"),
                                        verticalArrangement = Arrangement.spacedBy(8.dp)
                                    ) {
                                        Row(
                                            modifier = Modifier.fillMaxWidth(),
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            Icon(
                                                imageVector = when {
                                                    isApk -> Icons.Rounded.Android
                                                    isPayloadBin -> Icons.Rounded.Memory
                                                    entry.isNestedArchive -> Icons.Rounded.Archive
                                                    entry.isTextPreviewable -> Icons.AutoMirrored.Rounded.Article
                                                    else -> Icons.Rounded.Description
                                                },
                                                contentDescription = null,
                                                tint = when {
                                                    isApk -> MaterialTheme.colorScheme.tertiary
                                                    isPayloadBin -> MaterialTheme.colorScheme.primary
                                                    entry.isNestedArchive -> MaterialTheme.colorScheme.tertiary
                                                    entry.isTextPreviewable -> MaterialTheme.colorScheme.primary
                                                    else -> MaterialTheme.colorScheme.secondary
                                                },
                                                modifier = Modifier.size(20.dp)
                                            )
                                            Spacer(modifier = Modifier.width(10.dp))
                                            Column(
                                                modifier = Modifier.weight(1f),
                                                verticalArrangement = Arrangement.spacedBy(2.dp)
                                            ) {
                                                Text(
                                                    text = entry.fileName,
                                                    fontFamily = JetBrainsMonoFontFamily,
                                                    fontWeight = FontWeight.Medium,
                                                    fontSize = 12.sp,
                                                    color = MaterialTheme.colorScheme.onSurface,
                                                    maxLines = 2,
                                                    overflow = TextOverflow.Ellipsis
                                                )
                                                Row(
                                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                                    verticalAlignment = Alignment.CenterVertically
                                                ) {
                                                    Text(
                                                        text = entry.roleHint,
                                                        style = MaterialTheme.typography.labelMedium,
                                                        color = MaterialTheme.colorScheme.secondary,
                                                        maxLines = 1,
                                                        overflow = TextOverflow.Ellipsis,
                                                        modifier = Modifier.weight(1f, fill = false)
                                                    )
                                                    Text(
                                                        text = "• ${formatByteSize(entry.uncompressedSize)}",
                                                        fontFamily = JetBrainsMonoFontFamily,
                                                        fontSize = 11.sp,
                                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                                    )
                                                }
                                                Text(
                                                    text = when {
                                                        isApk -> "Android APK • Нажмите: Редактор APK"
                                                        entry.isNestedArchive -> "Архив • Текст / HEX / Открыть / Экспорт"
                                                        else -> "Нажмите: Текст / HEX / Редактировать / Экспорт"
                                                    },
                                                    style = MaterialTheme.typography.labelSmall,
                                                    color = MaterialTheme.colorScheme.primary
                                                )
                                            }
                                            if (entry.isEncrypted) {
                                                Spacer(modifier = Modifier.width(6.dp))
                                                Icon(
                                                    imageVector = Icons.Rounded.Lock,
                                                    contentDescription = null,
                                                    tint = MaterialTheme.colorScheme.secondary,
                                                    modifier = Modifier.size(16.dp)
                                                )
                                            }
                                        }

                                        if (isPayloadBin) {
                                            FilledTonalButton(
                                                onClick = { onParsePayload(entry) },
                                                enabled = !state.isMutating,
                                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                                                modifier = Modifier
                                                    .fillMaxWidth()
                                                    .heightIn(min = 48.dp)
                                                    .testTag("zip_entry_parse_crau_$index")
                                            ) {
                                                Icon(
                                                    imageVector = Icons.Rounded.Memory,
                                                    contentDescription = null,
                                                    modifier = Modifier.size(16.dp)
                                                )
                                                Spacer(modifier = Modifier.width(6.dp))
                                                Text(stringResource(R.string.payload_parse_button))
                                            }
                                        }

                                        if (state.isEditableWorkspaceSection && !entry.isEncrypted) {
                                            Row(
                                                modifier = Modifier.fillMaxWidth(),
                                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                                            ) {
                                                OutlinedButton(
                                                    onClick = { onReplaceEntry(entry) },
                                                    enabled = !state.isMutating,
                                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                                                    modifier = Modifier
                                                        .weight(1f)
                                                        .heightIn(min = 48.dp)
                                                        .testTag("zip_replace_entry_button_$index")
                                                ) {
                                                    Icon(
                                                        imageVector = Icons.Rounded.SwapHoriz,
                                                        contentDescription = null,
                                                        modifier = Modifier.size(15.dp)
                                                    )
                                                    Spacer(modifier = Modifier.width(4.dp))
                                                    Text(
                                                        text = stringResource(R.string.zip_replace_entry),
                                                        fontSize = 12.sp,
                                                        maxLines = 1
                                                    )
                                                }
                                                OutlinedButton(
                                                    onClick = { pendingDeleteEntry = entry },
                                                    enabled = !state.isMutating,
                                                    colors = ButtonDefaults.outlinedButtonColors(
                                                        contentColor = MaterialTheme.colorScheme.error
                                                    ),
                                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                                                    modifier = Modifier
                                                        .weight(1f)
                                                        .heightIn(min = 48.dp)
                                                        .testTag("zip_delete_entry_button_$index")
                                                ) {
                                                    Icon(
                                                        imageVector = Icons.Rounded.Delete,
                                                        contentDescription = null,
                                                        modifier = Modifier.size(15.dp)
                                                    )
                                                    Spacer(modifier = Modifier.width(4.dp))
                                                    Text(
                                                        text = stringResource(R.string.zip_delete_entry),
                                                        fontSize = 12.sp,
                                                        maxLines = 1
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            val fallbackHit = state.hexFallbackHit
            when {
                state.error != null && fallbackHit != null -> {
                    Button(
                        onClick = { onOpenFallbackHex(fallbackHit) },
                        modifier = Modifier.testTag("zip_section_open_hex_fallback_button")
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Code,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(stringResource(R.string.deep_scan_open_in_hex))
                    }
                }
                state.canGoBack -> {
                    FilledTonalButton(
                        onClick = onNavigateBack,
                        modifier = Modifier.testTag("zip_section_back_button")
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(stringResource(R.string.action_back))
                    }
                }
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                enabled = !state.isMutating,
                modifier = Modifier.testTag("zip_section_close_button")
            ) {
                Text(stringResource(R.string.action_close))
            }
        }
    )

    pendingDeleteEntry?.let { entryToDelete ->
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
                    text = "Удалить «${entryToDelete.fileName}» из ${state.part.name}?",
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 12.5.sp
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        pendingDeleteEntry = null
                        onDeleteEntry(entryToDelete)
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError
                    ),
                    modifier = Modifier.testTag("zip_delete_confirm_button")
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
fun ZipEntryViewerDialog(
    state: ZipEntryViewerState,
    onToggleHexMode: (Boolean) -> Unit,
    onCopyText: (String) -> Unit,
    onStartEditText: () -> Unit = {},
    onEditTextChange: (String) -> Unit = {},
    onSaveEditText: () -> Unit = {},
    onCancelEditText: () -> Unit = {},
    onExportFile: () -> Unit,
    onOpenAsArchive: () -> Unit,
    onOpenApkEditor: () -> Unit = {},
    onParsePayload: () -> Unit = {},
    onDismiss: () -> Unit
) {
    val preview = state.preview
    val showNestedArchiveButton = !state.isLoading && !state.entry.isEncrypted &&
        (preview?.detectedNestedArchive == true || state.entry.isNestedArchive)
    val showParsePayloadButton = !state.isLoading && !state.entry.isEncrypted &&
        state.entry.displayName.equals("payload.bin", ignoreCase = true)
    val showApkEditorButton = !state.isLoading && !state.entry.isEncrypted &&
        state.entry.fileName.endsWith(".apk", ignoreCase = true)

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
                        if (state.isSavingEdit) {
                            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                        }
                        OutlinedTextField(
                            value = state.editableText,
                            onValueChange = onEditTextChange,
                            textStyle = TextStyle(
                                fontFamily = JetBrainsMonoFontFamily,
                                fontSize = 11.5.sp,
                                lineHeight = 16.sp
                            ),
                            enabled = !state.isSavingEdit,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 180.dp, max = 300.dp)
                                .testTag("zip_entry_text_editor")
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            OutlinedButton(
                                onClick = onCancelEditText,
                                enabled = !state.isSavingEdit,
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 48.dp)
                            ) {
                                Text(stringResource(R.string.action_cancel))
                            }
                            Button(
                                onClick = onSaveEditText,
                                enabled = !state.isSavingEdit,
                                modifier = Modifier
                                    .weight(1.3f)
                                    .heightIn(min = 48.dp)
                                    .testTag("zip_entry_save_archive_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Save,
                                    contentDescription = null,
                                    modifier = Modifier.size(16.dp)
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(stringResource(R.string.zip_save_to_archive))
                            }
                        }
                    }
                    preview != null -> {
                        // Переключатель Текст / HEX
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
                                    .testTag("viewer_tab_text")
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
                                    .testTag("viewer_tab_hex")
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
                                        TextButton(
                                            onClick = onStartEditText,
                                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                                            modifier = Modifier.testTag("zip_entry_edit_button")
                                        ) {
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
                                        enabled = preview.textContent.isNotEmpty(),
                                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                                        modifier = Modifier.testTag("zip_text_copy_button")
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
                                    .heightIn(min = 120.dp, max = 260.dp)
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
                                    color = MaterialTheme.colorScheme.onBackground,
                                    modifier = Modifier.testTag("zip_text_preview_body")
                                )
                            }
                        } else {
                            val shownHex = minOf(preview.sampledBytes, ZipSectionReader.MAX_HEX_PREVIEW_BYTES)
                            Text(
                                text = "HEX-дамп первых ${formatByteSize(shownHex.toLong())}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )

                            if (preview.hexRows.isEmpty()) {
                                Box(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .heightIn(min = 100.dp)
                                        .clip(MaterialTheme.shapes.small)
                                        .background(MaterialTheme.colorScheme.background)
                                        .padding(12.dp),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Text(
                                        text = "(Пустой файл)",
                                        fontFamily = JetBrainsMonoFontFamily,
                                        fontSize = 12.sp,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            } else {
                                val hScroll = rememberScrollState()
                                LazyColumn(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .heightIn(min = 120.dp, max = 260.dp)
                                        .clip(MaterialTheme.shapes.small)
                                        .background(MaterialTheme.colorScheme.background)
                                        .horizontalScroll(hScroll)
                                        .padding(10.dp)
                                        .testTag("zip_hex_preview_body"),
                                    verticalArrangement = Arrangement.spacedBy(4.dp)
                                ) {
                                    items(preview.hexRows, key = { it.offset }) { row ->
                                        val leftHalf = row.hexBytes.take(8).joinToString(" ")
                                        val rightHalf = row.hexBytes.drop(8).joinToString(" ")
                                        val paddedHex = if (rightHalf.isNotEmpty()) "$leftHalf  $rightHalf" else leftHalf
                                        Row(
                                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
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
                        }
                    }
                }

                if (!state.isLoading && !state.isEditingText) {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (showApkEditorButton) {
                            Button(
                                onClick = onOpenApkEditor,
                                enabled = !state.isExporting,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 48.dp)
                                    .testTag("viewer_open_apk_editor_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Android,
                                    contentDescription = null,
                                    modifier = Modifier.size(16.dp)
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(stringResource(R.string.apk_open_in_editor))
                            }
                        }

                        OutlinedButton(
                            onClick = onExportFile,
                            enabled = !state.isExporting && !state.entry.isEncrypted,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 48.dp)
                                .testTag("viewer_export_button")
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Download,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(stringResource(R.string.viewer_export_file))
                        }

                        if (showParsePayloadButton) {
                            Button(
                                onClick = onParsePayload,
                                enabled = !state.isExporting,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 48.dp)
                                    .testTag("viewer_parse_payload_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Memory,
                                    contentDescription = null,
                                    modifier = Modifier.size(16.dp)
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(stringResource(R.string.payload_parse_button))
                            }
                        }

                        if (showNestedArchiveButton) {
                            FilledTonalButton(
                                onClick = onOpenAsArchive,
                                enabled = !state.isExporting,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 48.dp)
                                    .testTag("viewer_open_archive_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Archive,
                                    contentDescription = null,
                                    modifier = Modifier.size(16.dp)
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(stringResource(R.string.viewer_open_nested_archive))
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {},
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                enabled = !state.isSavingEdit,
                modifier = Modifier.testTag("zip_text_close_button")
            ) {
                Text(stringResource(R.string.action_close))
            }
        }
    )
}

@Composable
fun DeepScanResultDialog(
    state: DeepScanDialogState,
    isDarkTheme: Boolean,
    onSelectCategoryFilter: (PartCategory?) -> Unit,
    onInspectHitContents: (DeepScanHit) -> Unit = {},
    onOpenApkHit: (DeepScanHit) -> Unit = {},
    onExportHit: (DeepScanHit) -> Unit = {},
    onInspectHitHex: (DeepScanHit) -> Unit,
    onDismiss: () -> Unit
) {
    val countsByCat = remember(state.hits) {
        state.hits.groupingBy { it.classification.category }.eachCount()
    }
    val filteredHits = remember(state.hits, state.selectedCategoryFilter) {
        val f = state.selectedCategoryFilter
        if (f == null) state.hits else state.hits.filter { it.classification.category == f }
    }
    val filterOrder = remember {
        listOf(
            PartCategory.OS_KERNEL,
            PartCategory.DRIVERS,
            PartCategory.APPS,
            PartCategory.BOOTLOADER,
            PartCategory.DATA_UNKNOWN
        )
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        icon = {
            Icon(
                imageVector = Icons.Rounded.Search,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary
            )
        },
        title = {
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(text = stringResource(R.string.deep_scan_title))
                Text(
                    text = "${state.part.name} • ${formatByteSize(state.part.size)}",
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 12.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        },
        text = {
            when {
                state.isLoading -> {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Text(
                            text = state.progressMessage ?: "Потоковое сканирование…",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.primary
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
                state.error != null -> {
                    Text(
                        text = state.error,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.error
                    )
                }
                state.hits.isEmpty() -> {
                    Text(
                        text = stringResource(R.string.deep_scan_empty),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                else -> {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        if (state.isActionBusy) {
                            Column(
                                modifier = Modifier.fillMaxWidth(),
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Text(
                                    text = state.progressMessage ?: "Потоковая обработка фрагмента…",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.primary
                                )
                                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                            }
                        }

                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            FilterChip(
                                selected = state.selectedCategoryFilter == null,
                                onClick = { onSelectCategoryFilter(null) },
                                label = { Text("${stringResource(R.string.filter_all)} (${state.hits.size})") },
                                modifier = Modifier.testTag("deep_scan_filter_all")
                            )
                            filterOrder.forEach { cat ->
                                val count = countsByCat[cat] ?: 0
                                if (count > 0) {
                                    val style = categoryStyle(cat, isDarkTheme)
                                    val selected = state.selectedCategoryFilter == cat
                                    FilterChip(
                                        selected = selected,
                                        onClick = { onSelectCategoryFilter(if (selected) null else cat) },
                                        label = { Text("${cat.shortLabel} ($count)") },
                                        colors = FilterChipDefaults.filterChipColors(
                                            selectedContainerColor = style.bg,
                                            selectedLabelColor = style.fg
                                        ),
                                        modifier = Modifier.testTag("deep_scan_filter_${cat.name.lowercase(Locale.US)}")
                                    )
                                }
                            }
                        }

                        LazyColumn(
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(max = 360.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            itemsIndexed(
                                items = filteredHits,
                                key = { idx, h -> "${h.absoluteOffset}_${h.signatureType}_$idx" }
                            ) { index, hit ->
                                val catStyle = categoryStyle(hit.classification.category, isDarkTheme)
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(MaterialTheme.shapes.small)
                                        .background(MaterialTheme.colorScheme.surfaceContainer)
                                        .padding(10.dp)
                                        .testTag("deep_scan_hit_$index"),
                                    verticalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        Surface(
                                            shape = RoundedCornerShape(6.dp),
                                            color = catStyle.bg
                                        ) {
                                            Row(
                                                modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.dp),
                                                verticalAlignment = Alignment.CenterVertically,
                                                horizontalArrangement = Arrangement.spacedBy(4.dp)
                                            ) {
                                                Icon(
                                                    imageVector = catStyle.icon,
                                                    contentDescription = null,
                                                    tint = catStyle.fg,
                                                    modifier = Modifier.size(12.dp)
                                                )
                                                Text(
                                                    text = hit.classification.category.shortLabel,
                                                    style = MaterialTheme.typography.labelSmall,
                                                    color = catStyle.fg
                                                )
                                            }
                                        }

                                        Surface(
                                            shape = RoundedCornerShape(6.dp),
                                            color = if (hit.isApk) {
                                                MaterialTheme.colorScheme.primaryContainer
                                            } else {
                                                MaterialTheme.colorScheme.surfaceContainerHigh
                                            }
                                        ) {
                                            Text(
                                                text = hit.signatureType,
                                                fontFamily = JetBrainsMonoFontFamily,
                                                fontSize = 11.sp,
                                                fontWeight = FontWeight.SemiBold,
                                                color = if (hit.isApk) {
                                                    MaterialTheme.colorScheme.onPrimaryContainer
                                                } else {
                                                    MaterialTheme.colorScheme.primary
                                                },
                                                modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp)
                                            )
                                        }
                                    }

                                    Text(
                                        text = hit.classification.friendlyTitle,
                                        style = MaterialTheme.typography.titleSmall,
                                        fontWeight = FontWeight.SemiBold,
                                        color = MaterialTheme.colorScheme.onSurface
                                    )
                                    if (!hit.packageName.isNullOrBlank()) {
                                        Text(
                                            text = buildString {
                                                append(hit.packageName)
                                                if (!hit.appLabel.isNullOrBlank()) {
                                                    append(" • ")
                                                    append(hit.appLabel)
                                                }
                                            },
                                            fontFamily = JetBrainsMonoFontFamily,
                                            fontSize = 11.sp,
                                            color = MaterialTheme.colorScheme.secondary,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                            modifier = Modifier.testTag("deep_scan_apk_package_$index")
                                        )
                                    }
                                    Text(
                                        text = hit.classification.summary,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 2,
                                        overflow = TextOverflow.Ellipsis
                                    )

                                    if (hit.tags.isNotEmpty()) {
                                        Row(
                                            modifier = Modifier.horizontalScroll(rememberScrollState()),
                                            horizontalArrangement = Arrangement.spacedBy(5.dp)
                                        ) {
                                            hit.tags.forEach { tag ->
                                                Surface(
                                                    shape = RoundedCornerShape(5.dp),
                                                    color = MaterialTheme.colorScheme.primary.copy(alpha = 0.14f),
                                                    border = BorderStroke(
                                                        0.75.dp,
                                                        MaterialTheme.colorScheme.primary.copy(alpha = 0.45f)
                                                    )
                                                ) {
                                                    Text(
                                                        text = tag.uppercase(Locale.US),
                                                        fontFamily = JetBrainsMonoFontFamily,
                                                        fontSize = 9.5.sp,
                                                        fontWeight = FontWeight.Bold,
                                                        color = MaterialTheme.colorScheme.primary,
                                                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                                    )
                                                }
                                            }
                                        }
                                    }

                                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                                    val sizePrefix = if (hit.isExactSize) "" else "~"
                                    Text(
                                        text = "+0x%X (abs 0x%08X) • %s%s".format(
                                            Locale.US,
                                            hit.relativeOffset,
                                            hit.absoluteOffset,
                                            sizePrefix,
                                            formatByteSize(hit.estimatedSize)
                                        ),
                                        fontFamily = JetBrainsMonoFontFamily,
                                        fontSize = 10.5.sp,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )

                                    if (hit.isApk) {
                                        FilledTonalButton(
                                            onClick = { onOpenApkHit(hit) },
                                            enabled = !state.isActionBusy,
                                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .heightIn(min = 48.dp)
                                                .testTag("deep_scan_apk_editor_button_$index")
                                        ) {
                                            Icon(
                                                imageVector = Icons.Rounded.Android,
                                                contentDescription = null,
                                                modifier = Modifier.size(16.dp)
                                            )
                                            Spacer(modifier = Modifier.width(6.dp))
                                            Text(
                                                text = stringResource(R.string.apk_open_in_editor),
                                                fontSize = 12.5.sp
                                            )
                                        }
                                    }

                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        if (hit.supportsContentsInspection) {
                                            FilledTonalButton(
                                                onClick = { onInspectHitContents(hit) },
                                                enabled = !state.isActionBusy,
                                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp),
                                                modifier = Modifier
                                                    .weight(1.2f)
                                                    .heightIn(min = 48.dp)
                                                    .testTag("deep_scan_contents_button_$index")
                                            ) {
                                                Icon(
                                                    imageVector = Icons.Rounded.FolderOpen,
                                                    contentDescription = null,
                                                    modifier = Modifier.size(15.dp)
                                                )
                                                Spacer(modifier = Modifier.width(4.dp))
                                                Text(
                                                    text = stringResource(R.string.deep_scan_contents),
                                                    fontSize = 11.5.sp,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis
                                                )
                                            }
                                        }

                                        OutlinedButton(
                                            onClick = { onExportHit(hit) },
                                            enabled = !state.isActionBusy,
                                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp),
                                            modifier = Modifier
                                                .weight(1f)
                                                .heightIn(min = 48.dp)
                                                .testTag("deep_scan_export_button_$index")
                                        ) {
                                            Icon(
                                                imageVector = Icons.Rounded.Download,
                                                contentDescription = null,
                                                modifier = Modifier.size(15.dp)
                                            )
                                            Spacer(modifier = Modifier.width(4.dp))
                                            Text(
                                                text = stringResource(R.string.deep_scan_export),
                                                fontSize = 11.5.sp,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                        }

                                        TextButton(
                                            onClick = { onInspectHitHex(hit) },
                                            enabled = !state.isActionBusy,
                                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp),
                                            modifier = Modifier
                                                .heightIn(min = 48.dp)
                                                .testTag("deep_scan_hex_button_$index")
                                        ) {
                                            Text(
                                                text = stringResource(R.string.deep_scan_hex),
                                                fontSize = 12.sp
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {},
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                enabled = !state.isActionBusy,
                modifier = Modifier.testTag("deep_scan_close_button")
            ) {
                Text(stringResource(R.string.action_close))
            }
        }
    )
}

@Composable
fun CriticalReplaceWarningDialog(
    part: ManifestPart,
    onConfirmReplace: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        icon = {
            Icon(
                imageVector = Icons.Rounded.WarningAmber,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.error
            )
        },
        title = {
            Text(text = stringResource(R.string.critical_replace_title))
        },
        text = {
            Text(
                text = "Раздел «${part.friendlyTitle.ifBlank { part.name }}» (${part.name}) помечен как критичный для работы устройства. " +
                    "Неподходящий файл может вывести магнитолу из строя. Вы уверены, что хотите заменить его?",
                style = MaterialTheme.typography.bodyMedium
            )
        },
        confirmButton = {
            Button(
                onClick = onConfirmReplace,
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.error,
                    contentColor = MaterialTheme.colorScheme.onError
                ),
                modifier = Modifier.testTag("critical_replace_confirm_button")
            ) {
                Text(stringResource(R.string.critical_replace_confirm))
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                modifier = Modifier.testTag("critical_replace_cancel_button")
            ) {
                Text(stringResource(R.string.action_cancel))
            }
        }
    )
}

@Composable
fun DeepScanHexDialog(
    state: DeepScanHexDialogState,
    onJumpToOverview: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        icon = {
            Icon(
                imageVector = Icons.Rounded.Code,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary
            )
        },
        title = {
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(text = stringResource(R.string.deep_scan_hex_dump_title))
                Text(
                    text = state.title,
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 12.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        },
        text = {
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
                else -> {
                    val hScroll = rememberScrollState()
                    LazyColumn(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 140.dp, max = 320.dp)
                            .clip(MaterialTheme.shapes.small)
                            .background(MaterialTheme.colorScheme.background)
                            .horizontalScroll(hScroll)
                            .padding(10.dp)
                            .testTag("deep_scan_hex_rows"),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        items(state.rows, key = { it.offset }) { row ->
                            val leftHalf = row.hexBytes.take(8).joinToString(" ")
                            val rightHalf = row.hexBytes.drop(8).joinToString(" ")
                            val paddedHex = if (rightHalf.isNotEmpty()) "$leftHalf  $rightHalf" else leftHalf
                            Row(
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = "0x%08X:".format(Locale.US, row.offset),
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
            }
        },
        confirmButton = {
            FilledTonalButton(
                onClick = onJumpToOverview,
                modifier = Modifier.testTag("deep_scan_hex_jump_overview_button")
            ) {
                Text(stringResource(R.string.deep_scan_jump_overview))
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                modifier = Modifier.testTag("deep_scan_hex_close_button")
            ) {
                Text(stringResource(R.string.action_close))
            }
        }
    )
}

@Composable
fun ZipAddFilePathDialog(
    initialPath: String,
    onConfirm: (String) -> Unit,
    onDismiss: () -> Unit
) {
    var path by remember(initialPath) { mutableStateOf(initialPath) }

    AlertDialog(
        onDismissRequest = onDismiss,
        icon = {
            Icon(
                imageVector = Icons.Rounded.Add,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary
            )
        },
        title = { Text(stringResource(R.string.zip_add_file_title)) },
        text = {
            OutlinedTextField(
                value = path,
                onValueChange = { path = it },
                label = { Text(stringResource(R.string.zip_add_file_path_label)) },
                singleLine = true,
                textStyle = TextStyle(fontFamily = JetBrainsMonoFontFamily, fontSize = 13.sp),
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("zip_add_file_path_input")
            )
        },
        confirmButton = {
            Button(
                onClick = { onConfirm(path.trim().trimStart('/')) },
                enabled = path.trim().trimStart('/').isNotEmpty(),
                modifier = Modifier.testTag("zip_add_file_confirm_button")
            ) {
                Text(stringResource(R.string.zip_add_file_confirm))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.action_cancel))
            }
        }
    )
}

@Composable
fun PreBuildSummaryDialog(
    summary: PreBuildSummary,
    isDarkTheme: Boolean,
    onConfirmBuild: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        icon = {
            Icon(
                imageVector = Icons.Rounded.Build,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.tertiary
            )
        },
        title = { Text(stringResource(R.string.prebuild_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "Секций всего: ${summary.parts.size} • Изменено: ${summary.modifiedCount}",
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurface
                )

                val hasOversizedNonDesa = !summary.isDesa && summary.oversizedParts.isNotEmpty()
                val bannerText = when {
                    summary.isDesa && summary.anySizeChanged -> stringResource(R.string.prebuild_desa_warning)
                    summary.isDesa -> stringResource(R.string.prebuild_desa_unchanged)
                    hasOversizedNonDesa -> stringResource(R.string.prebuild_non_desa_oversize)
                    else -> null
                }
                if (bannerText != null) {
                    val warnColor = if (hasOversizedNonDesa) {
                        MaterialTheme.colorScheme.errorContainer
                    } else {
                        MaterialTheme.colorScheme.secondaryContainer
                    }
                    val warnFg = if (hasOversizedNonDesa) {
                        MaterialTheme.colorScheme.onErrorContainer
                    } else {
                        MaterialTheme.colorScheme.onSecondaryContainer
                    }
                    Surface(
                        color = warnColor,
                        shape = MaterialTheme.shapes.small
                    ) {
                        Text(
                            text = bannerText,
                            style = MaterialTheme.typography.bodySmall,
                            color = warnFg,
                            modifier = Modifier.padding(10.dp)
                        )
                    }
                }

                if (summary.buildWarnings.isNotEmpty()) {
                    Surface(
                        color = if (hasOversizedNonDesa) {
                            MaterialTheme.colorScheme.errorContainer
                        } else {
                            MaterialTheme.colorScheme.tertiaryContainer
                        },
                        shape = MaterialTheme.shapes.small,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("prebuild_control_warnings_card")
                    ) {
                        Column(
                            modifier = Modifier.padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Row(
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.WarningAmber,
                                    contentDescription = null,
                                    tint = if (hasOversizedNonDesa) {
                                        MaterialTheme.colorScheme.onErrorContainer
                                    } else {
                                        MaterialTheme.colorScheme.onTertiaryContainer
                                    },
                                    modifier = Modifier.size(16.dp)
                                )
                                Text(
                                    text = "Контроль размеров, выравнивания и целостности",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.Bold,
                                    color = if (hasOversizedNonDesa) {
                                        MaterialTheme.colorScheme.onErrorContainer
                                    } else {
                                        MaterialTheme.colorScheme.onTertiaryContainer
                                    }
                                )
                            }
                            summary.buildWarnings.forEach { warn ->
                                Text(
                                    text = "• $warn",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = if (hasOversizedNonDesa) {
                                        MaterialTheme.colorScheme.onErrorContainer
                                    } else {
                                        MaterialTheme.colorScheme.onTertiaryContainer
                                    }
                                )
                            }
                        }
                    }
                }

                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 260.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    itemsIndexed(summary.parts, key = { idx, p -> "${p.name}_$idx" }) { _, part ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(MaterialTheme.shapes.small)
                                .background(MaterialTheme.colorScheme.surfaceContainer)
                                .padding(horizontal = 10.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = part.name,
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.Medium,
                                    color = MaterialTheme.colorScheme.onSurface,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = if (part.isModified) {
                                        val diff = part.sizeDeltaBytes ?: 0L
                                        val sign = if (diff > 0L) "+$diff" else "$diff"
                                        "ИЗМЕНЁН ($sign Б)"
                                    } else {
                                        stringResource(R.string.prebuild_status_unchanged)
                                    },
                                    style = MaterialTheme.typography.labelSmall,
                                    color = if (part.isModified) {
                                        if (isDarkTheme) Color(0xFFFBBF24) else Color(0xFFB45309)
                                    } else {
                                        MaterialTheme.colorScheme.onSurfaceVariant
                                    }
                                )
                            }
                            if (part.isModified) {
                                Icon(
                                    imageVector = Icons.Rounded.CheckCircle,
                                    contentDescription = null,
                                    tint = if (isDarkTheme) Color(0xFFFBBF24) else Color(0xFFB45309),
                                    modifier = Modifier.size(16.dp)
                                )
                            }
                        }
                    }
                }

                Text(
                    text = stringResource(R.string.prebuild_original_safe),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        },
        confirmButton = {
            Button(
                onClick = onConfirmBuild,
                modifier = Modifier.testTag("prebuild_confirm_button")
            ) {
                Text(stringResource(R.string.prebuild_confirm))
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                modifier = Modifier.testTag("prebuild_cancel_button")
            ) {
                Text(stringResource(R.string.action_cancel))
            }
        }
    )
}



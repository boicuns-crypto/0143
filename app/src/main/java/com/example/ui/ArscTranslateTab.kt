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
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AutoFixHigh
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material.icons.rounded.Translate
import androidx.compose.material.icons.rounded.UploadFile
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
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
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.R
import com.example.fwtool.ArscSourceLanguage
import com.example.fwtool.ArscStringItem
import com.example.fwtool.ArscTranslateEngineMode
import com.example.fwtool.ArscTranslateSettings
import com.example.fwtool.ArscTranslatorEngine
import com.example.ui.theme.JetBrainsMonoFontFamily
import java.util.Locale

@Composable
fun ApkTranslateTabContent(
    state: ArscTranslatorState,
    isBusy: Boolean,
    onLoadStrings: () -> Unit,
    onToggleOnlyUntranslated: (Boolean) -> Unit,
    onToggleOnlyUiStrings: (Boolean) -> Unit,
    onToggleOnlyChinese: (Boolean) -> Unit,
    onUpdateStringTranslation: (Int, String) -> Unit,
    onAutoTranslateVisible: (List<ArscStringItem>) -> Unit,
    onStopAutoTranslate: () -> Unit,
    onUpdateTranslateSettings: (ArscTranslateSettings) -> Unit,
    onExportDictionaryJson: () -> Unit,
    onImportDictionaryJson: () -> Unit,
    onApplyTranslations: () -> Unit,
    onCopyText: (String) -> Unit
) {
    var searchQuery by remember { mutableStateOf("") }
    var editingItem by remember { mutableStateOf<ArscStringItem?>(null) }
    var showSettingsDialog by remember { mutableStateOf(false) }

    if (state.isLoading) {
        Box(
            modifier = Modifier.fillMaxSize(),
            contentAlignment = Alignment.Center
        ) {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                CircularProgressIndicator()
                Text(
                    text = "Чтение resources.arsc…",
                    style = MaterialTheme.typography.bodyMedium
                )
            }
        }
        return
    }

    if (state.error != null && state.items.isEmpty()) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(20.dp),
            contentAlignment = Alignment.Center
        ) {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = state.error,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error
                )
                OutlinedButton(onClick = onLoadStrings, enabled = !isBusy) {
                    Text("Повторить")
                }
            }
        }
        return
    }

    val filtered = remember(
        state.items,
        state.onlyUntranslated,
        state.onlyUiStrings,
        state.onlyChinese,
        searchQuery
    ) {
        val q = searchQuery.trim().lowercase(Locale.US)
        state.items.filter { item ->
            if (item.original.isBlank()) return@filter false
            if (state.onlyUiStrings && item.isTechnical) return@filter false
            if (state.onlyChinese && !item.hasChinese) return@filter false
            if (state.onlyUntranslated && item.hasCyrillic) return@filter false
            if (q.isEmpty()) true
            else item.original.lowercase(Locale.US).contains(q) ||
                item.translation.lowercase(Locale.US).contains(q)
        }
    }
    val chineseCount = remember(state.items) {
        state.items.count { it.hasChinese }
    }
    val translatedCount = remember(state.items) {
        state.items.count { it.translation.isNotBlank() }
    }
    val technicalCount = remember(state.items) {
        state.items.count { it.isTechnical }
    }
    val warningCount = remember(state.items) {
        state.items.count { it.hasPlaceholderWarning }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        if (state.isTranslating) {
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                shape = MaterialTheme.shapes.small,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("arsc_progress_banner")
            ) {
                Column(
                    modifier = Modifier.padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = state.translateProgressMessage
                                    ?: "Переведено: ${state.translatedCountSoFar} / ${state.translateTotalTarget} строк • Пропущено технических: ${state.skippedTechnicalCount}",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.primary
                            )
                            Text(
                                text = "${state.settings.engineMode.label} • ${state.settings.sourceLanguage.id} → ru",
                                fontFamily = JetBrainsMonoFontFamily,
                                fontSize = 10.5.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        FilledTonalButton(
                            onClick = onStopAutoTranslate,
                            colors = ButtonDefaults.filledTonalButtonColors(
                                containerColor = MaterialTheme.colorScheme.errorContainer,
                                contentColor = MaterialTheme.colorScheme.onErrorContainer
                            ),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("arsc_stop_translate_button")
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Stop,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(modifier = Modifier.width(4.dp))
                            Text(
                                text = stringResource(R.string.arsc_stop_translate),
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 12.sp
                            )
                        }
                    }
                    val p = state.translateProgress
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

        if (state.error != null) {
            Surface(
                color = MaterialTheme.colorScheme.errorContainer,
                shape = MaterialTheme.shapes.small,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = state.error,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onErrorContainer,
                    modifier = Modifier.padding(10.dp)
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
                placeholder = { Text("Поиск строки для перевода…") },
                leadingIcon = {
                    Icon(Icons.Rounded.Search, contentDescription = null, modifier = Modifier.size(18.dp))
                },
                singleLine = true,
                modifier = Modifier
                    .weight(1f)
                    .testTag("arsc_search_field")
            )
            IconButton(
                onClick = { showSettingsDialog = true },
                enabled = !isBusy && !state.isTranslating,
                modifier = Modifier
                    .size(48.dp)
                    .testTag("arsc_settings_button")
            ) {
                Icon(
                    imageVector = Icons.Rounded.Settings,
                    contentDescription = "Настройки автоперевода"
                )
            }
        }

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            FilterChip(
                selected = state.onlyChinese,
                onClick = { onToggleOnlyChinese(!state.onlyChinese) },
                leadingIcon = if (state.onlyChinese) {
                    { Icon(Icons.Rounded.Check, contentDescription = null, modifier = Modifier.size(16.dp)) }
                } else null,
                label = {
                    Text(
                        text = stringResource(R.string.arsc_only_chinese),
                        fontSize = 11.5.sp
                    )
                },
                modifier = Modifier.testTag("arsc_only_chinese_chip")
            )

            FilterChip(
                selected = state.onlyUiStrings,
                onClick = { onToggleOnlyUiStrings(!state.onlyUiStrings) },
                leadingIcon = if (state.onlyUiStrings) {
                    { Icon(Icons.Rounded.Check, contentDescription = null, modifier = Modifier.size(16.dp)) }
                } else null,
                label = {
                    Text(
                        text = stringResource(R.string.arsc_only_ui_strings),
                        fontSize = 11.5.sp
                    )
                },
                modifier = Modifier.testTag("arsc_only_ui_chip")
            )

            FilterChip(
                selected = state.onlyUntranslated,
                onClick = { onToggleOnlyUntranslated(!state.onlyUntranslated) },
                leadingIcon = if (state.onlyUntranslated) {
                    { Icon(Icons.Rounded.Check, contentDescription = null, modifier = Modifier.size(16.dp)) }
                } else null,
                label = {
                    Text(
                        text = stringResource(R.string.arsc_only_untranslated),
                        fontSize = 11.5.sp
                    )
                },
                modifier = Modifier.testTag("arsc_only_untranslated_chip")
            )
        }

        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "Китайских строк: $chineseCount • Переведено: $translatedCount",
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.primary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier
                        .weight(1f)
                        .testTag("arsc_chinese_counter")
                )
                if (warningCount > 0) {
                    Text(
                        text = "⚠ $warningCount",
                        fontFamily = JetBrainsMonoFontFamily,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold,
                        color = Color(0xFFD97706)
                    )
                }
            }
            Text(
                text = "Показано: ${filtered.size} • Направление: ${state.settings.sourceLanguage.id} → ru • Пропущено тех.: $technicalCount",
                fontFamily = JetBrainsMonoFontFamily,
                fontSize = 10.sp,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            FilledTonalButton(
                onClick = { onAutoTranslateVisible(filtered) },
                enabled = !isBusy && !state.isTranslating && filtered.isNotEmpty(),
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                modifier = Modifier
                    .weight(1.35f)
                    .heightIn(min = 48.dp)
                    .testTag("arsc_auto_translate_button")
            ) {
                Icon(Icons.Rounded.AutoFixHigh, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = stringResource(R.string.arsc_auto_translate),
                    fontSize = 11.5.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            OutlinedButton(
                onClick = onExportDictionaryJson,
                enabled = !isBusy && !state.isTranslating && state.items.isNotEmpty(),
                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp),
                modifier = Modifier
                    .weight(0.95f)
                    .heightIn(min = 48.dp)
                    .testTag("arsc_export_dict_button")
            ) {
                Icon(Icons.Rounded.Download, contentDescription = null, modifier = Modifier.size(15.dp))
                Spacer(modifier = Modifier.width(4.dp))
                Text("JSON ↑", fontSize = 11.5.sp)
            }
            OutlinedButton(
                onClick = onImportDictionaryJson,
                enabled = !isBusy && !state.isTranslating && state.items.isNotEmpty(),
                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp),
                modifier = Modifier
                    .weight(0.95f)
                    .heightIn(min = 48.dp)
                    .testTag("arsc_import_dict_button")
            ) {
                Icon(Icons.Rounded.UploadFile, contentDescription = null, modifier = Modifier.size(15.dp))
                Spacer(modifier = Modifier.width(4.dp))
                Text("JSON ↓", fontSize = 11.5.sp)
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
                    text = "Строк для отображения не найдено",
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
                    key = { _, item -> item.index }
                ) { index, item ->
                    val hasTrans = item.translation.isNotBlank()
                    val cardBg = if (item.hasPlaceholderWarning) {
                        MaterialTheme.colorScheme.tertiaryContainer.copy(alpha = 0.25f)
                    } else {
                        MaterialTheme.colorScheme.surfaceContainer
                    }
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(MaterialTheme.shapes.small)
                            .background(cardBg)
                            .clickable(enabled = !isBusy && !state.isTranslating) {
                                editingItem = item
                            }
                            .padding(10.dp)
                            .testTag("arsc_string_item_$index"),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Row(
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = "#${item.index}",
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 10.5.sp,
                                    color = MaterialTheme.colorScheme.secondary
                                )
                                if (item.isTechnical) {
                                    Text(
                                        text = "TECH",
                                        fontFamily = JetBrainsMonoFontFamily,
                                        fontSize = 9.5.sp,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                            Row(
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                if (item.hasPlaceholderWarning) {
                                    Surface(
                                        color = Color(0xFFFEF3C7),
                                        shape = MaterialTheme.shapes.extraSmall
                                    ) {
                                        Row(
                                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.spacedBy(4.dp)
                                        ) {
                                            Icon(
                                                imageVector = Icons.Rounded.WarningAmber,
                                                contentDescription = stringResource(R.string.arsc_placeholder_warning),
                                                tint = Color(0xFF92400E),
                                                modifier = Modifier.size(13.dp)
                                            )
                                            Text(
                                                text = "Спецсимволы",
                                                fontSize = 10.sp,
                                                fontWeight = FontWeight.Bold,
                                                color = Color(0xFF92400E)
                                            )
                                        }
                                    }
                                }
                                if (hasTrans) {
                                    Text(
                                        text = "RU",
                                        fontFamily = JetBrainsMonoFontFamily,
                                        fontSize = 10.5.sp,
                                        fontWeight = FontWeight.Bold,
                                        color = MaterialTheme.colorScheme.tertiary
                                    )
                                }
                            }
                        }

                        if (hasTrans) {
                            Text(
                                text = item.original,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = item.translation,
                                style = MaterialTheme.typography.bodyLarge,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.primary,
                                maxLines = 3,
                                overflow = TextOverflow.Ellipsis
                            )
                        } else {
                            Text(
                                text = item.original,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 3,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
            }
        }

        Button(
            onClick = onApplyTranslations,
            enabled = !isBusy && !state.isTranslating && translatedCount > 0,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp)
                .testTag("arsc_apply_button")
        ) {
            Icon(Icons.Rounded.Translate, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(modifier = Modifier.width(8.dp))
            Text("${stringResource(R.string.arsc_apply_translation)} ($translatedCount)")
        }
    }

    editingItem?.let { item ->
        var draft by remember(item.index) { mutableStateOf(item.translation.ifBlank { item.original }) }
        val expectedTokens = remember(item.original) {
            ArscTranslatorEngine.extractPlaceholders(item.original)
        }
        val draftMismatch = ArscTranslatorEngine.hasPlaceholderMismatch(item.original, draft)
        AlertDialog(
            onDismissRequest = { editingItem = null },
            title = { Text("Перевод строки #${item.index}") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("Оригинал:", style = MaterialTheme.typography.labelMedium)
                        TextButton(onClick = { onCopyText(item.original) }) {
                            Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(15.dp))
                            Spacer(modifier = Modifier.width(4.dp))
                            Text(stringResource(R.string.zip_text_copy))
                        }
                    }
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(MaterialTheme.shapes.small)
                            .background(MaterialTheme.colorScheme.background)
                            .padding(10.dp)
                    ) {
                        Text(
                            text = item.original,
                            fontFamily = JetBrainsMonoFontFamily,
                            fontSize = 12.sp
                        )
                    }
                    if (expectedTokens.isNotEmpty()) {
                        Surface(
                            color = if (draftMismatch) Color(0xFFFEF3C7) else MaterialTheme.colorScheme.surfaceContainerHigh,
                            shape = MaterialTheme.shapes.small,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                modifier = Modifier.padding(8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.WarningAmber,
                                    contentDescription = null,
                                    tint = if (draftMismatch) Color(0xFF92400E) else MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(16.dp)
                                )
                                Text(
                                    text = if (draftMismatch) {
                                        "Не совпадают спецсимволы! Ожидается: ${expectedTokens.joinToString(" ")}"
                                    } else {
                                        "Спецсимволы сохранены: ${expectedTokens.joinToString(" ")}"
                                    },
                                    fontSize = 11.sp,
                                    color = if (draftMismatch) Color(0xFF92400E) else MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                    OutlinedTextField(
                        value = draft,
                        onValueChange = { draft = it },
                        label = { Text("Перевод на русский") },
                        minLines = 2,
                        maxLines = 5,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("arsc_edit_translation_field")
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        onUpdateStringTranslation(item.index, draft.trim())
                        editingItem = null
                    },
                    modifier = Modifier.testTag("arsc_edit_save_button")
                ) {
                    Text("Сохранить")
                }
            },
            dismissButton = {
                TextButton(onClick = { editingItem = null }) {
                    Text(stringResource(R.string.action_cancel))
                }
            }
        )
    }

    if (showSettingsDialog) {
        var selectedMode by remember { mutableStateOf(state.settings.engineMode) }
        var selectedSourceLang by remember { mutableStateOf(state.settings.sourceLanguage) }
        var geminiApiKey by remember { mutableStateOf(state.settings.geminiApiKey) }
        var geminiModel by remember { mutableStateOf(state.settings.geminiModel) }
        var openAiBaseUrl by remember { mutableStateOf(state.settings.openAiBaseUrl) }
        var openAiApiKey by remember { mutableStateOf(state.settings.openAiApiKey) }
        var openAiModel by remember { mutableStateOf(state.settings.openAiModel) }
        var customEndpoint by remember { mutableStateOf(state.settings.customEndpointUrl) }
        var customApiKey by remember { mutableStateOf(state.settings.apiKey) }

        AlertDialog(
            onDismissRequest = { showSettingsDialog = false },
            title = { Text("Настройки автоперевода") },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = "${stringResource(R.string.arsc_source_lang_label)} (→ Русский):",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        ArscSourceLanguage.entries.forEach { lang ->
                            FilterChip(
                                selected = selectedSourceLang == lang,
                                onClick = { selectedSourceLang = lang },
                                leadingIcon = if (selectedSourceLang == lang) {
                                    { Icon(Icons.Rounded.Check, contentDescription = null, modifier = Modifier.size(15.dp)) }
                                } else null,
                                label = { Text(lang.label, fontSize = 11.sp) },
                                modifier = Modifier.testTag("arsc_source_lang_${lang.id}")
                            )
                        }
                    }

                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                    Text(
                        text = "Выберите движок перевода (сохраняется в настройках):",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    ArscTranslateEngineMode.entries.forEach { mode ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 48.dp)
                                .clip(MaterialTheme.shapes.small)
                                .clickable { selectedMode = mode }
                                .padding(horizontal = 4.dp, vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            RadioButton(
                                selected = selectedMode == mode,
                                onClick = { selectedMode = mode }
                            )
                            Text(
                                text = mode.label,
                                style = MaterialTheme.typography.bodySmall,
                                fontWeight = if (selectedMode == mode) FontWeight.SemiBold else FontWeight.Normal,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }
                    }

                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                    when (selectedMode) {
                        ArscTranslateEngineMode.AI_GEMINI -> {
                            Text(
                                text = "Пакетный ИИ-перевод по 50 строк за 1 запрос с адаптацией под экран автомагнитолы.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            OutlinedTextField(
                                value = geminiApiKey,
                                onValueChange = { geminiApiKey = it },
                                label = { Text("Gemini API Key") },
                                placeholder = { Text("AIza...") },
                                singleLine = true,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("arsc_settings_gemini_key")
                            )
                            OutlinedTextField(
                                value = geminiModel,
                                onValueChange = { geminiModel = it },
                                label = { Text("Модель Gemini") },
                                placeholder = { Text("gemini-2.5-flash") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                        }

                        ArscTranslateEngineMode.AI_OPENAI -> {
                            Text(
                                text = "Совместим с OpenAI, DeepSeek, OpenRouter и локальными серверами.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            OutlinedTextField(
                                value = openAiBaseUrl,
                                onValueChange = { openAiBaseUrl = it },
                                label = { Text("Base URL") },
                                placeholder = { Text("https://api.openai.com/v1") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            OutlinedTextField(
                                value = openAiApiKey,
                                onValueChange = { openAiApiKey = it },
                                label = { Text("API Key") },
                                placeholder = { Text("sk-...") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            OutlinedTextField(
                                value = openAiModel,
                                onValueChange = { openAiModel = it },
                                label = { Text("Модель") },
                                placeholder = { Text("gpt-4o-mini / deepseek-chat") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                        }

                        ArscTranslateEngineMode.FALLBACK_FREE -> {
                            Text(
                                text = "Работает без API-ключа. При блокировке или сбое Google автоматически переключается на MyMemory и Lingva с паузой между запросами.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }

                        ArscTranslateEngineMode.CUSTOM_LIBRE -> {
                            OutlinedTextField(
                                value = customEndpoint,
                                onValueChange = { customEndpoint = it },
                                label = { Text("URL сервера LibreTranslate") },
                                placeholder = { Text("https://libretranslate.com/translate") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            OutlinedTextField(
                                value = customApiKey,
                                onValueChange = { customApiKey = it },
                                label = { Text("API-ключ (опционально)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                        }
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        onUpdateTranslateSettings(
                            ArscTranslateSettings(
                                engineMode = selectedMode,
                                sourceLanguage = selectedSourceLang,
                                geminiApiKey = geminiApiKey.trim(),
                                geminiModel = geminiModel.trim().ifEmpty { "gemini-2.5-flash" },
                                openAiBaseUrl = openAiBaseUrl.trim().ifEmpty { "https://api.openai.com/v1" },
                                openAiApiKey = openAiApiKey.trim(),
                                openAiModel = openAiModel.trim().ifEmpty { "gpt-4o-mini" },
                                customEndpointUrl = customEndpoint.trim(),
                                apiKey = customApiKey.trim(),
                                batchSize = state.settings.batchSize
                            )
                        )
                        showSettingsDialog = false
                    },
                    modifier = Modifier.testTag("arsc_settings_save_button")
                ) {
                    Text("Сохранить")
                }
            },
            dismissButton = {
                TextButton(onClick = { showSettingsDialog = false }) {
                    Text(stringResource(R.string.action_cancel))
                }
            }
        )
    }
}

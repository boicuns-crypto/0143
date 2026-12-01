package com.example.ui

import android.content.Context
import android.content.Intent
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.FileDownload
import androidx.compose.material.icons.rounded.FileOpen
import androidx.compose.material.icons.rounded.ManageSearch
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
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
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.FileProvider
import com.example.R
import com.example.fwtool.BinarySearchEncoding
import com.example.fwtool.BinarySearchHit
import com.example.fwtool.BinarySearchMode
import com.example.ui.theme.JetBrainsMonoFontFamily
import java.io.File
import java.util.Locale

private data class SearchPreset(
    val query: String,
    val hint: String
)

private val SEARCH_PRESETS = listOf(
    SearchPreset("AIR CONDITIONING CONTROL", "Климат (EN)"),
    SearchPreset("Front Assist", "AEB / Столкновение"),
    SearchPreset("Fatigue Reminder", "Усталость водителя"),
    SearchPreset("疲劳驾驶", "疲劳驾驶 (Усталость)"),
    SearchPreset("前部辅助", "前部辅助 (Front Assist)"),
    SearchPreset("空调控制", "空调控制 (Климат)")
)

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun BinarySearchScreen(
    state: BinarySearchState,
    availableTargets: List<BinarySearchTargetOption>,
    onSelectTarget: (BinarySearchTargetOption) -> Unit,
    onPickExternalFile: () -> Unit,
    onQueryChange: (String) -> Unit,
    onApplyPreset: (String) -> Unit,
    onSelectMode: (BinarySearchMode) -> Unit,
    onStartSearch: () -> Unit,
    onStopSearch: () -> Unit,
    onExportJsonToWorkspace: () -> Unit,
    onSaveJsonCopyToUri: () -> Unit,
    onCopyText: (String) -> Unit,
    onNavigateBack: () -> Unit
) {
    val context = LocalContext.current
    var previewJsonText by remember { mutableStateOf<String?>(null) }
    var resultEncodingFilter by remember { mutableStateOf<BinarySearchEncoding?>(null) }

    val summary = state.summary
    val displayedHits = remember(summary, resultEncodingFilter) {
        val hits = summary?.hits.orEmpty()
        val f = resultEncodingFilter
        if (f == null) hits else hits.filter { it.encoding == f }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("binary_search_screen_list"),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // 1. Заголовок и панель управления поиском
        item(key = "binary_search_controls") {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        IconButton(
                            onClick = onNavigateBack,
                            enabled = !state.isSearching,
                            modifier = Modifier
                                .size(48.dp)
                                .testTag("binary_search_back_button")
                        ) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                                contentDescription = stringResource(R.string.action_back)
                            )
                        }
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = MaterialTheme.colorScheme.primaryContainer,
                            modifier = Modifier.size(40.dp)
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Icon(
                                    imageVector = Icons.Rounded.ManageSearch,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.onPrimaryContainer,
                                    modifier = Modifier.size(22.dp)
                                )
                            }
                        }
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = stringResource(R.string.binary_search_title),
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = state.selectedTargetLabel.ifBlank {
                                    "Выберите .bin, .img или распакованный файл для сканирования (UTF-8 + UTF-16LE)"
                                },
                                fontFamily = if (state.selectedTargetLabel.isNotBlank()) JetBrainsMonoFontFamily else null,
                                fontSize = 11.5.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }

                    // Выбор цели сканирования (.bin / .img / распакованные файлы / внешний файл)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        availableTargets.forEach { target ->
                            val isSelected = state.selectedTargetKey == target.key
                            FilterChip(
                                selected = isSelected,
                                onClick = { if (!state.isSearching) onSelectTarget(target) },
                                label = {
                                    Text(
                                        text = target.label,
                                        fontFamily = JetBrainsMonoFontFamily,
                                        fontSize = 11.sp,
                                        maxLines = 1
                                    )
                                },
                                modifier = Modifier.testTag("binary_target_${target.key}")
                            )
                        }
                        OutlinedButton(
                            onClick = onPickExternalFile,
                            enabled = !state.isSearching,
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("binary_search_pick_file_button")
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.FileOpen,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(modifier = Modifier.width(4.dp))
                            Text("Выбрать файл…", fontSize = 11.5.sp)
                        }
                    }

                    // Поле ввода фразы (поддержка нескольких фраз через запятую)
                    OutlinedTextField(
                        value = state.queryInput,
                        onValueChange = onQueryChange,
                        enabled = !state.isSearching,
                        label = { Text("Фразы для поиска (через запятую)") },
                        placeholder = { Text("Например: Front Assist, 空调控制, Kanzi", fontSize = 13.sp) },
                        singleLine = false,
                        maxLines = 3,
                        leadingIcon = {
                            Icon(imageVector = Icons.Rounded.Search, contentDescription = null)
                        },
                        trailingIcon = {
                            if (state.queryInput.isNotEmpty() && !state.isSearching) {
                                IconButton(onClick = { onQueryChange("") }) {
                                    Icon(imageVector = Icons.Rounded.Close, contentDescription = "Очистить")
                                }
                            }
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("binary_search_query_input")
                    )

                    // Быстрые чипы-пресеты
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(
                            text = "Быстрые пресеты (нажмите для подстановки):",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        FlowRow(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            SEARCH_PRESETS.forEach { preset ->
                                val active = state.queryInput.contains(preset.query, ignoreCase = true)
                                FilterChip(
                                    selected = active,
                                    onClick = { if (!state.isSearching) onApplyPreset(preset.query) },
                                    label = {
                                        Text(
                                            text = if (preset.hint.contains(preset.query)) preset.hint else preset.query,
                                            fontSize = 11.5.sp,
                                            maxLines = 1
                                        )
                                    },
                                    modifier = Modifier.testTag("binary_preset_${preset.query.hashCode()}")
                                )
                            }
                        }
                    }

                    // Переключатель режима: Сырой поиск vs Глубокий поиск
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        BinarySearchMode.entries.forEach { mode ->
                            val selected = state.mode == mode
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = if (selected) {
                                    MaterialTheme.colorScheme.primaryContainer
                                } else {
                                    MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f)
                                },
                                border = BorderStroke(
                                    width = if (selected) 1.5.dp else 1.dp,
                                    color = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outlineVariant
                                ),
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 48.dp)
                                    .clickable(enabled = !state.isSearching) { onSelectMode(mode) }
                                    .testTag("binary_mode_${mode.name.lowercase(Locale.US)}")
                            ) {
                                Box(
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 10.dp),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Text(
                                        text = mode.label,
                                        style = MaterialTheme.typography.labelMedium,
                                        fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                                        color = if (selected) {
                                            MaterialTheme.colorScheme.onPrimaryContainer
                                        } else {
                                            MaterialTheme.colorScheme.onSurfaceVariant
                                        },
                                        maxLines = 2,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            }
                        }
                    }

                    // Кнопки «Найти» / «Стоп» и «Экспорт JSON»
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = onStartSearch,
                            enabled = !state.isSearching && state.selectedTargetFiles.isNotEmpty() && state.queryInput.isNotBlank(),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                            modifier = Modifier
                                .weight(1.3f)
                                .heightIn(min = 48.dp)
                                .testTag("binary_search_start_button")
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Search,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = stringResource(R.string.binary_search_start),
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                        }

                        if (state.isSearching) {
                            Button(
                                onClick = onStopSearch,
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = MaterialTheme.colorScheme.error,
                                    contentColor = MaterialTheme.colorScheme.onError
                                ),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                                modifier = Modifier
                                    .weight(0.9f)
                                    .heightIn(min = 48.dp)
                                    .testTag("binary_search_stop_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Stop,
                                    contentDescription = null,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(modifier = Modifier.width(4.dp))
                                Text(stringResource(R.string.arsc_stop_translate), fontSize = 13.sp)
                            }
                        } else if (summary != null) {
                            FilledTonalButton(
                                onClick = onExportJsonToWorkspace,
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 48.dp)
                                    .testTag("binary_search_export_json_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.FileDownload,
                                    contentDescription = null,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(
                                    text = stringResource(R.string.assistants_export_json),
                                    fontSize = 12.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }

                    // Прогресс-бар (проценты / прочитано МБ / текущий файл)
                    if (state.isSearching) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("binary_search_progress_box"),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            val pctLabel = state.progress?.let { "${(it * 100).toInt()}%" } ?: "…"
                            val mbDone = String.format(Locale.US, "%.1f", state.readBytes / (1024.0 * 1024.0))
                            val mbTotal = String.format(Locale.US, "%.1f", state.totalBytes.coerceAtLeast(1L) / (1024.0 * 1024.0))
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = "$pctLabel • $mbDone / $mbTotal МБ",
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme.primary
                                )
                                Text(
                                    text = "Совпадений: ${state.matchesSoFar}",
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 11.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            Text(
                                text = state.currentFileLabel.ifBlank { "Чтение потоком…" },
                                fontFamily = JetBrainsMonoFontFamily,
                                fontSize = 10.5.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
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

                    // Ошибка
                    state.error?.let { err ->
                        Surface(
                            color = MaterialTheme.colorScheme.errorContainer,
                            shape = RoundedCornerShape(8.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = err,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onErrorContainer,
                                modifier = Modifier.padding(10.dp)
                            )
                        }
                    }

                    // Баннер сохранённого binary_search_report.json
                    state.savedReportFile?.let { reportFile ->
                        Surface(
                            color = MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.7f),
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.secondary.copy(alpha = 0.35f)),
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("binary_search_saved_report_banner")
                        ) {
                            Column(
                                modifier = Modifier.padding(10.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Text(
                                    text = "Отчёт сохранён: workspace/${reportFile.name} (${reportFile.length() / 1024} КБ)",
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Medium,
                                    color = MaterialTheme.colorScheme.onSecondaryContainer
                                )
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    FilledTonalButton(
                                        onClick = { shareBinaryReport(context, reportFile) },
                                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                        modifier = Modifier
                                            .weight(1f)
                                            .heightIn(min = 48.dp)
                                    ) {
                                        Icon(Icons.Rounded.Share, null, Modifier.size(16.dp))
                                        Spacer(Modifier.width(4.dp))
                                        Text("Поделиться", fontSize = 11.5.sp, maxLines = 1)
                                    }
                                    OutlinedButton(
                                        onClick = {
                                            previewJsonText = runCatching {
                                                val raw = reportFile.readText(Charsets.UTF_8)
                                                if (raw.length > 80_000) raw.substring(0, 80_000) + "\n…" else raw
                                            }.getOrElse { "Ошибка: ${it.message}" }
                                        },
                                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                        modifier = Modifier
                                            .weight(1f)
                                            .heightIn(min = 48.dp)
                                    ) {
                                        Icon(Icons.Rounded.Visibility, null, Modifier.size(16.dp))
                                        Spacer(Modifier.width(4.dp))
                                        Text("Открыть", fontSize = 11.5.sp, maxLines = 1)
                                    }
                                    OutlinedButton(
                                        onClick = onSaveJsonCopyToUri,
                                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                        modifier = Modifier.heightIn(min = 48.dp)
                                    ) {
                                        Icon(Icons.Rounded.FileDownload, "Сохранить копию", Modifier.size(16.dp))
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. Сводка и результаты поиска
        if (summary != null) {
            item(key = "binary_search_summary_bar") {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    val scannedMb = String.format(Locale.US, "%.2f", summary.scannedBytes / (1024.0 * 1024.0))
                    val limitNote = if (summary.truncatedByLimit) " • лимит 500" else ""
                    Text(
                        text = "Найдено: ${summary.totalMatches}$limitNote • Файлов: ${summary.scannedFilesCount} • Проверено: $scannedMb МБ • ${summary.durationMs} мс",
                        fontFamily = JetBrainsMonoFontFamily,
                        fontSize = 11.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(horizontal = 2.dp)
                    )
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        FilterChip(
                            selected = resultEncodingFilter == null,
                            onClick = { resultEncodingFilter = null },
                            label = { Text("Все (${summary.hits.size})", fontSize = 11.5.sp) }
                        )
                        BinarySearchEncoding.entries.forEach { enc ->
                            val cnt = summary.hits.count { it.encoding == enc }
                            FilterChip(
                                selected = resultEncodingFilter == enc,
                                onClick = { resultEncodingFilter = enc },
                                label = { Text("${enc.label} ($cnt)", fontSize = 11.5.sp) }
                            )
                        }
                    }
                }
            }

            if (displayedHits.isEmpty()) {
                item(key = "binary_search_no_hits") {
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = "Совпадений не найдено. Попробуйте переключить режим на «Глубокий (внутри APK и архивов)» или выбрать другой образ раздела (.img).",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(16.dp)
                        )
                    }
                }
            } else {
                itemsIndexed(
                    items = displayedHits,
                    key = { idx, hit -> "${idx}_${hit.offsetBytes}_${hit.encoding.name}_${hit.filePath.hashCode()}" }
                ) { _, hit ->
                    BinarySearchHitCard(
                        hit = hit,
                        onCopy = {
                            val txt = "[${hit.encoding.label} | ${hit.offsetHex} | ${hit.matchedQuery}]\n${hit.filePath}\n${hit.contextSnippet}"
                            onCopyText(txt)
                        }
                    )
                }
            }
        }
    }

    previewJsonText?.let { json ->
        AlertDialog(
            onDismissRequest = { previewJsonText = null },
            title = {
                Text(
                    text = "binary_search_report.json",
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 14.sp
                )
            },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 420.dp)
                        .verticalScroll(rememberScrollState())
                        .background(
                            MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                            RoundedCornerShape(8.dp)
                        )
                        .padding(10.dp)
                ) {
                    Text(
                        text = json,
                        fontFamily = JetBrainsMonoFontFamily,
                        fontSize = 10.5.sp,
                        lineHeight = 15.sp
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = { previewJsonText = null }) {
                    Text(stringResource(R.string.action_close))
                }
            },
            dismissButton = {
                TextButton(onClick = { onCopyText(json) }) {
                    Text(stringResource(R.string.cd_copy))
                }
            }
        )
    }
}

@Composable
private fun BinarySearchHitCard(
    hit: BinarySearchHit,
    onCopy: () -> Unit
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(
                    modifier = Modifier.weight(1f),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Surface(
                        shape = RoundedCornerShape(6.dp),
                        color = MaterialTheme.colorScheme.primaryContainer
                    ) {
                        Text(
                            text = hit.offsetHex,
                            fontFamily = JetBrainsMonoFontFamily,
                            fontSize = 10.5.sp,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onPrimaryContainer,
                            modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.dp)
                        )
                    }
                    Surface(
                        shape = RoundedCornerShape(6.dp),
                        color = if (hit.encoding == BinarySearchEncoding.UTF_8) {
                            MaterialTheme.colorScheme.tertiaryContainer
                        } else {
                            MaterialTheme.colorScheme.secondaryContainer
                        }
                    ) {
                        Text(
                            text = hit.encoding.label,
                            fontFamily = JetBrainsMonoFontFamily,
                            fontSize = 10.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSecondaryContainer,
                            modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.dp)
                        )
                    }
                    Surface(
                        shape = RoundedCornerShape(6.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant
                    ) {
                        Text(
                            text = hit.matchedQuery,
                            fontSize = 10.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.dp)
                        )
                    }
                }
                IconButton(
                    onClick = onCopy,
                    modifier = Modifier.size(48.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.ContentCopy,
                        contentDescription = stringResource(R.string.cd_copy),
                        modifier = Modifier.size(18.dp),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            Text(
                text = hit.filePath,
                fontFamily = JetBrainsMonoFontFamily,
                fontSize = 11.sp,
                color = MaterialTheme.colorScheme.primary
            )

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))

            Text(
                text = hit.contextSnippet.ifBlank { "(совпадение найдено)" },
                fontFamily = JetBrainsMonoFontFamily,
                fontSize = 11.5.sp,
                lineHeight = 16.sp,
                color = MaterialTheme.colorScheme.onSurface
            )
        }
    }
}

private fun shareBinaryReport(context: Context, file: File) {
    runCatching {
        val uri = FileProvider.getUriForFile(
            context,
            "${context.packageName}.fileprovider",
            file
        )
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "application/json"
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_SUBJECT, "Binary Search Report (${file.name})")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        context.startActivity(Intent.createChooser(intent, "Поделиться отчётом JSON"))
    }
}

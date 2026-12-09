package com.example.ui

import android.content.Context
import android.content.Intent
import androidx.activity.compose.BackHandler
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
import androidx.compose.material.icons.rounded.AcUnit
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeveloperBoard
import androidx.compose.material.icons.rounded.DirectionsCar
import androidx.compose.material.icons.rounded.FileDownload
import androidx.compose.material.icons.rounded.FileOpen
import androidx.compose.material.icons.rounded.LocalParking
import androidx.compose.material.icons.rounded.ManageSearch
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.RemoveRedEye
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.SwapHoriz
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.content.FileProvider
import com.example.R
import com.example.fwtool.AssistantCategory
import com.example.fwtool.AssistantMatchEntry
import com.example.fwtool.AssistantSourceType
import com.example.ui.theme.JetBrainsMonoFontFamily
import java.io.File
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AssistantsAuditDialog(
    state: AssistantsAuditState,
    isDarkTheme: Boolean,
    availableImages: List<File>,
    onSelectImageFile: (File) -> Unit,
    onPickImgFile: () -> Unit,
    onStartScan: () -> Unit,
    onSelectCategory: (AssistantCategory) -> Unit,
    onExportJsonToWorkspace: () -> Unit,
    onSaveJsonCopyToUri: () -> Unit,
    onCopyText: (String) -> Unit,
    onOpenBinarySearch: () -> Unit = {},
    onLaunchAppChain: (AssistantMatchEntry) -> Unit = {},
    onDismiss: () -> Unit
) {
    BackHandler(enabled = !state.isScanning) { onDismiss() }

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
                            modifier = Modifier.testTag("assistants_dialog_back_button")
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
                                text = stringResource(R.string.assistants_screen_title),
                                style = MaterialTheme.typography.titleMedium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = state.targetImgTitle.ifBlank { "EXT4 образ (system.img / vendor.img)" },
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
                            enabled = !state.isScanning,
                            modifier = Modifier.testTag("assistants_dialog_close_button")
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
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                AssistantsScreen(
                    state = state,
                    isDarkTheme = isDarkTheme,
                    availableImages = availableImages,
                    onSelectImageFile = onSelectImageFile,
                    onPickImgFile = onPickImgFile,
                    onStartScan = onStartScan,
                    onSelectCategory = onSelectCategory,
                    onExportJsonToWorkspace = onExportJsonToWorkspace,
                    onSaveJsonCopyToUri = onSaveJsonCopyToUri,
                    onCopyText = onCopyText,
                    onOpenBinarySearch = onOpenBinarySearch,
                    onLaunchAppChain = onLaunchAppChain
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AssistantsScreen(
    state: AssistantsAuditState,
    isDarkTheme: Boolean,
    availableImages: List<File>,
    onSelectImageFile: (File) -> Unit,
    onPickImgFile: () -> Unit,
    onStartScan: () -> Unit,
    onSelectCategory: (AssistantCategory) -> Unit,
    onExportJsonToWorkspace: () -> Unit,
    onSaveJsonCopyToUri: () -> Unit,
    onCopyText: (String) -> Unit,
    onOpenBinarySearch: () -> Unit = {},
    onLaunchAppChain: (AssistantMatchEntry) -> Unit = {}
) {
    val context = LocalContext.current
    var sourceFilter by remember { mutableStateOf(AssistantSourceFilter.ALL) }
    var searchQuery by remember { mutableStateOf("") }
    var previewJsonText by remember { mutableStateOf<String?>(null) }

    val summary = state.summary
    val selectedCategory = state.selectedCategory

    val filteredMatches = remember(summary, selectedCategory, sourceFilter, searchQuery) {
        val all = summary?.findings.orEmpty()
        val byCat = all.filter { it.category == selectedCategory }
        val bySource = when (sourceFilter) {
            AssistantSourceFilter.ALL -> byCat
            AssistantSourceFilter.UI -> byCat.filter {
                it.sourceType == AssistantSourceType.ARSC ||
                    (it.sourceType == AssistantSourceType.APK_FILE &&
                        it.value.lowercase(Locale.US).startsWith("res/layout"))
            }
            AssistantSourceFilter.DEX -> byCat.filter { it.sourceType == AssistantSourceType.DEX }
            AssistantSourceFilter.CONFIGS -> byCat.filter {
                it.sourceType == AssistantSourceType.PROP_ETC ||
                    (it.sourceType == AssistantSourceType.APK_FILE &&
                        !it.value.lowercase(Locale.US).startsWith("res/layout"))
            }
        }
        val q = searchQuery.trim().lowercase(Locale.US)
        if (q.isEmpty()) {
            bySource
        } else {
            bySource.filter { item ->
                item.value.lowercase(Locale.US).contains(q) ||
                    item.packageOrPath.lowercase(Locale.US).contains(q) ||
                    item.matchedKeyword.lowercase(Locale.US).contains(q)
            }
        }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("assistants_screen_list"),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // 1. Заголовок и выбор образа + кнопки запуска и экспорта JSON
        item(key = "assistants_header") {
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
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = MaterialTheme.colorScheme.primaryContainer,
                            modifier = Modifier.size(40.dp)
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Icon(
                                    imageVector = Icons.Rounded.DirectionsCar,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.onPrimaryContainer,
                                    modifier = Modifier.size(22.dp)
                                )
                            }
                        }
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = stringResource(R.string.assistants_screen_title),
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = if (state.targetImgFile != null) {
                                    "Образ: ${state.targetImgTitle.ifBlank { state.targetImgFile.name }}"
                                } else {
                                    "Откройте EXT4-образ (system.img / vendor.img) для анализа ADAS, климата и CAN/MCU"
                                },
                                fontFamily = if (state.targetImgFile != null) JetBrainsMonoFontFamily else null,
                                fontSize = 11.5.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }

                    // Быстрый выбор из уже доступных в workspace EXT4 образов
                    if (availableImages.isNotEmpty()) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            availableImages.forEach { img ->
                                val isCurrent = state.targetImgFile?.absolutePath == img.absolutePath
                                FilterChip(
                                    selected = isCurrent,
                                    onClick = { if (!state.isScanning) onSelectImageFile(img) },
                                    label = {
                                        Text(
                                            text = img.name,
                                            fontFamily = JetBrainsMonoFontFamily,
                                            fontSize = 11.sp,
                                            maxLines = 1
                                        )
                                    }
                                )
                            }
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = {
                                if (state.targetImgFile != null) onStartScan() else onPickImgFile()
                            },
                            enabled = !state.isScanning,
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                            modifier = Modifier
                                .weight(1.35f)
                                .heightIn(min = 48.dp)
                                .testTag("assistants_run_scan_button")
                        ) {
                            Icon(
                                imageVector = if (state.targetImgFile != null) Icons.Rounded.PlayArrow else Icons.Rounded.FileOpen,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = if (state.targetImgFile != null) {
                                    stringResource(R.string.assistants_run_scan)
                                } else {
                                    stringResource(R.string.open_img_button)
                                },
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                fontSize = 12.5.sp
                            )
                        }

                        if (state.targetImgFile != null) {
                            OutlinedButton(
                                onClick = onPickImgFile,
                                enabled = !state.isScanning,
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 10.dp),
                                modifier = Modifier
                                    .heightIn(min = 48.dp)
                                    .testTag("assistants_pick_other_img_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.FileOpen,
                                    contentDescription = stringResource(R.string.open_img_button),
                                    modifier = Modifier.size(18.dp)
                                )
                            }
                        }
                    }

                    OutlinedButton(
                        onClick = onOpenBinarySearch,
                        enabled = !state.isScanning,
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 48.dp)
                            .testTag("assistants_open_binary_search_button")
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.ManageSearch,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = stringResource(R.string.binary_search_title),
                            fontSize = 12.5.sp
                        )
                    }

                    if (summary != null) {
                        FilledTonalButton(
                            onClick = onExportJsonToWorkspace,
                            enabled = !state.isScanning,
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 48.dp)
                                .testTag("assistants_export_json_button")
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.FileDownload,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = stringResource(R.string.assistants_export_json),
                                fontSize = 12.5.sp
                            )
                        }
                    }

                    // Прогресс-бар сканирования
                    if (state.isScanning) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("assistants_progress_section"),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = state.progressMessage ?: "Анализ прошивки…",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.primary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f)
                                )
                                Spacer(modifier = Modifier.width(8.dp))
                                Text(
                                    text = "Найдено: ${state.matchesSoFar}",
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 11.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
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

                    // Баннер сохранённого workspace/assistants_report.json с кнопками Поделиться / Открыть / Сохранить копию
                    state.savedReportFile?.let { reportFile ->
                        Surface(
                            color = MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.7f),
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.secondary.copy(alpha = 0.35f)),
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("assistants_saved_report_banner")
                        ) {
                            Column(
                                modifier = Modifier.padding(10.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Text(
                                    text = "Отчёт сохранён: workspace/${reportFile.name} (${reportFile.length() / 1024} КБ)",
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 11.sp,
                                    color = MaterialTheme.colorScheme.onSecondaryContainer,
                                    fontWeight = FontWeight.Medium
                                )
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    FilledTonalButton(
                                        onClick = { shareReportFile(context, reportFile) },
                                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                        modifier = Modifier
                                            .weight(1f)
                                            .heightIn(min = 48.dp)
                                            .testTag("assistants_share_json_button")
                                    ) {
                                        Icon(
                                            imageVector = Icons.Rounded.Share,
                                            contentDescription = null,
                                            modifier = Modifier.size(16.dp)
                                        )
                                        Spacer(modifier = Modifier.width(4.dp))
                                        Text("Поделиться", fontSize = 11.5.sp, maxLines = 1)
                                    }

                                    OutlinedButton(
                                        onClick = {
                                            previewJsonText = runCatching {
                                                val raw = reportFile.readText(Charsets.UTF_8)
                                                if (raw.length > 80_000) {
                                                    raw.substring(0, 80_000) + "\n… (показаны первые 80 КБ из ${raw.length / 1024} КБ)"
                                                } else {
                                                    raw
                                                }
                                            }.getOrElse { "Ошибка чтения: ${it.message}" }
                                        },
                                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                        modifier = Modifier
                                            .weight(1f)
                                            .heightIn(min = 48.dp)
                                            .testTag("assistants_open_json_button")
                                    ) {
                                        Icon(
                                            imageVector = Icons.Rounded.Visibility,
                                            contentDescription = null,
                                            modifier = Modifier.size(16.dp)
                                        )
                                        Spacer(modifier = Modifier.width(4.dp))
                                        Text("Открыть", fontSize = 11.5.sp, maxLines = 1)
                                    }

                                    OutlinedButton(
                                        onClick = onSaveJsonCopyToUri,
                                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                        modifier = Modifier
                                            .heightIn(min = 48.dp)
                                            .testTag("assistants_save_as_json_button")
                                    ) {
                                        Icon(
                                            imageVector = Icons.Rounded.FileDownload,
                                            contentDescription = "Сохранить в файлы",
                                            modifier = Modifier.size(16.dp)
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. Сводная статистика и карточки категорий (зелёный — найдено, серый — 0)
        if (summary != null) {
            item(key = "assistants_summary_meta") {
                Text(
                    text = "Просканировано APK: ${summary.scannedApksCount} • Конфигов: ${summary.scannedConfigFilesCount} • Всего совпадений: ${summary.totalMatches}",
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 11.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 2.dp)
                )
            }

            item(key = "assistants_category_grid") {
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    AssistantCategory.entries.forEach { category ->
                        val count = summary.categoryCounts[category] ?: 0
                        val isSelected = selectedCategory == category
                        AssistantCategoryCard(
                            category = category,
                            count = count,
                            isSelected = isSelected,
                            isDarkTheme = isDarkTheme,
                            onClick = { onSelectCategory(category) }
                        )
                    }
                }
            }

            // 3. Панель выбранной категории: фильтр по источнику + поиск
            item(key = "assistants_category_controls") {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = selectedCategory.label,
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.Bold
                                )
                                Text(
                                    text = selectedCategory.description,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            Surface(
                                shape = RoundedCornerShape(8.dp),
                                color = MaterialTheme.colorScheme.primaryContainer
                            ) {
                                Text(
                                    text = "${filteredMatches.size}",
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 12.sp,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                                )
                            }
                        }

                        // Фильтр по источнику (Все, Интерфейс, Код DEX, Конфиги)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            AssistantSourceFilter.entries.forEach { filter ->
                                FilterChip(
                                    selected = sourceFilter == filter,
                                    onClick = { sourceFilter = filter },
                                    label = { Text(filter.label, fontSize = 12.sp) },
                                    modifier = Modifier.testTag("assistants_source_${filter.name.lowercase(Locale.US)}")
                                )
                            }
                        }

                        OutlinedTextField(
                            value = searchQuery,
                            onValueChange = { searchQuery = it },
                            singleLine = true,
                            leadingIcon = {
                                Icon(
                                    imageVector = Icons.Rounded.Search,
                                    contentDescription = null
                                )
                            },
                            trailingIcon = {
                                if (searchQuery.isNotEmpty()) {
                                    IconButton(onClick = { searchQuery = "" }) {
                                        Icon(
                                            imageVector = Icons.Rounded.Close,
                                            contentDescription = "Очистить поиск"
                                        )
                                    }
                                }
                            },
                            placeholder = { Text("Поиск по строке, пакету или ключу…", fontSize = 13.sp) },
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("assistants_search_input")
                        )
                    }
                }
            }

            // 4. Список найденных совпадений
            if (filteredMatches.isEmpty()) {
                item(key = "assistants_empty_matches") {
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = if ((summary.categoryCounts[selectedCategory] ?: 0) == 0) {
                                "В категории «${selectedCategory.shortLabel}» совпадений не найдено."
                            } else {
                                "По выбранному фильтру источника или запросу совпадений нет."
                            },
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(16.dp)
                        )
                    }
                }
            } else {
                itemsIndexed(
                    items = filteredMatches,
                    key = { idx, item -> "${item.category.code}_${item.sourceType.jsonValue}_${idx}_${item.packageOrPath.hashCode()}_${item.value.hashCode()}" }
                ) { _, entry ->
                    AssistantMatchCard(
                        entry = entry,
                        onLaunchChain = if (entry.sourceType != AssistantSourceType.PROP_ETC) {
                            { onLaunchAppChain(entry) }
                        } else {
                            null
                        },
                        onCopy = {
                            val text = "[${entry.category.code} | ${entry.sourceType.jsonValue} | ${entry.matchedKeyword}]\n${entry.packageOrPath}\n${entry.value}"
                            onCopyText(text)
                        }
                    )
                }
            }
        } else if (!state.isScanning) {
            item(key = "assistants_intro_card") {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            text = "Что проверяет аудит «Ассистенты»:",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "• Все APK в образе (включая CRITICAL и android.uid.system: EngineerApp, CarService, EBOGeneralcarservice, EBOSetting, EboRvcService, EBOHome, EBOSystemui, Settings).\n" +
                                "• Внутри каждого APK: строки resources.arsc, таблицу string_ids в classes*.dex и файлы res/layout/*, res/xml/*, assets/*.\n" +
                                "• Системные конфиги: /system/build.prop, /vendor/build.prop, /system/etc/* и /vendor/etc/* (.prop, .xml, .json, .ini, .cfg, .conf).\n" +
                                "• 7 категорий: ACC, AEB, BSD/RCTA, Lane, Парковка/360°, Климат/Обогрев, CAN/MCU.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            lineHeight = 18.sp
                        )
                    }
                }
            }
        }
    }

    // Встроенный просмотрщик сохранённого JSON-отчёта (+ кнопка «Открыть во внешнем приложении»)
    previewJsonText?.let { jsonText ->
        val reportFile = state.savedReportFile
        AlertDialog(
            onDismissRequest = { previewJsonText = null },
            title = {
                Text(
                    text = "assistants_report.json",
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
                        text = jsonText,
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
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    TextButton(onClick = { onCopyText(jsonText) }) {
                        Text(stringResource(R.string.cd_copy))
                    }
                    if (reportFile != null && reportFile.exists()) {
                        TextButton(onClick = { openReportFileExternally(context, reportFile) }) {
                            Text("Внешнее приложение")
                        }
                    }
                }
            }
        )
    }
}

@Composable
private fun AssistantCategoryCard(
    category: AssistantCategory,
    count: Int,
    isSelected: Boolean,
    isDarkTheme: Boolean,
    onClick: () -> Unit
) {
    val hasMatches = count > 0
    val greenBg = if (isDarkTheme) Color(0xFF14532D) else Color(0xFFDCFCE7)
    val greenFg = if (isDarkTheme) Color(0xFF86EFAC) else Color(0xFF15803D)
    val greenBorder = if (isDarkTheme) Color(0xFF22C55E) else Color(0xFF16A34A)

    val containerColor = if (hasMatches) {
        greenBg
    } else {
        MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f)
    }
    val contentColor = if (hasMatches) {
        greenFg
    } else {
        MaterialTheme.colorScheme.onSurfaceVariant
    }
    val borderColor = when {
        isSelected && hasMatches -> greenBorder
        isSelected -> MaterialTheme.colorScheme.primary
        hasMatches -> greenBorder.copy(alpha = 0.45f)
        else -> MaterialTheme.colorScheme.outlineVariant
    }

    Surface(
        shape = RoundedCornerShape(12.dp),
        color = containerColor,
        border = BorderStroke(if (isSelected) 2.dp else 1.dp, borderColor),
        modifier = Modifier
            .heightIn(min = 48.dp)
            .clickable(onClick = onClick)
            .testTag("assistants_cat_${category.code.lowercase(Locale.US)}")
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Icon(
                imageVector = categoryIcon(category),
                contentDescription = null,
                tint = contentColor,
                modifier = Modifier.size(18.dp)
            )
            Text(
                text = category.shortLabel,
                style = MaterialTheme.typography.labelLarge,
                fontWeight = if (isSelected || hasMatches) FontWeight.Bold else FontWeight.Medium,
                color = contentColor,
                maxLines = 1
            )
            Surface(
                shape = RoundedCornerShape(6.dp),
                color = if (hasMatches) greenBorder else MaterialTheme.colorScheme.outline.copy(alpha = 0.25f)
            ) {
                Text(
                    text = "$count",
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold,
                    color = if (hasMatches) Color.White else MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                )
            }
        }
    }
}

@Composable
private fun AssistantMatchCard(
    entry: AssistantMatchEntry,
    onLaunchChain: (() -> Unit)?,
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
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.weight(1f)
                ) {
                    Surface(
                        shape = RoundedCornerShape(6.dp),
                        color = sourceBadgeColor(entry.sourceType)
                    ) {
                        Text(
                            text = entry.sourceType.label,
                            fontSize = 10.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSecondaryContainer,
                            modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.dp)
                        )
                    }
                    Surface(
                        shape = RoundedCornerShape(6.dp),
                        color = MaterialTheme.colorScheme.primaryContainer
                    ) {
                        Text(
                            text = entry.matchedKeyword,
                            fontFamily = JetBrainsMonoFontFamily,
                            fontSize = 10.sp,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onPrimaryContainer,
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
                text = entry.packageOrPath,
                fontFamily = JetBrainsMonoFontFamily,
                fontSize = 11.sp,
                color = MaterialTheme.colorScheme.primary,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))

            Text(
                text = entry.value,
                fontFamily = if (entry.sourceType == AssistantSourceType.ARSC) null else JetBrainsMonoFontFamily,
                fontSize = 12.sp,
                lineHeight = 16.sp,
                color = MaterialTheme.colorScheme.onSurface
            )

            if (onLaunchChain != null) {
                FilledTonalButton(
                    onClick = onLaunchChain,
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .testTag("assistants_launch_chain_${entry.packageOrPath}")
                ) {
                    Icon(
                        imageVector = Icons.Rounded.PlayArrow,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = "Запуск по цепочке APK",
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

private fun categoryIcon(category: AssistantCategory): ImageVector = when (category) {
    AssistantCategory.ACC -> Icons.Rounded.Speed
    AssistantCategory.AEB -> Icons.Rounded.Warning
    AssistantCategory.BSD_RCTA -> Icons.Rounded.RemoveRedEye
    AssistantCategory.LANE -> Icons.Rounded.SwapHoriz
    AssistantCategory.PARKING_360 -> Icons.Rounded.LocalParking
    AssistantCategory.CLIMATE_DEFROST -> Icons.Rounded.AcUnit
    AssistantCategory.CAN_MCU -> Icons.Rounded.DeveloperBoard
}

@Composable
private fun sourceBadgeColor(sourceType: AssistantSourceType): Color = when (sourceType) {
    AssistantSourceType.ARSC -> MaterialTheme.colorScheme.tertiaryContainer
    AssistantSourceType.DEX -> MaterialTheme.colorScheme.secondaryContainer
    AssistantSourceType.APK_FILE -> MaterialTheme.colorScheme.surfaceVariant
    AssistantSourceType.PROP_ETC -> MaterialTheme.colorScheme.surfaceVariant
}

private fun shareReportFile(context: Context, file: File) {
    runCatching {
        val uri = FileProvider.getUriForFile(
            context,
            "${context.packageName}.fileprovider",
            file
        )
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "application/json"
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_SUBJECT, "Assistants Audit Report (${file.name})")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        context.startActivity(Intent.createChooser(intent, "Поделиться отчётом JSON"))
    }
}

private fun openReportFileExternally(context: Context, file: File) {
    runCatching {
        val uri = FileProvider.getUriForFile(
            context,
            "${context.packageName}.fileprovider",
            file
        )
        val intent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/json")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        context.startActivity(Intent.createChooser(intent, "Открыть JSON отчёт"))
    }
}

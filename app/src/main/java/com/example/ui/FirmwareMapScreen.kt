package com.example.ui

import android.content.Context
import android.content.Intent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.spring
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.AccountTree
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DirectionsCar
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.FileDownload
import androidx.compose.material.icons.rounded.FileOpen
import androidx.compose.material.icons.rounded.FilterList
import androidx.compose.material.icons.rounded.FolderZip
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material.icons.rounded.Storage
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
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.FileProvider
import com.example.R
import com.example.fwtool.FirmwareDetectedType
import com.example.fwtool.FirmwareMapNestedNode
import com.example.fwtool.FirmwareMapPartNode
import com.example.ui.theme.JetBrainsMonoFontFamily
import java.io.File
import java.util.Locale

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun FirmwareMapScreen(
    state: FirmwareMapState,
    availableTargets: List<FirmwareMapTargetOption>,
    onSelectTarget: (FirmwareMapTargetOption) -> Unit,
    onPickExternalFile: () -> Unit,
    onStartMapScan: () -> Unit,
    onStopMapScan: () -> Unit,
    onStartFullUnpack: () -> Unit,
    onStopFullUnpack: () -> Unit,
    onCollectUsefulArtifacts: () -> Unit,
    onCollectDevPackages: () -> Unit,
    onFilterQueryChange: (String) -> Unit,
    onToggleOnlyVagHmi: () -> Unit,
    onSelectTypeFilter: (FirmwareDetectedType?) -> Unit,
    onExportJsonToWorkspace: () -> Unit,
    onSaveJsonCopyToUri: () -> Unit,
    onSaveUnpackSummaryCopyToUri: () -> Unit,
    onSaveArtifactsIndexJsonToUri: () -> Unit,
    onSaveArtifactsIndexTxtToUri: () -> Unit,
    onSaveDevPackagesZipToUri: () -> Unit,
    onSaveDevPackagesIndexJsonToUri: () -> Unit,
    onSaveDevPackagesIndexTxtToUri: () -> Unit,
    onCopyText: (String) -> Unit,
    onNavigateBack: () -> Unit
) {
    val context = LocalContext.current
    var previewJsonTitle by remember { mutableStateOf("firmware_full_map.json") }
    var previewJsonText by remember { mutableStateOf<String?>(null) }
    var expandUnpackDetails by remember { mutableStateOf(true) }
    var expandArtifactsDetails by remember { mutableStateOf(true) }
    var expandDevPackagesDetails by remember { mutableStateOf(true) }
    val expandedPartKeys = remember(state.mapResult?.generatedAtIso) {
        mutableStateMapOf<String, Boolean>()
    }
    val expandedNestedKeys = remember(state.mapResult?.generatedAtIso) {
        mutableStateMapOf<String, Boolean>()
    }
    val isAnyBusy = state.isScanning || state.isUnpackingAll ||
        state.isCollectingArtifacts || state.isCollectingDevPackages

    val map = state.mapResult
    val filteredParts = remember(map, state.filterQuery, state.onlyVagHmi, state.selectedTypeFilter) {
        if (map == null) {
            emptyList()
        } else {
            val q = state.filterQuery.trim().lowercase(Locale.US)
            val tf = state.selectedTypeFilter
            map.parts.mapNotNull { part ->
                val filteredZip = part.zipEntries.mapNotNull { entry ->
                    filterNestedNode(entry, q, state.onlyVagHmi, tf)
                }
                val filteredRaw = part.rawSignatures.mapNotNull { sig ->
                    filterNestedNode(sig, q, state.onlyVagHmi, tf)
                }
                val partSelfMatchesQuery = q.isEmpty() ||
                    part.name.lowercase(Locale.US).contains(q) ||
                    part.summary.lowercase(Locale.US).contains(q) ||
                    part.offsetHex.lowercase(Locale.US).contains(q) ||
                    part.vagHmiMarkers.any { it.lowercase(Locale.US).contains(q) }
                val partSelfMatchesVag = !state.onlyVagHmi || part.vagHmiMarkers.isNotEmpty()
                val partSelfMatchesType = tf == null || part.primaryType == tf

                val showAllChildren = q.isEmpty() && !state.onlyVagHmi && tf == null
                when {
                    showAllChildren -> part
                    filteredZip.isNotEmpty() || filteredRaw.isNotEmpty() -> part.copy(
                        zipEntries = filteredZip,
                        rawSignatures = filteredRaw
                    )
                    partSelfMatchesQuery && partSelfMatchesVag && partSelfMatchesType &&
                        part.zipEntries.isEmpty() && part.rawSignatures.isEmpty() -> part
                    partSelfMatchesQuery && partSelfMatchesVag && partSelfMatchesType &&
                        q.isEmpty() && !state.onlyVagHmi -> part
                    else -> null
                }
            }
        }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("firmware_map_screen_list"),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // 1. Панель управления картой прошивки (.bin)
        item(key = "firmware_map_controls") {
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
                            enabled = !isAnyBusy,
                            modifier = Modifier
                                .size(48.dp)
                                .testTag("firmware_map_back_button")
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
                                    imageVector = Icons.Rounded.AccountTree,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.onPrimaryContainer,
                                    modifier = Modifier.size(22.dp)
                                )
                            }
                        }
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = stringResource(R.string.firmware_map_title),
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = state.selectedTargetLabel.ifBlank {
                                    "Структурный разбор Desay SV (.bin), ZIP/TAR/Payload и сигнатур ФС"
                                },
                                fontFamily = if (state.selectedTargetLabel.isNotBlank()) JetBrainsMonoFontFamily else null,
                                fontSize = 11.5.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }

                    // Выбор файла прошивки (.bin / .img)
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
                                onClick = { if (!isAnyBusy) onSelectTarget(target) },
                                label = {
                                    Text(
                                        text = target.label,
                                        fontFamily = JetBrainsMonoFontFamily,
                                        fontSize = 11.sp,
                                        maxLines = 1
                                    )
                                },
                                modifier = Modifier
                                    .heightIn(min = 48.dp)
                                    .testTag("firmware_map_target_${target.key}")
                            )
                        }
                        OutlinedButton(
                            onClick = onPickExternalFile,
                            enabled = !isAnyBusy,
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("firmware_map_pick_file_button")
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.FileOpen,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(modifier = Modifier.width(4.dp))
                            Text("Выбрать .bin / .img…", fontSize = 11.5.sp)
                        }
                    }

                    // Кнопка «Разобрать прошивку (.bin)» + «Стоп» / «Экспорт JSON»
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = onStartMapScan,
                            enabled = !isAnyBusy && state.selectedTargetFile != null,
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                            modifier = Modifier
                                .weight(1.4f)
                                .heightIn(min = 48.dp)
                                .testTag("firmware_map_scan_button")
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.PlayArrow,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = stringResource(R.string.firmware_map_scan_cta),
                                fontSize = 12.5.sp,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }

                        if (state.isScanning) {
                            Button(
                                onClick = onStopMapScan,
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = MaterialTheme.colorScheme.error,
                                    contentColor = MaterialTheme.colorScheme.onError
                                ),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                                modifier = Modifier
                                    .weight(0.8f)
                                    .heightIn(min = 48.dp)
                                    .testTag("firmware_map_stop_button")
                            ) {
                                Icon(Icons.Rounded.Stop, null, Modifier.size(18.dp))
                                Spacer(Modifier.width(4.dp))
                                Text(stringResource(R.string.arsc_stop_translate), fontSize = 12.5.sp)
                            }
                        } else if (map != null) {
                            FilledTonalButton(
                                onClick = onExportJsonToWorkspace,
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 10.dp),
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 48.dp)
                                    .testTag("firmware_map_export_json_button")
                            ) {
                                Icon(Icons.Rounded.FileDownload, null, Modifier.size(18.dp))
                                Spacer(Modifier.width(4.dp))
                                Text(
                                    text = stringResource(R.string.assistants_export_json),
                                    fontSize = 12.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }

                    // Кнопка «Полная распаковка .bin» (в workspace/unpacked_all + full_unpack_summary.json)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        FilledTonalButton(
                            onClick = onStartFullUnpack,
                            enabled = !isAnyBusy && state.selectedTargetFile != null,
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                            modifier = Modifier
                                .weight(1.4f)
                                .heightIn(min = 48.dp)
                                .testTag("firmware_map_full_unpack_button")
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.FolderZip,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = stringResource(R.string.firmware_full_unpack_cta),
                                fontSize = 12.5.sp,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }

                        if (state.isUnpackingAll) {
                            Button(
                                onClick = onStopFullUnpack,
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = MaterialTheme.colorScheme.error,
                                    contentColor = MaterialTheme.colorScheme.onError
                                ),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                                modifier = Modifier
                                    .weight(0.75f)
                                    .heightIn(min = 48.dp)
                                    .testTag("firmware_map_unpack_stop_button")
                            ) {
                                Icon(Icons.Rounded.Stop, null, Modifier.size(18.dp))
                                Spacer(Modifier.width(4.dp))
                                Text(stringResource(R.string.arsc_stop_translate), fontSize = 12.5.sp)
                            }
                        }
                    }

                    // Кнопка «Собрать полезные файлы (APK/XML/отчёты)»
                    OutlinedButton(
                        onClick = onCollectUsefulArtifacts,
                        enabled = !isAnyBusy,
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 48.dp)
                            .testTag("firmware_map_collect_artifacts_button")
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.FileDownload,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = stringResource(R.string.firmware_collect_artifacts_cta),
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Medium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }

                    AnimatedVisibility(visible = state.isCollectingArtifacts) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("firmware_map_artifacts_progress_box"),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            val pct = state.artifactsCollectProgress?.let { "${(it * 100).toInt()}%" } ?: "…"
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = "Сбор артефактов: $pct",
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 11.5.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme.primary
                                )
                                Text(
                                    text = state.artifactsCollectStageLabel.ifBlank { "Отбор файлов…" },
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 10.5.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.padding(start = 8.dp)
                                )
                            }
                            val p = state.artifactsCollectProgress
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

                    state.artifactsError?.let { err ->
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

                    // Кнопка «Собрать 7 пакетов (APK + конфиги)» в dev_packages/
                    OutlinedButton(
                        onClick = onCollectDevPackages,
                        enabled = !isAnyBusy,
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 48.dp)
                            .testTag("firmware_map_collect_dev_packages_button")
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.DirectionsCar,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = stringResource(R.string.firmware_collect_dev_packages_cta),
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Medium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }

                    AnimatedVisibility(visible = state.isCollectingDevPackages) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("firmware_map_dev_packages_progress_box"),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            val pct = state.devPackagesCollectProgress?.let { "${(it * 100).toInt()}%" } ?: "…"
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = "Сбор 7 пакетов: $pct",
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 11.5.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme.primary
                                )
                                Text(
                                    text = state.devPackagesCollectStageLabel.ifBlank { "Индексация образов…" },
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 10.5.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.padding(start = 8.dp)
                                )
                            }
                            val p = state.devPackagesCollectProgress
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

                    state.devPackagesError?.let { err ->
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

                    // Прогресс полной распаковковки .bin
                    AnimatedVisibility(visible = state.isUnpackingAll) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("firmware_map_unpack_progress_box"),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            val pct = state.unpackProgress?.let { "${(it * 100).toInt()}%" } ?: "…"
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = "Распаковка: $pct",
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 11.5.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme.primary
                                )
                                Text(
                                    text = state.unpackStageLabel.ifBlank { "Обработка контейнера…" },
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 10.5.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.padding(start = 8.dp)
                                )
                            }
                            val p = state.unpackProgress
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

                    state.unpackError?.let { err ->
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

                    // Прогресс-бар
                    AnimatedVisibility(visible = state.isScanning) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("firmware_map_progress_box"),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            val pct = state.progress?.let { "${(it * 100).toInt()}%" } ?: "…"
                            val mbDone = String.format(Locale.US, "%.1f", state.readBytes / (1024.0 * 1024.0))
                            val mbTotal = String.format(Locale.US, "%.1f", state.totalBytes.coerceAtLeast(1L) / (1024.0 * 1024.0))
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = "$pct • $mbDone / $mbTotal МБ",
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme.primary
                                )
                                Text(
                                    text = state.currentStageLabel.ifBlank { "Потоковый разбор…" },
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 10.5.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.padding(start = 8.dp)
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

                    // Баннер сохранённого firmware_full_map.json
                    state.savedReportFile?.let { reportFile ->
                        Surface(
                            color = MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.7f),
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.secondary.copy(alpha = 0.35f)),
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("firmware_map_saved_report_banner")
                        ) {
                            Column(
                                modifier = Modifier.padding(10.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Text(
                                    text = "Карта сохранена: workspace/${reportFile.name} (${reportFile.length() / 1024} КБ)",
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
                                        onClick = { shareMapReport(context, reportFile) },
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
                                            previewJsonTitle = reportFile.name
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

        // 1.5 Результат «Полная распаковка .bin» + кнопка «Поделиться full_unpack_summary.json»
        val unpackSummary = state.unpackSummary
        val unpackReportFile = state.unpackReportFile
        if (unpackSummary != null || (unpackReportFile != null && unpackReportFile.exists())) {
            item(key = "firmware_full_unpack_summary_card") {
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("firmware_map_unpack_summary_card"),
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.55f)
                    ),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.secondary.copy(alpha = 0.45f))
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { expandUnpackDetails = !expandUnpackDetails }
                                .heightIn(min = 48.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.FolderZip,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(22.dp)
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "Полная распаковка (.bin) → unpacked_all/",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme.onSecondaryContainer
                                )
                                val subtitle = if (unpackSummary != null) {
                                    "Частей: ${unpackSummary.parts.size} • Разделов payload: ${unpackSummary.payloadPartitions.size} • AUTOSAR: ${unpackSummary.autosarStrings.size} • ${unpackSummary.durationMs} мс"
                                } else {
                                    val kb = (unpackReportFile?.length() ?: 0L) / 1024L
                                    "Готовый отчёт: workspace/full_unpack_summary.json ($kb КБ)"
                                }
                                Text(
                                    text = subtitle,
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 10.5.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            if (unpackSummary != null) {
                                Icon(
                                    imageVector = if (expandUnpackDetails) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                                    contentDescription = if (expandUnpackDetails) "Свернуть" else "Развернуть",
                                    tint = MaterialTheme.colorScheme.primary
                                )
                            }
                        }

                        AnimatedVisibility(visible = unpackSummary != null && expandUnpackDetails) {
                            if (unpackSummary != null) {
                                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    if (unpackSummary.parts.any { it.isEncryptedSection || it.isUnextractedSection }) {
                                        Text(
                                            text = "Состояние секций контейнера:",
                                            style = MaterialTheme.typography.labelMedium,
                                            fontWeight = FontWeight.SemiBold,
                                            color = MaterialTheme.colorScheme.error
                                        )
                                        unpackSummary.parts.filter { it.isEncryptedSection || it.isUnextractedSection }.forEach { partRep ->
                                            Row(
                                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Text(
                                                    text = partRep.name,
                                                    fontFamily = JetBrainsMonoFontFamily,
                                                    fontSize = 10.sp,
                                                    fontWeight = FontWeight.Medium,
                                                    color = MaterialTheme.colorScheme.onSecondaryContainer
                                                )
                                                if (partRep.isEncryptedSection) EncryptedBadge()
                                                if (partRep.isUnextractedSection) UnextractedBadge()
                                            }
                                        }
                                    }
                                    if (unpackSummary.payloadPartitions.isNotEmpty()) {
                                        Text(
                                            text = "Разделы payload.bin (${unpackSummary.payloadPartitions.size}):",
                                            style = MaterialTheme.typography.labelMedium,
                                            fontWeight = FontWeight.SemiBold,
                                            color = MaterialTheme.colorScheme.primary
                                        )
                                        FlowRow(
                                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                                            verticalArrangement = Arrangement.spacedBy(6.dp)
                                        ) {
                                            unpackSummary.payloadPartitions.forEach { pp ->
                                                Surface(
                                                    shape = RoundedCornerShape(6.dp),
                                                    color = if (pp.isEncryptedOrUnextracted) {
                                                        MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.5f)
                                                    } else {
                                                        MaterialTheme.colorScheme.surface
                                                    },
                                                    border = BorderStroke(0.75.dp, MaterialTheme.colorScheme.outlineVariant)
                                                ) {
                                                    val tag = if (pp.isEncryptedOrUnextracted) " • не распакован" else ""
                                                    Text(
                                                        text = "${pp.name}: ${pp.fsType}$tag (${formatByteSize(pp.sizeBytes)})",
                                                        fontFamily = JetBrainsMonoFontFamily,
                                                        fontSize = 10.sp,
                                                        modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.dp)
                                                    )
                                                }
                                            }
                                        }
                                    }

                                    val hl = unpackSummary.systemAndVendorHighlights
                                    Text(
                                        text = "EXT4 (${hl.scannedExt4Images.size}): спец. папки ${hl.customRootDirsCount} • ассеты/конфиги ${hl.specialAssetsAndConfigsCount} • авто-бинарники/.so ${hl.automotiveBinariesAndLibsCount}",
                                        fontFamily = JetBrainsMonoFontFamily,
                                        fontSize = 10.5.sp,
                                        color = MaterialTheme.colorScheme.onSecondaryContainer
                                    )

                                    if (unpackSummary.autosarStrings.isNotEmpty()) {
                                        Text(
                                            text = "AUTOSAR.bin (${unpackSummary.autosarStrings.size} из ${unpackSummary.autosarStringsTotalMatched}): ${unpackSummary.autosarStrings.take(5).joinToString(" | ")}",
                                            fontFamily = JetBrainsMonoFontFamily,
                                            fontSize = 10.sp,
                                            maxLines = 2,
                                            overflow = TextOverflow.Ellipsis,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                }
                            }
                        }

                        if (unpackReportFile != null && unpackReportFile.exists()) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Button(
                                    onClick = { shareMapReport(context, unpackReportFile) },
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                    modifier = Modifier
                                        .weight(1.6f)
                                        .heightIn(min = 48.dp)
                                        .testTag("firmware_map_share_unpack_summary_button")
                                ) {
                                    Icon(Icons.Rounded.Share, null, Modifier.size(16.dp))
                                    Spacer(Modifier.width(5.dp))
                                    Text(
                                        text = stringResource(R.string.firmware_full_unpack_share),
                                        fontSize = 11.5.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                OutlinedButton(
                                    onClick = {
                                        previewJsonTitle = unpackReportFile.name
                                        previewJsonText = runCatching {
                                            val raw = unpackReportFile.readText(Charsets.UTF_8)
                                            if (raw.length > 80_000) raw.substring(0, 80_000) + "\n…" else raw
                                        }.getOrElse { "Ошибка: ${it.message}" }
                                    },
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                    modifier = Modifier.heightIn(min = 48.dp)
                                ) {
                                    Icon(Icons.Rounded.Visibility, "Открыть JSON", Modifier.size(16.dp))
                                }
                                OutlinedButton(
                                    onClick = onSaveUnpackSummaryCopyToUri,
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

        // 1.75 Результат «Сбор полезных файлов» + индекс INDEX.txt / INDEX.json
        val artifactsSummary = state.artifactsCollectionSummary
        val indexTxtFile = state.artifactsIndexTxtFile
        val indexJsonFile = state.artifactsIndexJsonFile
        if (artifactsSummary != null ||
            (indexTxtFile != null && indexTxtFile.exists()) ||
            (indexJsonFile != null && indexJsonFile.exists())
        ) {
            item(key = "firmware_useful_artifacts_card") {
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("firmware_map_artifacts_card"),
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.tertiaryContainer.copy(alpha = 0.55f)
                    ),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.tertiary.copy(alpha = 0.45f))
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { expandArtifactsDetails = !expandArtifactsDetails }
                                .heightIn(min = 48.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.FileDownload,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.tertiary,
                                modifier = Modifier.size(22.dp)
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "Полезные артефакты → useful_artifacts/",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme.onTertiaryContainer
                                )
                                val subtitle = if (artifactsSummary != null) {
                                    "Скопировано: ${artifactsSummary.totalCopiedCount} (APK: ${artifactsSummary.apksCount}, XML: ${artifactsSummary.xmlConfigsCount}, права OEM: ${artifactsSummary.permissionsCount}, отчёты: ${artifactsSummary.reportsCount})"
                                } else {
                                    "Индекс готов: workspace/useful_artifacts/INDEX.txt"
                                }
                                Text(
                                    text = subtitle,
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 10.5.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            if (artifactsSummary != null) {
                                Icon(
                                    imageVector = if (expandArtifactsDetails) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                                    contentDescription = if (expandArtifactsDetails) "Свернуть" else "Развернуть",
                                    tint = MaterialTheme.colorScheme.tertiary
                                )
                            }
                        }

                        AnimatedVisibility(visible = artifactsSummary != null && expandArtifactsDetails) {
                            if (artifactsSummary != null) {
                                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Text(
                                        text = "Отфильтровано стокового шума: ${artifactsSummary.skippedStockNoiseCount} • Пропущено зашифр./нераспак.: ${artifactsSummary.skippedEncryptedOrUnextractedCount} • ${artifactsSummary.durationMs} мс",
                                        fontFamily = JetBrainsMonoFontFamily,
                                        fontSize = 10.sp,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    artifactsSummary.items.take(4).forEach { rec ->
                                        Text(
                                            text = "• [${rec.category}] ${rec.copiedRelativePath} — ${rec.selectionReason}",
                                            fontFamily = JetBrainsMonoFontFamily,
                                            fontSize = 10.sp,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                            color = MaterialTheme.colorScheme.onTertiaryContainer
                                        )
                                    }
                                }
                            }
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            val shareTarget = indexTxtFile?.takeIf { it.exists() }
                                ?: indexJsonFile?.takeIf { it.exists() }
                            if (shareTarget != null) {
                                FilledTonalButton(
                                    onClick = { shareMapReport(context, shareTarget) },
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                    modifier = Modifier
                                        .weight(1.4f)
                                        .heightIn(min = 48.dp)
                                        .testTag("firmware_map_share_artifacts_index_button")
                                ) {
                                    Icon(Icons.Rounded.Share, null, Modifier.size(16.dp))
                                    Spacer(Modifier.width(4.dp))
                                    Text("INDEX.txt", fontSize = 11.5.sp, maxLines = 1)
                                }
                            }
                            if (indexTxtFile != null && indexTxtFile.exists()) {
                                OutlinedButton(
                                    onClick = {
                                        previewJsonTitle = "useful_artifacts/INDEX.txt"
                                        previewJsonText = runCatching {
                                            val raw = indexTxtFile.readText(Charsets.UTF_8)
                                            if (raw.length > 80_000) raw.substring(0, 80_000) + "\n…" else raw
                                        }.getOrElse { "Ошибка: ${it.message}" }
                                    },
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                    modifier = Modifier.heightIn(min = 48.dp)
                                ) {
                                    Icon(Icons.Rounded.Visibility, "Открыть INDEX.txt", Modifier.size(16.dp))
                                }
                                OutlinedButton(
                                    onClick = onSaveArtifactsIndexTxtToUri,
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                    modifier = Modifier.heightIn(min = 48.dp)
                                ) {
                                    Icon(Icons.Rounded.FileDownload, "Сохранить INDEX.txt", Modifier.size(16.dp))
                                }
                            }
                            if (indexJsonFile != null && indexJsonFile.exists()) {
                                OutlinedButton(
                                    onClick = onSaveArtifactsIndexJsonToUri,
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                    modifier = Modifier.heightIn(min = 48.dp)
                                ) {
                                    Text("JSON", fontFamily = JetBrainsMonoFontFamily, fontSize = 11.sp)
                                }
                            }
                        }
                    }
                }
            }
        }

        // 1.85 Результат «Сбор 7 целевых пакетов» → dev_packages/ + INDEX.txt / INDEX.json / ZIP
        val devPackagesSummary = state.devPackagesSummary
        val devPkgTxtFile = state.devPackagesIndexTxtFile
        val devPkgJsonFile = state.devPackagesIndexJsonFile
        if (devPackagesSummary != null ||
            (devPkgTxtFile != null && devPkgTxtFile.exists()) ||
            (devPkgJsonFile != null && devPkgJsonFile.exists())
        ) {
            item(key = "firmware_dev_packages_card") {
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("firmware_map_dev_packages_card"),
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.55f)
                    ),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.secondary.copy(alpha = 0.45f))
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { expandDevPackagesDetails = !expandDevPackagesDetails }
                                .heightIn(min = 48.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.DirectionsCar,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.secondary,
                                modifier = Modifier.size(22.dp)
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "Пакеты разработки → dev_packages/",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme.onSecondaryContainer
                                )
                                val subtitle = if (devPackagesSummary != null) {
                                    val foundCount = devPackagesSummary.packageStatuses.count { it.totalCount > 0 }
                                    "Найдено пакетов: $foundCount/${devPackagesSummary.packageStatuses.size} • APK: ${devPackagesSummary.apksCount}, конфиги: ${devPackagesSummary.configsCount} (всего ${devPackagesSummary.totalCopiedCount})"
                                } else {
                                    "Индекс готов: workspace/dev_packages/INDEX.txt"
                                }
                                Text(
                                    text = subtitle,
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 10.5.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            if (devPackagesSummary != null) {
                                Icon(
                                    imageVector = if (expandDevPackagesDetails) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                                    contentDescription = if (expandDevPackagesDetails) "Свернуть" else "Развернуть",
                                    tint = MaterialTheme.colorScheme.secondary
                                )
                            }
                        }

                        AnimatedVisibility(visible = devPackagesSummary != null && expandDevPackagesDetails) {
                            if (devPackagesSummary != null) {
                                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    devPackagesSummary.packageStatuses.forEach { st ->
                                        val isFound = st.totalCount > 0
                                        Text(
                                            text = "${if (isFound) "✓" else "–"} ${st.packageId} — ${st.statusLabel}",
                                            fontFamily = JetBrainsMonoFontFamily,
                                            fontSize = 10.sp,
                                            fontWeight = if (isFound) FontWeight.SemiBold else FontWeight.Normal,
                                            color = if (isFound) {
                                                MaterialTheme.colorScheme.onSecondaryContainer
                                            } else {
                                                MaterialTheme.colorScheme.onSurfaceVariant
                                            },
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                    if (devPackagesSummary.items.isNotEmpty()) {
                                        HorizontalDivider(
                                            modifier = Modifier.padding(vertical = 2.dp),
                                            color = MaterialTheme.colorScheme.outlineVariant
                                        )
                                        devPackagesSummary.items.take(5).forEach { rec ->
                                            Text(
                                                text = "• [${rec.kind}] ${rec.copiedRelativePath}",
                                                fontFamily = JetBrainsMonoFontFamily,
                                                fontSize = 10.sp,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                                color = MaterialTheme.colorScheme.onSecondaryContainer
                                            )
                                        }
                                    }
                                }
                            }
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            FilledTonalButton(
                                onClick = onSaveDevPackagesZipToUri,
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                modifier = Modifier
                                    .weight(1.2f)
                                    .heightIn(min = 48.dp)
                                    .testTag("firmware_map_export_dev_packages_zip_button")
                            ) {
                                Icon(Icons.Rounded.FolderZip, null, Modifier.size(16.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("ZIP", fontSize = 11.5.sp, maxLines = 1)
                            }
                            val shareTarget = devPkgTxtFile?.takeIf { it.exists() }
                                ?: devPkgJsonFile?.takeIf { it.exists() }
                            if (shareTarget != null) {
                                OutlinedButton(
                                    onClick = { shareMapReport(context, shareTarget) },
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                    modifier = Modifier
                                        .heightIn(min = 48.dp)
                                        .testTag("firmware_map_share_dev_packages_index_button")
                                ) {
                                    Icon(Icons.Rounded.Share, "Поделиться INDEX.txt", Modifier.size(16.dp))
                                }
                            }
                            if (devPkgTxtFile != null && devPkgTxtFile.exists()) {
                                OutlinedButton(
                                    onClick = {
                                        previewJsonTitle = "dev_packages/INDEX.txt"
                                        previewJsonText = runCatching {
                                            val raw = devPkgTxtFile.readText(Charsets.UTF_8)
                                            if (raw.length > 80_000) raw.substring(0, 80_000) + "\n…" else raw
                                        }.getOrElse { "Ошибка: ${it.message}" }
                                    },
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                    modifier = Modifier
                                        .heightIn(min = 48.dp)
                                        .testTag("firmware_map_preview_dev_packages_index_button")
                                ) {
                                    Icon(Icons.Rounded.Visibility, "Открыть INDEX.txt", Modifier.size(16.dp))
                                }
                                OutlinedButton(
                                    onClick = onSaveDevPackagesIndexTxtToUri,
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                    modifier = Modifier
                                        .heightIn(min = 48.dp)
                                        .testTag("firmware_map_save_dev_packages_txt_button")
                                ) {
                                    Icon(Icons.Rounded.FileDownload, "Сохранить INDEX.txt", Modifier.size(16.dp))
                                }
                            }
                            if (devPkgJsonFile != null && devPkgJsonFile.exists()) {
                                OutlinedButton(
                                    onClick = onSaveDevPackagesIndexJsonToUri,
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                    modifier = Modifier
                                        .heightIn(min = 48.dp)
                                        .testTag("firmware_map_save_dev_packages_json_button")
                                ) {
                                    Text("JSON", fontFamily = JetBrainsMonoFontFamily, fontSize = 11.sp)
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. Пустое состояние до запуска
        if (map == null && !state.isScanning && unpackSummary == null && !state.isUnpackingAll &&
            artifactsSummary == null && !state.isCollectingArtifacts &&
            devPackagesSummary == null && !state.isCollectingDevPackages
        ) {
            item(key = "firmware_map_empty_state") {
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    shape = RoundedCornerShape(14.dp),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(18.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Memory,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(36.dp)
                        )
                        Text(
                            text = "Карта прошивки ещё не построена",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = "Нажмите «Разобрать прошивку (.bin)» для структурного обзора без распаковки или «Полная распаковка .bin» для извлечения всех частей, payload.bin, строк AUTOSAR и анализа EXT4.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }

        // 3. Сводка и фильтры
        if (map != null) {
            item(key = "firmware_map_summary_filters") {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = map.containerKind,
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.primary
                        )
                        Text(
                            text = "Частей: ${map.totalPartsCount} • Вложенных файлов: ${map.totalNestedEntriesCount} • Сигнатур RAW: ${map.totalRawSignaturesCount} • VAG/HMI: ${map.totalVagHmiMatchesCount} • ${map.durationMs} мс",
                            fontFamily = JetBrainsMonoFontFamily,
                            fontSize = 11.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        if (map.postTableOffsetHex != null && map.postTableHex != null) {
                            Text(
                                text = "После таблицы DESA (${map.postTableOffsetHex}): ${map.postTableHex}",
                                fontFamily = JetBrainsMonoFontFamily,
                                fontSize = 10.5.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }

                        OutlinedTextField(
                            value = state.filterQuery,
                            onValueChange = onFilterQueryChange,
                            label = { Text("Фильтр по имени, смещению или маркеру") },
                            placeholder = { Text("Например: hvac, kanzi, qnx, 0x0400, system") },
                            singleLine = true,
                            leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                            trailingIcon = {
                                if (state.filterQuery.isNotEmpty()) {
                                    IconButton(
                                        onClick = { onFilterQueryChange("") },
                                        modifier = Modifier.size(48.dp)
                                    ) {
                                        Icon(Icons.Rounded.Close, contentDescription = "Сбросить")
                                    }
                                }
                            },
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("firmware_map_filter_input")
                        )

                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            FilterChip(
                                selected = state.onlyVagHmi,
                                onClick = onToggleOnlyVagHmi,
                                leadingIcon = {
                                    Icon(Icons.Rounded.DirectionsCar, null, Modifier.size(16.dp))
                                },
                                label = {
                                    Text("VAG / HMI (${map.totalVagHmiMatchesCount})", fontSize = 11.5.sp)
                                },
                                modifier = Modifier
                                    .heightIn(min = 48.dp)
                                    .testTag("firmware_map_vag_filter_chip")
                            )
                            FilterChip(
                                selected = state.selectedTypeFilter == null,
                                onClick = { onSelectTypeFilter(null) },
                                leadingIcon = {
                                    Icon(Icons.Rounded.FilterList, null, Modifier.size(16.dp))
                                },
                                label = { Text("Все форматы", fontSize = 11.5.sp) },
                                modifier = Modifier.heightIn(min = 48.dp)
                            )
                            map.formatBreakdown.entries
                                .filter { it.value > 0 }
                                .sortedByDescending { it.value }
                                .forEach { (type, count) ->
                                    FilterChip(
                                        selected = state.selectedTypeFilter == type,
                                        onClick = {
                                            onSelectTypeFilter(if (state.selectedTypeFilter == type) null else type)
                                        },
                                        label = {
                                            Text(
                                                text = "${type.label} ($count)",
                                                fontFamily = JetBrainsMonoFontFamily,
                                                fontSize = 11.sp
                                            )
                                        },
                                        modifier = Modifier.heightIn(min = 48.dp)
                                    )
                                }
                        }
                    }
                }
            }

            if (filteredParts.isEmpty()) {
                item(key = "firmware_map_no_filter_hits") {
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = "По текущему фильтру разделы не найдены.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(16.dp)
                        )
                    }
                }
            } else {
                // 4. Древовидный список частей контейнера
                items(
                    items = filteredParts,
                    key = { part -> "${part.index}_${part.name}_${part.offsetBytes}" }
                ) { part ->
                    val partKey = "${part.index}_${part.name}_${part.offsetBytes}"
                    val autoExpand = state.filterQuery.isNotBlank() ||
                        state.onlyVagHmi ||
                        state.selectedTypeFilter != null ||
                        filteredParts.size == 1
                    val isExpanded = expandedPartKeys[partKey] ?: autoExpand

                    FirmwareMapPartTreeCard(
                        part = part,
                        isExpanded = isExpanded,
                        expandedNestedKeys = expandedNestedKeys,
                        onToggleExpand = {
                            expandedPartKeys[partKey] = !isExpanded
                        },
                        onToggleNestedExpand = { nestedKey ->
                            val cur = expandedNestedKeys[nestedKey] ?: autoExpand
                            expandedNestedKeys[nestedKey] = !cur
                        },
                        autoExpandChildren = autoExpand,
                        onCopyPartSummary = {
                            onCopyText(formatPartCopyText(part))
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
                    text = previewJsonTitle,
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

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun FirmwareMapPartTreeCard(
    part: FirmwareMapPartNode,
    isExpanded: Boolean,
    expandedNestedKeys: Map<String, Boolean>,
    onToggleExpand: () -> Unit,
    onToggleNestedExpand: (String) -> Unit,
    autoExpandChildren: Boolean,
    onCopyPartSummary: () -> Unit
) {
    val hasChildren = part.zipEntries.isNotEmpty() || part.rawSignatures.isNotEmpty()
    val hasVag = part.vagHmiMarkers.isNotEmpty()

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("firmware_map_part_${part.index}"),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(
            width = if (hasVag) 1.5.dp else 1.dp,
            color = if (hasVag) MaterialTheme.colorScheme.primary.copy(alpha = 0.55f) else MaterialTheme.colorScheme.outlineVariant
        )
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            // Заголовок узла 1 уровня (часть контейнера)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 56.dp)
                    .clickable(enabled = hasChildren) { onToggleExpand() }
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = if (part.isZipContainer) {
                        MaterialTheme.colorScheme.primaryContainer
                    } else {
                        MaterialTheme.colorScheme.secondaryContainer
                    },
                    modifier = Modifier.size(34.dp)
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(
                            imageVector = if (part.isZipContainer) Icons.Rounded.FolderZip else Icons.Rounded.Storage,
                            contentDescription = null,
                            tint = if (part.isZipContainer) {
                                MaterialTheme.colorScheme.onPrimaryContainer
                            } else {
                                MaterialTheme.colorScheme.onSecondaryContainer
                            },
                            modifier = Modifier.size(18.dp)
                        )
                    }
                }

                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            text = part.name,
                            fontFamily = JetBrainsMonoFontFamily,
                            fontWeight = FontWeight.Bold,
                            fontSize = 13.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false)
                        )
                        FormatTypeBadge(part.primaryType)
                    }

                    if (part.isEncrypted || part.isUnextracted) {
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(4.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            if (part.isEncrypted) EncryptedBadge()
                            if (part.isUnextracted) UnextractedBadge()
                        }
                    }

                    Text(
                        text = "${part.offsetHex} • ${formatByteSize(part.sizeBytes)} (${part.sizeBytes} Б) • ${part.summary}",
                        fontFamily = JetBrainsMonoFontFamily,
                        fontSize = 10.5.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    if (hasVag) {
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(4.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            part.vagHmiMarkers.forEach { marker ->
                                VagMarkerChip(marker)
                            }
                        }
                    }
                }

                IconButton(
                    onClick = onCopyPartSummary,
                    modifier = Modifier.size(48.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.ContentCopy,
                        contentDescription = stringResource(R.string.cd_copy),
                        modifier = Modifier.size(18.dp),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                if (hasChildren) {
                    Icon(
                        imageVector = if (isExpanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                        contentDescription = if (isExpanded) "Свернуть" else "Развернуть",
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(22.dp)
                    )
                }
            }

            // Уровень 2: вложенные файлы/архивы и/или RAW-сигнатуры
            AnimatedVisibility(
                visible = isExpanded && hasChildren,
                enter = androidx.compose.animation.expandVertically(animationSpec = spring()),
                exit = androidx.compose.animation.shrinkVertically(animationSpec = spring())
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(MaterialTheme.colorScheme.surfaceContainerLow)
                        .padding(start = 14.dp, end = 12.dp, top = 8.dp, bottom = 10.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    if (part.zipEntries.isNotEmpty()) {
                        Text(
                            text = if (part.isZipContainer) {
                                "Оглавление архива (${part.zipEntries.size}):"
                            } else {
                                "Объекты ФС (${part.zipEntries.size}):"
                            },
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.primary
                        )
                        part.zipEntries.forEachIndexed { idx, entry ->
                            val nestedKey = "${part.index}_z_${idx}_${entry.path}"
                            val nestedExpanded = expandedNestedKeys[nestedKey] ?: autoExpandChildren
                            NestedNodeTreeItem(
                                node = entry,
                                depth = 0,
                                isExpanded = nestedExpanded,
                                onToggleExpand = { onToggleNestedExpand(nestedKey) }
                            )
                        }
                    }

                    if (part.rawSignatures.isNotEmpty()) {
                        if (part.zipEntries.isNotEmpty()) {
                            HorizontalDivider(
                                modifier = Modifier.padding(vertical = 4.dp),
                                color = MaterialTheme.colorScheme.outlineVariant
                            )
                        }
                        val truncNote = if (part.rawSignaturesTruncated) " (показаны первые ${part.rawSignatures.size})" else ""
                        Text(
                            text = "Найденные форматы / сигнатуры (${part.rawSignatures.size})$truncNote:",
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.secondary
                        )
                        part.rawSignatures.forEach { sig ->
                            RawSignatureTreeRow(sig)
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun NestedNodeTreeItem(
    node: FirmwareMapNestedNode,
    depth: Int,
    isExpanded: Boolean,
    onToggleExpand: () -> Unit
) {
    val hasChildren = node.children.isNotEmpty()
    val startPad = (depth * 14).dp
    val hasVag = node.vagHmiMarkers.isNotEmpty()

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = startPad)
            .clip(RoundedCornerShape(8.dp))
            .background(
                if (hasVag) {
                    MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.25f)
                } else {
                    MaterialTheme.colorScheme.surface
                }
            )
            .clickable(enabled = hasChildren) { onToggleExpand() }
            .padding(horizontal = 10.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Text(
                text = if (depth == 0) "├─" else "└─",
                fontFamily = JetBrainsMonoFontFamily,
                fontSize = 11.sp,
                color = MaterialTheme.colorScheme.outline
            )
            Text(
                text = node.path.substringAfterLast(" -> "),
                fontFamily = JetBrainsMonoFontFamily,
                fontSize = 11.5.sp,
                fontWeight = if (hasChildren || hasVag) FontWeight.SemiBold else FontWeight.Normal,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.weight(1f),
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            FormatTypeBadge(node.detectedType)
            if (hasChildren) {
                Icon(
                    imageVector = if (isExpanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                    contentDescription = if (isExpanded) "Свернуть" else "Развернуть",
                    modifier = Modifier.size(18.dp),
                    tint = MaterialTheme.colorScheme.primary
                )
            }
        }

        if (node.isEncrypted || node.isUnextracted) {
            FlowRow(
                modifier = Modifier.padding(start = 18.dp),
                horizontalArrangement = Arrangement.spacedBy(4.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                if (node.isEncrypted) EncryptedBadge()
                if (node.isUnextracted) UnextractedBadge()
            }
        }

        val sizeText = formatByteSize(node.sizeBytes)
        val offText = node.offsetHex?.let { " • $it" } ?: ""
        val detText = node.details.takeIf { it.isNotBlank() }?.let { " • $it" } ?: ""
        Text(
            text = "$sizeText (${node.sizeBytes} Б)$offText$detText",
            fontFamily = JetBrainsMonoFontFamily,
            fontSize = 10.sp,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(start = 18.dp)
        )

        if (hasVag) {
            FlowRow(
                modifier = Modifier.padding(start = 18.dp),
                horizontalArrangement = Arrangement.spacedBy(4.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                node.vagHmiMarkers.forEach { marker ->
                    VagMarkerChip(marker)
                }
            }
        }

        AnimatedVisibility(visible = isExpanded && hasChildren) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 4.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                node.children.forEach { child ->
                    NestedNodeTreeItem(
                        node = child,
                        depth = (depth + 1).coerceAtMost(3),
                        isExpanded = true,
                        onToggleExpand = {}
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun RawSignatureTreeRow(sig: FirmwareMapNestedNode) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(MaterialTheme.colorScheme.surface)
            .padding(horizontal = 10.dp, vertical = 7.dp),
        verticalArrangement = Arrangement.spacedBy(3.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            sig.offsetHex?.let { hex ->
                Text(
                    text = hex,
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.primary
                )
            }
            Text(
                text = sig.name,
                fontFamily = JetBrainsMonoFontFamily,
                fontSize = 11.5.sp,
                fontWeight = FontWeight.Medium,
                modifier = Modifier.weight(1f),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            FormatTypeBadge(sig.detectedType)
        }
        val sizePart = if (sig.sizeBytes > 0L) " • ${formatByteSize(sig.sizeBytes)}" else ""
        Text(
            text = "${sig.details}$sizePart",
            fontFamily = JetBrainsMonoFontFamily,
            fontSize = 10.sp,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        if (sig.vagHmiMarkers.isNotEmpty()) {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(4.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                sig.vagHmiMarkers.forEach { VagMarkerChip(it) }
            }
        }
    }
}

@Composable
private fun FormatTypeBadge(type: FirmwareDetectedType) {
    val bg = when (type) {
        FirmwareDetectedType.EXT4, FirmwareDetectedType.ANDROID_SPARSE -> MaterialTheme.colorScheme.tertiaryContainer
        FirmwareDetectedType.QNX_IFS, FirmwareDetectedType.KANZI_BINARY -> MaterialTheme.colorScheme.primaryContainer
        FirmwareDetectedType.ZIP_APK, FirmwareDetectedType.CRAU_PAYLOAD -> MaterialTheme.colorScheme.secondaryContainer
        FirmwareDetectedType.UNKNOWN -> MaterialTheme.colorScheme.surfaceVariant
        else -> MaterialTheme.colorScheme.surfaceVariant
    }
    val fg = when (type) {
        FirmwareDetectedType.EXT4, FirmwareDetectedType.ANDROID_SPARSE -> MaterialTheme.colorScheme.onTertiaryContainer
        FirmwareDetectedType.QNX_IFS, FirmwareDetectedType.KANZI_BINARY -> MaterialTheme.colorScheme.onPrimaryContainer
        FirmwareDetectedType.ZIP_APK, FirmwareDetectedType.CRAU_PAYLOAD -> MaterialTheme.colorScheme.onSecondaryContainer
        else -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    Surface(
        shape = RoundedCornerShape(6.dp),
        color = bg
    ) {
        Text(
            text = type.label,
            fontFamily = JetBrainsMonoFontFamily,
            fontSize = 9.5.sp,
            fontWeight = FontWeight.Bold,
            color = fg,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
        )
    }
}

@Composable
private fun EncryptedBadge() {
    Surface(
        shape = RoundedCornerShape(5.dp),
        color = MaterialTheme.colorScheme.errorContainer
    ) {
        Text(
            text = "ЗАШИФРОВАНО",
            fontFamily = JetBrainsMonoFontFamily,
            fontSize = 9.sp,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.onErrorContainer,
            modifier = Modifier.padding(horizontal = 5.dp, vertical = 2.dp)
        )
    }
}

@Composable
private fun UnextractedBadge() {
    Surface(
        shape = RoundedCornerShape(5.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh
    ) {
        Text(
            text = "НЕ РАСПАКОВАНО",
            fontFamily = JetBrainsMonoFontFamily,
            fontSize = 9.sp,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 5.dp, vertical = 2.dp)
        )
    }
}

@Composable
private fun VagMarkerChip(marker: String) {
    Surface(
        shape = RoundedCornerShape(5.dp),
        color = MaterialTheme.colorScheme.primary.copy(alpha = 0.14f),
        border = BorderStroke(0.75.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.45f))
    ) {
        Text(
            text = marker.uppercase(Locale.US),
            fontFamily = JetBrainsMonoFontFamily,
            fontSize = 9.5.sp,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.primary,
            modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp)
        )
    }
}

private fun filterNestedNode(
    node: FirmwareMapNestedNode,
    queryLower: String,
    onlyVagHmi: Boolean,
    typeFilter: FirmwareDetectedType?
): FirmwareMapNestedNode? {
    val filteredChildren = node.children.mapNotNull { child ->
        filterNestedNode(child, queryLower, onlyVagHmi, typeFilter)
    }
    val selfMatchesQuery = queryLower.isEmpty() ||
        node.name.lowercase(Locale.US).contains(queryLower) ||
        node.path.lowercase(Locale.US).contains(queryLower) ||
        node.details.lowercase(Locale.US).contains(queryLower) ||
        (node.offsetHex?.lowercase(Locale.US)?.contains(queryLower) == true) ||
        node.vagHmiMarkers.any { it.lowercase(Locale.US).contains(queryLower) }
    val selfMatchesVag = !onlyVagHmi || node.vagHmiMarkers.isNotEmpty()
    val selfMatchesType = typeFilter == null || node.detectedType == typeFilter

    return when {
        filteredChildren.isNotEmpty() -> node.copy(children = filteredChildren)
        selfMatchesQuery && selfMatchesVag && selfMatchesType -> node
        else -> null
    }
}

private fun formatPartCopyText(part: FirmwareMapPartNode): String = buildString {
    appendLine("${part.name} [${part.primaryType.label}]")
    appendLine("Offset: ${part.offsetHex} | Size: ${part.sizeBytes} bytes (${formatByteSize(part.sizeBytes)})")
    if (part.vagHmiMarkers.isNotEmpty()) {
        appendLine("VAG/HMI markers: ${part.vagHmiMarkers.joinToString(", ")}")
    }
    part.zipEntries.take(80).forEach { entry ->
        appendLine("  - ${entry.path} [${entry.detectedType.label}] ${entry.sizeBytes} B")
        entry.children.take(30).forEach { child ->
            appendLine("      * ${child.name} [${child.detectedType.label}] ${child.sizeBytes} B")
        }
    }
    part.rawSignatures.take(80).forEach { sig ->
        appendLine("  * ${sig.offsetHex ?: ""} ${sig.name} [${sig.detectedType.label}] ${sig.details}")
    }
}

private fun shareMapReport(context: Context, file: File) {
    runCatching {
        val uri = FileProvider.getUriForFile(
            context,
            "${context.packageName}.fileprovider",
            file
        )
        val mimeType = if (file.extension.equals("txt", ignoreCase = true)) {
            "text/plain"
        } else {
            "application/json"
        }
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = mimeType
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_SUBJECT, "Отчёт анализа прошивки (${file.name})")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        context.startActivity(Intent.createChooser(intent, "Поделиться отчётом"))
    }
}

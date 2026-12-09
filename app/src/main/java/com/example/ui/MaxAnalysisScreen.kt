package com.example.ui

import android.content.Context
import android.content.Intent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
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
import androidx.compose.material.icons.rounded.AccountTree
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Build
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.DeveloperBoard
import androidx.compose.material.icons.rounded.DirectionsCar
import androidx.compose.material.icons.rounded.FileDownload
import androidx.compose.material.icons.rounded.FolderCopy
import androidx.compose.material.icons.rounded.FolderZip
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.Warning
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
import com.example.fwtool.MaxAppFinding
import com.example.fwtool.MaxCategoryTab
import com.example.fwtool.MaxCertGroup
import com.example.fwtool.MaxDevNodeFinding
import com.example.fwtool.MaxInitDaemonFinding
import com.example.fwtool.MaxNativeDriverFinding
import com.example.fwtool.MaxPartitionStatus
import com.example.fwtool.MaxPropFinding
import com.example.fwtool.MaxRelationChain
import com.example.fwtool.MaxXmlPrivilegeFinding
import com.example.fwtool.SandboxApkResult
import com.example.ui.theme.JetBrainsMonoFontFamily
import java.io.File
import java.util.Locale

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun MaxAnalysisScreen(
    state: MaxAnalysisState,
    availableImagesCount: Int,
    onSelectCategory: (MaxCategoryTab) -> Unit,
    onSearchQueryChange: (String) -> Unit,
    onToggleCarSettingsFilter: () -> Unit,
    onStartAnalysis: () -> Unit,
    onStopAnalysis: () -> Unit,
    onExportReportsToWorkspace: () -> Unit,
    onCopyArtifactsWithPaths: () -> Unit,
    onSaveIndexTxtToUri: () -> Unit,
    onSaveIndexJsonToUri: () -> Unit,
    onSaveCollectedZipToUri: () -> Unit,
    onOpenAppPassport: (MaxAppFinding) -> Unit,
    onDismissPassport: () -> Unit,
    onPrepareSandboxApk: (MaxAppFinding) -> Unit,
    onDismissSandboxDialog: () -> Unit,
    onSaveSandboxApkToUri: (String) -> Unit,
    onLaunchChainInApp: (MaxAppFinding) -> Unit,
    onCopyText: (String) -> Unit
) {
    val context = LocalContext.current
    var previewTitle by remember { mutableStateOf("") }
    var previewText by remember { mutableStateOf<String?>(null) }

    val report = state.report
    val q = state.searchQuery.trim().lowercase(Locale.US)
    val carSettingsCount = remember(report) {
        report?.appFindings.orEmpty().count { it.isCarSettingsApp }
    }
    val carSettingsPkgKeys = remember(report) {
        report?.appFindings.orEmpty()
            .filter { it.isCarSettingsApp }
            .map { "${it.partition}:${it.fullPath}" }
            .toSet()
    }

    val filteredRelations = remember(report, q, state.onlyCarSettingsFilter, carSettingsPkgKeys) {
        report?.relationChains.orEmpty().filter { ch ->
            (!state.onlyCarSettingsFilter || ch.appPath in carSettingsPkgKeys) && (
                q.isEmpty() ||
                    ch.packageName.lowercase(Locale.US).contains(q) ||
                    ch.appPath.lowercase(Locale.US).contains(q) ||
                    ch.certSha256.orEmpty().lowercase(Locale.US).contains(q) ||
                    ch.nativeLibs.any { it.lowercase(Locale.US).contains(q) } ||
                    ch.deviceNodes.any { it.lowercase(Locale.US).contains(q) } ||
                    ch.canMcuAndIpc.any { it.lowercase(Locale.US).contains(q) }
                )
        }
    }

    val filteredApps = remember(report, q, state.onlyCarSettingsFilter) {
        report?.appFindings.orEmpty()
            .filter { app ->
                (!state.onlyCarSettingsFilter || app.isCarSettingsApp) && (
                    q.isEmpty() ||
                        app.packageName.lowercase(Locale.US).contains(q) ||
                        app.fullPath.lowercase(Locale.US).contains(q) ||
                        app.partition.lowercase(Locale.US).contains(q) ||
                        app.sharedUserId.orEmpty().lowercase(Locale.US).contains(q) ||
                        app.carSettingsCategories.any { it.lowercase(Locale.US).contains(q) } ||
                        app.matchedKeywords.any { it.lowercase(Locale.US).contains(q) }
                    )
            }
            .let { list ->
                if (state.onlyCarSettingsFilter) {
                    list.sortedByDescending { it.carSettingsScore }
                } else {
                    list
                }
            }
    }

    val filteredCertGroups = remember(report, q) {
        report?.certGroups.orEmpty().filter { cg ->
            q.isEmpty() ||
                cg.sha256.lowercase(Locale.US).contains(q) ||
                cg.subject.lowercase(Locale.US).contains(q) ||
                cg.keyRoleHint.lowercase(Locale.US).contains(q) ||
                cg.packages.any { it.lowercase(Locale.US).contains(q) }
        }
    }

    val filteredXmlPrivs = remember(report, q) {
        report?.xmlPrivilegeFindings.orEmpty().filter { xf ->
            q.isEmpty() ||
                xf.filePath.lowercase(Locale.US).contains(q) ||
                xf.partition.lowercase(Locale.US).contains(q) ||
                xf.matchedTargets.any { it.lowercase(Locale.US).contains(q) } ||
                xf.sampleLines.any { it.lowercase(Locale.US).contains(q) }
        }
    }

    val filteredDrivers = remember(report, q) {
        report?.nativeDrivers.orEmpty().filter { d ->
            q.isEmpty() ||
                d.fullPath.lowercase(Locale.US).contains(q) ||
                d.subsystem.lowercase(Locale.US).contains(q) ||
                d.matchedKeywords.any { it.lowercase(Locale.US).contains(q) }
        }
    }

    val filteredDaemons = remember(report, q) {
        report?.initDaemons.orEmpty().filter { dm ->
            q.isEmpty() ||
                dm.serviceName.lowercase(Locale.US).contains(q) ||
                dm.binaryPath.lowercase(Locale.US).contains(q) ||
                dm.sourceFile.lowercase(Locale.US).contains(q)
        }
    }

    val filteredDevNodes = remember(report, q) {
        report?.devNodes.orEmpty().filter { dn ->
            q.isEmpty() ||
                dn.deviceNode.lowercase(Locale.US).contains(q) ||
                dn.subsystem.lowercase(Locale.US).contains(q) ||
                dn.contextLine.lowercase(Locale.US).contains(q)
        }
    }

    val filteredProps = remember(report, q) {
        report?.properties.orEmpty().filter { pr ->
            q.isEmpty() ||
                pr.key.lowercase(Locale.US).contains(q) ||
                pr.value.lowercase(Locale.US).contains(q)
        }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("max_analysis_screen_list"),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // 1. Заголовок и кнопка запуска
        item(key = "max_header_card") {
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
                            shape = RoundedCornerShape(12.dp),
                            color = MaterialTheme.colorScheme.primaryContainer,
                            modifier = Modifier.size(44.dp)
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Icon(
                                    imageVector = Icons.Rounded.DirectionsCar,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.onPrimaryContainer,
                                    modifier = Modifier.size(24.dp)
                                )
                            }
                        }
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = stringResource(R.string.max_screen_title),
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = "Сквозной разбор system / vendor / product / odm / system_ext / boot / dtbo / super / EROFS (образов: $availableImagesCount)",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = onStartAnalysis,
                            enabled = !state.isScanning,
                            contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp),
                            modifier = Modifier
                                .weight(1f)
                                .heightIn(min = 48.dp)
                                .testTag("max_start_analysis_button")
                        ) {
                            Icon(Icons.Rounded.PlayArrow, null, Modifier.size(20.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(
                                text = stringResource(R.string.max_start_cta),
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }

                        if (state.isScanning) {
                            Button(
                                onClick = onStopAnalysis,
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = MaterialTheme.colorScheme.error,
                                    contentColor = MaterialTheme.colorScheme.onError
                                ),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 12.dp),
                                modifier = Modifier
                                    .heightIn(min = 48.dp)
                                    .testTag("max_stop_analysis_button")
                            ) {
                                Icon(Icons.Rounded.Stop, null, Modifier.size(18.dp))
                                Spacer(Modifier.width(4.dp))
                                Text(stringResource(R.string.arsc_stop_translate), fontSize = 12.5.sp)
                            }
                        }
                    }

                    AnimatedVisibility(visible = state.isScanning) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("max_progress_box"),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            val pct = state.progress?.let { "${(it * 100).toInt()}%" } ?: "…"
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = "Этап: $pct",
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme.primary
                                )
                                Text(
                                    text = state.stageLabel.ifBlank { "Сканирование образов…" },
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 11.sp,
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
                            shape = RoundedCornerShape(10.dp),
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
                }
            }
        }

        // 2. Экспорт, сохранение INDEX.txt / INDEX.json и копирование файлов (APK/конфиги/.so/.ko)
        if (report != null || (state.indexTxtFile?.exists() == true) || (state.indexJsonFile?.exists() == true)) {
            item(key = "max_export_panel") {
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("max_export_card"),
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.surfaceContainerLow
                    ),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = "Отчёты и файлы → firmware_workspace/max_analysis/",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold
                        )
                        if (report != null) {
                            Text(
                                text = "APK/JAR: ${report.appFindings.size} • Ключи: ${report.certGroups.size} • XML/SELinux: ${report.xmlPrivilegeFindings.size} • .so/.ko: ${report.nativeDrivers.size} • Связей: ${report.relationChains.size} • Скопировано: ${report.copiedArtifacts.size}",
                                fontFamily = JetBrainsMonoFontFamily,
                                fontSize = 11.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }

                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            FilledTonalButton(
                                onClick = onExportReportsToWorkspace,
                                enabled = report != null && !state.isScanning,
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                modifier = Modifier
                                    .heightIn(min = 48.dp)
                                    .testTag("max_save_workspace_reports_button")
                            ) {
                                Icon(Icons.Rounded.FileDownload, null, Modifier.size(16.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("В max_analysis/", fontSize = 11.5.sp)
                            }
                            OutlinedButton(
                                onClick = onCopyArtifactsWithPaths,
                                enabled = !state.isScanning,
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                modifier = Modifier
                                    .heightIn(min = 48.dp)
                                    .testTag("max_copy_artifacts_paths_button")
                            ) {
                                Icon(Icons.Rounded.FolderCopy, null, Modifier.size(16.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("Копировать APK/.so/конфиги", fontSize = 11.5.sp)
                            }
                            OutlinedButton(
                                onClick = onSaveCollectedZipToUri,
                                enabled = !state.isScanning,
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                modifier = Modifier
                                    .heightIn(min = 48.dp)
                                    .testTag("max_export_zip_button")
                            ) {
                                Icon(Icons.Rounded.FolderZip, null, Modifier.size(16.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("ZIP", fontSize = 11.5.sp)
                            }
                            OutlinedButton(
                                onClick = onSaveIndexTxtToUri,
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                modifier = Modifier
                                    .heightIn(min = 48.dp)
                                    .testTag("max_save_txt_button")
                            ) {
                                Text("INDEX.txt", fontFamily = JetBrainsMonoFontFamily, fontSize = 11.sp)
                            }
                            OutlinedButton(
                                onClick = onSaveIndexJsonToUri,
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                modifier = Modifier
                                    .heightIn(min = 48.dp)
                                    .testTag("max_save_json_button")
                            ) {
                                Text("INDEX.json", fontFamily = JetBrainsMonoFontFamily, fontSize = 11.sp)
                            }
                            val txtFile = state.indexTxtFile?.takeIf { it.exists() }
                            if (txtFile != null) {
                                OutlinedButton(
                                    onClick = {
                                        previewTitle = txtFile.name
                                        previewText = runCatching {
                                            val raw = txtFile.readText(Charsets.UTF_8)
                                            if (raw.length > 90_000) raw.substring(0, 90_000) + "\n…" else raw
                                        }.getOrElse { "Ошибка чтения: ${it.message}" }
                                    },
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                    modifier = Modifier
                                        .heightIn(min = 48.dp)
                                        .testTag("max_preview_txt_button")
                                ) {
                                    Icon(Icons.Rounded.Visibility, "Открыть INDEX.txt", Modifier.size(16.dp))
                                }
                                OutlinedButton(
                                    onClick = { shareMaxReportFile(context, txtFile) },
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                    modifier = Modifier
                                        .heightIn(min = 48.dp)
                                        .testTag("max_share_txt_button")
                                ) {
                                    Icon(Icons.Rounded.Share, "Поделиться отчётом", Modifier.size(16.dp))
                                }
                            }
                        }
                    }
                }
            }
        }

        if (report != null) {
            // 3. Явный статус всех разделов (включая зашифрованные / нераспакованные!)
            if (report.partitionStatuses.isNotEmpty()) {
                item(key = "max_partitions_status") {
                    MaxPartitionsStatusCard(statuses = report.partitionStatuses)
                }
            }

            // 4. Поиск и 4+1 подсекция
            item(key = "max_filters_bar") {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = state.searchQuery,
                        onValueChange = onSearchQueryChange,
                        singleLine = true,
                        leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                        trailingIcon = {
                            if (state.searchQuery.isNotEmpty()) {
                                IconButton(
                                    onClick = { onSearchQueryChange("") },
                                    modifier = Modifier.size(48.dp)
                                ) {
                                    Icon(Icons.Rounded.Close, contentDescription = "Очистить поиск")
                                }
                            }
                        },
                        placeholder = { Text("Фильтр: vw, ebo, sha256, .so, /dev/tty, AIDL…", fontSize = 12.5.sp) },
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("max_search_input")
                    )

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        FilterChip(
                            selected = state.onlyCarSettingsFilter,
                            onClick = onToggleCarSettingsFilter,
                            leadingIcon = {
                                Icon(Icons.Rounded.Tune, contentDescription = null, modifier = Modifier.size(16.dp))
                            },
                            label = {
                                Text("Настройки авто ($carSettingsCount)", fontSize = 11.5.sp, maxLines = 1)
                            },
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("max_car_settings_chip")
                        )

                        MaxCategoryTab.entries.forEach { tab ->
                            val count = when (tab) {
                                MaxCategoryTab.ALL_AND_RELATIONS -> filteredRelations.size
                                MaxCategoryTab.APPS -> filteredApps.size
                                MaxCategoryTab.CERTS_XML -> filteredCertGroups.size + filteredXmlPrivs.size
                                MaxCategoryTab.DRIVERS_NATIVE -> filteredDrivers.size + filteredDaemons.size + filteredDevNodes.size + filteredProps.size
                                MaxCategoryTab.LOGIC_DEX -> filteredApps.count { it.dexSignals.dexFilesCount > 0 }
                            }
                            FilterChip(
                                selected = state.selectedTab == tab,
                                onClick = { onSelectCategory(tab) },
                                label = {
                                    Text("${tab.label} ($count)", fontSize = 11.5.sp, maxLines = 1)
                                },
                                modifier = Modifier
                                    .heightIn(min = 48.dp)
                                    .testTag("max_subtab_${tab.id}")
                            )
                        }
                    }
                }
            }

            // 5. Контент выбранной подсекции
            when (state.selectedTab) {
                MaxCategoryTab.ALL_AND_RELATIONS -> {
                    if (filteredRelations.isEmpty()) {
                        item(key = "empty_relations") {
                            MaxEmptyFilterCard("Связи по фильтру не найдены.")
                        }
                    } else {
                        val allApps = report?.appFindings.orEmpty()
                        itemsIndexed(filteredRelations, key = { i, c -> "rel_${i}_${c.packageName}_${c.appPath}" }) { _, chain ->
                            val matchedApp = remember(chain, allApps) {
                                allApps.firstOrNull { "${it.partition}:${it.fullPath}" == chain.appPath }
                                    ?: allApps.firstOrNull { it.packageName == chain.packageName }
                            }
                            val isLoadingChainThis = matchedApp != null &&
                                state.isLoadingChainRunner &&
                                state.chainRunnerTargetPackage == matchedApp.packageName
                            MaxRelationChainCard(
                                chain = chain,
                                matchedApp = matchedApp,
                                isLoadingChain = isLoadingChainThis,
                                onLaunchChain = matchedApp?.let { appItem -> { onLaunchChainInApp(appItem) } },
                                onOpenPassport = matchedApp?.let { appItem -> { onOpenAppPassport(appItem) } },
                                onCopyText = onCopyText
                            )
                        }
                    }
                }

                MaxCategoryTab.APPS -> {
                    if (filteredApps.isEmpty()) {
                        item(key = "empty_apps") {
                            MaxEmptyFilterCard(
                                if (state.onlyCarSettingsFilter) {
                                    "Приложения настроек авто / климата / ADAS по текущему фильтру не найдены."
                                } else {
                                    "VAG и авто-пакеты (APK/JAR) по текущему фильтру не найдены."
                                }
                            )
                        }
                    } else {
                        itemsIndexed(filteredApps, key = { i, a -> "app_${i}_${a.partition}_${a.fullPath}" }) { _, app ->
                            val isPreparingThis = state.isPreparingSandbox && state.sandboxTargetPackage == app.packageName
                            val isLoadingChainThis = state.isLoadingChainRunner && state.chainRunnerTargetPackage == app.packageName
                            MaxAppFindingCard(
                                app = app,
                                isPreparingSandbox = isPreparingThis,
                                isLoadingChain = isLoadingChainThis,
                                onLaunchChain = { onLaunchChainInApp(app) },
                                onOpenPassport = { onOpenAppPassport(app) },
                                onPrepareSandbox = { onPrepareSandboxApk(app) },
                                onCopyText = onCopyText
                            )
                        }
                    }
                }

                MaxCategoryTab.CERTS_XML -> {
                    itemsIndexed(filteredCertGroups, key = { i, cg -> "cg_${i}_${cg.sha256}" }) { _, cg ->
                        MaxCertGroupCard(group = cg, onCopyText = onCopyText)
                    }
                    itemsIndexed(filteredXmlPrivs, key = { i, xf -> "xf_${i}_${xf.partition}_${xf.filePath}" }) { _, xf ->
                        MaxXmlPrivilegeCard(xml = xf, onCopyText = onCopyText)
                    }
                    if (filteredCertGroups.isEmpty() && filteredXmlPrivs.isEmpty()) {
                        item(key = "empty_certs") {
                            MaxEmptyFilterCard("Сертификаты и XML/SELinux записи не найдены.")
                        }
                    }
                }

                MaxCategoryTab.DRIVERS_NATIVE -> {
                    itemsIndexed(filteredDrivers, key = { i, d -> "drv_${i}_${d.partition}_${d.fullPath}" }) { _, drv ->
                        MaxDriverCard(driver = drv, onCopyText = onCopyText)
                    }
                    itemsIndexed(filteredDaemons, key = { i, dm -> "dmn_${i}_${dm.partition}_${dm.serviceName}" }) { _, daemon ->
                        MaxDaemonCard(daemon = daemon)
                    }
                    itemsIndexed(filteredDevNodes, key = { i, dn -> "dev_${i}_${dn.partition}_${dn.deviceNode}_${dn.sourceFile}" }) { _, dev ->
                        MaxDevNodeCard(dev = dev)
                    }
                    itemsIndexed(filteredProps, key = { i, pr -> "prp_${i}_${pr.partition}_${pr.key}" }) { _, prop ->
                        MaxPropCard(prop = prop, onCopyText = onCopyText)
                    }
                    if (filteredDrivers.isEmpty() && filteredDaemons.isEmpty() &&
                        filteredDevNodes.isEmpty() && filteredProps.isEmpty()
                    ) {
                        item(key = "empty_drivers") {
                            MaxEmptyFilterCard("Драйверы (.so/.ko), /dev/*, init-демоны и свойства не найдены.")
                        }
                    }
                }

                MaxCategoryTab.LOGIC_DEX -> {
                    val dexApps = filteredApps.filter {
                        it.dexSignals.dexFilesCount > 0 || it.manifestIntentActions.isNotEmpty() || it.providers.isNotEmpty()
                    }
                    if (dexApps.isEmpty()) {
                        item(key = "empty_dex") {
                            MaxEmptyFilterCard("DEX-связки (loadLibrary / AIDL / VHAL / JNI / Intent) не найдены.")
                        }
                    } else {
                        itemsIndexed(dexApps, key = { i, a -> "dex_${i}_${a.partition}_${a.fullPath}" }) { _, app ->
                            val isLoadingChainThis = state.isLoadingChainRunner &&
                                state.chainRunnerTargetPackage == app.packageName
                            MaxDexLogicCard(
                                app = app,
                                isLoadingChain = isLoadingChainThis,
                                onLaunchChain = { onLaunchChainInApp(app) },
                                onOpenPassport = { onOpenAppPassport(app) },
                                onCopyText = onCopyText
                            )
                        }
                    }
                }
            }
        } else if (!state.isScanning) {
            item(key = "max_empty_initial") {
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
                            modifier = Modifier.size(38.dp)
                        )
                        Text(
                            text = "Сквозной анализ «Макс» готов к запуску",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "Просканирует system, vendor, product, odm, system_ext, boot/dtbo, super и EROFS, соберёт все VAG/авто APK и JAR, сертификаты SHA-256, XML/SELinux права, .so/.ko драйверы, /dev/* узлы и DEX/AIDL/JNI цепочки.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }

    previewText?.let { text ->
        AlertDialog(
            onDismissRequest = { previewText = null },
            title = { Text(previewTitle, style = MaterialTheme.typography.titleSmall, fontFamily = JetBrainsMonoFontFamily) },
            text = {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 420.dp)
                        .verticalScroll(rememberScrollState())
                ) {
                    Text(text, fontFamily = JetBrainsMonoFontFamily, fontSize = 10.5.sp)
                }
            },
            confirmButton = {
                TextButton(onClick = { onCopyText(text) }) {
                    Text(stringResource(R.string.zip_text_copy))
                }
            },
            dismissButton = {
                TextButton(onClick = { previewText = null }) {
                    Text(stringResource(R.string.action_close))
                }
            }
        )
    }

    val passportApp = state.activePassportApp
    val passportText = state.activePassportText
    if (passportApp != null && passportText != null) {
        AlertDialog(
            onDismissRequest = onDismissPassport,
            title = {
                Text(
                    text = "Паспорт APK: ${passportApp.packageName}",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold
                )
            },
            text = {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 440.dp)
                        .verticalScroll(rememberScrollState())
                ) {
                    Text(
                        text = passportText,
                        fontFamily = JetBrainsMonoFontFamily,
                        fontSize = 10.5.sp
                    )
                }
            },
            confirmButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    if (!passportApp.artifactKind.equals("JAR", ignoreCase = true)) {
                        FilledTonalButton(
                            onClick = { onLaunchChainInApp(passportApp) },
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("passport_chain_launch_btn")
                        ) {
                            Icon(Icons.Rounded.PlayArrow, null, Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Запуск по цепочке", fontSize = 11.5.sp)
                        }
                    }
                    TextButton(onClick = { onCopyText(passportText) }) {
                        Text(stringResource(R.string.zip_text_copy))
                    }
                }
            },
            dismissButton = {
                TextButton(onClick = onDismissPassport) {
                    Text(stringResource(R.string.action_close))
                }
            }
        )
    }

    state.sandboxResult?.let { sandbox ->
        val matchingApp = remember(sandbox, report) {
            report?.appFindings.orEmpty().firstOrNull { it.packageName == sandbox.packageName }
        }
        MaxSandboxResultDialog(
            sandbox = sandbox,
            onLaunchChain = matchingApp?.let { appItem -> { onLaunchChainInApp(appItem) } },
            onSaveApk = { onSaveSandboxApkToUri(sandbox.outputApkFile.name) },
            onShareApk = { shareMaxApkFile(context, sandbox.outputApkFile) },
            onDismiss = onDismissSandboxDialog
        )
    }

    state.sandboxError?.let { errText ->
        AlertDialog(
            onDismissRequest = onDismissSandboxDialog,
            title = { Text("Ошибка Sandbox APK", style = MaterialTheme.typography.titleSmall) },
            text = { Text(errText, style = MaterialTheme.typography.bodySmall) },
            confirmButton = {
                TextButton(onClick = onDismissSandboxDialog) {
                    Text(stringResource(R.string.action_close))
                }
            }
        )
    }
}

@Composable
private fun MaxPartitionsStatusCard(statuses: List<MaxPartitionStatus>) {
    var expanded by remember { mutableStateOf(true) }
    val blockedCount = statuses.count { it.status == "ENCRYPTED" || it.status == "UNEXTRACTED" || it.status == "UNREADABLE" }
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("max_partitions_status_card"),
        colors = CardDefaults.cardColors(
            containerColor = if (blockedCount > 0) {
                MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.55f)
            } else {
                MaterialTheme.colorScheme.surfaceContainerLow
            }
        ),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { expanded = !expanded }
                    .heightIn(min = 48.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(
                    imageVector = if (blockedCount > 0) Icons.Rounded.Warning else Icons.Rounded.AccountTree,
                    contentDescription = null,
                    tint = if (blockedCount > 0) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.primary
                )
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Проверенные разделы (${statuses.size})",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = if (blockedCount > 0) {
                            "Зашифровано или не распаковано: $blockedCount"
                        } else {
                            "Все найденные разделы успешно проиндексированы"
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            AnimatedVisibility(visible = expanded) {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    statuses.forEach { st ->
                        val isIssue = st.status == "ENCRYPTED" || st.status == "UNEXTRACTED" || st.status == "UNREADABLE"
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            if (st.status == "ENCRYPTED") {
                                Icon(Icons.Rounded.Lock, null, tint = MaterialTheme.colorScheme.error, modifier = Modifier.size(14.dp))
                            }
                            Text(
                                text = "[${st.status}] ${st.partitionName} (${st.fsType}): ${st.note}",
                                fontFamily = JetBrainsMonoFontFamily,
                                fontSize = 10.5.sp,
                                color = if (isIssue) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface
                            )
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun MaxRelationChainCard(
    chain: MaxRelationChain,
    matchedApp: MaxAppFinding?,
    isLoadingChain: Boolean,
    onLaunchChain: (() -> Unit)?,
    onOpenPassport: (() -> Unit)?,
    onCopyText: (String) -> Unit
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(chain.packageName, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                    Text(chain.appPath, fontFamily = JetBrainsMonoFontFamily, fontSize = 10.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                IconButton(
                    onClick = {
                        onCopyText(
                            "${chain.packageName} | SHA256=${chain.certSha256 ?: "-"} | XML=${chain.permissionsAndSelinux} | SO=${chain.nativeLibs} | DEV=${chain.deviceNodes}"
                        )
                    },
                    modifier = Modifier.size(48.dp)
                ) {
                    Icon(Icons.Rounded.ContentCopy, stringResource(R.string.cd_copy), Modifier.size(18.dp))
                }
            }
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Text(
                text = "Подпись: ${chain.certSha256?.take(23)?.plus("…") ?: "нет"} • ${chain.certRole ?: "—"}${chain.sharedUserId?.let { " • UID=$it" }.orEmpty()}",
                fontFamily = JetBrainsMonoFontFamily,
                fontSize = 10.5.sp
            )
            if (chain.permissionsAndSelinux.isNotEmpty()) {
                Text(
                    text = "Права/SELinux: ${chain.permissionsAndSelinux.joinToString("; ")}",
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 10.5.sp,
                    color = MaterialTheme.colorScheme.primary
                )
            }
            if (chain.nativeLibs.isNotEmpty()) {
                Text(
                    text = "Библиотеки .so: ${chain.nativeLibs.joinToString(", ")}",
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 10.5.sp
                )
            }
            if (chain.daemons.isNotEmpty()) {
                Text(
                    text = "Демоны init: ${chain.daemons.joinToString(", ")}",
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 10.5.sp
                )
            }
            if (chain.deviceNodes.isNotEmpty()) {
                Text(
                    text = "Устройства /dev: ${chain.deviceNodes.joinToString(", ")}",
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 10.5.sp,
                    color = MaterialTheme.colorScheme.secondary
                )
            }
            if (chain.canMcuAndIpc.isNotEmpty()) {
                Text(
                    text = "CAN/MCU/AIDL/IPC: ${chain.canMcuAndIpc.joinToString(", ")}",
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 10.5.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            if (matchedApp != null && (onLaunchChain != null || onOpenPassport != null)) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 4.dp)
                ) {
                    if (!matchedApp.artifactKind.equals("JAR", ignoreCase = true) && onLaunchChain != null) {
                        Button(
                            onClick = onLaunchChain,
                            enabled = !isLoadingChain,
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("max_rel_chain_launch_${chain.packageName}")
                        ) {
                            if (isLoadingChain) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(16.dp),
                                    strokeWidth = 2.dp,
                                    color = MaterialTheme.colorScheme.onPrimary
                                )
                            } else {
                                Icon(Icons.Rounded.PlayArrow, null, Modifier.size(18.dp))
                            }
                            Spacer(Modifier.width(6.dp))
                            Text(
                                text = if (isLoadingChain) "Запуск…" else "Запуск по цепочке",
                                fontSize = 11.5.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    }
                    if (onOpenPassport != null) {
                        FilledTonalButton(
                            onClick = onOpenPassport,
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("max_rel_passport_${chain.packageName}")
                        ) {
                            Icon(Icons.Rounded.Description, null, Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Отчёт (5 п.)", fontSize = 11.5.sp)
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun MaxAppFindingCard(
    app: MaxAppFinding,
    isPreparingSandbox: Boolean,
    isLoadingChain: Boolean,
    onLaunchChain: () -> Unit,
    onOpenPassport: () -> Unit,
    onPrepareSandbox: () -> Unit,
    onCopyText: (String) -> Unit
) {
    var expanded by remember { mutableStateOf(false) }
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = if (app.isCarSettingsApp) {
                MaterialTheme.colorScheme.surfaceContainerLow
            } else {
                MaterialTheme.colorScheme.surface
            }
        ),
        border = BorderStroke(
            width = if (app.isCarSettingsApp) 1.5.dp else 1.dp,
            color = if (app.isCarSettingsApp) MaterialTheme.colorScheme.primary.copy(alpha = 0.55f)
            else MaterialTheme.colorScheme.outlineVariant
        )
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { expanded = !expanded }
                    .heightIn(min = 48.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    imageVector = if (app.isCarSettingsApp) Icons.Rounded.Tune else Icons.Rounded.Apps,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp)
                )
                Spacer(Modifier.width(8.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "[${app.artifactKind}] ${app.packageName}",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "${app.partition}:${app.fullPath} • v${app.versionName} (${app.versionCode ?: "—"}) • SDK ${app.minSdk ?: "—"}/${app.targetSdk ?: "—"}",
                        fontFamily = JetBrainsMonoFontFamily,
                        fontSize = 10.5.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                IconButton(onClick = { onCopyText(app.packageName) }, modifier = Modifier.size(48.dp)) {
                    Icon(Icons.Rounded.ContentCopy, stringResource(R.string.cd_copy), Modifier.size(18.dp))
                }
            }
            if (app.isCarSettingsApp) {
                Surface(
                    color = MaterialTheme.colorScheme.primaryContainer,
                    shape = RoundedCornerShape(8.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "НАСТРОЙКИ АВТО (${app.carSettingsScore}): ${app.carSettingsCategories.joinToString(" • ")}",
                        fontFamily = JetBrainsMonoFontFamily,
                        fontSize = 10.5.sp,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onPrimaryContainer,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp)
                    )
                }
            }
            Text(
                text = "Ключи: ${app.matchedKeywords.joinToString(", ")}${app.sharedUserId?.let { " | sharedUserId=$it" }.orEmpty()}",
                fontFamily = JetBrainsMonoFontFamily,
                fontSize = 10.5.sp,
                color = MaterialTheme.colorScheme.primary
            )
            Text(
                text = "Activity=${app.activities.size} • Service=${app.services.size} • Receiver=${app.receivers.size} • Provider=${app.providers.size} • libs=${app.usesLibraries.size}",
                fontFamily = JetBrainsMonoFontFamily,
                fontSize = 10.5.sp
            )
            AnimatedVisibility(visible = expanded) {
                Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    if (app.services.isNotEmpty()) {
                        Text("Services: ${app.services.joinToString { it.name }}", fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp)
                    }
                    if (app.receivers.isNotEmpty()) {
                        Text("Receivers: ${app.receivers.joinToString { it.name }}", fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp)
                    }
                    if (app.providers.isNotEmpty()) {
                        Text("Providers: ${app.providers.joinToString { "${it.name}${it.authorities?.let { a -> "[$a]" }.orEmpty()}" }}", fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp)
                    }
                    if (app.activities.isNotEmpty()) {
                        Text("Activities: ${app.activities.take(12).joinToString { it.name }}", fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp)
                    }
                    if (app.uiDialogsAndOverlays.isNotEmpty()) {
                        Text("Layouts/Dialogs: ${app.uiDialogsAndOverlays.take(10).joinToString()}", fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp)
                    }
                    if (app.metaData.isNotEmpty()) {
                        Text("meta-data: ${app.metaData.take(12).joinToString { "${it.name}=${it.value}" }}", fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp)
                    }
                }
            }
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 4.dp)
            ) {
                if (!app.artifactKind.equals("JAR", ignoreCase = true)) {
                    Button(
                        onClick = onLaunchChain,
                        enabled = !isLoadingChain,
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .testTag("max_app_chain_launch_${app.packageName}")
                    ) {
                        if (isLoadingChain) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(16.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.onPrimary
                            )
                        } else {
                            Icon(Icons.Rounded.PlayArrow, null, Modifier.size(18.dp))
                        }
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = if (isLoadingChain) "Запуск…" else "Запуск по цепочке",
                            fontSize = 11.5.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }
                FilledTonalButton(
                    onClick = onOpenPassport,
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                    modifier = Modifier
                        .heightIn(min = 48.dp)
                        .testTag("max_app_passport_${app.packageName}")
                ) {
                    Icon(Icons.Rounded.Description, null, Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Отчёт (5 п.)", fontSize = 11.5.sp)
                }
                if (!app.artifactKind.equals("JAR", ignoreCase = true)) {
                    OutlinedButton(
                        onClick = onPrepareSandbox,
                        enabled = !isPreparingSandbox,
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .testTag("max_app_sandbox_${app.packageName}")
                    ) {
                        if (isPreparingSandbox) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                        } else {
                            Icon(Icons.Rounded.Build, null, Modifier.size(16.dp))
                        }
                        Spacer(Modifier.width(6.dp))
                        Text(if (isPreparingSandbox) "Сборка…" else "Sandbox APK", fontSize = 11.5.sp)
                    }
                }
            }
        }
    }
}

@Composable
private fun MaxCertGroupCard(group: MaxCertGroup, onCopyText: (String) -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Rounded.Security, null, tint = MaterialTheme.colorScheme.secondary, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(8.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text("${group.keyRoleHint} [${group.scheme}]", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                    Text("SHA-256: ${group.sha256}", fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
                IconButton(onClick = { onCopyText(group.sha256) }, modifier = Modifier.size(48.dp)) {
                    Icon(Icons.Rounded.ContentCopy, stringResource(R.string.cd_copy), Modifier.size(18.dp))
                }
            }
            Text("Subject: ${group.subject}", fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text("Issuer: ${group.issuer} | Serial: ${group.serialNumberHex} | ${group.notBeforeIso}..${group.notAfterIso}", fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text("Пакеты (${group.packages.size}): ${group.packages.joinToString(", ")}", fontFamily = JetBrainsMonoFontFamily, fontSize = 10.5.sp, color = MaterialTheme.colorScheme.primary)
        }
    }
}

@Composable
private fun MaxXmlPrivilegeCard(xml: MaxXmlPrivilegeFinding, onCopyText: (String) -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = "[${xml.category}] ${xml.partition}:${xml.filePath}",
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.weight(1f)
                )
                IconButton(
                    onClick = { onCopyText(xml.sampleLines.joinToString("\n")) },
                    modifier = Modifier.size(48.dp)
                ) {
                    Icon(Icons.Rounded.ContentCopy, stringResource(R.string.cd_copy), Modifier.size(16.dp))
                }
            }
            Text("Цели: ${xml.matchedTargets.joinToString(", ")} ${if (xml.signatureOrPrivilegedFlags.isNotEmpty()) "[${xml.signatureOrPrivilegedFlags.joinToString("+")}]" else ""}", fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp, color = MaterialTheme.colorScheme.primary)
            xml.sampleLines.take(5).forEach { ln ->
                Text(ln, fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
private fun MaxDriverCard(driver: MaxNativeDriverFinding, onCopyText: (String) -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(Icons.Rounded.DeveloperBoard, null, tint = MaterialTheme.colorScheme.tertiary, modifier = Modifier.size(20.dp))
            Spacer(Modifier.width(8.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text("[${driver.kind} • ${driver.subsystem}] ${driver.fileName}", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                Text("${driver.partition}:${driver.fullPath} (${driver.sizeBytes} Б)", fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text("Совпадения: ${driver.matchedKeywords.joinToString(", ")}", fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp, color = MaterialTheme.colorScheme.primary)
            }
            IconButton(onClick = { onCopyText(driver.fullPath) }, modifier = Modifier.size(48.dp)) {
                Icon(Icons.Rounded.ContentCopy, stringResource(R.string.cd_copy), Modifier.size(16.dp))
            }
        }
    }
}

@Composable
private fun MaxDaemonCard(daemon: MaxInitDaemonFinding) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text("[INIT DAEMON] ${daemon.serviceName} -> ${daemon.binaryPath}", fontFamily = JetBrainsMonoFontFamily, fontSize = 11.sp, fontWeight = FontWeight.Bold)
            Text("${daemon.partition}:${daemon.sourceFile} • ${daemon.userGroup} • seclabel=${daemon.seclabel ?: "—"}", fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun MaxDevNodeCard(dev: MaxDevNodeFinding) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text("[/dev • ${dev.subsystem}] ${dev.deviceNode}", fontFamily = JetBrainsMonoFontFamily, fontSize = 11.sp, fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.secondary)
            Text("${dev.partition}:${dev.sourceFile} :: ${dev.contextLine}", fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun MaxPropCard(prop: MaxPropFinding, onCopyText: (String) -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text("${prop.key}=${prop.value}", fontFamily = JetBrainsMonoFontFamily, fontSize = 11.sp)
                Text("${prop.partition}:${prop.sourceFile}", fontFamily = JetBrainsMonoFontFamily, fontSize = 9.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            IconButton(onClick = { onCopyText("${prop.key}=${prop.value}") }, modifier = Modifier.size(48.dp)) {
                Icon(Icons.Rounded.ContentCopy, stringResource(R.string.cd_copy), Modifier.size(16.dp))
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun MaxDexLogicCard(
    app: MaxAppFinding,
    isLoadingChain: Boolean,
    onLaunchChain: () -> Unit,
    onOpenPassport: () -> Unit,
    onCopyText: (String) -> Unit
) {
    val d = app.dexSignals
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = "${app.packageName} (DEX: ${d.dexFilesCount})",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.weight(1f)
                )
                IconButton(
                    onClick = {
                        onCopyText("${app.packageName}\nlibs=${d.loadedNativeLibs}\naidl=${d.aidlInterfaces}\nintents=${d.intentActions}")
                    },
                    modifier = Modifier.size(48.dp)
                ) {
                    Icon(Icons.Rounded.ContentCopy, stringResource(R.string.cd_copy), Modifier.size(16.dp))
                }
            }
            if (d.loadedNativeLibs.isNotEmpty()) {
                Text("System.loadLibrary: ${d.loadedNativeLibs.joinToString(", ")}", fontFamily = JetBrainsMonoFontFamily, fontSize = 10.5.sp, color = MaterialTheme.colorScheme.primary)
            }
            if (d.jniNativeMethods.isNotEmpty()) {
                Text("JNI классы (${d.jniNativeMethods.size}): ${d.jniNativeMethods.take(8).joinToString(", ")}", fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp)
            }
            if (d.aidlInterfaces.isNotEmpty()) {
                Text("AIDL: ${d.aidlInterfaces.take(8).joinToString(", ")}", fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp)
            }
            if (d.vhalReferences.isNotEmpty()) {
                Text("VHAL: ${d.vhalReferences.take(8).joinToString(", ")}", fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp)
            }
            if (d.socketsAndSerial.isNotEmpty() || d.deviceNodeRefs.isNotEmpty()) {
                Text("IPC/Serial/dev: ${(d.socketsAndSerial + d.deviceNodeRefs).distinct().take(10).joinToString(", ")}", fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp, color = MaterialTheme.colorScheme.secondary)
            }
            if (d.contentUris.isNotEmpty()) {
                Text("Content URIs: ${d.contentUris.take(6).joinToString(", ")}", fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp)
            }
            val intents = (app.manifestIntentActions + d.intentActions).distinct()
            if (intents.isNotEmpty()) {
                Text("Intent actions: ${intents.take(8).joinToString(", ")}", fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp)
            }
            if (d.cameraAndMcuSignals.isNotEmpty()) {
                Text("MCU/CAN/Camera(A5/RVC/360): ${d.cameraAndMcuSignals.take(8).joinToString(", ")}", fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 6.dp)
            ) {
                if (!app.artifactKind.equals("JAR", ignoreCase = true)) {
                    Button(
                        onClick = onLaunchChain,
                        enabled = !isLoadingChain,
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .testTag("max_dex_chain_launch_${app.packageName}")
                    ) {
                        if (isLoadingChain) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(16.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.onPrimary
                            )
                        } else {
                            Icon(Icons.Rounded.PlayArrow, null, Modifier.size(18.dp))
                        }
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = if (isLoadingChain) "Запуск…" else "Запуск по цепочке",
                            fontSize = 11.5.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }
                FilledTonalButton(
                    onClick = onOpenPassport,
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                    modifier = Modifier
                        .heightIn(min = 48.dp)
                        .testTag("max_dex_passport_${app.packageName}")
                ) {
                    Icon(Icons.Rounded.Description, null, Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Отчёт (5 п.)", fontSize = 11.5.sp)
                }
            }
        }
    }
}

@Composable
private fun MaxEmptyFilterCard(text: String) {
    Surface(
        color = MaterialTheme.colorScheme.surfaceContainer,
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        modifier = Modifier.fillMaxWidth()
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(14.dp)
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun MaxSandboxResultDialog(
    sandbox: SandboxApkResult,
    onLaunchChain: (() -> Unit)?,
    onSaveApk: () -> Unit,
    onShareApk: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(Icons.Rounded.CheckCircle, null, tint = MaterialTheme.colorScheme.primary)
                Column {
                    Text(
                        text = "Sandbox APK готов: ${sandbox.packageName}",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "${sandbox.outputApkFile.name} • ${sandbox.versionLabel}",
                        fontFamily = JetBrainsMonoFontFamily,
                        fontSize = 10.5.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 420.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = "Применённые патчи для автономного запуска без OEM-подписи:",
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.Bold
                )
                sandbox.appliedPatches.forEach { p ->
                    Text("• $p", fontFamily = JetBrainsMonoFontFamily, fontSize = 10.5.sp)
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Text(
                    text = "Сэмулировано (Mock) для среды приложения:",
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.Bold
                )
                sandbox.remainingBlockers.forEach { b ->
                    Text("• $b", fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }

                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    if (onLaunchChain != null) {
                        Button(
                            onClick = onLaunchChain,
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("max_sandbox_chain_launch_button")
                        ) {
                            Icon(Icons.Rounded.PlayArrow, null, Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Запуск по цепочке (в приложении)", fontSize = 11.5.sp)
                        }
                    }
                    FilledTonalButton(
                        onClick = onSaveApk,
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .testTag("max_sandbox_save_apk_button")
                    ) {
                        Icon(Icons.Rounded.FileDownload, null, Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Сохранить APK", fontSize = 11.5.sp)
                    }
                    OutlinedButton(
                        onClick = onShareApk,
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .testTag("max_sandbox_share_apk_button")
                    ) {
                        Icon(Icons.Rounded.Share, null, Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Поделиться", fontSize = 11.5.sp)
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.action_close))
            }
        }
    )
}

private fun shareMaxReportFile(context: Context, file: File) {
    runCatching {
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
        val mime = if (file.name.endsWith(".json", ignoreCase = true)) "application/json" else "text/plain"
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = mime
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_SUBJECT, file.name)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        context.startActivity(Intent.createChooser(intent, file.name))
    }
}

private fun shareMaxApkFile(context: Context, file: File) {
    runCatching {
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "application/vnd.android.package-archive"
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_SUBJECT, file.name)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        context.startActivity(Intent.createChooser(intent, file.name))
    }
}

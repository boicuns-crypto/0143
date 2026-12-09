package com.example.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AccountTree
import androidx.compose.material.icons.outlined.Code
import androidx.compose.material.icons.outlined.DirectionsCar
import androidx.compose.material.icons.outlined.FolderZip
import androidx.compose.material.icons.outlined.Memory
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Terminal
import androidx.compose.material.icons.rounded.Build
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.DirectionsCar
import androidx.compose.material.icons.rounded.FileOpen
import androidx.compose.material.icons.rounded.FolderZip
import androidx.compose.material.icons.rounded.LightMode
import androidx.compose.material.icons.rounded.ManageSearch
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.Unarchive
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.R
import com.example.fwtool.DeepScanHit
import com.example.fwtool.Ext4Entry
import com.example.fwtool.ManifestPart
import com.example.fwtool.PartRisk
import com.example.fwtool.PayloadPartition
import com.example.fwtool.RamdiskCpioEntry
import com.example.fwtool.ZipSectionEntry

private data class NavDestination(
    val tab: ToolTab,
    val labelRes: Int,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector,
    val testTag: String
)

private val NAV_DESTINATIONS = listOf(
    NavDestination(ToolTab.OVERVIEW, R.string.nav_overview, Icons.Rounded.Memory, Icons.Outlined.Memory, "nav_overview"),
    NavDestination(ToolTab.PARTS, R.string.nav_parts, Icons.Rounded.FolderZip, Icons.Outlined.FolderZip, "nav_parts"),
    NavDestination(ToolTab.ASSISTANTS, R.string.nav_assistants, Icons.Rounded.DirectionsCar, Icons.Outlined.DirectionsCar, "nav_assistants"),
    NavDestination(ToolTab.MAX, R.string.nav_max, Icons.Rounded.Security, Icons.Outlined.Security, "nav_max"),
    NavDestination(ToolTab.MANIFEST, R.string.nav_manifest, Icons.Rounded.Code, Icons.Outlined.Code, "nav_manifest"),
    NavDestination(ToolTab.LOG, R.string.nav_log, Icons.Rounded.Terminal, Icons.Outlined.Terminal, "nav_log")
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FirmwareToolScreen(
    viewModel: FirmwareViewModel
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val snackbarHostState = remember { SnackbarHostState() }

    var pendingExportPart by remember { mutableStateOf<ManifestPart?>(null) }
    var pendingReplacePart by remember { mutableStateOf<ManifestPart?>(null) }
    var pendingPayloadPartition by remember { mutableStateOf<PayloadPartition?>(null) }
    var pendingDeepScanExportHit by remember { mutableStateOf<DeepScanHit?>(null) }
    var pendingReplaceZipEntry by remember { mutableStateOf<ZipSectionEntry?>(null) }
    var pendingZipAddUri by remember { mutableStateOf<Uri?>(null) }
    var pendingZipAddSuggestedPath by remember { mutableStateOf("") }
    var pendingReplaceApkEntry by remember { mutableStateOf<ZipSectionEntry?>(null) }
    var pendingApkAddUri by remember { mutableStateOf<Uri?>(null) }
    var pendingApkAddSuggestedPath by remember { mutableStateOf("") }
    var pendingExportApkEntry by remember { mutableStateOf<ZipSectionEntry?>(null) }
    var pendingExportExt4Entry by remember { mutableStateOf<Ext4Entry?>(null) }
    var pendingExportRamdiskEntry by remember { mutableStateOf<RamdiskCpioEntry?>(null) }
    var criticalWarningPart by remember { mutableStateOf<ManifestPart?>(null) }

    BackHandler(enabled = state.selectedTab != ToolTab.OVERVIEW) {
        viewModel.selectTab(ToolTab.OVERVIEW)
    }

    LaunchedEffect(state.snackbarMessage) {
        val msg = state.snackbarMessage ?: return@LaunchedEffect
        snackbarHostState.showSnackbar(msg)
        viewModel.consumeSnackbar()
    }

    // 1. Выбор исходного .bin
    val openFileLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) viewModel.openBinary(uri)
    }

    // Отдельный .apk для редактора APK
    val openApkLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) viewModel.openApkFromUri(uri)
    }

    // 3. Сохранение пересобранного .bin
    val saveRepackedLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        if (uri != null) viewModel.repackToUri(uri)
    }

    // Экспорт отдельного раздела
    val exportPartLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        val part = pendingExportPart
        pendingExportPart = null
        if (uri != null && part != null) {
            viewModel.exportPart(part.name, uri)
        }
    }

    // Замена отдельного раздела из файла
    val replacePartLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        val part = pendingReplacePart
        pendingReplacePart = null
        if (uri != null && part != null) {
            viewModel.replacePart(part.name, part.size, uri)
        }
    }

    // Экспорт отдельного файла изнутри ZIP/TAR/GZIP секции
    val exportZipEntryLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        if (uri != null) {
            viewModel.exportCurrentZipEntry(uri)
        }
    }

    // Замена файла внутри редактируемой ZIP-секции
    val replaceZipSectionEntryLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        val entry = pendingReplaceZipEntry
        pendingReplaceZipEntry = null
        if (uri != null && entry != null) {
            viewModel.replaceZipSectionEntry(entry, uri)
        }
    }

    // Добавление нового файла в редактируемую ZIP-секцию
    val addFileToZipSectionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            pendingZipAddSuggestedPath = viewModel.resolveDisplayNameForUri(uri)
            pendingZipAddUri = uri
        }
    }

    // Замена ресурса/файла внутри APK
    val replaceApkEntryLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        val entry = pendingReplaceApkEntry
        pendingReplaceApkEntry = null
        if (uri != null && entry != null) {
            viewModel.replaceApkEntryFromUri(entry, uri)
        }
    }

    // Добавление файла внутрь APK
    val addFileToApkLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            val name = viewModel.resolveDisplayNameForUri(uri)
            pendingApkAddSuggestedPath = "assets/$name"
            pendingApkAddUri = uri
        }
    }

    // Экспорт ресурса из APK
    val exportApkEntryLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        val entry = pendingExportApkEntry
        pendingExportApkEntry = null
        if (uri != null && entry != null) {
            viewModel.exportApkEntry(entry, uri)
        }
    }

    // Экспорт переподписанного APK
    val exportSignedApkLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/vnd.android.package-archive")
    ) { uri ->
        if (uri != null) {
            viewModel.exportCurrentApkToUri(uri)
        }
    }

    // Извлечение .img раздела из CrAU payload.bin
    val extractPayloadImgLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        val partition = pendingPayloadPartition
        pendingPayloadPartition = null
        if (uri != null && partition != null) {
            viewModel.extractPayloadPartition(partition, uri)
        }
    }

    // Экспорт найденного объекта из «Глубокого анализа секции»
    val exportDeepScanHitLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        val hit = pendingDeepScanExportHit
        pendingDeepScanExportHit = null
        if (uri != null && hit != null) {
            viewModel.exportDeepScanHit(hit, uri)
        }
    }

    // Отдельный .img (EXT4 / Android Boot)
    val openImgLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) viewModel.openStandaloneImgFromUri(uri)
    }

    // Экспорт файла из EXT4-образа
    val exportExt4EntryLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        val entry = pendingExportExt4Entry
        pendingExportExt4Entry = null
        if (uri != null && entry != null) {
            viewModel.exportExt4EntryToUri(entry, uri)
        }
    }

    // Экспорт kernel / ramdisk / файла из ramdisk
    val exportBootKernelLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        if (uri != null) viewModel.exportBootKernelToUri(uri)
    }

    val exportBootRamdiskLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        if (uri != null) viewModel.exportBootRamdiskToUri(uri)
    }

    val exportRamdiskEntryLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        val entry = pendingExportRamdiskEntry
        pendingExportRamdiskEntry = null
        if (uri != null && entry != null) {
            viewModel.exportRamdiskEntryToUri(entry, uri)
        }
    }

    // Экспорт / импорт JSON-словаря перевода resources.arsc
    val exportArscDictLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri != null) viewModel.exportArscDictionaryToUri(uri)
    }

    val importArscDictLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) viewModel.importArscDictionaryFromUri(uri)
    }

    // Пакетный экспорт и импорт (Аудит + Перевод всей прошивки)
    val exportBatchAuditLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri != null) viewModel.exportExt4BatchAuditToUri(uri)
    }

    val importBatchAuditLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) viewModel.importExt4BatchAuditFromUri(uri)
    }

    // Экспорт отчётов и скрипта Debloater (без ADB)
    val exportDebloatShLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("text/x-shellscript")
    ) { uri ->
        if (uri != null) viewModel.exportDebloatTerminalScript(uri)
    }

    val exportDebloatManualLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain")
    ) { uri ->
        if (uri != null) viewModel.exportDebloatManualGuide(uri)
    }

    val exportDebloatPathsLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain")
    ) { uri ->
        if (uri != null) viewModel.exportDebloatRemovalPaths(uri)
    }

    val exportSafeDisableScriptLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("text/x-shellscript")
    ) { uri ->
        if (uri != null) viewModel.exportSafeDisableScriptToUri(uri)
    }

    val exportPatchedImgLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        if (uri != null) viewModel.exportPatchedImgToUri(uri)
    }

    val saveAutoRepackedBinLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        if (uri != null) viewModel.saveAutoRepackedBinToUri(uri)
    }

    val importTestkeyPk8Launcher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) viewModel.importTestkeyPk8FromUri(uri)
    }

    val openAssistantsImgLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) viewModel.openAssistantsImageFromUri(uri)
    }

    val saveAssistantsJsonLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri != null) viewModel.exportAssistantsReportCopyToUri(uri)
    }

    val openBinarySearchFileLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) viewModel.openBinarySearchExternalFileFromUri(uri)
    }

    val saveBinarySearchJsonLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri != null) viewModel.exportBinarySearchReportCopyToUri(uri)
    }

    val openFirmwareMapFileLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) viewModel.openFirmwareMapExternalFileFromUri(uri)
    }

    val saveFirmwareMapJsonLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri != null) viewModel.exportFirmwareMapCopyToUri(uri)
    }

    val saveFullUnpackJsonLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri != null) viewModel.exportFullUnpackSummaryCopyToUri(uri)
    }

    val saveArtifactsIndexJsonLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri != null) viewModel.exportUsefulArtifactsIndexCopyToUri(uri, asJson = true)
    }

    val saveArtifactsIndexTxtLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain")
    ) { uri ->
        if (uri != null) viewModel.exportUsefulArtifactsIndexCopyToUri(uri, asJson = false)
    }

    val saveDevPackagesZipLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/zip")
    ) { uri ->
        if (uri != null) viewModel.exportDevPackagesZipToUri(uri)
    }

    val saveDevPackagesIndexJsonLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri != null) viewModel.exportDevPackagesIndexCopyToUri(uri, asJson = true)
    }

    val saveDevPackagesIndexTxtLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain")
    ) { uri ->
        if (uri != null) viewModel.exportDevPackagesIndexCopyToUri(uri, asJson = false)
    }

    val saveMaxIndexTxtLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain")
    ) { uri ->
        if (uri != null) viewModel.exportMaxIndexToUri(uri, asJson = false)
    }

    val saveMaxIndexJsonLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri != null) viewModel.exportMaxIndexToUri(uri, asJson = true)
    }

    val saveMaxZipLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/zip")
    ) { uri ->
        if (uri != null) viewModel.exportMaxCollectedZipToUri(uri)
    }

    val saveMaxSandboxApkLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/vnd.android.package-archive")
    ) { uri ->
        if (uri != null) viewModel.exportMaxSandboxApkToUri(uri)
    }

    val copyToClipboard: (String) -> Unit = { text ->
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        clipboard.setPrimaryClip(ClipData.newPlainText("Firmware Bin Tool", text))
        viewModel.showMessage(context.getString(R.string.msg_copied))
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val isExpanded = maxWidth >= 720.dp

        Scaffold(
            contentWindowInsets = WindowInsets.safeDrawing,
            containerColor = MaterialTheme.colorScheme.background,
            snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
            topBar = {
                TopAppBar(
                    colors = TopAppBarDefaults.topAppBarColors(
                        containerColor = MaterialTheme.colorScheme.surface,
                        titleContentColor = MaterialTheme.colorScheme.onSurface
                    ),
                    title = {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = MaterialTheme.colorScheme.primaryContainer,
                                modifier = Modifier.size(34.dp)
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    Icon(
                                        imageVector = Icons.Rounded.Memory,
                                        contentDescription = stringResource(R.string.cd_app_icon),
                                        tint = MaterialTheme.colorScheme.primary,
                                        modifier = Modifier.size(20.dp)
                                    )
                                }
                            }
                            Column {
                                Text(
                                    text = stringResource(R.string.app_name),
                                    style = MaterialTheme.typography.titleLarge,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = state.analysis?.fileName ?: stringResource(R.string.subtitle_engine),
                                    style = MaterialTheme.typography.labelMedium,
                                    color = if (state.hasOriginal) MaterialTheme.colorScheme.primary
                                    else MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    },
                    actions = {
                        IconButton(
                            onClick = { viewModel.openFirmwareMap() },
                            modifier = Modifier.testTag("topbar_firmware_map_button")
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.AccountTree,
                                contentDescription = stringResource(R.string.firmware_map_title)
                            )
                        }
                        IconButton(
                            onClick = { viewModel.openBinarySearch() },
                            modifier = Modifier.testTag("topbar_binary_search_button")
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.ManageSearch,
                                contentDescription = stringResource(R.string.binary_search_title)
                            )
                        }
                        IconButton(
                            onClick = viewModel::toggleTheme,
                            modifier = Modifier.testTag("toggle_theme_button")
                        ) {
                            Icon(
                                imageVector = if (state.isDarkTheme) Icons.Rounded.LightMode else Icons.Rounded.DarkMode,
                                contentDescription = stringResource(R.string.cd_theme_toggle)
                            )
                        }
                        if (state.hasOriginal) {
                            IconButton(
                                onClick = viewModel::clearWorkspace,
                                enabled = !state.isBusy,
                                modifier = Modifier.testTag("clear_workspace_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.DeleteSweep,
                                    contentDescription = stringResource(R.string.cd_clear_workspace)
                                )
                            }
                        }
                    }
                )
            },
            bottomBar = {
                if (!isExpanded) {
                    NavigationBar(
                        containerColor = MaterialTheme.colorScheme.surface,
                        tonalElevation = 0.dp
                    ) {
                        NAV_DESTINATIONS.forEach { dest ->
                            val selected = state.selectedTab == dest.tab
                            NavigationBarItem(
                                selected = selected,
                                onClick = { viewModel.selectTab(dest.tab) },
                                icon = {
                                    Icon(
                                        imageVector = if (selected) dest.selectedIcon else dest.unselectedIcon,
                                        contentDescription = stringResource(dest.labelRes)
                                    )
                                },
                                label = {
                                    Text(
                                        text = stringResource(dest.labelRes),
                                        maxLines = 1,
                                        softWrap = false,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                },
                                modifier = Modifier.testTag(dest.testTag)
                            )
                        }
                    }
                }
            }
        ) { innerPadding ->
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                if (isExpanded) {
                    NavigationRail(
                        containerColor = MaterialTheme.colorScheme.surface,
                        modifier = Modifier.fillMaxHeight()
                    ) {
                        Spacer(modifier = Modifier.height(12.dp))
                        NAV_DESTINATIONS.forEach { dest ->
                            val selected = state.selectedTab == dest.tab
                            NavigationRailItem(
                                selected = selected,
                                onClick = { viewModel.selectTab(dest.tab) },
                                icon = {
                                    Icon(
                                        imageVector = if (selected) dest.selectedIcon else dest.unselectedIcon,
                                        contentDescription = stringResource(dest.labelRes)
                                    )
                                },
                                label = { Text(stringResource(dest.labelRes)) },
                                modifier = Modifier.testTag(dest.testTag)
                            )
                        }
                    }
                }

                Column(modifier = Modifier.fillMaxSize()) {
                    PipelineActionBar(
                        hasOriginal = state.hasOriginal,
                        isBusy = state.isBusy,
                        onOpenBin = { openFileLauncher.launch(arrayOf("*/*")) },
                        onUnpack = viewModel::unpackParts,
                        onRepack = viewModel::openPreBuildSummary
                    )

                    AnimatedVisibility(visible = state.isBusy) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(MaterialTheme.colorScheme.surface)
                                .padding(horizontal = 16.dp, vertical = 6.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            state.progressMessage?.let { label ->
                                Text(
                                    text = label,
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.primary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            val p = state.progress
                            if (p != null) {
                                LinearProgressIndicator(
                                    progress = { p.coerceIn(0f, 1f) },
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .testTag("busy_indicator")
                                )
                            } else {
                                LinearProgressIndicator(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .testTag("busy_indicator")
                                )
                            }
                        }
                    }

                    AnimatedVisibility(visible = state.errorMessage != null) {
                        state.errorMessage?.let { err ->
                            Surface(
                                color = MaterialTheme.colorScheme.errorContainer,
                                border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.4f)),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 16.dp, vertical = 6.dp),
                                shape = MaterialTheme.shapes.small
                            ) {
                                Text(
                                    text = err,
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onErrorContainer,
                                    modifier = Modifier.padding(12.dp)
                                )
                            }
                        }
                    }

                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                    Box(modifier = Modifier.weight(1f)) {
                        when (state.selectedTab) {
                            ToolTab.OVERVIEW -> OverviewTab(
                                state = state,
                                onOpenClick = { openFileLauncher.launch(arrayOf("*/*")) },
                                onCopyText = copyToClipboard,
                                onInspectOffset = viewModel::inspectHexAt,
                                onOpenPartsTab = { viewModel.selectTab(ToolTab.PARTS) },
                                onOpenImgViewer = viewModel::openWorkspaceImgViewer,
                                onOpenBinarySearch = { viewModel.openBinarySearch() },
                                onOpenFirmwareMap = { viewModel.openFirmwareMap() }
                            )
                            ToolTab.PARTS -> PartsTab(
                                state = state,
                                onUnpackClick = viewModel::unpackParts,
                                onOpenApkClick = {
                                    openApkLauncher.launch(
                                        arrayOf("application/vnd.android.package-archive", "*/*")
                                    )
                                },
                                onOpenImgClick = { openImgLauncher.launch(arrayOf("*/*")) },
                                onOpenWorkspaceImg = viewModel::openWorkspaceImgViewer,
                                onSelectCategoryFilter = viewModel::selectCategoryFilter,
                                onInspectZipSection = viewModel::openZipSectionContents,
                                onDeepScanSection = viewModel::startDeepScanSection,
                                onExportPart = { part ->
                                    pendingExportPart = part
                                    exportPartLauncher.launch(part.name)
                                },
                                onReplacePart = { part ->
                                    if (part.risk == PartRisk.CRITICAL) {
                                        criticalWarningPart = part
                                    } else {
                                        pendingReplacePart = part
                                        replacePartLauncher.launch(arrayOf("*/*"))
                                    }
                                },
                                onRevertPart = viewModel::revertPart,
                                onExtractPayloadPartition = { partition ->
                                    pendingPayloadPartition = partition
                                    extractPayloadImgLauncher.launch(partition.imgFileName)
                                },
                                onOpenPayloadPartition = viewModel::openPayloadPartitionImg,
                                onScanMcuCanParts = viewModel::openMcuCanFinderFromBin,
                                onOpenFirmwareMap = { viewModel.openFirmwareMap() }
                            )
                            ToolTab.ASSISTANTS -> AssistantsScreen(
                                state = state.assistantsAudit,
                                isDarkTheme = state.isDarkTheme,
                                availableImages = state.availableExt4Images,
                                onSelectImageFile = viewModel::selectAssistantsImageFile,
                                onPickImgFile = { openAssistantsImgLauncher.launch(arrayOf("*/*")) },
                                onStartScan = viewModel::runAssistantsAudit,
                                onSelectCategory = viewModel::selectAssistantsCategory,
                                onExportJsonToWorkspace = viewModel::exportAssistantsReportToWorkspace,
                                onSaveJsonCopyToUri = { saveAssistantsJsonLauncher.launch("assistants_report.json") },
                                onCopyText = copyToClipboard,
                                onOpenBinarySearch = {
                                    viewModel.openBinarySearch(
                                        preferredImgFile = state.assistantsAudit.targetImgFile,
                                        preferredTitle = state.assistantsAudit.targetImgTitle
                                    )
                                },
                                onLaunchAppChain = viewModel::launchChainFromAssistantMatch
                            )
                            ToolTab.MAX -> MaxAnalysisScreen(
                                state = state.maxAnalysis,
                                availableImagesCount = state.availableExt4Images.size,
                                onSelectCategory = viewModel::selectMaxCategory,
                                onSearchQueryChange = viewModel::updateMaxSearchQuery,
                                onToggleCarSettingsFilter = viewModel::toggleMaxCarSettingsFilter,
                                onStartAnalysis = { viewModel.startMaxAnalysis(copyCollectedArtifacts = true) },
                                onStopAnalysis = viewModel::stopMaxAnalysis,
                                onExportReportsToWorkspace = viewModel::exportMaxReportsToWorkspace,
                                onCopyArtifactsWithPaths = { viewModel.startMaxAnalysis(copyCollectedArtifacts = true) },
                                onSaveIndexTxtToUri = { saveMaxIndexTxtLauncher.launch("max_vag_analysis_INDEX.txt") },
                                onSaveIndexJsonToUri = { saveMaxIndexJsonLauncher.launch("max_vag_analysis_INDEX.json") },
                                onSaveCollectedZipToUri = { saveMaxZipLauncher.launch("max_vag_collected_files.zip") },
                                onOpenAppPassport = viewModel::openMaxAppPassport,
                                onDismissPassport = viewModel::dismissMaxAppPassport,
                                onPrepareSandboxApk = viewModel::prepareMaxSandboxApk,
                                onDismissSandboxDialog = viewModel::dismissMaxSandboxDialog,
                                onSaveSandboxApkToUri = { suggestedName -> saveMaxSandboxApkLauncher.launch(suggestedName) },
                                onLaunchChainInApp = { app -> viewModel.launchMaxApkChainInApp(app) },
                                onCopyText = copyToClipboard
                            )
                            ToolTab.BINARY_SEARCH -> BinarySearchScreen(
                                state = state.binarySearch,
                                availableTargets = state.availableBinarySearchTargets,
                                onSelectTarget = viewModel::selectBinarySearchTarget,
                                onPickExternalFile = { openBinarySearchFileLauncher.launch(arrayOf("*/*")) },
                                onQueryChange = viewModel::updateBinarySearchQuery,
                                onApplyPreset = viewModel::applyBinarySearchPreset,
                                onSelectMode = viewModel::selectBinarySearchMode,
                                onStartSearch = viewModel::startBinarySearch,
                                onStopSearch = viewModel::stopBinarySearch,
                                onExportJsonToWorkspace = viewModel::exportBinarySearchReportToWorkspace,
                                onSaveJsonCopyToUri = { saveBinarySearchJsonLauncher.launch("binary_search_report.json") },
                                onCopyText = copyToClipboard,
                                onNavigateBack = { viewModel.selectTab(ToolTab.OVERVIEW) }
                            )
                            ToolTab.FIRMWARE_MAP -> FirmwareMapScreen(
                                state = state.firmwareMap,
                                availableTargets = state.availableFirmwareMapTargets,
                                onSelectTarget = viewModel::selectFirmwareMapTarget,
                                onPickExternalFile = { openFirmwareMapFileLauncher.launch(arrayOf("*/*")) },
                                onStartMapScan = viewModel::startFirmwareMapScan,
                                onStopMapScan = viewModel::stopFirmwareMapScan,
                                onStartFullUnpack = viewModel::startFullUnpack,
                                onStopFullUnpack = viewModel::stopFullUnpack,
                                onCollectUsefulArtifacts = viewModel::collectUsefulArtifacts,
                                onCollectDevPackages = viewModel::collectTargetDevPackages,
                                onFilterQueryChange = viewModel::updateFirmwareMapFilterQuery,
                                onToggleOnlyVagHmi = viewModel::toggleFirmwareMapOnlyVagHmi,
                                onSelectTypeFilter = viewModel::selectFirmwareMapTypeFilter,
                                onExportJsonToWorkspace = viewModel::exportFirmwareMapToWorkspace,
                                onSaveJsonCopyToUri = { saveFirmwareMapJsonLauncher.launch("firmware_full_map.json") },
                                onSaveUnpackSummaryCopyToUri = { saveFullUnpackJsonLauncher.launch("full_unpack_summary.json") },
                                onSaveArtifactsIndexJsonToUri = { saveArtifactsIndexJsonLauncher.launch("INDEX.json") },
                                onSaveArtifactsIndexTxtToUri = { saveArtifactsIndexTxtLauncher.launch("INDEX.txt") },
                                onSaveDevPackagesZipToUri = { saveDevPackagesZipLauncher.launch("dev_packages.zip") },
                                onSaveDevPackagesIndexJsonToUri = { saveDevPackagesIndexJsonLauncher.launch("dev_packages_INDEX.json") },
                                onSaveDevPackagesIndexTxtToUri = { saveDevPackagesIndexTxtLauncher.launch("dev_packages_INDEX.txt") },
                                onCopyText = copyToClipboard,
                                onNavigateBack = { viewModel.selectTab(ToolTab.OVERVIEW) }
                            )
                            ToolTab.MANIFEST -> ManifestTab(
                                state = state,
                                onDraftChange = viewModel::updateManifestDraft,
                                onSaveManifest = viewModel::saveManifest,
                                onAutoGenerate = viewModel::autoGenerateManifestFromSignatures
                            )
                            ToolTab.LOG -> LogTab(
                                logText = state.logText,
                                onCopyLog = { copyToClipboard(state.logText) }
                            )
                        }
                    }
                }
            }
        }

        when (val zipDialog = state.zipDialogState) {
            is ZipDialogState.PasswordRequired -> ZipPasswordDialog(
                state = zipDialog,
                onConfirm = viewModel::submitZipPassword,
                onDismiss = viewModel::cancelZipDialog
            )
            is ZipDialogState.SelectEntry -> ZipEntrySelectionDialog(
                state = zipDialog,
                onSelectEntry = viewModel::selectZipEntry,
                onDismiss = viewModel::cancelZipDialog
            )
            ZipDialogState.Hidden -> Unit
        }

        if (state.apkEditor == null) {
            state.zipSectionViewer?.let { viewerState ->
                ZipSectionContentsDialog(
                    state = viewerState,
                    onSelectEntry = viewModel::openZipEntryViewer,
                    onOpenApkEntry = viewModel::openApkFromZipSectionEntry,
                    onParsePayload = viewModel::openPayloadFromZipEntry,
                    onAddFile = { addFileToZipSectionLauncher.launch(arrayOf("*/*")) },
                    onReplaceEntry = { entry ->
                        pendingReplaceZipEntry = entry
                        replaceZipSectionEntryLauncher.launch(arrayOf("*/*"))
                    },
                    onDeleteEntry = viewModel::deleteZipSectionEntry,
                    onOpenFallbackHex = viewModel::inspectHexFromDeepScan,
                    onNavigateBack = viewModel::navigateBackInArchive,
                    onDismiss = viewModel::closeZipSectionContents
                )
            }
        }

        state.zipEntryViewer?.let { entryViewerState ->
            ZipEntryViewerDialog(
                state = entryViewerState,
                onToggleHexMode = viewModel::setEntryViewerHexMode,
                onCopyText = copyToClipboard,
                onStartEditText = viewModel::startEditingZipEntryText,
                onEditTextChange = viewModel::updateZipEntryEditableText,
                onSaveEditText = viewModel::saveZipEntryTextToArchive,
                onCancelEditText = viewModel::cancelEditingZipEntryText,
                onExportFile = {
                    val suggested = entryViewerState.entry.displayName.ifBlank { "exported_file.bin" }
                    exportZipEntryLauncher.launch(suggested)
                },
                onOpenAsArchive = viewModel::openCurrentEntryAsNestedArchive,
                onOpenApkEditor = { viewModel.openApkFromZipSectionEntry(entryViewerState.entry) },
                onParsePayload = { viewModel.openPayloadFromZipEntry(entryViewerState.entry) },
                onDismiss = viewModel::closeZipEntryViewer
            )
        }

        if (state.imgViewer == null && state.debloater == null && state.apkEditor == null) {
            state.payloadViewer?.let { payloadViewerState ->
                PayloadViewerDialog(
                    state = payloadViewerState,
                    isDarkTheme = state.isDarkTheme,
                    onSelectCategoryFilter = viewModel::selectPayloadViewerFilter,
                    onExtractPartition = { partition ->
                        pendingPayloadPartition = partition
                        extractPayloadImgLauncher.launch(partition.imgFileName)
                    },
                    onOpenPartition = viewModel::openPayloadPartitionImg,
                    onDismiss = viewModel::closePayloadViewer
                )
            }
        }

        state.deepScanHexDialog?.let { hexState ->
            DeepScanHexDialog(
                state = hexState,
                onJumpToOverview = {
                    viewModel.jumpToOverviewHexFromDeepScan(hexState.offset, hexState.title)
                },
                onDismiss = viewModel::closeDeepScanHexDialog
            )
        }

        if (state.zipSectionViewer == null &&
            state.zipEntryViewer == null &&
            state.payloadViewer == null &&
            state.deepScanHexDialog == null &&
            state.apkEditor == null
        ) {
            state.deepScanDialog?.let { deepScanState ->
                DeepScanResultDialog(
                    state = deepScanState,
                    isDarkTheme = state.isDarkTheme,
                    onSelectCategoryFilter = viewModel::setDeepScanFilter,
                    onInspectHitContents = viewModel::openDeepScanHitContents,
                    onOpenApkHit = viewModel::openApkFromDeepScanHit,
                    onExportHit = { hit ->
                        pendingDeepScanExportHit = hit
                        exportDeepScanHitLauncher.launch(hit.suggestedExportFileName)
                    },
                    onInspectHitHex = viewModel::inspectHexFromDeepScan,
                    onDismiss = viewModel::closeDeepScanDialog
                )
            }
        }

        if (state.debloater == null &&
            state.climateFinder == null &&
            state.mcuCanFinder == null &&
            !state.assistantsDialogOpen &&
            state.apkEditor == null
        ) {
            state.imgViewer?.let { imgViewerState ->
                ImgViewerDialog(
                    state = imgViewerState,
                    onNavigateExt4Path = viewModel::navigateExt4Path,
                    onNavigateExt4Up = viewModel::navigateExt4Up,
                    onToggleFindAllApks = viewModel::toggleExt4FindAllApks,
                    onOpenDebloater = viewModel::openDebloaterFromExt4,
                    onOpenClimateFinder = viewModel::openClimateFinderFromExt4,
                    onOpenMcuCanFinder = viewModel::openMcuCanFinderFromExt4,
                    onOpenAssistants = viewModel::openAssistantsFromExt4,
                    onBatchExportAudit = {
                        exportBatchAuditLauncher.launch("firmware_batch_audit.json")
                    },
                    onBatchImportAudit = {
                        importBatchAuditLauncher.launch(arrayOf("application/json", "text/*", "*/*"))
                    },
                    onCloseBatchImportResult = viewModel::closeBatchImportResult,
                    onOpenExt4Entry = viewModel::openExt4Entry,
                    onEditExt4Apk = viewModel::openApkFromExt4Entry,
                    onLaunchExt4ApkChain = viewModel::launchChainFromExt4Entry,
                    onExportExt4Entry = { entry ->
                        pendingExportExt4Entry = entry
                        exportExt4EntryLauncher.launch(entry.name.ifBlank { "exported_file.bin" })
                    },
                    onExportBootKernel = { exportBootKernelLauncher.launch("kernel.img") },
                    onExportBootRamdisk = { exportBootRamdiskLauncher.launch("ramdisk.cpio.gz") },
                    onLoadBootRamdiskEntries = viewModel::loadBootRamdiskEntries,
                    onOpenRamdiskEntry = viewModel::openRamdiskEntry,
                    onExportRamdiskEntry = { entry ->
                        pendingExportRamdiskEntry = entry
                        exportRamdiskEntryLauncher.launch(entry.displayName.ifBlank { "ramdisk_file" })
                    },
                    onSavePatchedImg = {
                        val base = imgViewerState.title.ifBlank { "patched.img" }
                        val suggested = if (base.endsWith(".img", ignoreCase = true)) {
                            "${base.dropLast(4)}_patched.img"
                        } else {
                            "${base}_patched.img"
                        }
                        exportPatchedImgLauncher.launch(suggested)
                    },
                    onAutoRepackBin = viewModel::startAutoRepackToBin,
                    onCopyText = copyToClipboard,
                    onCloseTextPreview = viewModel::closeImgTextPreview,
                    onCloseImagePreview = viewModel::closeImgImagePreview,
                    onCloseBootAnimPreview = viewModel::closeImgBootAnimPreview,
                    onDismiss = viewModel::closeImgViewer
                )
            }
        }

        if (state.apkEditor == null) {
            state.debloater?.let { debloaterState ->
                DebloaterDialog(
                    state = debloaterState,
                    isDarkTheme = state.isDarkTheme,
                    disabledAppsCount = state.disabledAppRecords.size,
                    onSelectFilter = viewModel::selectDebloatFilter,
                    onToggleAppSelected = viewModel::toggleDebloatAppSelected,
                    onUnlockCriticalApp = viewModel::unlockAndSelectCriticalDebloatApp,
                    onSelectAllSafe = viewModel::selectAllSafeDebloatApps,
                    onClearSelection = viewModel::clearDebloatSelection,
                    onCopyPackageName = copyToClipboard,
                    onOpenInApkEditor = viewModel::openDebloatAppInApkEditor,
                    onLaunchApkChain = { item -> viewModel.launchChainFromExt4Entry(item.ext4Entry) },
                    onSafeDisableApp = viewModel::openSafeDisableFromDebloater,
                    onOpenDisabledJournal = viewModel::openDisabledAppsJournal,
                    onExportTerminalSh = { exportDebloatShLauncher.launch("debloat_terminal_gu.sh") },
                    onExportManualGuideTxt = { exportDebloatManualLauncher.launch("debloat_manual_list.txt") },
                    onExportRemovalPathsTxt = { exportDebloatPathsLauncher.launch("debloat_system_img_paths.txt") },
                    onDismiss = viewModel::closeDebloater
                )
            }

            state.climateFinder?.let { climateState ->
                ClimateFinderDialog(
                    state = climateState,
                    onRetryScan = viewModel::openClimateFinderFromExt4,
                    onOpenInApkEditor = viewModel::openApkFromExt4Entry,
                    onLaunchChain = viewModel::launchChainFromExt4Entry,
                    onExportApk = { entry ->
                        pendingExportExt4Entry = entry
                        exportExt4EntryLauncher.launch(entry.name.ifBlank { "climate_candidate.apk" })
                    },
                    onCopyReport = copyToClipboard,
                    onDismiss = viewModel::closeClimateFinder
                )
            }

            state.mcuCanFinder?.let { mcuCanState ->
                McuCanFinderDialog(
                    state = mcuCanState,
                    onRetryScan = viewModel::retryMcuCanFinder,
                    onOpenInApkEditor = viewModel::openApkFromExt4Entry,
                    onOpenExt4Entry = { entry ->
                        viewModel.closeMcuCanFinder()
                        viewModel.openExt4Entry(entry)
                    },
                    onExportExt4Entry = { entry ->
                        pendingExportExt4Entry = entry
                        exportExt4EntryLauncher.launch(entry.name.ifBlank { "mcu_can_file.bin" })
                    },
                    onInspectManifestPart = { part ->
                        viewModel.closeMcuCanFinder()
                        viewModel.openZipSectionContents(part)
                    },
                    onDeepScanManifestPart = { part ->
                        viewModel.closeMcuCanFinder()
                        viewModel.startDeepScanSection(part)
                    },
                    onCopyReport = copyToClipboard,
                    onDismiss = viewModel::closeMcuCanFinder
                )
            }

            if (state.assistantsDialogOpen) {
                AssistantsAuditDialog(
                    state = state.assistantsAudit,
                    isDarkTheme = state.isDarkTheme,
                    availableImages = state.availableExt4Images,
                    onSelectImageFile = viewModel::selectAssistantsImageFile,
                    onPickImgFile = { openAssistantsImgLauncher.launch(arrayOf("*/*")) },
                    onStartScan = viewModel::runAssistantsAudit,
                    onSelectCategory = viewModel::selectAssistantsCategory,
                    onExportJsonToWorkspace = viewModel::exportAssistantsReportToWorkspace,
                    onSaveJsonCopyToUri = { saveAssistantsJsonLauncher.launch("assistants_report.json") },
                    onCopyText = copyToClipboard,
                    onOpenBinarySearch = {
                        viewModel.openBinarySearch(
                            preferredImgFile = state.assistantsAudit.targetImgFile,
                            preferredTitle = state.assistantsAudit.targetImgTitle
                        )
                    },
                    onLaunchAppChain = viewModel::launchChainFromAssistantMatch,
                    onDismiss = viewModel::closeAssistantsDialog
                )
            }
        }

        state.apkEditor?.let { apkEditorState ->
            ApkEditorDialog(
                state = apkEditorState,
                isDarkTheme = state.isDarkTheme,
                onSelectTab = viewModel::selectApkEditorTab,
                onOpenResourceImage = viewModel::openApkResourceImage,
                onOpenEntryFile = viewModel::openApkEntryFilePreview,
                onReplaceEntry = { entry, isImage ->
                    pendingReplaceApkEntry = entry
                    replaceApkEntryLauncher.launch(
                        if (isImage) arrayOf("image/*", "*/*") else arrayOf("*/*")
                    )
                },
                onAddFile = { addFileToApkLauncher.launch(arrayOf("*/*")) },
                onDeleteEntry = viewModel::deleteApkEntry,
                onExportEntry = { entry ->
                    pendingExportApkEntry = entry
                    exportApkEntryLauncher.launch(entry.displayName.ifBlank { "resource.bin" })
                },
                onSignApk = viewModel::signCurrentApk,
                onSaveToWorkspace = viewModel::saveSignedApkToWorkspace,
                onExportApk = {
                    val baseName = apkEditorState.session?.displayName?.ifBlank { "modified.apk" }
                        ?: "modified.apk"
                    val suggested = if (baseName.endsWith(".apk", ignoreCase = true)) {
                        "signed_$baseName"
                    } else {
                        "signed_$baseName.apk"
                    }
                    exportSignedApkLauncher.launch(suggested)
                },
                onCopyText = copyToClipboard,
                onCloseImagePreview = viewModel::closeApkImagePreview,
                onToggleFileHexMode = viewModel::setApkFilePreviewHexMode,
                onStartEditFileText = viewModel::startEditingApkFileText,
                onEditFileTextChange = viewModel::updateApkFileEditableText,
                onSaveFileText = viewModel::saveApkFileText,
                onCancelEditFileText = viewModel::cancelEditingApkFileText,
                onCloseFilePreview = viewModel::closeApkFilePreview,
                onLoadArscStrings = viewModel::loadArscStrings,
                onToggleArscOnlyUntranslated = viewModel::toggleArscOnlyUntranslated,
                onToggleArscOnlyUiStrings = viewModel::toggleArscOnlyUiStrings,
                onToggleArscOnlyChinese = viewModel::toggleArscOnlyChinese,
                onUpdateArscTranslation = viewModel::updateArscTranslation,
                onAutoTranslateArsc = viewModel::autoTranslateArscStrings,
                onStopAutoTranslateArsc = viewModel::stopAutoTranslateArsc,
                onUpdateArscSettings = viewModel::updateArscSettings,
                onExportArscDictionary = { filteredItems ->
                    viewModel.prepareExportArscDictionary(filteredItems)
                    val pkg = apkEditorState.session?.passport?.packageName?.ifBlank { "app" } ?: "app"
                    exportArscDictLauncher.launch("${pkg}_ru_dict.json")
                },
                onImportArscDictionary = {
                    importArscDictLauncher.launch(arrayOf("application/json", "text/*", "*/*"))
                },
                onApplyArscTranslations = viewModel::applyArscTranslationsAndSign,
                onOpenSafeDisable = viewModel::openSafeDisableFromApkEditor,
                onDismiss = viewModel::closeApkEditor
            )
        }

        state.safeDisableDialog?.let { safeDisableState ->
            SafeDisableDialog(
                state = safeDisableState,
                isDarkTheme = state.isDarkTheme,
                onBackupToWorkspace = viewModel::backupApkInSafeDisableDialog,
                onToggleInImg = viewModel::toggleCurrentApkInExt4,
                onOpenSystemDisable = viewModel::openSystemDisableForCurrentApp,
                onDisableViaShell = viewModel::disableCurrentAppViaShell,
                onExportScript = {
                    val pkg = safeDisableState.packageName
                        .replace(Regex("[^a-zA-Z0-9._-]"), "_")
                        .ifBlank { "app" }
                    exportSafeDisableScriptLauncher.launch("disable_$pkg.sh")
                },
                onDismiss = viewModel::closeSafeDisableDialog
            )
        }

        state.autoRepack?.let { autoRepackState ->
            AutoRepackDialog(
                state = autoRepackState,
                isDarkTheme = state.isDarkTheme,
                onConsumeSavePickerTrigger = viewModel::consumeAutoRepackSavePickerTrigger,
                onRequestSavePicker = {
                    saveAutoRepackedBinLauncher.launch(autoRepackState.suggestedOutputFileName)
                },
                onImportTestkeyPk8 = {
                    importTestkeyPk8Launcher.launch(arrayOf("*/*"))
                },
                onDismiss = viewModel::closeAutoRepackDialog
            )
        }

        if (state.disabledAppsJournal.isOpen) {
            DisabledAppsJournalDialog(
                state = state.disabledAppsJournal,
                records = state.disabledAppRecords,
                onReEnableViaShell = viewModel::reEnableDisabledApp,
                onOpenInAndroidSettings = viewModel::openDisabledAppInAndroid,
                onDismiss = viewModel::closeDisabledAppsJournal
            )
        }

        state.preBuildSummary?.let { summary ->
            PreBuildSummaryDialog(
                summary = summary,
                isDarkTheme = state.isDarkTheme,
                onConfirmBuild = {
                    viewModel.dismissPreBuildSummary()
                    val suggested = state.analysis?.fileName
                        ?.let { "repacked_$it" }
                        ?: "repacked_firmware.bin"
                    saveRepackedLauncher.launch(suggested)
                },
                onDismiss = viewModel::dismissPreBuildSummary
            )
        }

        pendingZipAddUri?.let { uri ->
            ZipAddFilePathDialog(
                initialPath = pendingZipAddSuggestedPath,
                onConfirm = { entryPath ->
                    pendingZipAddUri = null
                    viewModel.addFileToZipSection(entryPath, uri)
                },
                onDismiss = { pendingZipAddUri = null }
            )
        }

        pendingApkAddUri?.let { uri ->
            ZipAddFilePathDialog(
                initialPath = pendingApkAddSuggestedPath,
                onConfirm = { entryPath ->
                    pendingApkAddUri = null
                    viewModel.addFileToApkFromUri(entryPath, uri)
                },
                onDismiss = { pendingApkAddUri = null }
            )
        }

        criticalWarningPart?.let { critPart ->
            CriticalReplaceWarningDialog(
                part = critPart,
                onConfirmReplace = {
                    criticalWarningPart = null
                    pendingReplacePart = critPart
                    replacePartLauncher.launch(arrayOf("*/*"))
                },
                onDismiss = { criticalWarningPart = null }
            )
        }

        if (state.maxAnalysis.isLoadingChainRunner && state.maxAnalysis.chainRunnerSession == null) {
            AlertDialog(
                onDismissRequest = viewModel::dismissMaxChainRunner,
                title = { Text("Запуск экрана APK…") },
                text = {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        CircularProgressIndicator(modifier = Modifier.size(24.dp))
                        val targetLabel = state.maxAnalysis.chainRunnerTargetPackage
                            ?.takeIf { it.isNotBlank() }
                            ?: "пакет прошивки"
                        Text("Читаем XML/layout/ARSC и строим цепочку для $targetLabel…")
                    }
                },
                confirmButton = {
                    TextButton(onClick = viewModel::dismissMaxChainRunner) {
                        Text("Отмена")
                    }
                }
            )
        }

        val chainErr = state.maxAnalysis.chainRunnerError
        if (!chainErr.isNullOrBlank() && state.maxAnalysis.chainRunnerSession == null) {
            AlertDialog(
                onDismissRequest = viewModel::dismissMaxChainRunnerError,
                title = { Text("Переход не выполнен") },
                text = { Text(chainErr) },
                confirmButton = {
                    TextButton(onClick = viewModel::dismissMaxChainRunnerError) {
                        Text("Закрыть")
                    }
                }
            )
        }

        state.maxAnalysis.chainRunnerSession?.let { chainSession ->
            ApkChainRunnerDialog(
                session = chainSession,
                isLoadingTransition = state.maxAnalysis.isLoadingChainRunner,
                loadingTargetPackage = state.maxAnalysis.chainRunnerTargetPackage,
                transitionError = state.maxAnalysis.chainRunnerError,
                onDismissTransitionError = viewModel::dismissMaxChainRunnerError,
                onStepToNode = viewModel::stepMaxChainToNode,
                onStepBack = viewModel::stepMaxChainBack,
                onHandoffToPackage = viewModel::handoffMaxChainToPackage,
                onToggleSwitch = viewModel::toggleMaxChainWidgetSwitch,
                onSliderChange = viewModel::updateMaxChainWidgetSlider,
                onButtonClick = viewModel::clickMaxChainWidgetButton,
                onAdjustClimate = viewModel::adjustMaxChainMockClimate,
                onToggleIgnition = viewModel::toggleMaxChainMockIgnition,
                onDismiss = viewModel::dismissMaxChainRunner
            )
        }
    }
}

@Composable
private fun PipelineActionBar(
    hasOriginal: Boolean,
    isBusy: Boolean,
    onOpenBin: () -> Unit,
    onUnpack: () -> Unit,
    onRepack: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface)
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Button(
                onClick = onOpenBin,
                enabled = !isBusy,
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                modifier = Modifier
                    .weight(1f)
                    .height(48.dp)
                    .testTag("open_bin_button")
            ) {
                Icon(
                    imageVector = Icons.Rounded.FileOpen,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = stringResource(R.string.step_open_bin),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }

            FilledTonalButton(
                onClick = onUnpack,
                enabled = hasOriginal && !isBusy,
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                modifier = Modifier
                    .weight(1f)
                    .height(48.dp)
                    .testTag("unpack_parts_button")
            ) {
                Icon(
                    imageVector = Icons.Rounded.Unarchive,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = stringResource(R.string.step_unpack),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }

        Button(
            onClick = onRepack,
            enabled = hasOriginal && !isBusy,
            colors = ButtonDefaults.buttonColors(
                containerColor = MaterialTheme.colorScheme.tertiary,
                contentColor = MaterialTheme.colorScheme.onTertiary
            ),
            modifier = Modifier
                .fillMaxWidth()
                .height(48.dp)
                .testTag("repack_bin_button")
        ) {
            Icon(
                imageVector = Icons.Rounded.Build,
                contentDescription = null,
                modifier = Modifier.size(18.dp)
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(stringResource(R.string.step_repack))
        }
    }
}

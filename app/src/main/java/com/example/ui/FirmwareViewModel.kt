package com.example.ui

import android.app.Application
import android.content.Context
import android.net.Uri
import androidx.compose.ui.graphics.ImageBitmap
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.fwtool.AnalysisResult
import com.example.fwtool.ApkChainBackstackEntry
import com.example.fwtool.ApkChainRunnerEngine
import com.example.fwtool.ApkChainWidget
import com.example.fwtool.ApkEngine
import com.example.fwtool.ApkResourceEntry
import com.example.fwtool.ApkSessionData
import com.example.fwtool.ApkSigner
import com.example.fwtool.ApkSourceKind
import com.example.fwtool.ArchiveContainerType
import com.example.fwtool.ArscSourceLanguage
import com.example.fwtool.ArscStringItem
import com.example.fwtool.ArscTranslateEngineMode
import com.example.fwtool.ArscTranslateSettings
import com.example.fwtool.ArscTranslatorEngine
import com.example.fwtool.AssistantCategory
import com.example.fwtool.AssistantMatchEntry
import com.example.fwtool.AssistantSourceType
import com.example.fwtool.AssistantsAuditEngine
import com.example.fwtool.BatchAuditEngine
import com.example.fwtool.BinarySearchEngine
import com.example.fwtool.BinarySearchMode
import com.example.fwtool.BinarySearchTargetDescriptor
import com.example.fwtool.BootImgEngine
import com.example.fwtool.CarAppLaunchEngine
import com.example.fwtool.ClimateAppFinderEngine
import com.example.fwtool.DebloatAnalyzer
import com.example.fwtool.DebloatAppItem
import com.example.fwtool.DebloatRisk
import com.example.fwtool.DeepScanHit
import com.example.fwtool.DesaSignatureReport
import com.example.fwtool.DesayPacker
import com.example.fwtool.DisabledAppRecord
import com.example.fwtool.EntryPreviewData
import com.example.fwtool.Ext4Engine
import com.example.fwtool.Ext4Entry
import com.example.fwtool.Ext4Superblock
import com.example.fwtool.FirmwareDetectedType
import com.example.fwtool.FirmwareEngine
import com.example.fwtool.FirmwareFullMapper
import com.example.fwtool.FullFirmwareUnpacker
import com.example.fwtool.HexRow
import com.example.fwtool.ImgContainerKind
import com.example.fwtool.ManifestPart
import com.example.fwtool.MaxApkDeepParser
import com.example.fwtool.MaxAppFinding
import com.example.fwtool.MaxCategoryTab
import com.example.fwtool.MaxVagAnalysisEngine
import com.example.fwtool.McuCanFinderEngine
import com.example.fwtool.MockCarBusState
import com.example.fwtool.PartCategory
import com.example.fwtool.PayloadEngine
import com.example.fwtool.PayloadExtractionResult
import com.example.fwtool.PayloadManifestInfo
import com.example.fwtool.PayloadPartition
import com.example.fwtool.PayloadProps
import com.example.fwtool.PayloadRepackEngine
import com.example.fwtool.PreBuildSummary
import com.example.fwtool.RamdiskCpioEntry
import com.example.fwtool.SafeDisableEngine
import com.example.fwtool.TargetPackagesCollector
import com.example.fwtool.UsefulArtifactsCollector
import com.example.fwtool.WorkspaceRepackOutcome
import com.example.fwtool.WrongZipPasswordException
import com.example.fwtool.ZipArchiveHelper
import com.example.fwtool.ZipEntryInfo
import com.example.fwtool.ZipInspectionResult
import com.example.fwtool.ZipSectionEntry
import com.example.fwtool.ZipSectionReader
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import java.util.zip.ZipFile

enum class ToolTab {
    OVERVIEW,
    PARTS,
    ASSISTANTS,
    MAX,
    BINARY_SEARCH,
    FIRMWARE_MAP,
    MANIFEST,
    LOG
}

sealed interface ZipDialogState {
    data object Hidden : ZipDialogState

    data class PasswordRequired(
        val inspection: ZipInspectionResult,
        val targetEntry: ZipEntryInfo?,
        val passwordError: String? = null
    ) : ZipDialogState

    data class SelectEntry(
        val inspection: ZipInspectionResult,
        val password: String?
    ) : ZipDialogState
}

data class ArchiveLevel(
    val title: String,
    val subtitle: String,
    val sourceFile: File?,
    val baseOffset: Long,
    val sectionSize: Long,
    val containerType: ArchiveContainerType,
    val entries: List<ZipSectionEntry>
)

data class ZipSectionViewerState(
    val part: ManifestPart,
    val stack: List<ArchiveLevel> = emptyList(),
    val isLoading: Boolean = false,
    val isMutating: Boolean = false,
    val error: String? = null,
    val hexFallbackHit: DeepScanHit? = null
) {
    val currentLevel: ArchiveLevel? get() = stack.lastOrNull()
    val canGoBack: Boolean get() = stack.size > 1
    val isEditableWorkspaceSection: Boolean
        get() = stack.size == 1 &&
            currentLevel?.sourceFile == null &&
            currentLevel?.containerType == ArchiveContainerType.ZIP &&
            hexFallbackHit == null
}

data class ZipEntryViewerState(
    val part: ManifestPart,
    val sourceFile: File?,
    val baseOffset: Long,
    val sectionSize: Long,
    val entry: ZipSectionEntry,
    val preview: EntryPreviewData? = null,
    val isHexMode: Boolean = false,
    val isLoading: Boolean = false,
    val isExporting: Boolean = false,
    val isEditableSection: Boolean = false,
    val isTextEditable: Boolean = false,
    val isEditingText: Boolean = false,
    val editableText: String = "",
    val isSavingEdit: Boolean = false,
    val error: String? = null
)

data class DeepScanDialogState(
    val part: ManifestPart,
    val hits: List<DeepScanHit> = emptyList(),
    val selectedCategoryFilter: PartCategory? = null,
    val isLoading: Boolean = false,
    val isActionBusy: Boolean = false,
    val progress: Float? = null,
    val progressMessage: String? = null,
    val error: String? = null
)

data class DeepScanHexDialogState(
    val title: String,
    val offset: Long,
    val rows: List<HexRow> = emptyList(),
    val isLoading: Boolean = false,
    val error: String? = null
)

data class PayloadViewerState(
    val sourceTitle: String,
    val payloadFile: File,
    val manifestInfo: PayloadManifestInfo,
    val sourceDesaZipPart: ManifestPart? = null,
    val selectedCategoryFilter: PartCategory? = null,
    val extractingPartitionName: String? = null,
    val extractProgress: Float? = null,
    val lastExtractionResult: PayloadExtractionResult? = null,
    val error: String? = null
)

enum class ApkEditorTab {
    INFO,
    RESOURCES,
    FILES,
    TRANSLATE
}

data class ApkImagePreviewState(
    val entry: ZipSectionEntry,
    val width: Int,
    val height: Int,
    val bitmap: ImageBitmap?
)

data class ApkFilePreviewState(
    val entry: ZipSectionEntry,
    val preview: EntryPreviewData? = null,
    val isHexMode: Boolean = false,
    val isTextEditable: Boolean = false,
    val isEditingText: Boolean = false,
    val editableText: String = "",
    val isLoading: Boolean = false,
    val isSaving: Boolean = false,
    val error: String? = null
)

data class ApkEditorState(
    val session: ApkSessionData? = null,
    val selectedTab: ApkEditorTab = ApkEditorTab.INFO,
    val isLoading: Boolean = false,
    val isMutating: Boolean = false,
    val isSigning: Boolean = false,
    val isModifiedSinceSign: Boolean = false,
    val busyMessage: String? = null,
    val imagePreview: ApkImagePreviewState? = null,
    val filePreview: ApkFilePreviewState? = null,
    val arscTranslator: ArscTranslatorState = ArscTranslatorState(),
    val error: String? = null
)

data class FirmwareUiState(
    val selectedTab: ToolTab = ToolTab.OVERVIEW,
    val isDarkTheme: Boolean = true,
    val isBusy: Boolean = false,
    val progress: Float? = null,
    val progressMessage: String? = null,
    val analysis: AnalysisResult? = null,
    val hexRows: List<HexRow> = emptyList(),
    val hexOffset: Long = 0L,
    val hexLabel: String = "Заголовок (0x0000)",
    val parts: List<ManifestPart> = emptyList(),
    val selectedCategoryFilter: PartCategory? = null,
    val manifestDraft: String = "",
    val manifestDirty: Boolean = false,
    val logText: String = "Выберите .bin файл прошивки или .zip архив для анализа.",
    val zipDialogState: ZipDialogState = ZipDialogState.Hidden,
    val zipSectionViewer: ZipSectionViewerState? = null,
    val zipEntryViewer: ZipEntryViewerState? = null,
    val deepScanDialog: DeepScanDialogState? = null,
    val deepScanHexDialog: DeepScanHexDialogState? = null,
    val preBuildSummary: PreBuildSummary? = null,
    val payloadViewer: PayloadViewerState? = null,
    val imgViewer: ImgViewerState? = null,
    val debloater: DebloaterState? = null,
    val climateFinder: ClimateFinderState? = null,
    val mcuCanFinder: McuCanFinderState? = null,
    val assistantsAudit: AssistantsAuditState = AssistantsAuditState(),
    val assistantsDialogOpen: Boolean = false,
    val maxAnalysis: MaxAnalysisState = MaxAnalysisState(),
    val availableExt4Images: List<File> = emptyList(),
    val binarySearch: BinarySearchState = BinarySearchState(),
    val availableBinarySearchTargets: List<BinarySearchTargetOption> = emptyList(),
    val firmwareMap: FirmwareMapState = FirmwareMapState(),
    val availableFirmwareMapTargets: List<FirmwareMapTargetOption> = emptyList(),
    val apkEditor: ApkEditorState? = null,
    val safeDisableDialog: SafeDisableDialogState? = null,
    val disabledAppsJournal: DisabledAppsJournalState = DisabledAppsJournalState(),
    val disabledAppRecords: List<DisabledAppRecord> = emptyList(),
    val autoRepack: AutoRepackState? = null,
    val payloadExtractPartitionName: String? = null,
    val payloadExtractProgress: Float? = null,
    val payloadLastResult: PayloadExtractionResult? = null,
    val snackbarMessage: String? = null,
    val errorMessage: String? = null
) {
    val hasOriginal: Boolean get() = analysis != null
}

class FirmwareViewModel(application: Application) : AndroidViewModel(application) {

    private val _uiState = MutableStateFlow(FirmwareUiState())
    val uiState: StateFlow<FirmwareUiState> = _uiState.asStateFlow()

    private val arscPrefs by lazy {
        getApplication<Application>().getSharedPreferences("arsc_translate_prefs", Context.MODE_PRIVATE)
    }
    private var arscTranslateJob: Job? = null
    private var binarySearchJob: Job? = null
    private var firmwareMapJob: Job? = null
    private var fullUnpackJob: Job? = null
    private var collectArtifactsJob: Job? = null
    private var collectDevPackagesJob: Job? = null
    private var maxAnalysisJob: Job? = null
    private val arscCancelRequested = AtomicBoolean(false)
    private var pendingArscExportItems: List<ArscStringItem>? = null
    private val ext4PatchesByFile = LinkedHashMap<String, List<Ext4PatchRecord>>()
    private val chainSessionAppsCache = LinkedHashMap<String, MaxAppFinding>()

    init {
        restoreWorkspaceIfPresent()
        refreshDisabledAppsJournal()
    }

    private fun loadSavedArscSettings(): ArscTranslateSettings {
        val mode = ArscTranslateEngineMode.fromId(arscPrefs.getString("engine_mode", null))
        val srcLang = ArscSourceLanguage.fromId(arscPrefs.getString("source_language", null))
        return ArscTranslateSettings(
            engineMode = mode,
            sourceLanguage = srcLang,
            geminiApiKey = arscPrefs.getString("gemini_api_key", "") ?: "",
            geminiModel = (arscPrefs.getString("gemini_model", "gemini-2.5-flash") ?: "gemini-2.5-flash")
                .ifBlank { "gemini-2.5-flash" },
            openAiBaseUrl = (arscPrefs.getString("openai_base_url", "https://api.openai.com/v1")
                ?: "https://api.openai.com/v1").ifBlank { "https://api.openai.com/v1" },
            openAiApiKey = arscPrefs.getString("openai_api_key", "") ?: "",
            openAiModel = (arscPrefs.getString("openai_model", "gpt-4o-mini") ?: "gpt-4o-mini")
                .ifBlank { "gpt-4o-mini" },
            customEndpointUrl = arscPrefs.getString("custom_endpoint_url", "") ?: "",
            apiKey = arscPrefs.getString("custom_api_key", "") ?: "",
            batchSize = arscPrefs.getInt("batch_size", 50).coerceIn(40, 60)
        )
    }

    private fun saveArscSettings(settings: ArscTranslateSettings) {
        arscPrefs.edit()
            .putString("engine_mode", settings.engineMode.id)
            .putString("source_language", settings.sourceLanguage.id)
            .putString("gemini_api_key", settings.geminiApiKey)
            .putString("gemini_model", settings.geminiModel)
            .putString("openai_base_url", settings.openAiBaseUrl)
            .putString("openai_api_key", settings.openAiApiKey)
            .putString("openai_model", settings.openAiModel)
            .putString("custom_endpoint_url", settings.customEndpointUrl)
            .putString("custom_api_key", settings.apiKey)
            .putInt("batch_size", settings.batchSize.coerceIn(40, 60))
            .apply()
    }

    private fun createApkEditorState(
        session: ApkSessionData? = null,
        isLoading: Boolean = false,
        busyMessage: String? = null,
        error: String? = null
    ): ApkEditorState {
        return ApkEditorState(
            session = session,
            isLoading = isLoading,
            busyMessage = busyMessage,
            error = error,
            arscTranslator = ArscTranslatorState(settings = loadSavedArscSettings())
        )
    }

    private fun restoreWorkspaceIfPresent() {
        viewModelScope.launch {
            val snapshot = withContext(Dispatchers.IO) {
                runCatching { FirmwareEngine.loadExistingWorkspace(getApplication()) }.getOrNull()
            }
            if (snapshot != null) {
                val hexRows = withContext(Dispatchers.IO) {
                    FirmwareEngine.readHexSlice(getApplication(), 0L, 64)
                }
                _uiState.update {
                    it.copy(
                        analysis = snapshot.analysis,
                        hexRows = hexRows,
                        hexOffset = 0L,
                        hexLabel = "Заголовок (0x0000)",
                        parts = snapshot.parts,
                        manifestDraft = snapshot.manifestText,
                        manifestDirty = false,
                        logText = formatAnalysisLog(snapshot.analysis, snapshot.parts, restored = true)
                    )
                }
            }
        }
    }

    fun selectTab(tab: ToolTab) {
        _uiState.update { it.copy(selectedTab = tab) }
        if (tab == ToolTab.ASSISTANTS) {
            refreshAvailableExt4Images()
        } else if (tab == ToolTab.MAX) {
            refreshMaxTargets()
        } else if (tab == ToolTab.BINARY_SEARCH) {
            refreshBinarySearchTargets()
        }
    }

    fun selectCategoryFilter(category: PartCategory?) {
        _uiState.update { it.copy(selectedCategoryFilter = category) }
    }

    fun toggleTheme() {
        _uiState.update { it.copy(isDarkTheme = !it.isDarkTheme) }
    }

    fun consumeSnackbar() {
        _uiState.update { it.copy(snackbarMessage = null) }
    }

    fun clearError() {
        _uiState.update { it.copy(errorMessage = null) }
    }

    fun openBinary(uri: Uri) {
        _uiState.update {
            it.copy(
                isBusy = true,
                progress = null,
                progressMessage = "Проверка файла…",
                errorMessage = null,
                zipDialogState = ZipDialogState.Hidden
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val isZipAndName = withContext(Dispatchers.IO) {
                runCatching {
                    val displayName = FirmwareEngine.resolveDisplayName(app, uri)
                    val isZip = ZipArchiveHelper.isZipFile(app, uri, displayName)
                    displayName to isZip
                }
            }

            isZipAndName.onFailure { err ->
                val message = "Ошибка: ${err.message ?: "не удалось открыть файл"}"
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        logText = message,
                        errorMessage = message
                    )
                }
                return@launch
            }

            val (displayName, isZip) = isZipAndName.getOrThrow()
            if (isZip) {
                handleZipArchive(uri, displayName)
            } else {
                analyzeRawBinary(uri, displayName)
            }
        }
    }

    private suspend fun handleZipArchive(uri: Uri, displayName: String) {
        val app = getApplication<Application>()
        val inspectionResult = withContext(Dispatchers.IO) {
            runCatching {
                ZipArchiveHelper.copyAndInspectZip(app, uri, displayName) { fraction, label ->
                    updateProgress(fraction, label)
                }
            }
        }

        inspectionResult.onFailure { err ->
            val msg = "Ошибка ZIP-архива: ${err.message ?: "не удалось прочитать архив"}"
            _uiState.update {
                it.copy(
                    isBusy = false,
                    progress = null,
                    progressMessage = null,
                    logText = msg,
                    errorMessage = msg
                )
            }
            return
        }

        val inspection = inspectionResult.getOrThrow()
        val singleBin = inspection.binEntries.singleOrNull()

        when {
            inspection.isEncrypted -> {
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        zipDialogState = ZipDialogState.PasswordRequired(
                            inspection = inspection,
                            targetEntry = singleBin,
                            passwordError = null
                        )
                    )
                }
            }
            singleBin != null -> {
                extractZipEntryAndAnalyze(inspection, singleBin, password = null)
            }
            else -> {
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        zipDialogState = ZipDialogState.SelectEntry(
                            inspection = inspection,
                            password = null
                        )
                    )
                }
            }
        }
    }

    fun submitZipPassword(password: String) {
        val current = _uiState.value.zipDialogState as? ZipDialogState.PasswordRequired ?: return
        val target = current.targetEntry
        if (target != null) {
            _uiState.update {
                it.copy(
                    zipDialogState = ZipDialogState.Hidden,
                    isBusy = true,
                    progress = 0f,
                    progressMessage = "Распаковка ${target.displayName}…",
                    errorMessage = null
                )
            }
            viewModelScope.launch {
                extractZipEntryAndAnalyze(current.inspection, target, password)
            }
        } else {
            _uiState.update {
                it.copy(
                    zipDialogState = ZipDialogState.SelectEntry(
                        inspection = current.inspection,
                        password = password
                    )
                )
            }
        }
    }

    fun selectZipEntry(entry: ZipEntryInfo) {
        val current = _uiState.value.zipDialogState as? ZipDialogState.SelectEntry ?: return
        val needsPassword = (entry.isEncrypted || current.inspection.isEncrypted) && current.password.isNullOrEmpty()
        if (needsPassword) {
            _uiState.update {
                it.copy(
                    zipDialogState = ZipDialogState.PasswordRequired(
                        inspection = current.inspection,
                        targetEntry = entry,
                        passwordError = null
                    )
                )
            }
            return
        }

        _uiState.update {
            it.copy(
                zipDialogState = ZipDialogState.Hidden,
                isBusy = true,
                progress = 0f,
                progressMessage = "Распаковка ${entry.displayName}…",
                errorMessage = null
            )
        }
        viewModelScope.launch {
            extractZipEntryAndAnalyze(current.inspection, entry, current.password)
        }
    }

    fun cancelZipDialog() {
        val state = _uiState.value.zipDialogState
        val tempFile = when (state) {
            is ZipDialogState.PasswordRequired -> state.inspection.tempZipFile
            is ZipDialogState.SelectEntry -> state.inspection.tempZipFile
            ZipDialogState.Hidden -> null
        }
        _uiState.update {
            it.copy(
                zipDialogState = ZipDialogState.Hidden,
                isBusy = false,
                progress = null,
                progressMessage = null
            )
        }
        viewModelScope.launch(Dispatchers.IO) {
            ZipArchiveHelper.deleteTempZip(getApplication(), tempFile)
        }
    }

    private suspend fun extractZipEntryAndAnalyze(
        inspection: ZipInspectionResult,
        entry: ZipEntryInfo,
        password: String?
    ) {
        val app = getApplication<Application>()
        val extractResult = withContext(Dispatchers.IO) {
            runCatching {
                ZipArchiveHelper.extractEntryToTempFile(
                    context = app,
                    tempZipFile = inspection.tempZipFile,
                    entry = entry,
                    password = password
                ) { fraction, label ->
                    updateProgress(fraction, label)
                }
            }
        }

        val extractedFile = extractResult.getOrElse { err ->
            if (err is WrongZipPasswordException) {
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        zipDialogState = ZipDialogState.PasswordRequired(
                            inspection = inspection,
                            targetEntry = entry,
                            passwordError = err.message ?: "Неверный пароль архива"
                        )
                    )
                }
            } else {
                withContext(Dispatchers.IO) {
                    ZipArchiveHelper.deleteTempZip(app, inspection.tempZipFile)
                }
                val msg = "Ошибка распаковки ZIP: ${err.message}"
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        logText = msg,
                        errorMessage = msg
                    )
                }
            }
            return
        }

        // Удаляем временный ZIP сразу после успешного извлечения
        withContext(Dispatchers.IO) {
            ZipArchiveHelper.deleteTempZip(app, inspection.tempZipFile)
        }

        val analysisResult = withContext(Dispatchers.IO) {
            runCatching {
                val analysis = FirmwareEngine.analyzeAndSaveOriginalFromFile(
                    context = app,
                    sourceFile = extractedFile,
                    displayName = entry.displayName
                ) { fraction, label ->
                    updateProgress(fraction, label)
                }
                val hexRows = FirmwareEngine.readHexSlice(app, 0L, 64)
                val manifestText = FirmwareEngine.readManifestText(app)
                val parts = FirmwareEngine.readManifestParts(app, analysis.size)
                Triple(analysis, hexRows, manifestText to parts)
            }
        }

        applyAnalysisResult(analysisResult, fromArchiveName = inspection.archiveName)
    }

    private suspend fun analyzeRawBinary(uri: Uri, displayName: String) {
        val app = getApplication<Application>()
        val result = withContext(Dispatchers.IO) {
            runCatching {
                val analysis = FirmwareEngine.analyzeAndSaveOriginal(
                    context = app,
                    uri = uri,
                    displayName = displayName
                ) { fraction, label ->
                    updateProgress(fraction, label)
                }
                val hexRows = FirmwareEngine.readHexSlice(app, 0L, 64)
                val manifestText = FirmwareEngine.readManifestText(app)
                val parts = FirmwareEngine.readManifestParts(app, analysis.size)
                Triple(analysis, hexRows, manifestText to parts)
            }
        }
        applyAnalysisResult(result, fromArchiveName = null)
    }

    private fun applyAnalysisResult(
        result: Result<Triple<AnalysisResult, List<HexRow>, Pair<String, List<ManifestPart>>>>,
        fromArchiveName: String?
    ) {
        result.onSuccess { (analysis, hexRows, manifestAndParts) ->
            val (manifestText, parts) = manifestAndParts
            val logHeader = if (fromArchiveName != null) {
                "Извлечено из ZIP ($fromArchiveName) и проанализировано:\n"
            } else {
                ""
            }
            _uiState.update {
                it.copy(
                    isBusy = false,
                    progress = null,
                    progressMessage = null,
                    selectedTab = if (analysis.payloadInfo != null) ToolTab.PARTS else it.selectedTab,
                    analysis = analysis,
                    hexRows = hexRows,
                    hexOffset = 0L,
                    hexLabel = "Заголовок (0x0000)",
                    parts = parts,
                    selectedCategoryFilter = null,
                    manifestDraft = manifestText,
                    manifestDirty = false,
                    payloadExtractPartitionName = null,
                    payloadExtractProgress = null,
                    payloadLastResult = null,
                    logText = logHeader + formatAnalysisLog(analysis, parts, restored = false),
                    snackbarMessage = when {
                        analysis.payloadInfo != null -> "CrAU payload.bin: разделов ${analysis.payloadInfo.partitions.size}"
                        analysis.imgKind == ImgContainerKind.EXT4 -> "Открыт образ EXT4: ${analysis.fileName}"
                        analysis.imgKind == ImgContainerKind.ANDROID_BOOT -> "Открыт образ Android Boot: ${analysis.fileName}"
                        else -> "Анализ завершён: ${analysis.fileName}"
                    }
                )
            }
            if (analysis.imgKind == ImgContainerKind.EXT4 || analysis.imgKind == ImgContainerKind.ANDROID_BOOT) {
                openWorkspaceImgViewer()
            }
        }.onFailure { err ->
            val message = "Ошибка: ${err.message ?: "не удалось открыть файл"}"
            _uiState.update {
                it.copy(
                    isBusy = false,
                    progress = null,
                    progressMessage = null,
                    logText = message,
                    errorMessage = message
                )
            }
        }
    }

    private fun updateProgress(fraction: Float?, message: String) {
        _uiState.update {
            it.copy(
                progress = fraction,
                progressMessage = message
            )
        }
    }

    fun inspectHexAt(offset: Long, label: String) {
        viewModelScope.launch {
            val rows = withContext(Dispatchers.IO) {
                FirmwareEngine.readHexSlice(getApplication(), offset, 64)
            }
            _uiState.update {
                it.copy(
                    hexRows = rows,
                    hexOffset = offset,
                    hexLabel = label
                )
            }
        }
    }

    fun unpackParts() {
        if (!_uiState.value.hasOriginal || _uiState.value.isBusy) return
        _uiState.update {
            it.copy(
                isBusy = true,
                progress = null,
                progressMessage = "Распаковка разделов…",
                errorMessage = null
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val extracted = FirmwareEngine.unpackParts(app)
                    val parts = FirmwareEngine.readManifestParts(app)
                    val manifestText = FirmwareEngine.readManifestText(app)
                    Triple(extracted, parts, manifestText)
                }
            }
            result.onSuccess { (extracted, parts, manifestText) ->
                val log = "Извлечено разделов (${extracted.size}):\n" +
                    extracted.joinToString("\n") { "  • $it" }
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        parts = parts,
                        manifestDraft = if (it.manifestDirty) it.manifestDraft else manifestText,
                        logText = log,
                        snackbarMessage = "Распаковано разделов: ${extracted.size}"
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка распаковки: ${err.message}"
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        logText = msg,
                        errorMessage = msg
                    )
                }
            }
        }
    }

    fun exportPart(partName: String, outputUri: Uri) {
        _uiState.update {
            it.copy(
                isBusy = true,
                progress = null,
                progressMessage = "Экспорт $partName…",
                errorMessage = null
            )
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching { FirmwareEngine.exportPartToUri(getApplication(), partName, outputUri) }
            }
            result.onSuccess { msg ->
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка экспорта: ${err.message}"
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        logText = msg,
                        errorMessage = msg
                    )
                }
            }
        }
    }

    fun replacePart(partName: String, maxSize: Long, inputUri: Uri) {
        _uiState.update {
            it.copy(
                isBusy = true,
                progress = null,
                progressMessage = "Замена $partName…",
                errorMessage = null
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val msg = FirmwareEngine.replacePartFromUri(app, partName, maxSize, inputUri)
                    val parts = FirmwareEngine.readManifestParts(app)
                    val manifestText = FirmwareEngine.readManifestText(app)
                    Triple(msg, parts, manifestText)
                }
            }
            result.onSuccess { (msg, parts, manifestText) ->
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        parts = parts,
                        manifestDraft = if (it.manifestDirty) it.manifestDraft else manifestText,
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка замены: ${err.message}"
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        logText = msg,
                        errorMessage = msg
                    )
                }
            }
        }
    }

    fun revertPart(part: ManifestPart) {
        if (!_uiState.value.hasOriginal || _uiState.value.isBusy) return
        _uiState.update {
            it.copy(
                isBusy = true,
                progress = null,
                progressMessage = "Откат секции ${part.name} к оригиналу…",
                errorMessage = null
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val msg = FirmwareEngine.revertPartToOriginal(app, part)
                    val parts = FirmwareEngine.readManifestParts(app)
                    val manifestText = FirmwareEngine.readManifestText(app)
                    Triple(msg, parts, manifestText)
                }
            }
            result.onSuccess { (msg, parts, manifestText) ->
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        parts = parts,
                        manifestDraft = if (it.manifestDirty) it.manifestDraft else manifestText,
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка отката ${part.name}: ${err.message}"
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        logText = msg,
                        errorMessage = msg
                    )
                }
            }
        }
    }

    fun updateManifestDraft(text: String) {
        _uiState.update { it.copy(manifestDraft = text, manifestDirty = true) }
    }

    fun saveManifest() {
        if (!_uiState.value.hasOriginal || _uiState.value.isBusy) return
        val draft = _uiState.value.manifestDraft
        _uiState.update {
            it.copy(
                isBusy = true,
                progress = null,
                progressMessage = "Сохранение и классификация разделов…",
                errorMessage = null
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val parts = FirmwareEngine.saveManifestText(app, draft)
                    val formatted = FirmwareEngine.readManifestText(app)
                    formatted to parts
                }
            }
            result.onSuccess { (formatted, parts) ->
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        manifestDraft = formatted,
                        manifestDirty = false,
                        parts = parts,
                        logText = "manifest.json сохранён. Разделов: ${parts.size}",
                        snackbarMessage = "manifest.json сохранён"
                    )
                }
            }.onFailure { err ->
                val msg = err.message ?: "Ошибка сохранения manifest.json"
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        errorMessage = msg
                    )
                }
            }
        }
    }

    fun autoGenerateManifestFromSignatures() {
        val analysis = _uiState.value.analysis ?: return
        _uiState.update {
            it.copy(
                isBusy = true,
                progress = null,
                progressMessage = "Классификация разделов по сигнатурам…",
                errorMessage = null
            )
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    FirmwareEngine.generateManifestFromSignatures(getApplication(), analysis)
                }
            }
            result.onSuccess { (formatted, parts) ->
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        manifestDraft = formatted,
                        manifestDirty = false,
                        parts = parts,
                        selectedCategoryFilter = null,
                        logText = "Создан manifest.json по сигнатурам (${parts.size} разделов).",
                        snackbarMessage = "manifest.json обновлён (${parts.size} разделов)"
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        errorMessage = "Ошибка: ${err.message}"
                    )
                }
            }
        }
    }

    fun openPreBuildSummary() {
        if (!_uiState.value.hasOriginal || _uiState.value.isBusy) return
        _uiState.update {
            it.copy(
                isBusy = true,
                progress = null,
                progressMessage = "Проверка секций перед сборкой…",
                errorMessage = null
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val summary = FirmwareEngine.preparePreBuildSummary(app)
                    val manifestText = FirmwareEngine.readManifestText(app)
                    summary to manifestText
                }
            }
            result.onSuccess { (summary, manifestText) ->
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        parts = summary.parts,
                        manifestDraft = if (it.manifestDirty) it.manifestDraft else manifestText,
                        preBuildSummary = summary
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка проверки секций: ${err.message}"
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        errorMessage = msg
                    )
                }
            }
        }
    }

    fun dismissPreBuildSummary() {
        _uiState.update { it.copy(preBuildSummary = null) }
    }

    fun repackToUri(outputUri: Uri) {
        if (!_uiState.value.hasOriginal || _uiState.value.isBusy) return
        _uiState.update {
            it.copy(
                preBuildSummary = null,
                isBusy = true,
                progress = null,
                progressMessage = "Потоковая сборка образа .bin…",
                errorMessage = null
            )
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching { FirmwareEngine.repackToUri(getApplication(), outputUri) }
            }
            result.onSuccess { summary ->
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        logText = summary,
                        snackbarMessage = "Образ успешно пересобран"
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка сборки: ${err.message}"
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        logText = msg,
                        errorMessage = msg
                    )
                }
            }
        }
    }

    fun clearWorkspace() {
        viewModelScope.launch {
            val app = getApplication<Application>()
            withContext(Dispatchers.IO) {
                FirmwareEngine.clearWorkspace(app)
                runCatching { File(app.cacheDir, "img_viewer").deleteRecursively() }
                runCatching { File(app.cacheDir, "debloat_probe").deleteRecursively() }
                runCatching { File(app.cacheDir, "auto_repack").deleteRecursively() }
            }
            ext4PatchesByFile.clear()
            _uiState.update {
                FirmwareUiState(
                    isDarkTheme = it.isDarkTheme,
                    snackbarMessage = "Рабочая область очищена"
                )
            }
        }
    }

    fun openZipSectionContents(part: ManifestPart) {
        if (!part.isZipSection && part.isEncrypted) {
            _uiState.update {
                it.copy(
                    zipSectionViewer = ZipSectionViewerState(
                        part = part,
                        stack = emptyList(),
                        isLoading = false,
                        error = "Секция ${part.name} помечена как зашифрованная и не является открытым ZIP-архивом."
                    )
                )
            }
            return
        }
        _uiState.update {
            it.copy(
                zipSectionViewer = ZipSectionViewerState(
                    part = part,
                    stack = emptyList(),
                    isLoading = true
                )
            )
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching { FirmwareEngine.inspectZipSection(getApplication(), part) }
            }
            result.onSuccess { entries ->
                val encCount = entries.count { it.isEncrypted }
                val sub = if (encCount > 0) {
                    "${part.name} • ЗАШИФРОВАНО: $encCount"
                } else {
                    part.name
                }
                val rootLevel = ArchiveLevel(
                    title = part.friendlyTitle.ifBlank { part.name },
                    subtitle = sub,
                    sourceFile = null,
                    baseOffset = part.offset,
                    sectionSize = part.size,
                    containerType = ArchiveContainerType.ZIP,
                    entries = entries
                )
                _uiState.update {
                    it.copy(
                        zipSectionViewer = ZipSectionViewerState(
                            part = part,
                            stack = listOf(rootLevel),
                            isLoading = false
                        ),
                        logText = if (encCount > 0) {
                            "[ВНИМАНИЕ] В ${part.name} найдены зашифрованные записи ($encCount шт.) — прямое извлечение и открытие заблокировано."
                        } else {
                            it.logText
                        }
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        zipSectionViewer = ZipSectionViewerState(
                            part = part,
                            stack = emptyList(),
                            isLoading = false,
                            error = err.message ?: "Не удалось прочитать содержимое ZIP"
                        )
                    )
                }
            }
        }
    }

    fun navigateBackInArchive() {
        _uiState.update { state ->
            val viewer = state.zipSectionViewer ?: return@update state
            if (viewer.stack.size <= 1) return@update state
            state.copy(
                zipSectionViewer = viewer.copy(
                    stack = viewer.stack.dropLast(1),
                    isLoading = false,
                    error = null
                )
            )
        }
    }

    fun closeZipSectionContents() {
        _uiState.update { it.copy(zipSectionViewer = null, zipEntryViewer = null) }
        viewModelScope.launch(Dispatchers.IO) {
            val app = getApplication<Application>()
            FirmwareEngine.clearNestedArchiveCache(app)
            FirmwareEngine.clearDeepScanCache(app)
        }
    }

    fun openZipEntryViewer(entry: ZipSectionEntry) {
        val viewer = _uiState.value.zipSectionViewer ?: return
        val level = viewer.currentLevel ?: return
        val editableSection = viewer.isEditableWorkspaceSection && !entry.isEncrypted
        val textEditable = editableSection &&
            ZipSectionReader.isTextEditableCandidate(entry.fileName, entry.uncompressedSize)
        _uiState.update {
            it.copy(
                zipEntryViewer = ZipEntryViewerState(
                    part = viewer.part,
                    sourceFile = level.sourceFile,
                    baseOffset = level.baseOffset,
                    sectionSize = level.sectionSize,
                    entry = entry,
                    isHexMode = !entry.isTextPreviewable,
                    isLoading = true,
                    isEditableSection = editableSection,
                    isTextEditable = textEditable
                )
            )
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    FirmwareEngine.readZipSectionEntryPreview(
                        context = getApplication(),
                        sourceFile = level.sourceFile,
                        part = viewer.part,
                        baseOffset = level.baseOffset,
                        sectionSize = level.sectionSize,
                        entry = entry
                    )
                }
            }
            result.onSuccess { preview ->
                _uiState.update { state ->
                    val current = state.zipEntryViewer ?: return@update state
                    state.copy(
                        zipEntryViewer = current.copy(
                            preview = preview,
                            isLoading = false,
                            error = null
                        )
                    )
                }
            }.onFailure { err ->
                _uiState.update { state ->
                    val current = state.zipEntryViewer ?: return@update state
                    state.copy(
                        zipEntryViewer = current.copy(
                            isLoading = false,
                            error = err.message ?: "Не удалось прочитать файл"
                        )
                    )
                }
            }
        }
    }

    fun setEntryViewerHexMode(isHexMode: Boolean) {
        _uiState.update { state ->
            val current = state.zipEntryViewer ?: return@update state
            state.copy(zipEntryViewer = current.copy(isHexMode = isHexMode))
        }
    }

    fun startEditingZipEntryText() {
        val current = _uiState.value.zipEntryViewer ?: return
        if (!current.isTextEditable || current.isSavingEdit) return
        _uiState.update { state ->
            state.copy(
                zipEntryViewer = state.zipEntryViewer?.copy(
                    isLoading = true,
                    error = null
                )
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    FirmwareEngine.readZipSectionEntryTextForEdit(
                        context = app,
                        sourceFile = current.sourceFile,
                        part = current.part,
                        baseOffset = current.baseOffset,
                        sectionSize = current.sectionSize,
                        entry = current.entry
                    )
                }
            }
            result.onSuccess { fullText ->
                _uiState.update { state ->
                    val cur = state.zipEntryViewer ?: return@update state
                    state.copy(
                        zipEntryViewer = cur.copy(
                            isLoading = false,
                            isEditingText = true,
                            editableText = fullText,
                            error = null
                        )
                    )
                }
            }.onFailure { err ->
                _uiState.update { state ->
                    val cur = state.zipEntryViewer ?: return@update state
                    state.copy(
                        zipEntryViewer = cur.copy(
                            isLoading = false,
                            error = err.message ?: "Не удалось открыть файл для редактирования"
                        )
                    )
                }
            }
        }
    }

    fun updateZipEntryEditableText(text: String) {
        _uiState.update { state ->
            val cur = state.zipEntryViewer ?: return@update state
            state.copy(zipEntryViewer = cur.copy(editableText = text))
        }
    }

    fun cancelEditingZipEntryText() {
        _uiState.update { state ->
            val cur = state.zipEntryViewer ?: return@update state
            state.copy(zipEntryViewer = cur.copy(isEditingText = false, error = null))
        }
    }

    fun saveZipEntryTextToArchive() {
        val current = _uiState.value.zipEntryViewer ?: return
        if (!current.isEditableSection || current.isSavingEdit) return
        _uiState.update { state ->
            state.copy(
                zipEntryViewer = state.zipEntryViewer?.copy(isSavingEdit = true, error = null)
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val updatedEntries = FirmwareEngine.saveTextToZipSectionEntry(
                        context = app,
                        part = current.part,
                        entry = current.entry,
                        newText = current.editableText
                    )
                    val refreshedEntry = updatedEntries.firstOrNull { it.fileName == current.entry.fileName }
                        ?: current.entry
                    val refreshedPreview = FirmwareEngine.readZipSectionEntryPreview(
                        context = app,
                        sourceFile = null,
                        part = current.part,
                        baseOffset = current.part.offset,
                        sectionSize = current.part.size,
                        entry = refreshedEntry
                    )
                    val parts = FirmwareEngine.readManifestParts(app)
                    val manifestText = FirmwareEngine.readManifestText(app)
                    listOf(updatedEntries, refreshedEntry, refreshedPreview, parts, manifestText)
                }
            }
            result.onSuccess { data ->
                @Suppress("UNCHECKED_CAST")
                val updatedEntries = data[0] as List<ZipSectionEntry>
                val refreshedEntry = data[1] as ZipSectionEntry
                val refreshedPreview = data[2] as EntryPreviewData
                @Suppress("UNCHECKED_CAST")
                val parts = data[3] as List<ManifestPart>
                val manifestText = data[4] as String
                val updatedPart = parts.firstOrNull { it.name == current.part.name } ?: current.part
                val msg = "Сохранено в ${current.part.name}: ${current.entry.displayName}"
                _uiState.update { state ->
                    val curSection = state.zipSectionViewer?.let { sv ->
                        val updatedStack = if (sv.stack.isNotEmpty()) {
                            sv.stack.mapIndexed { idx, lvl ->
                                if (idx == 0) lvl.copy(entries = updatedEntries) else lvl
                            }
                        } else {
                            sv.stack
                        }
                        sv.copy(part = updatedPart, stack = updatedStack)
                    }
                    state.copy(
                        parts = parts,
                        manifestDraft = if (state.manifestDirty) state.manifestDraft else manifestText,
                        zipSectionViewer = curSection,
                        zipEntryViewer = state.zipEntryViewer?.copy(
                            part = updatedPart,
                            entry = refreshedEntry,
                            preview = refreshedPreview,
                            isEditingText = false,
                            isSavingEdit = false,
                            isHexMode = false,
                            error = null
                        ),
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка сохранения в архив: ${err.message}"
                _uiState.update { state ->
                    state.copy(
                        zipEntryViewer = state.zipEntryViewer?.copy(
                            isSavingEdit = false,
                            error = msg
                        ),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun replaceZipSectionEntry(entry: ZipSectionEntry, inputUri: Uri) {
        val viewer = _uiState.value.zipSectionViewer ?: return
        if (!viewer.isEditableWorkspaceSection || viewer.isMutating) return
        _uiState.update { state ->
            state.copy(
                zipSectionViewer = state.zipSectionViewer?.copy(isMutating = true, error = null)
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val updatedEntries = FirmwareEngine.replaceZipSectionEntryFromUri(
                        context = app,
                        part = viewer.part,
                        entry = entry,
                        inputUri = inputUri
                    )
                    val parts = FirmwareEngine.readManifestParts(app)
                    val manifestText = FirmwareEngine.readManifestText(app)
                    Triple(updatedEntries, parts, manifestText)
                }
            }
            result.onSuccess { (updatedEntries, parts, manifestText) ->
                val updatedPart = parts.firstOrNull { it.name == viewer.part.name } ?: viewer.part
                val msg = "Файл ${entry.displayName} заменён в ${viewer.part.name}"
                _uiState.update { state ->
                    val curSection = state.zipSectionViewer?.let { sv ->
                        val updatedStack = sv.stack.mapIndexed { idx, lvl ->
                            if (idx == 0) lvl.copy(entries = updatedEntries) else lvl
                        }
                        sv.copy(part = updatedPart, stack = updatedStack, isMutating = false)
                    }
                    state.copy(
                        parts = parts,
                        manifestDraft = if (state.manifestDirty) state.manifestDraft else manifestText,
                        zipSectionViewer = curSection,
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка замены файла в ZIP: ${err.message}"
                _uiState.update { state ->
                    state.copy(
                        zipSectionViewer = state.zipSectionViewer?.copy(isMutating = false),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun addFileToZipSection(entryPath: String, inputUri: Uri) {
        val viewer = _uiState.value.zipSectionViewer ?: return
        if (!viewer.isEditableWorkspaceSection || viewer.isMutating) return
        _uiState.update { state ->
            state.copy(
                zipSectionViewer = state.zipSectionViewer?.copy(isMutating = true, error = null)
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val updatedEntries = FirmwareEngine.addFileToZipSectionFromUri(
                        context = app,
                        part = viewer.part,
                        entryPath = entryPath,
                        inputUri = inputUri
                    )
                    val parts = FirmwareEngine.readManifestParts(app)
                    val manifestText = FirmwareEngine.readManifestText(app)
                    Triple(updatedEntries, parts, manifestText)
                }
            }
            result.onSuccess { (updatedEntries, parts, manifestText) ->
                val updatedPart = parts.firstOrNull { it.name == viewer.part.name } ?: viewer.part
                val msg = "Добавлен файл $entryPath в ${viewer.part.name}"
                _uiState.update { state ->
                    val curSection = state.zipSectionViewer?.let { sv ->
                        val updatedStack = sv.stack.mapIndexed { idx, lvl ->
                            if (idx == 0) lvl.copy(entries = updatedEntries) else lvl
                        }
                        sv.copy(part = updatedPart, stack = updatedStack, isMutating = false)
                    }
                    state.copy(
                        parts = parts,
                        manifestDraft = if (state.manifestDirty) state.manifestDraft else manifestText,
                        zipSectionViewer = curSection,
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка добавления файла в ZIP: ${err.message}"
                _uiState.update { state ->
                    state.copy(
                        zipSectionViewer = state.zipSectionViewer?.copy(isMutating = false),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun deleteZipSectionEntry(entry: ZipSectionEntry) {
        val viewer = _uiState.value.zipSectionViewer ?: return
        if (!viewer.isEditableWorkspaceSection || viewer.isMutating) return
        _uiState.update { state ->
            state.copy(
                zipSectionViewer = state.zipSectionViewer?.copy(isMutating = true, error = null)
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val updatedEntries = FirmwareEngine.deleteZipSectionEntry(
                        context = app,
                        part = viewer.part,
                        entry = entry
                    )
                    val parts = FirmwareEngine.readManifestParts(app)
                    val manifestText = FirmwareEngine.readManifestText(app)
                    Triple(updatedEntries, parts, manifestText)
                }
            }
            result.onSuccess { (updatedEntries, parts, manifestText) ->
                val updatedPart = parts.firstOrNull { it.name == viewer.part.name } ?: viewer.part
                val msg = "Удалён файл ${entry.displayName} из ${viewer.part.name}"
                _uiState.update { state ->
                    val curSection = state.zipSectionViewer?.let { sv ->
                        val updatedStack = sv.stack.mapIndexed { idx, lvl ->
                            if (idx == 0) lvl.copy(entries = updatedEntries) else lvl
                        }
                        sv.copy(part = updatedPart, stack = updatedStack, isMutating = false)
                    }
                    state.copy(
                        parts = parts,
                        manifestDraft = if (state.manifestDirty) state.manifestDraft else manifestText,
                        zipSectionViewer = curSection,
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка удаления файла из ZIP: ${err.message}"
                _uiState.update { state ->
                    state.copy(
                        zipSectionViewer = state.zipSectionViewer?.copy(isMutating = false),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun resolveDisplayNameForUri(uri: Uri): String =
        FirmwareEngine.resolveDisplayName(getApplication(), uri)

    fun closeZipEntryViewer() {
        _uiState.update { it.copy(zipEntryViewer = null) }
    }

    fun exportCurrentZipEntry(outputUri: Uri) {
        val current = _uiState.value.zipEntryViewer ?: return
        _uiState.update { state ->
            state.copy(zipEntryViewer = state.zipEntryViewer?.copy(isExporting = true))
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    FirmwareEngine.exportZipSectionEntryToUri(
                        context = getApplication(),
                        sourceFile = current.sourceFile,
                        part = current.part,
                        baseOffset = current.baseOffset,
                        sectionSize = current.sectionSize,
                        entry = current.entry,
                        outputUri = outputUri
                    )
                }
            }
            result.onSuccess { bytesWritten ->
                val msg = "Файл ${current.entry.displayName} экспортирован ($bytesWritten байт)"
                _uiState.update { state ->
                    state.copy(
                        zipEntryViewer = state.zipEntryViewer?.copy(isExporting = false),
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка экспорта файла: ${err.message}"
                _uiState.update { state ->
                    state.copy(
                        zipEntryViewer = state.zipEntryViewer?.copy(
                            isExporting = false,
                            error = msg
                        ),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun openCurrentEntryAsNestedArchive() {
        val entryViewer = _uiState.value.zipEntryViewer ?: return
        val sectionViewer = _uiState.value.zipSectionViewer ?: return
        val levelIndex = sectionViewer.stack.size

        _uiState.update {
            it.copy(
                zipEntryViewer = null,
                zipSectionViewer = sectionViewer.copy(isLoading = true, error = null)
            )
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    FirmwareEngine.openNestedArchiveEntry(
                        context = getApplication(),
                        sourceFile = entryViewer.sourceFile,
                        part = entryViewer.part,
                        baseOffset = entryViewer.baseOffset,
                        sectionSize = entryViewer.sectionSize,
                        entry = entryViewer.entry,
                        level = levelIndex
                    )
                }
            }
            result.onSuccess { (nestedFile, containerType, entries) ->
                val nextLevel = ArchiveLevel(
                    title = entryViewer.entry.displayName,
                    subtitle = "${containerType.name} • ${entryViewer.entry.fileName}",
                    sourceFile = nestedFile,
                    baseOffset = 0L,
                    sectionSize = nestedFile.length(),
                    containerType = containerType,
                    entries = entries
                )
                _uiState.update { state ->
                    val currentViewer = state.zipSectionViewer ?: return@update state
                    state.copy(
                        zipSectionViewer = currentViewer.copy(
                            stack = currentViewer.stack + nextLevel,
                            isLoading = false,
                            error = null
                        )
                    )
                }
            }.onFailure { err ->
                _uiState.update { state ->
                    val currentViewer = state.zipSectionViewer ?: return@update state
                    state.copy(
                        zipSectionViewer = currentViewer.copy(
                            isLoading = false,
                            error = "Не удалось открыть вложенный архив: ${err.message}"
                        )
                    )
                }
            }
        }
    }

    fun startDeepScanSection(part: ManifestPart) {
        _uiState.update {
            it.copy(
                deepScanDialog = DeepScanDialogState(
                    part = part,
                    isLoading = true,
                    progress = 0f,
                    progressMessage = "Подготовка потокового сканирования…"
                )
            )
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    FirmwareEngine.deepScanSection(getApplication(), part) { fraction, msg ->
                        _uiState.update { state ->
                            val dlg = state.deepScanDialog ?: return@update state
                            state.copy(
                                deepScanDialog = dlg.copy(
                                    progress = fraction,
                                    progressMessage = msg
                                )
                            )
                        }
                    }
                }
            }
            result.onSuccess { hits ->
                val logSummary = if (hits.isEmpty()) {
                    "Глубокое сканирование ${part.name}: встроенные образы не найдены."
                } else {
                    "Глубокое сканирование ${part.name}: найдено объектов (${hits.size})\n" +
                        hits.joinToString("\n") { h ->
                            "  0x%08X (+0x%X) [%s] %s — %s".format(
                                Locale.US,
                                h.absoluteOffset,
                                h.relativeOffset,
                                h.classification.category.shortLabel,
                                h.signatureType,
                                h.classification.friendlyTitle
                            )
                        }
                }
                _uiState.update { state ->
                    state.copy(
                        deepScanDialog = state.deepScanDialog?.copy(
                            hits = hits,
                            isLoading = false,
                            progress = null,
                            progressMessage = null,
                            error = null
                        ),
                        logText = logSummary
                    )
                }
            }.onFailure { err ->
                _uiState.update { state ->
                    state.copy(
                        deepScanDialog = state.deepScanDialog?.copy(
                            isLoading = false,
                            progress = null,
                            progressMessage = null,
                            error = err.message ?: "Ошибка сканирования секции"
                        )
                    )
                }
            }
        }
    }

    fun setDeepScanFilter(category: PartCategory?) {
        _uiState.update { state ->
            val dlg = state.deepScanDialog ?: return@update state
            state.copy(deepScanDialog = dlg.copy(selectedCategoryFilter = category))
        }
    }

    fun closeDeepScanDialog() {
        _uiState.update { it.copy(deepScanDialog = null, deepScanHexDialog = null) }
        viewModelScope.launch(Dispatchers.IO) {
            FirmwareEngine.clearDeepScanCache(getApplication())
        }
    }

    fun inspectHexFromDeepScan(hit: DeepScanHit) {
        val title = "${hit.signatureType} (0x%08X)".format(Locale.US, hit.absoluteOffset)
        _uiState.update {
            it.copy(
                zipEntryViewer = null,
                zipSectionViewer = null,
                deepScanHexDialog = DeepScanHexDialogState(
                    title = title,
                    offset = hit.absoluteOffset,
                    isLoading = true
                )
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    FirmwareEngine.readHexSlice(app, hit.absoluteOffset, 16 * 1024)
                }
            }
            result.onSuccess { rows ->
                _uiState.update { state ->
                    state.copy(
                        deepScanHexDialog = state.deepScanHexDialog?.copy(
                            rows = rows,
                            isLoading = false,
                            error = if (rows.isEmpty()) "Не удалось прочитать байты по смещению 0x%08X".format(Locale.US, hit.absoluteOffset) else null
                        )
                    )
                }
            }.onFailure { err ->
                _uiState.update { state ->
                    state.copy(
                        deepScanHexDialog = state.deepScanHexDialog?.copy(
                            isLoading = false,
                            error = err.message ?: "Ошибка чтения HEX-дампа"
                        )
                    )
                }
            }
        }
    }

    fun closeDeepScanHexDialog() {
        _uiState.update { it.copy(deepScanHexDialog = null) }
    }

    fun jumpToOverviewHexFromDeepScan(offset: Long, title: String) {
        _uiState.update {
            it.copy(
                deepScanHexDialog = null,
                zipEntryViewer = null,
                zipSectionViewer = null,
                deepScanDialog = null,
                selectedTab = ToolTab.OVERVIEW
            )
        }
        viewModelScope.launch(Dispatchers.IO) {
            val app = getApplication<Application>()
            FirmwareEngine.clearNestedArchiveCache(app)
            FirmwareEngine.clearDeepScanCache(app)
        }
        inspectHexAt(offset, title)
    }

    fun openDeepScanHitContents(hit: DeepScanHit) {
        val dlg = _uiState.value.deepScanDialog ?: return
        val part = dlg.part
        _uiState.update {
            it.copy(
                zipSectionViewer = ZipSectionViewerState(
                    part = part,
                    stack = emptyList(),
                    isLoading = true,
                    hexFallbackHit = hit
                )
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    FirmwareEngine.openDeepScanHitArchive(app, part, hit)
                }
            }
            result.onSuccess { (tempFile, containerType, entries) ->
                val level = ArchiveLevel(
                    title = hit.classification.friendlyTitle.ifBlank { hit.suggestedExportFileName },
                    subtitle = "${containerType.name} • 0x%08X (${hit.estimatedSize} Б)".format(
                        Locale.US,
                        hit.absoluteOffset
                    ),
                    sourceFile = tempFile,
                    baseOffset = 0L,
                    sectionSize = tempFile.length(),
                    containerType = containerType,
                    entries = entries
                )
                _uiState.update { state ->
                    val current = state.zipSectionViewer ?: return@update state
                    state.copy(
                        zipSectionViewer = current.copy(
                            stack = listOf(level),
                            isLoading = false,
                            error = null
                        )
                    )
                }
            }.onFailure { err ->
                val brokenMsg = if (err is java.util.zip.ZipException ||
                    err.message.isNullOrBlank() ||
                    err.message?.contains("zip", ignoreCase = true) == true
                ) {
                    ZipSectionReader.BROKEN_ZIP_FRAGMENT_ERROR
                } else {
                    err.message ?: ZipSectionReader.BROKEN_ZIP_FRAGMENT_ERROR
                }
                _uiState.update { state ->
                    val current = state.zipSectionViewer ?: return@update state
                    state.copy(
                        zipSectionViewer = current.copy(
                            stack = emptyList(),
                            isLoading = false,
                            error = brokenMsg,
                            hexFallbackHit = hit
                        ),
                        snackbarMessage = brokenMsg
                    )
                }
            }
        }
    }

    fun exportDeepScanHit(hit: DeepScanHit, outputUri: Uri) {
        val dlg = _uiState.value.deepScanDialog ?: return
        val part = dlg.part
        _uiState.update { state ->
            state.copy(
                deepScanDialog = state.deepScanDialog?.copy(
                    isActionBusy = true,
                    progress = null,
                    progressMessage = "Экспорт ${hit.suggestedExportFileName}…"
                )
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    FirmwareEngine.exportDeepScanHitToUri(app, part, hit, outputUri)
                }
            }
            result.onSuccess { bytesWritten ->
                val msg = "Экспортирован ${hit.suggestedExportFileName} ($bytesWritten байт)"
                _uiState.update { state ->
                    state.copy(
                        deepScanDialog = state.deepScanDialog?.copy(
                            isActionBusy = false,
                            progress = null,
                            progressMessage = null
                        ),
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка экспорта фрагмента: ${err.message}"
                _uiState.update { state ->
                    state.copy(
                        deepScanDialog = state.deepScanDialog?.copy(
                            isActionBusy = false,
                            progress = null,
                            progressMessage = null
                        ),
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun openPayloadFromZipEntry(entry: ZipSectionEntry) {
        val viewer = _uiState.value.zipSectionViewer ?: return
        val level = viewer.currentLevel ?: return
        _uiState.update {
            it.copy(
                zipEntryViewer = null,
                zipSectionViewer = null,
                isBusy = true,
                progress = null,
                progressMessage = "Потоковое извлечение ${entry.displayName} (CrAU)…",
                errorMessage = null
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    FirmwareEngine.extractPayloadFromArchiveEntryToTemp(
                        context = app,
                        sourceFile = level.sourceFile,
                        part = viewer.part,
                        baseOffset = level.baseOffset,
                        sectionSize = level.sectionSize,
                        entry = entry
                    )
                }
            }
            withContext(Dispatchers.IO) {
                FirmwareEngine.clearNestedArchiveCache(app)
            }
            result.onSuccess { (tempPayloadFile, info) ->
                val srcDesaPart = if (viewer.stack.size == 1 && level.sourceFile == null) viewer.part else null
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        payloadViewer = PayloadViewerState(
                            sourceTitle = "${entry.displayName} (${viewer.part.name})",
                            payloadFile = tempPayloadFile,
                            manifestInfo = info,
                            sourceDesaZipPart = srcDesaPart
                        ),
                        logText = "Открыт CrAU payload.bin (${entry.displayName}): v${info.fileFormatVersion}, " +
                            "блок ${info.blockSize} Б, разделов ${info.partitions.size}",
                        snackbarMessage = "Найдено разделов CrAU: ${info.partitions.size}"
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка разбора payload.bin: ${err.message}"
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        logText = msg,
                        errorMessage = msg
                    )
                }
            }
        }
    }

    fun selectPayloadViewerFilter(category: PartCategory?) {
        _uiState.update { state ->
            val pv = state.payloadViewer ?: return@update state
            state.copy(payloadViewer = pv.copy(selectedCategoryFilter = category))
        }
    }

    fun closePayloadViewer() {
        _uiState.update { it.copy(payloadViewer = null) }
        viewModelScope.launch(Dispatchers.IO) {
            FirmwareEngine.clearPayloadCache(getApplication())
        }
    }

    fun extractPayloadPartition(partition: PayloadPartition, outputUri: Uri) {
        val activeViewer = _uiState.value.payloadViewer
        val app = getApplication<Application>()
        val payloadFile = activeViewer?.payloadFile ?: FirmwareEngine.originalBinaryFile(app)
        val manifestInfo = activeViewer?.manifestInfo ?: _uiState.value.analysis?.payloadInfo ?: return

        if (activeViewer != null) {
            _uiState.update {
                it.copy(
                    payloadViewer = activeViewer.copy(
                        extractingPartitionName = partition.name,
                        extractProgress = 0f,
                        lastExtractionResult = null,
                        error = null
                    )
                )
            }
        } else {
            _uiState.update {
                it.copy(
                    isBusy = true,
                    progress = 0f,
                    progressMessage = "Извлечение ${partition.imgFileName}…",
                    payloadExtractPartitionName = partition.name,
                    payloadExtractProgress = 0f,
                    payloadLastResult = null,
                    errorMessage = null
                )
            }
        }

        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    PayloadEngine.extractPartition(
                        context = app,
                        payloadFile = payloadFile,
                        dataOffset = manifestInfo.dataOffset,
                        partition = partition,
                        blockSize = manifestInfo.blockSize,
                        outputUri = outputUri
                    ) { fraction ->
                        _uiState.update { state ->
                            if (state.payloadViewer != null) {
                                state.copy(
                                    payloadViewer = state.payloadViewer.copy(extractProgress = fraction)
                                )
                            } else {
                                state.copy(
                                    progress = fraction,
                                    progressMessage = "Извлечение ${partition.imgFileName} (${(fraction * 100).toInt()}%)",
                                    payloadExtractProgress = fraction
                                )
                            }
                        }
                    }
                }
            }

            result.onSuccess { res ->
                val statusMsg = when (res.sha256Matched) {
                    true -> "[OK] SHA-256 совпал • ${res.imgFileName}"
                    false -> "[ВНИМАНИЕ] SHA-256 не совпал • ${res.imgFileName}"
                    null -> "Извлечено ${res.imgFileName} (${res.bytesWritten} Б)"
                }
                val detailLog = buildString {
                    appendLine(statusMsg)
                    appendLine("Размер: ${res.bytesWritten} байт")
                    appendLine("SHA-256 факт:  ${res.actualSha256}")
                    res.expectedSha256?.let { append("SHA-256 план:  $it") }
                }
                _uiState.update { state ->
                    if (state.payloadViewer != null) {
                        state.copy(
                            payloadViewer = state.payloadViewer.copy(
                                extractingPartitionName = null,
                                extractProgress = null,
                                lastExtractionResult = res,
                                error = null
                            ),
                            logText = detailLog,
                            snackbarMessage = statusMsg
                        )
                    } else {
                        state.copy(
                            isBusy = false,
                            progress = null,
                            progressMessage = null,
                            payloadExtractPartitionName = null,
                            payloadExtractProgress = null,
                            payloadLastResult = res,
                            logText = detailLog,
                            snackbarMessage = statusMsg
                        )
                    }
                }
            }.onFailure { err ->
                val msg = "Ошибка извлечения ${partition.imgFileName}: ${err.message}"
                _uiState.update { state ->
                    if (state.payloadViewer != null) {
                        state.copy(
                            payloadViewer = state.payloadViewer.copy(
                                extractingPartitionName = null,
                                extractProgress = null,
                                error = msg
                            ),
                            logText = msg
                        )
                    } else {
                        state.copy(
                            isBusy = false,
                            progress = null,
                            progressMessage = null,
                            payloadExtractPartitionName = null,
                            payloadExtractProgress = null,
                            logText = msg,
                            errorMessage = msg
                        )
                    }
                }
            }
        }
    }

    fun openApkFromUri(uri: Uri) {
        _uiState.update {
            it.copy(
                apkEditor = createApkEditorState(
                    isLoading = true,
                    busyMessage = "Потоковое чтение APK и разбор манифеста…"
                )
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val displayName = FirmwareEngine.resolveDisplayName(app, uri)
                    ApkEngine.openApkFromUri(app, uri, displayName)
                }
            }
            result.onSuccess { session ->
                _uiState.update {
                    it.copy(
                        apkEditor = createApkEditorState(session = session, isLoading = false),
                        logText = "Открыт APK в редакторе: ${session.passport.appName} (${session.passport.packageName})"
                    )
                }
            }.onFailure { err ->
                val msg = "Не удалось открыть APK: ${err.message}"
                _uiState.update {
                    it.copy(
                        apkEditor = createApkEditorState(isLoading = false, error = msg),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun openApkFromZipSectionEntry(entry: ZipSectionEntry) {
        val viewer = _uiState.value.zipSectionViewer ?: return
        val level = viewer.currentLevel ?: return
        _uiState.update {
            it.copy(
                zipEntryViewer = null,
                apkEditor = createApkEditorState(
                    isLoading = true,
                    busyMessage = "Извлечение ${entry.displayName} во временный кеш…"
                )
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    ApkEngine.openApkFromZipSectionEntry(
                        context = app,
                        sourceFile = level.sourceFile,
                        part = viewer.part,
                        baseOffset = level.baseOffset,
                        sectionSize = level.sectionSize,
                        entry = entry
                    )
                }
            }
            result.onSuccess { session ->
                _uiState.update {
                    it.copy(
                        apkEditor = createApkEditorState(session = session, isLoading = false),
                        logText = "Открыт APK из секции ${viewer.part.name}: ${session.passport.appName} (${session.passport.packageName})"
                    )
                }
            }.onFailure { err ->
                val msg = "Не удалось открыть APK: ${err.message}"
                _uiState.update {
                    it.copy(
                        apkEditor = createApkEditorState(isLoading = false, error = msg),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun openApkFromDeepScanHit(hit: DeepScanHit) {
        val dlg = _uiState.value.deepScanDialog ?: return
        val part = dlg.part
        _uiState.update {
            it.copy(
                apkEditor = createApkEditorState(
                    isLoading = true,
                    busyMessage = "Потоковое извлечение APK (0x%08X)…".format(Locale.US, hit.absoluteOffset)
                )
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    ApkEngine.openApkFromDeepScanHit(app, part, hit)
                }
            }
            result.onSuccess { session ->
                _uiState.update {
                    it.copy(
                        apkEditor = createApkEditorState(session = session, isLoading = false),
                        logText = "Открыт APK из глубокого анализа: ${session.passport.appName} (${session.passport.packageName})"
                    )
                }
            }.onFailure { err ->
                val msg = err.message ?: ZipSectionReader.BROKEN_ZIP_FRAGMENT_ERROR
                _uiState.update {
                    it.copy(
                        apkEditor = createApkEditorState(isLoading = false, error = msg),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun selectApkEditorTab(tab: ApkEditorTab) {
        _uiState.update { state ->
            val editor = state.apkEditor ?: return@update state
            state.copy(apkEditor = editor.copy(selectedTab = tab))
        }
        if (tab == ApkEditorTab.TRANSLATE) {
            val arsc = _uiState.value.apkEditor?.arscTranslator
            if (arsc != null && arsc.items.isEmpty() && !arsc.isLoading && arsc.error == null) {
                loadArscStrings()
            }
        }
    }

    fun openApkResourceImage(resource: ApkResourceEntry) {
        val editor = _uiState.value.apkEditor ?: return
        val session = editor.session ?: return
        _uiState.update {
            it.copy(
                apkEditor = editor.copy(
                    isMutating = true,
                    busyMessage = "Декодирование ${resource.entry.displayName}…"
                )
            )
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    ApkEngine.loadFullPreviewImage(session.workingApkFile, resource.entry)
                }
            }
            result.onSuccess { (dims, bmp) ->
                _uiState.update { state ->
                    val cur = state.apkEditor ?: return@update state
                    state.copy(
                        apkEditor = cur.copy(
                            isMutating = false,
                            busyMessage = null,
                            imagePreview = ApkImagePreviewState(
                                entry = resource.entry,
                                width = dims.first,
                                height = dims.second,
                                bitmap = bmp
                            )
                        )
                    )
                }
            }.onFailure { err ->
                val msg = "Не удалось открыть изображение: ${err.message}"
                _uiState.update { state ->
                    val cur = state.apkEditor ?: return@update state
                    state.copy(
                        apkEditor = cur.copy(isMutating = false, busyMessage = null),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun closeApkImagePreview() {
        _uiState.update { state ->
            val cur = state.apkEditor ?: return@update state
            state.copy(apkEditor = cur.copy(imagePreview = null))
        }
    }

    fun openApkEntryFilePreview(entry: ZipSectionEntry, startInEditMode: Boolean = false) {
        val editor = _uiState.value.apkEditor ?: return
        val session = editor.session ?: return
        val textEditable = !entry.isEncrypted &&
            ZipSectionReader.isTextEditableCandidate(entry.fileName, entry.uncompressedSize)
        _uiState.update {
            it.copy(
                apkEditor = editor.copy(
                    filePreview = ApkFilePreviewState(
                        entry = entry,
                        isHexMode = !entry.isTextPreviewable && !startInEditMode,
                        isTextEditable = textEditable,
                        isLoading = true
                    )
                )
            )
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val preview = ZipSectionReader.readEntryPreview(
                        sourceFile = session.workingApkFile,
                        baseOffset = 0L,
                        sectionSize = session.workingApkFile.length(),
                        entry = entry
                    )
                    val editText = if (startInEditMode && textEditable) {
                        ApkEngine.readApkEntryTextForEdit(session.workingApkFile, entry)
                    } else {
                        null
                    }
                    preview to editText
                }
            }
            result.onSuccess { (preview, editText) ->
                _uiState.update { state ->
                    val curEditor = state.apkEditor ?: return@update state
                    val curPreview = curEditor.filePreview ?: return@update state
                    state.copy(
                        apkEditor = curEditor.copy(
                            filePreview = curPreview.copy(
                                preview = preview,
                                isEditingText = editText != null,
                                editableText = editText ?: "",
                                isLoading = false,
                                error = null
                            )
                        )
                    )
                }
            }.onFailure { err ->
                _uiState.update { state ->
                    val curEditor = state.apkEditor ?: return@update state
                    val curPreview = curEditor.filePreview ?: return@update state
                    state.copy(
                        apkEditor = curEditor.copy(
                            filePreview = curPreview.copy(
                                isLoading = false,
                                error = err.message ?: "Не удалось прочитать файл"
                            )
                        )
                    )
                }
            }
        }
    }

    fun setApkFilePreviewHexMode(isHex: Boolean) {
        _uiState.update { state ->
            val curEditor = state.apkEditor ?: return@update state
            val curPreview = curEditor.filePreview ?: return@update state
            state.copy(apkEditor = curEditor.copy(filePreview = curPreview.copy(isHexMode = isHex)))
        }
    }

    fun startEditingApkFileText() {
        val editor = _uiState.value.apkEditor ?: return
        val session = editor.session ?: return
        val filePrev = editor.filePreview ?: return
        if (!filePrev.isTextEditable || filePrev.isSaving) return
        _uiState.update {
            it.copy(
                apkEditor = editor.copy(
                    filePreview = filePrev.copy(isLoading = true, error = null)
                )
            )
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    ApkEngine.readApkEntryTextForEdit(session.workingApkFile, filePrev.entry)
                }
            }
            result.onSuccess { text ->
                _uiState.update { state ->
                    val curEditor = state.apkEditor ?: return@update state
                    val curPrev = curEditor.filePreview ?: return@update state
                    state.copy(
                        apkEditor = curEditor.copy(
                            filePreview = curPrev.copy(
                                isLoading = false,
                                isEditingText = true,
                                editableText = text,
                                error = null
                            )
                        )
                    )
                }
            }.onFailure { err ->
                _uiState.update { state ->
                    val curEditor = state.apkEditor ?: return@update state
                    val curPrev = curEditor.filePreview ?: return@update state
                    state.copy(
                        apkEditor = curEditor.copy(
                            filePreview = curPrev.copy(
                                isLoading = false,
                                error = err.message ?: "Не удалось открыть файл для редактирования"
                            )
                        )
                    )
                }
            }
        }
    }

    fun updateApkFileEditableText(text: String) {
        _uiState.update { state ->
            val curEditor = state.apkEditor ?: return@update state
            val curPrev = curEditor.filePreview ?: return@update state
            state.copy(apkEditor = curEditor.copy(filePreview = curPrev.copy(editableText = text)))
        }
    }

    fun cancelEditingApkFileText() {
        _uiState.update { state ->
            val curEditor = state.apkEditor ?: return@update state
            val curPrev = curEditor.filePreview ?: return@update state
            state.copy(apkEditor = curEditor.copy(filePreview = curPrev.copy(isEditingText = false, error = null)))
        }
    }

    fun saveApkFileText() {
        val editor = _uiState.value.apkEditor ?: return
        val session = editor.session ?: return
        val filePrev = editor.filePreview ?: return
        if (filePrev.isSaving) return

        _uiState.update {
            it.copy(
                apkEditor = editor.copy(
                    filePreview = filePrev.copy(isSaving = true, error = null)
                )
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    ApkEngine.saveTextToApkEntry(
                        apkFile = session.workingApkFile,
                        entry = filePrev.entry,
                        newText = filePrev.editableText
                    )
                    val refreshedSession = ApkEngine.refreshSession(app, session, signResult = null)
                    val refreshedEntry = refreshedSession.allEntries.firstOrNull {
                        it.fileName == filePrev.entry.fileName
                    } ?: filePrev.entry
                    val refreshedPreview = ZipSectionReader.readEntryPreview(
                        sourceFile = refreshedSession.workingApkFile,
                        baseOffset = 0L,
                        sectionSize = refreshedSession.workingApkFile.length(),
                        entry = refreshedEntry
                    )
                    Triple(refreshedSession, refreshedEntry, refreshedPreview)
                }
            }
            result.onSuccess { (refreshedSession, refreshedEntry, refreshedPreview) ->
                val msg = "Сохранён ресурс ${filePrev.entry.displayName} (требуется переподпись)"
                _uiState.update { state ->
                    val curEditor = state.apkEditor ?: return@update state
                    state.copy(
                        apkEditor = curEditor.copy(
                            session = refreshedSession,
                            isModifiedSinceSign = true,
                            filePreview = curEditor.filePreview?.copy(
                                entry = refreshedEntry,
                                preview = refreshedPreview,
                                isEditingText = false,
                                isSaving = false,
                                isHexMode = false,
                                error = null
                            )
                        ),
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка сохранения в APK: ${err.message}"
                _uiState.update { state ->
                    val curEditor = state.apkEditor ?: return@update state
                    state.copy(
                        apkEditor = curEditor.copy(
                            filePreview = curEditor.filePreview?.copy(isSaving = false, error = msg)
                        ),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun closeApkFilePreview() {
        _uiState.update { state ->
            val cur = state.apkEditor ?: return@update state
            state.copy(apkEditor = cur.copy(filePreview = null))
        }
    }

    fun replaceApkEntryFromUri(entry: ZipSectionEntry, inputUri: Uri) {
        val editor = _uiState.value.apkEditor ?: return
        val session = editor.session ?: return
        if (editor.isMutating || editor.isSigning) return

        _uiState.update {
            it.copy(
                apkEditor = editor.copy(
                    isMutating = true,
                    busyMessage = "Замена ${entry.displayName}…"
                )
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    ApkEngine.replaceApkEntryFromUri(app, session.workingApkFile, entry, inputUri)
                    val refreshed = ApkEngine.refreshSession(app, session, signResult = null)
                    val updatedEntry = refreshed.allEntries.firstOrNull { it.fileName == entry.fileName }
                    val updatedImage = if (editor.imagePreview?.entry?.fileName == entry.fileName && updatedEntry != null) {
                        val (dims, bmp) = ApkEngine.loadFullPreviewImage(refreshed.workingApkFile, updatedEntry)
                        ApkImagePreviewState(updatedEntry, dims.first, dims.second, bmp)
                    } else {
                        editor.imagePreview
                    }
                    refreshed to updatedImage
                }
            }
            result.onSuccess { (refreshed, updatedImage) ->
                val msg = "Заменён ресурс ${entry.displayName} (переподпишите APK)"
                _uiState.update { state ->
                    val cur = state.apkEditor ?: return@update state
                    state.copy(
                        apkEditor = cur.copy(
                            session = refreshed,
                            isMutating = false,
                            busyMessage = null,
                            isModifiedSinceSign = true,
                            imagePreview = updatedImage
                        ),
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка замены в APK: ${err.message}"
                _uiState.update { state ->
                    val cur = state.apkEditor ?: return@update state
                    state.copy(
                        apkEditor = cur.copy(isMutating = false, busyMessage = null),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun addFileToApkFromUri(entryPath: String, inputUri: Uri) {
        val editor = _uiState.value.apkEditor ?: return
        val session = editor.session ?: return
        if (editor.isMutating || editor.isSigning) return

        _uiState.update {
            it.copy(
                apkEditor = editor.copy(
                    isMutating = true,
                    busyMessage = "Добавление $entryPath…"
                )
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    ApkEngine.addFileToApkFromUri(app, session.workingApkFile, entryPath, inputUri)
                    ApkEngine.refreshSession(app, session, signResult = null)
                }
            }
            result.onSuccess { refreshed ->
                val msg = "Добавлен файл $entryPath в APK (переподпишите APK)"
                _uiState.update { state ->
                    val cur = state.apkEditor ?: return@update state
                    state.copy(
                        apkEditor = cur.copy(
                            session = refreshed,
                            isMutating = false,
                            busyMessage = null,
                            isModifiedSinceSign = true
                        ),
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка добавления файла в APK: ${err.message}"
                _uiState.update { state ->
                    val cur = state.apkEditor ?: return@update state
                    state.copy(
                        apkEditor = cur.copy(isMutating = false, busyMessage = null),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun deleteApkEntry(entry: ZipSectionEntry) {
        val editor = _uiState.value.apkEditor ?: return
        val session = editor.session ?: return
        if (editor.isMutating || editor.isSigning) return

        _uiState.update {
            it.copy(
                apkEditor = editor.copy(
                    isMutating = true,
                    busyMessage = "Удаление ${entry.displayName}…"
                )
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    ApkEngine.deleteApkEntry(session.workingApkFile, entry)
                    ApkEngine.refreshSession(app, session, signResult = null)
                }
            }
            result.onSuccess { refreshed ->
                val msg = "Удалён файл ${entry.displayName} из APK"
                _uiState.update { state ->
                    val cur = state.apkEditor ?: return@update state
                    state.copy(
                        apkEditor = cur.copy(
                            session = refreshed,
                            isMutating = false,
                            busyMessage = null,
                            isModifiedSinceSign = true,
                            imagePreview = if (cur.imagePreview?.entry?.fileName == entry.fileName) null else cur.imagePreview,
                            filePreview = if (cur.filePreview?.entry?.fileName == entry.fileName) null else cur.filePreview
                        ),
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка удаления из APK: ${err.message}"
                _uiState.update { state ->
                    val cur = state.apkEditor ?: return@update state
                    state.copy(
                        apkEditor = cur.copy(isMutating = false, busyMessage = null),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun exportApkEntry(entry: ZipSectionEntry, outputUri: Uri) {
        val editor = _uiState.value.apkEditor ?: return
        val session = editor.session ?: return
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    ApkEngine.exportApkEntryToUri(app, session.workingApkFile, entry, outputUri)
                }
            }
            result.onSuccess { bytes ->
                val msg = "Экспортирован ресурс ${entry.displayName} ($bytes байт)"
                _uiState.update { it.copy(logText = msg, snackbarMessage = msg) }
            }.onFailure { err ->
                val msg = "Ошибка экспорта ресурса: ${err.message}"
                _uiState.update { it.copy(snackbarMessage = msg) }
            }
        }
    }

    fun signCurrentApk() {
        val editor = _uiState.value.apkEditor ?: return
        val session = editor.session ?: return
        if (editor.isMutating || editor.isSigning) return

        _uiState.update {
            it.copy(
                apkEditor = editor.copy(
                    isSigning = true,
                    busyMessage = "Переподпись APK (v1 + v2)…"
                )
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val signResult = ApkSigner.signApkFile(
                        context = app,
                        apkFile = session.workingApkFile,
                        minSdk = session.passport.minSdk ?: 14
                    )
                    val refreshed = ApkEngine.refreshSession(app, session, signResult = signResult)
                    refreshed to signResult
                }
            }
            result.onSuccess { (refreshed, signResult) ->
                val detail = "${signResult.statusMessage}\nSHA-256: ${signResult.sha256}\nРазмер: ${signResult.signedSize} Б"
                _uiState.update { state ->
                    val cur = state.apkEditor ?: return@update state
                    state.copy(
                        apkEditor = cur.copy(
                            session = refreshed,
                            isSigning = false,
                            busyMessage = null,
                            isModifiedSinceSign = false
                        ),
                        logText = detail,
                        snackbarMessage = signResult.statusMessage
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка подписи APK: ${err.message}"
                _uiState.update { state ->
                    val cur = state.apkEditor ?: return@update state
                    state.copy(
                        apkEditor = cur.copy(isSigning = false, busyMessage = null),
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun saveSignedApkToWorkspace() {
        val editor = _uiState.value.apkEditor ?: return
        val session = editor.session ?: return
        if (!session.canSaveBackToWorkspace || editor.isMutating || editor.isSigning) return

        _uiState.update {
            it.copy(
                apkEditor = editor.copy(
                    isMutating = true,
                    busyMessage = "Сохранение APK в секцию ${session.parentPart?.name.orEmpty()}…"
                )
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val msg = ApkEngine.saveSignedApkToWorkspaceSection(app, session)
                    val parts = FirmwareEngine.readManifestParts(app)
                    val manifestText = FirmwareEngine.readManifestText(app)
                    val parentPart = session.parentPart
                    val updatedSectionEntries = if (parentPart != null) {
                        FirmwareEngine.inspectZipSection(app, parentPart)
                    } else {
                        emptyList()
                    }
                    listOf(msg, parts, manifestText, updatedSectionEntries)
                }
            }
            result.onSuccess { data ->
                val msg = data[0] as String
                @Suppress("UNCHECKED_CAST")
                val parts = data[1] as List<ManifestPart>
                val manifestText = data[2] as String
                @Suppress("UNCHECKED_CAST")
                val updatedSectionEntries = data[3] as List<ZipSectionEntry>

                _uiState.update { state ->
                    val updatedPart = parts.firstOrNull { it.name == session.parentPart?.name }
                        ?: session.parentPart
                    val updatedViewer = state.zipSectionViewer?.let { sv ->
                        if (updatedPart != null && sv.part.name == updatedPart.name && sv.stack.isNotEmpty()) {
                            val newStack = sv.stack.mapIndexed { idx, lvl ->
                                if (idx == 0) lvl.copy(entries = updatedSectionEntries) else lvl
                            }
                            sv.copy(part = updatedPart, stack = newStack)
                        } else {
                            sv
                        }
                    }
                    state.copy(
                        parts = parts,
                        manifestDraft = if (state.manifestDirty) state.manifestDraft else manifestText,
                        zipSectionViewer = updatedViewer,
                        apkEditor = state.apkEditor?.copy(isMutating = false, busyMessage = null),
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка сохранения APK в секцию: ${err.message}"
                _uiState.update { state ->
                    state.copy(
                        apkEditor = state.apkEditor?.copy(isMutating = false, busyMessage = null),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun exportCurrentApkToUri(outputUri: Uri) {
        val editor = _uiState.value.apkEditor ?: return
        val session = editor.session ?: return
        if (editor.isMutating || editor.isSigning) return

        _uiState.update {
            it.copy(
                apkEditor = editor.copy(
                    isMutating = true,
                    busyMessage = "Экспорт ${session.displayName}…"
                )
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    ApkEngine.exportApkToUri(app, session.workingApkFile, outputUri)
                }
            }
            result.onSuccess { bytes ->
                val msg = "APK сохранён: ${session.displayName} ($bytes байт)"
                _uiState.update { state ->
                    state.copy(
                        apkEditor = state.apkEditor?.copy(isMutating = false, busyMessage = null),
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка экспорта APK: ${err.message}"
                _uiState.update { state ->
                    state.copy(
                        apkEditor = state.apkEditor?.copy(isMutating = false, busyMessage = null),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun closeApkEditor() {
        arscCancelRequested.set(true)
        arscTranslateJob?.cancel()
        arscTranslateJob = null
        _uiState.update { it.copy(apkEditor = null) }
        viewModelScope.launch(Dispatchers.IO) {
            ApkEngine.clearApkEditorCache(getApplication())
        }
    }

    // ==================== Перевод APK (resources.arsc -> RU) ====================

    fun loadArscStrings() {
        val editor = _uiState.value.apkEditor ?: return
        val session = editor.session ?: return
        if (editor.arscTranslator.isLoading) return

        _uiState.update { state ->
            val cur = state.apkEditor ?: return@update state
            state.copy(
                apkEditor = cur.copy(
                    arscTranslator = cur.arscTranslator.copy(isLoading = true, error = null)
                )
            )
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    ArscTranslatorEngine.loadStringsFromApk(session.workingApkFile)
                }
            }
            result.onSuccess { parsed ->
                val skipped = parsed.entries.count { it.isTechnical }
                val chineseCount = parsed.entries.count { it.hasChinese }
                val defaultOnlyChinese = chineseCount > 10
                val hasExplicitSourcePref = arscPrefs.contains("source_language")
                _uiState.update { state ->
                    val cur = state.apkEditor ?: return@update state
                    val curSettings = cur.arscTranslator.settings
                    val effectiveSettings = if (defaultOnlyChinese &&
                        (!hasExplicitSourcePref || curSettings.sourceLanguage == ArscSourceLanguage.AUTO)
                    ) {
                        curSettings.copy(sourceLanguage = ArscSourceLanguage.ZH_CN)
                    } else {
                        curSettings
                    }
                    state.copy(
                        apkEditor = cur.copy(
                            arscTranslator = cur.arscTranslator.copy(
                                items = parsed.entries,
                                onlyChinese = defaultOnlyChinese,
                                skippedTechnicalCount = skipped,
                                settings = effectiveSettings,
                                isLoading = false,
                                error = null
                            )
                        )
                    )
                }
            }.onFailure { err ->
                _uiState.update { state ->
                    val cur = state.apkEditor ?: return@update state
                    state.copy(
                        apkEditor = cur.copy(
                            arscTranslator = cur.arscTranslator.copy(
                                isLoading = false,
                                error = err.message ?: "Не удалось прочитать resources.arsc"
                            )
                        )
                    )
                }
            }
        }
    }

    fun toggleArscOnlyUntranslated(onlyUntranslated: Boolean) {
        _uiState.update { state ->
            val cur = state.apkEditor ?: return@update state
            state.copy(
                apkEditor = cur.copy(
                    arscTranslator = cur.arscTranslator.copy(onlyUntranslated = onlyUntranslated)
                )
            )
        }
    }

    fun toggleArscOnlyUiStrings(onlyUiStrings: Boolean) {
        _uiState.update { state ->
            val cur = state.apkEditor ?: return@update state
            state.copy(
                apkEditor = cur.copy(
                    arscTranslator = cur.arscTranslator.copy(onlyUiStrings = onlyUiStrings)
                )
            )
        }
    }

    fun toggleArscOnlyChinese(onlyChinese: Boolean) {
        _uiState.update { state ->
            val cur = state.apkEditor ?: return@update state
            state.copy(
                apkEditor = cur.copy(
                    arscTranslator = cur.arscTranslator.copy(onlyChinese = onlyChinese)
                )
            )
        }
    }

    fun updateArscTranslation(index: Int, newTranslation: String) {
        _uiState.update { state ->
            val cur = state.apkEditor ?: return@update state
            val updatedItems = cur.arscTranslator.items.map { item ->
                if (item.index == index) {
                    val hasWarn = newTranslation.isNotBlank() &&
                        ArscTranslatorEngine.hasPlaceholderMismatch(item.original, newTranslation)
                    item.copy(translation = newTranslation, hasPlaceholderWarning = hasWarn)
                } else {
                    item
                }
            }
            state.copy(
                apkEditor = cur.copy(
                    arscTranslator = cur.arscTranslator.copy(items = updatedItems)
                )
            )
        }
    }

    fun updateArscSettings(settings: ArscTranslateSettings) {
        saveArscSettings(settings)
        _uiState.update { state ->
            val cur = state.apkEditor ?: return@update state
            state.copy(
                apkEditor = cur.copy(
                    arscTranslator = cur.arscTranslator.copy(settings = settings, error = null)
                ),
                snackbarMessage = "Настройки перевода сохранены (${settings.engineMode.label})"
            )
        }
    }

    fun stopAutoTranslateArsc() {
        arscCancelRequested.set(true)
        _uiState.update { state ->
            val cur = state.apkEditor ?: return@update state
            if (!cur.arscTranslator.isTranslating) return@update state
            state.copy(
                apkEditor = cur.copy(
                    arscTranslator = cur.arscTranslator.copy(
                        translateProgressMessage = "Остановка после завершения текущего пакета…"
                    )
                )
            )
        }
    }

    fun autoTranslateArscStrings(visibleItems: List<ArscStringItem>) {
        val editor = _uiState.value.apkEditor ?: return
        val arsc = editor.arscTranslator
        if (arsc.isTranslating || editor.isMutating || editor.isSigning) return

        val targets = visibleItems.filter { item ->
            (!arsc.onlyUiStrings || !item.isTechnical) &&
                (!arsc.onlyChinese || item.hasChinese) &&
                item.original.isNotBlank() &&
                item.translation.isBlank()
        }

        if (targets.isEmpty()) {
            showMessage("Нет непереведённых строк в текущем списке")
            return
        }

        val skippedTechnical = arsc.items.count { it.isTechnical }
        arscCancelRequested.set(false)

        _uiState.update { state ->
            val cur = state.apkEditor ?: return@update state
            state.copy(
                apkEditor = cur.copy(
                    arscTranslator = cur.arscTranslator.copy(
                        isTranslating = true,
                        translateProgress = 0f,
                        translatedCountSoFar = 0,
                        translateTotalTarget = targets.size,
                        skippedTechnicalCount = skippedTechnical,
                        translateProgressMessage = "Переведено: 0 / ${targets.size} строк • Пропущено технических: $skippedTechnical",
                        error = null
                    )
                )
            )
        }

        arscTranslateJob = viewModelScope.launch {
            val app = getApplication<Application>()
            val settings = arsc.settings
            var savedSoFar = 0
            var warningsSoFar = 0

            val result = withContext(Dispatchers.IO) {
                runCatching {
                    ArscTranslatorEngine.autoTranslateBatch(
                        items = targets,
                        settings = settings,
                        context = app,
                        isCancelled = { arscCancelRequested.get() }
                    ) { batchMap, batchWarnings, done, total ->
                        savedSoFar += batchMap.size
                        warningsSoFar += batchWarnings.size
                        val frac = if (total > 0) done.toFloat() / total.toFloat() else 1f
                        _uiState.update { state ->
                            val cur = state.apkEditor ?: return@update state
                            val mergedItems = if (batchMap.isEmpty()) {
                                cur.arscTranslator.items
                            } else {
                                cur.arscTranslator.items.map { item ->
                                    val tr = batchMap[item.index]
                                    if (tr != null) {
                                        item.copy(
                                            translation = tr,
                                            hasPlaceholderWarning = item.index in batchWarnings
                                        )
                                    } else {
                                        item
                                    }
                                }
                            }
                            state.copy(
                                apkEditor = cur.copy(
                                    arscTranslator = cur.arscTranslator.copy(
                                        items = mergedItems,
                                        translateProgress = frac,
                                        translatedCountSoFar = done,
                                        translateTotalTarget = total,
                                        skippedTechnicalCount = skippedTechnical,
                                        translateProgressMessage = "Переведено: $done / $total строк • Пропущено технических: $skippedTechnical"
                                    )
                                )
                            )
                        }
                    }
                }
            }

            val wasCancelled = arscCancelRequested.get()
            result.onSuccess { batchRes ->
                val msg = if (wasCancelled) {
                    "Перевод остановлен. Сохранено строк: $savedSoFar"
                } else if (batchRes.warnings.isNotEmpty()) {
                    "Переведено строк: ${batchRes.translations.size} (проверьте спецсимволы: ${batchRes.warnings.size})"
                } else {
                    "Переведено строк: ${batchRes.translations.size}"
                }
                _uiState.update { state ->
                    val cur = state.apkEditor ?: return@update state
                    state.copy(
                        apkEditor = cur.copy(
                            arscTranslator = cur.arscTranslator.copy(
                                isTranslating = false,
                                translateProgress = null,
                                translateProgressMessage = null,
                                error = null
                            )
                        ),
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val rawErr = err.message ?: "неизвестная ошибка"
                val msg = if (savedSoFar > 0) {
                    "Ошибка автоперевода (сохранено $savedSoFar строк): $rawErr"
                } else {
                    "Ошибка автоперевода: $rawErr"
                }
                _uiState.update { state ->
                    val cur = state.apkEditor ?: return@update state
                    state.copy(
                        apkEditor = cur.copy(
                            arscTranslator = cur.arscTranslator.copy(
                                isTranslating = false,
                                translateProgress = null,
                                translateProgressMessage = null,
                                error = msg
                            )
                        ),
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun prepareExportArscDictionary(filteredItems: List<ArscStringItem>) {
        pendingArscExportItems = filteredItems
    }

    fun exportArscDictionaryToUri(outputUri: Uri) {
        val editor = _uiState.value.apkEditor ?: return
        val arscState = editor.arscTranslator
        val itemsToExport = pendingArscExportItems?.also { pendingArscExportItems = null }
            ?: ArscTranslatorEngine.filterItemsForDisplayAndExport(
                items = arscState.items,
                onlyUiStrings = arscState.onlyUiStrings,
                onlyChinese = arscState.onlyChinese,
                onlyUntranslated = arscState.onlyUntranslated
            )
        if (itemsToExport.isEmpty()) {
            showMessage("Нет строк для экспорта по выбранным фильтрам")
            return
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val json = ArscTranslatorEngine.exportDictionaryJson(
                        items = itemsToExport,
                        respectPreFiltered = true
                    )
                    app.contentResolver.openOutputStream(outputUri)?.use { out ->
                        out.write(json.toByteArray(StandardCharsets.UTF_8))
                    } ?: error("Не удалось записать словарь JSON")
                    itemsToExport.size to json.length
                }
            }
            result.onSuccess { (count, bytes) ->
                showMessage("Экспортировано строк: $count ($bytes байт)")
            }.onFailure { err ->
                showMessage("Ошибка экспорта словаря: ${err.message}")
            }
        }
    }

    fun importArscDictionaryFromUri(inputUri: Uri) {
        val editor = _uiState.value.apkEditor ?: return
        val currentItems = editor.arscTranslator.items
        if (currentItems.isEmpty()) return
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val jsonText = app.contentResolver.openInputStream(inputUri)?.use { input ->
                        input.bufferedReader(StandardCharsets.UTF_8).readText()
                    } ?: error("Не удалось прочитать словарь JSON")
                    ArscTranslatorEngine.importDictionaryJson(jsonText, currentItems)
                }
            }
            result.onSuccess { imported ->
                _uiState.update { state ->
                    val cur = state.apkEditor ?: return@update state
                    val merged = cur.arscTranslator.items.map { item ->
                        val tr = imported[item.index]
                        if (!tr.isNullOrBlank()) {
                            val warn = ArscTranslatorEngine.hasPlaceholderMismatch(item.original, tr)
                            item.copy(translation = tr, hasPlaceholderWarning = warn)
                        } else {
                            item
                        }
                    }
                    state.copy(
                        apkEditor = cur.copy(
                            arscTranslator = cur.arscTranslator.copy(items = merged, error = null)
                        ),
                        snackbarMessage = "Импортировано переводов: ${imported.size}"
                    )
                }
            }.onFailure { err ->
                showMessage("Ошибка импорта словаря: ${err.message}")
            }
        }
    }

    fun applyArscTranslationsAndSign() {
        val editor = _uiState.value.apkEditor ?: return
        val session = editor.session ?: return
        val arsc = editor.arscTranslator
        if (editor.isMutating || editor.isSigning || arsc.isTranslating) return

        val translationsMap = arsc.items
            .filter { it.translation.isNotBlank() }
            .associate { it.index to it.translation }
        if (translationsMap.isEmpty()) {
            showMessage("Нет заполненных переводов для применения")
            return
        }

        _uiState.update { state ->
            val cur = state.apkEditor ?: return@update state
            state.copy(
                apkEditor = cur.copy(
                    isSigning = true,
                    busyMessage = "Сборка resources.arsc (STORE) и переподпись APK…"
                )
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val signResult = ArscTranslatorEngine.applyTranslationsToApkAndResign(
                        context = app,
                        workingApkFile = session.workingApkFile,
                        translationsByIndex = translationsMap,
                        minSdk = session.passport.minSdk ?: 14
                    )
                    val refreshed = ApkEngine.refreshSession(app, session, signResult = signResult)
                    val reloadedArsc = ArscTranslatorEngine.loadStringsFromApk(refreshed.workingApkFile)
                    Triple(refreshed, signResult, reloadedArsc)
                }
            }
            result.onSuccess { (refreshed, signResult, reloadedArsc) ->
                val msg = "Перевод применён (${translationsMap.size} строк), APK переподписан (v1+v2)"
                _uiState.update { state ->
                    val cur = state.apkEditor ?: return@update state
                    state.copy(
                        apkEditor = cur.copy(
                            session = refreshed,
                            isSigning = false,
                            busyMessage = null,
                            isModifiedSinceSign = false,
                            arscTranslator = cur.arscTranslator.copy(
                                items = reloadedArsc.entries,
                                error = null
                            )
                        ),
                        logText = "$msg\n${signResult.statusMessage}\nSHA-256: ${signResult.sha256}",
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка применения перевода: ${err.message}"
                _uiState.update { state ->
                    val cur = state.apkEditor ?: return@update state
                    state.copy(
                        apkEditor = cur.copy(isSigning = false, busyMessage = null),
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    // ==================== Просмотрщик .img (EXT4 + Android Boot) ====================

    private fun workspaceImgDir(app: Application): File =
        File(FirmwareEngine.workDir(app), "img").apply { mkdirs() }

    private fun patchSidecarFile(imgFile: File): File =
        File(imgFile.parentFile ?: imgFile.absoluteFile.parentFile, "${imgFile.name}.patches.json")

    private fun loadPatchRecordsForImg(imgFile: File): List<Ext4PatchRecord> {
        val sidecar = patchSidecarFile(imgFile)
        if (!sidecar.exists()) return emptyList()
        return runCatching {
            val arr = JSONArray(sidecar.readText(StandardCharsets.UTF_8))
            buildList(arr.length()) {
                for (i in 0 until arr.length()) {
                    val obj = arr.getJSONObject(i)
                    add(
                        Ext4PatchRecord(
                            originalPath = obj.getString("originalPath"),
                            currentPath = obj.getString("currentPath"),
                            isDisabled = obj.getBoolean("isDisabled"),
                            patchedByteOffset = obj.getLong("patchedByteOffset"),
                            summary = obj.getString("summary")
                        )
                    )
                }
            }
        }.getOrDefault(emptyList())
    }

    private fun savePatchRecordsForImg(imgFile: File, records: List<Ext4PatchRecord>) {
        val sidecar = patchSidecarFile(imgFile)
        if (records.isEmpty()) {
            if (sidecar.exists()) runCatching { sidecar.delete() }
            return
        }
        val arr = JSONArray()
        records.forEach { rec ->
            arr.put(
                JSONObject().apply {
                    put("originalPath", rec.originalPath)
                    put("currentPath", rec.currentPath)
                    put("isDisabled", rec.isDisabled)
                    put("patchedByteOffset", rec.patchedByteOffset)
                    put("summary", rec.summary)
                }
            )
        }
        sidecar.writeText(arr.toString(), StandardCharsets.UTF_8)
    }

    fun openPayloadPartitionImg(partition: PayloadPartition) {
        val activeViewer = _uiState.value.payloadViewer
        val app = getApplication<Application>()
        val payloadFile = activeViewer?.payloadFile ?: FirmwareEngine.originalBinaryFile(app)
        val manifestInfo = activeViewer?.manifestInfo ?: _uiState.value.analysis?.payloadInfo ?: return
        if (activeViewer?.extractingPartitionName != null || _uiState.value.isBusy) return

        val safePartName = partition.name.replace(Regex("[^a-zA-Z0-9._-]"), "_").ifBlank { "part" }
        val payloadKey = "${payloadFile.nameWithoutExtension.take(16)}_${payloadFile.length()}"
        val workingImg = File(workspaceImgDir(app), "${payloadKey}_${safePartName}.img")

        if (workingImg.exists() && workingImg.length() > 0L &&
            (partition.sizeBytes <= 0L || workingImg.length() == partition.sizeBytes)
        ) {
            loadImgFileIntoViewer(
                imgFile = workingImg,
                title = partition.imgFileName,
                sourcePayloadFile = payloadFile,
                sourcePayloadPartitionName = partition.name,
                sourceDesaZipPart = activeViewer?.sourceDesaZipPart
            )
            return
        }

        if (activeViewer != null) {
            _uiState.update {
                it.copy(
                    payloadViewer = activeViewer.copy(
                        extractingPartitionName = partition.name,
                        extractProgress = 0f,
                        error = null
                    )
                )
            }
        } else {
            _uiState.update {
                it.copy(
                    isBusy = true,
                    progress = 0f,
                    progressMessage = "Распаковка ${partition.imgFileName} во временный кеш…",
                    payloadExtractPartitionName = partition.name,
                    payloadExtractProgress = 0f,
                    errorMessage = null
                )
            }
        }

        viewModelScope.launch {
            val extractResult = withContext(Dispatchers.IO) {
                runCatching {
                    PayloadEngine.extractPartitionToFile(
                        payloadFile = payloadFile,
                        dataOffset = manifestInfo.dataOffset,
                        partition = partition,
                        blockSize = manifestInfo.blockSize,
                        outImgFile = workingImg
                    ) { fraction ->
                        _uiState.update { state ->
                            if (state.payloadViewer != null) {
                                state.copy(
                                    payloadViewer = state.payloadViewer.copy(extractProgress = fraction)
                                )
                            } else {
                                state.copy(
                                    progress = fraction,
                                    progressMessage = "Распаковка ${partition.imgFileName} (${(fraction * 100).toInt()}%)…",
                                    payloadExtractProgress = fraction
                                )
                            }
                        }
                    }
                }
            }

            extractResult.onSuccess {
                _uiState.update { state ->
                    if (state.payloadViewer != null) {
                        state.copy(
                            payloadViewer = state.payloadViewer.copy(
                                extractingPartitionName = null,
                                extractProgress = null,
                                error = null
                            )
                        )
                    } else {
                        state.copy(
                            isBusy = false,
                            progress = null,
                            progressMessage = null,
                            payloadExtractPartitionName = null,
                            payloadExtractProgress = null
                        )
                    }
                }
                loadImgFileIntoViewer(
                    imgFile = workingImg,
                    title = partition.imgFileName,
                    sourcePayloadFile = payloadFile,
                    sourcePayloadPartitionName = partition.name,
                    sourceDesaZipPart = activeViewer?.sourceDesaZipPart
                )
            }.onFailure { err ->
                runCatching { if (workingImg.exists()) workingImg.delete() }
                val msg = "Ошибка распаковки ${partition.imgFileName}: ${err.message}"
                _uiState.update { state ->
                    if (state.payloadViewer != null) {
                        state.copy(
                            payloadViewer = state.payloadViewer.copy(
                                extractingPartitionName = null,
                                extractProgress = null,
                                error = msg
                            ),
                            snackbarMessage = msg
                        )
                    } else {
                        state.copy(
                            isBusy = false,
                            progress = null,
                            progressMessage = null,
                            payloadExtractPartitionName = null,
                            payloadExtractProgress = null,
                            errorMessage = msg
                        )
                    }
                }
            }
        }
    }

    fun openStandaloneImgFromUri(uri: Uri) {
        if (_uiState.value.isBusy) return
        val app = getApplication<Application>()
        _uiState.update {
            it.copy(
                isBusy = true,
                progress = null,
                progressMessage = "Потоковое чтение .img во временный кеш…",
                errorMessage = null
            )
        }
        viewModelScope.launch {
            val copyResult = withContext(Dispatchers.IO) {
                runCatching {
                    val displayName = FirmwareEngine.resolveDisplayName(app, uri)
                    val safeName = displayName.replace(Regex("[^a-zA-Z0-9._-]"), "_")
                        .ifBlank { "standalone.img" }
                    val imgDir = workspaceImgDir(app)
                    val destFile = File(imgDir, "standalone_$safeName")
                    if (destFile.exists()) destFile.delete()
                    val sidecar = patchSidecarFile(destFile)
                    if (sidecar.exists()) sidecar.delete()

                    val buffer = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)
                    val totalSize = runCatching {
                        app.contentResolver.openAssetFileDescriptor(uri, "r")?.use { it.length } ?: -1L
                    }.getOrDefault(-1L)

                    var copied = 0L
                    app.contentResolver.openInputStream(uri)?.use { input ->
                        destFile.outputStream().use { out ->
                            while (true) {
                                val r = input.read(buffer)
                                if (r <= 0) break
                                out.write(buffer, 0, r)
                                copied += r.toLong()
                                if (totalSize > 0L) {
                                    updateProgress(
                                        (copied.toFloat() / totalSize.toFloat()).coerceIn(0f, 1f),
                                        "Чтение $displayName (${(copied * 100 / totalSize)}%)…"
                                    )
                                }
                            }
                        }
                    } ?: error("Не удалось открыть выбранный .img файл")
                    destFile to displayName
                }
            }
            copyResult.onSuccess { (destFile, displayName) ->
                _uiState.update {
                    it.copy(isBusy = false, progress = null, progressMessage = null)
                }
                loadImgFileIntoViewer(destFile, displayName)
            }.onFailure { err ->
                val msg = "Ошибка открытия .img: ${err.message}"
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        errorMessage = msg
                    )
                }
            }
        }
    }

    fun openWorkspaceImgViewer() {
        val app = getApplication<Application>()
        val orig = FirmwareEngine.originalBinaryFile(app)
        if (!orig.exists()) {
            showMessage("Файл образа не найден в рабочей области")
            return
        }
        if (_uiState.value.isBusy) return
        val title = _uiState.value.analysis?.fileName ?: orig.name
        val safeName = title.replace(Regex("[^a-zA-Z0-9._-]"), "_").ifBlank { "workspace.img" }
        val workingImg = File(workspaceImgDir(app), "workspace_${orig.length()}_$safeName")
        if (workingImg.exists() && workingImg.length() == orig.length()) {
            loadImgFileIntoViewer(workingImg, title)
            return
        }

        _uiState.update {
            it.copy(
                isBusy = true,
                progress = 0f,
                progressMessage = "Подготовка редактируемой копии $title…",
                errorMessage = null
            )
        }
        viewModelScope.launch {
            val copyRes = withContext(Dispatchers.IO) {
                runCatching {
                    val total = orig.length().coerceAtLeast(1L)
                    val buffer = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)
                    var copied = 0L
                    orig.inputStream().use { input ->
                        workingImg.outputStream().use { out ->
                            while (true) {
                                val r = input.read(buffer)
                                if (r <= 0) break
                                out.write(buffer, 0, r)
                                copied += r.toLong()
                                updateProgress(
                                    (copied.toFloat() / total.toFloat()).coerceIn(0f, 1f),
                                    "Копирование в workspace/img (${(copied * 100 / total)}%)…"
                                )
                            }
                        }
                    }
                    workingImg
                }
            }
            copyRes.onSuccess { readyFile ->
                _uiState.update { it.copy(isBusy = false, progress = null, progressMessage = null) }
                loadImgFileIntoViewer(readyFile, title)
            }.onFailure { err ->
                runCatching { if (workingImg.exists()) workingImg.delete() }
                val msg = "Ошибка подготовки образа: ${err.message}"
                _uiState.update {
                    it.copy(isBusy = false, progress = null, progressMessage = null, errorMessage = msg)
                }
            }
        }
    }

    fun loadImgFileIntoViewer(
        imgFile: File,
        title: String,
        sourcePayloadFile: File? = null,
        sourcePayloadPartitionName: String? = null,
        sourceDesaZipPart: ManifestPart? = null
    ) {
        val inMemoryPatches = ext4PatchesByFile[imgFile.absolutePath]
        _uiState.update {
            it.copy(
                imgViewer = ImgViewerState(
                    imgFile = imgFile,
                    title = title,
                    isLoading = true,
                    busyMessage = "Анализ формата образа (.img)…",
                    sourcePayloadFile = sourcePayloadFile,
                    sourcePayloadPartitionName = sourcePayloadPartitionName,
                    sourceDesaZipPart = sourceDesaZipPart,
                    patchedEntries = inMemoryPatches.orEmpty()
                )
            )
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val persistedPatches = inMemoryPatches ?: loadPatchRecordsForImg(imgFile)
                    val unopenableReason = FirmwareEngine.classifyUnopenableAsExt4OrBootReason(imgFile)
                    if (unopenableReason != null) {
                        error(unopenableReason)
                    }
                    when {
                        !Ext4Engine.isSparseImage(imgFile) && Ext4Engine.isExt4Image(imgFile) -> {
                            val sb = Ext4Engine.parseSuperblock(imgFile)
                            val rootEntries = Ext4Engine.listDirectory(imgFile, sb, "/")
                            val quickPaths = Ext4Engine.findExistingQuickPaths(imgFile, sb)
                            Triple(sb, (rootEntries to quickPaths) to persistedPatches, null)
                        }
                        BootImgEngine.isBootImage(imgFile) -> {
                            val bootHeader = BootImgEngine.parseHeader(imgFile)
                            Triple(null, (emptyList<Ext4Entry>() to emptyList<String>()) to persistedPatches, bootHeader)
                        }
                        else -> {
                            error("Неизвестный формат ${imgFile.name}: сигнатуры EXT4 (0xEF53) и Android Boot (ANDROID!) не обнаружены.")
                        }
                    }
                }
            }
            result.onSuccess { (sb, entriesQuickPatches, bootHeader) ->
                val entriesAndQuick = entriesQuickPatches.first
                val persistedPatches = entriesQuickPatches.second
                if (persistedPatches.isNotEmpty()) {
                    ext4PatchesByFile[imgFile.absolutePath] = persistedPatches
                }
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(
                            isLoading = false,
                            busyMessage = null,
                            ext4Superblock = sb,
                            ext4CurrentPath = "/",
                            ext4Entries = entriesAndQuick.first,
                            ext4QuickPaths = entriesAndQuick.second,
                            showingAllApks = false,
                            allFoundApks = emptyList(),
                            bootHeader = bootHeader,
                            ramdiskLoaded = false,
                            ramdiskEntries = emptyList(),
                            patchedEntries = persistedPatches,
                            error = null
                        ),
                        logText = when {
                            sb != null -> "Открыт EXT4-образ $title: блок ${sb.blockSize} Б, разделов/записей в / = ${entriesAndQuick.first.size}"
                            bootHeader != null -> "Открыт Android Boot Image $title (v${bootHeader.headerVersion}): kernel ${bootHeader.kernelSize} Б, ramdisk ${bootHeader.ramdiskSize} Б"
                            else -> state.logText
                        }
                    )
                }
            }.onFailure { err ->
                val msg = err.message ?: "Не удалось открыть .img"
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(
                            isLoading = false,
                            busyMessage = null,
                            error = msg
                        ),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun navigateExt4Path(path: String) {
        val viewer = _uiState.value.imgViewer ?: return
        val sb = viewer.ext4Superblock ?: return
        if (viewer.isActionBusy) return
        val norm = Ext4Engine.normalizePath(path)

        _uiState.update { state ->
            val cur = state.imgViewer ?: return@update state
            state.copy(
                imgViewer = cur.copy(
                    isActionBusy = true,
                    busyMessage = "Чтение $norm…",
                    error = null
                )
            )
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    Ext4Engine.listDirectory(viewer.imgFile, sb, norm)
                }
            }
            result.onSuccess { entries ->
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(
                            isActionBusy = false,
                            busyMessage = null,
                            ext4CurrentPath = norm,
                            ext4Entries = entries,
                            showingAllApks = false,
                            error = null
                        )
                    )
                }
            }.onFailure { err ->
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(
                            isActionBusy = false,
                            busyMessage = null,
                            error = "Ошибка перехода в $norm: ${err.message}"
                        )
                    )
                }
            }
        }
    }

    fun navigateExt4Up() {
        val viewer = _uiState.value.imgViewer ?: return
        val cur = viewer.ext4CurrentPath
        if (cur == "/") return
        val parent = cur.substringBeforeLast('/').ifEmpty { "/" }
        navigateExt4Path(parent)
    }

    fun toggleExt4FindAllApks() {
        val viewer = _uiState.value.imgViewer ?: return
        val sb = viewer.ext4Superblock ?: return
        if (viewer.isActionBusy) return

        if (viewer.showingAllApks) {
            _uiState.update { state ->
                val cur = state.imgViewer ?: return@update state
                state.copy(imgViewer = cur.copy(showingAllApks = false, error = null))
            }
            return
        }

        if (viewer.allFoundApks.isNotEmpty()) {
            _uiState.update { state ->
                val cur = state.imgViewer ?: return@update state
                state.copy(imgViewer = cur.copy(showingAllApks = true, error = null))
            }
            return
        }

        _uiState.update { state ->
            val cur = state.imgViewer ?: return@update state
            state.copy(
                imgViewer = cur.copy(
                    isActionBusy = true,
                    busyMessage = "Поиск всех APK внутри EXT4…",
                    error = null
                )
            )
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    Ext4Engine.findAllApks(viewer.imgFile, sb, includeBak = true) { dir, found ->
                        _uiState.update { state ->
                            val cur = state.imgViewer ?: return@update state
                            state.copy(
                                imgViewer = cur.copy(
                                    busyMessage = "Поиск APK в $dir (найдено: $found)…"
                                )
                            )
                        }
                    }
                }
            }
            result.onSuccess { apks ->
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(
                            isActionBusy = false,
                            busyMessage = null,
                            showingAllApks = true,
                            allFoundApks = apks,
                            error = null
                        ),
                        snackbarMessage = "Найдено APK в образе: ${apks.size}"
                    )
                }
            }.onFailure { err ->
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(
                            isActionBusy = false,
                            busyMessage = null,
                            error = "Ошибка поиска APK: ${err.message}"
                        )
                    )
                }
            }
        }
    }

    fun exportExt4BatchAuditToUri(outputUri: Uri) {
        val viewer = _uiState.value.imgViewer ?: return
        val sb = viewer.ext4Superblock ?: return
        if (viewer.isLoading || viewer.isActionBusy || viewer.batchAuditBusy) return

        _uiState.update { state ->
            val cur = state.imgViewer ?: return@update state
            state.copy(
                imgViewer = cur.copy(
                    batchAuditBusy = true,
                    batchAuditProgress = null,
                    batchAuditMessage = "Подготовка пакетного экспорта (Аудит + Перевод)…",
                    error = null
                )
            )
        }

        viewModelScope.launch {
            val app = getApplication<Application>()
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    BatchAuditEngine.exportBatchAuditToUri(
                        context = app,
                        imgFile = viewer.imgFile,
                        superblock = sb,
                        imageName = viewer.title,
                        outputUri = outputUri
                    ) { fraction, message ->
                        _uiState.update { state ->
                            val cur = state.imgViewer ?: return@update state
                            state.copy(
                                imgViewer = cur.copy(
                                    batchAuditProgress = fraction,
                                    batchAuditMessage = message
                                )
                            )
                        }
                    }
                }
            }

            res.onSuccess { stats ->
                val summary = "Пакетный экспорт завершён: ${stats.appsCount} APK " +
                    "(CRITICAL: ${stats.criticalCount}), ${stats.stringsCount} строк UI"
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(
                            batchAuditBusy = false,
                            batchAuditProgress = null,
                            batchAuditMessage = null,
                            error = null
                        ),
                        logText = "$summary\nРазмер JSON: ${stats.outputBytes} Б",
                        snackbarMessage = summary
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка пакетного экспорта: ${err.message}"
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(
                            batchAuditBusy = false,
                            batchAuditProgress = null,
                            batchAuditMessage = null,
                            error = msg
                        ),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun importExt4BatchAuditFromUri(inputUri: Uri) {
        val viewer = _uiState.value.imgViewer ?: return
        val sb = viewer.ext4Superblock ?: return
        if (viewer.isLoading || viewer.isActionBusy || viewer.batchAuditBusy) return

        _uiState.update { state ->
            val cur = state.imgViewer ?: return@update state
            state.copy(
                imgViewer = cur.copy(
                    batchAuditBusy = true,
                    batchAuditProgress = 0.02f,
                    batchAuditMessage = "Чтение firmware_batch_audit.json…",
                    error = null
                )
            )
        }

        val prevPatchesSnapshot = ext4PatchesByFile[viewer.imgFile.absolutePath] ?: emptyList()

        viewModelScope.launch {
            val app = getApplication<Application>()
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val jsonText = app.contentResolver.openInputStream(inputUri)?.use { stream ->
                        stream.bufferedReader(StandardCharsets.UTF_8).use { it.readText() }
                    } ?: error("Не удалось открыть выбранный JSON-файл")
                    val doc = BatchAuditEngine.parseBatchAuditJson(jsonText)
                    val importResult = BatchAuditEngine.applyBatchImportToExt4(
                        context = app,
                        imgFile = viewer.imgFile,
                        superblock = sb,
                        doc = doc
                    ) { fraction, message ->
                        _uiState.update { state ->
                            val cur = state.imgViewer ?: return@update state
                            state.copy(
                                imgViewer = cur.copy(
                                    batchAuditProgress = fraction,
                                    batchAuditMessage = message
                                )
                            )
                        }
                    }

                    val basePatches = (if (prevPatchesSnapshot.isNotEmpty()) {
                        prevPatchesSnapshot
                    } else {
                        loadPatchRecordsForImg(viewer.imgFile)
                    }).toMutableList()

                    for (patch in importResult.patches) {
                        val existingSame = basePatches.firstOrNull {
                            it.currentPath.equals(patch.originalPath, ignoreCase = true) ||
                                it.originalPath.equals(patch.originalPath, ignoreCase = true)
                        }
                        basePatches.removeAll {
                            it.currentPath.equals(patch.originalPath, ignoreCase = true) ||
                                it.originalPath.equals(patch.originalPath, ignoreCase = true)
                        }
                        if (existingSame != null && existingSame.isDisabled != patch.isDisabled &&
                            existingSame.originalPath.equals(patch.currentPath, ignoreCase = true)
                        ) {
                            // Вернули обратно в исходное состояние
                        } else {
                            basePatches.add(
                                Ext4PatchRecord(
                                    originalPath = existingSame?.originalPath ?: patch.originalPath,
                                    currentPath = patch.currentPath,
                                    isDisabled = patch.isDisabled,
                                    patchedByteOffset = patch.patchedByteOffset,
                                    summary = patch.summary
                                )
                            )
                        }
                    }
                    savePatchRecordsForImg(viewer.imgFile, basePatches)

                    val refreshedDirEntries = Ext4Engine.listDirectory(viewer.imgFile, sb, viewer.ext4CurrentPath)
                    val refreshedAllApks = if (viewer.allFoundApks.isNotEmpty()) {
                        Ext4Engine.findAllApks(viewer.imgFile, sb, includeBak = true)
                    } else {
                        null
                    }
                    Triple(importResult, basePatches, refreshedDirEntries to refreshedAllApks)
                }
            }

            res.onSuccess { (importResult, nextPatches, refreshedLists) ->
                ext4PatchesByFile[viewer.imgFile.absolutePath] = nextPatches
                val msg = "Импорт завершён: отключено ${importResult.disabledCount}, " +
                    "включено ${importResult.enabledCount}, переведено APK: ${importResult.translatedApkCount}"
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(
                            batchAuditBusy = false,
                            batchAuditProgress = null,
                            batchAuditMessage = null,
                            ext4Entries = refreshedLists.first,
                            allFoundApks = refreshedLists.second ?: cur.allFoundApks,
                            patchedEntries = nextPatches,
                            batchImportResult = importResult,
                            error = null
                        ),
                        logText = buildString {
                            appendLine(msg)
                            importResult.logLines.take(150).forEach { appendLine(it) }
                        }.trim(),
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка пакетного импорта: ${err.message}"
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(
                            batchAuditBusy = false,
                            batchAuditProgress = null,
                            batchAuditMessage = null,
                            error = msg
                        ),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun closeBatchImportResult() {
        _uiState.update { state ->
            val cur = state.imgViewer ?: return@update state
            state.copy(imgViewer = cur.copy(batchImportResult = null))
        }
    }

    fun openExt4Entry(entry: Ext4Entry) {
        val viewer = _uiState.value.imgViewer ?: return
        val sb = viewer.ext4Superblock ?: return
        if (viewer.isActionBusy) return

        when {
            entry.isDir -> navigateExt4Path(entry.fullPath)
            entry.isApkOrBak -> openApkFromExt4Entry(entry)
            entry.isBootAnimationZip -> {
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(
                            isActionBusy = true,
                            busyMessage = "Чтение ${entry.name}…"
                        )
                    )
                }
                viewModelScope.launch {
                    val app = getApplication<Application>()
                    val result = withContext(Dispatchers.IO) {
                        val tmpZip = File(File(app.cacheDir, "img_viewer").apply { mkdirs() }, "tmp_bootanim.zip")
                        try {
                            runCatching {
                                Ext4Engine.extractEntryToTempFile(viewer.imgFile, sb, entry, tmpZip)
                                val entries = ZipSectionReader.listEntriesFromPartFile(tmpZip)
                                val descEntry = entries.firstOrNull {
                                    it.fileName.equals("desc.txt", ignoreCase = true)
                                }
                                val descText = if (descEntry != null) {
                                    ZipSectionReader.readEntryPreview(
                                        sourceFile = tmpZip,
                                        baseOffset = 0L,
                                        sectionSize = tmpZip.length(),
                                        entry = descEntry
                                    ).textContent
                                } else {
                                    ""
                                }
                                ImgBootAnimationPreviewState(
                                    entry = entry,
                                    descText = descText,
                                    entries = entries
                                )
                            }
                        } finally {
                            runCatching { if (tmpZip.exists()) tmpZip.delete() }
                        }
                    }
                    result.onSuccess { animPrev ->
                        _uiState.update { state ->
                            val cur = state.imgViewer ?: return@update state
                            state.copy(
                                imgViewer = cur.copy(
                                    isActionBusy = false,
                                    busyMessage = null,
                                    bootAnimPreview = animPrev
                                )
                            )
                        }
                    }.onFailure { err ->
                        _uiState.update { state ->
                            val cur = state.imgViewer ?: return@update state
                            state.copy(
                                imgViewer = cur.copy(
                                    isActionBusy = false,
                                    busyMessage = null,
                                    error = "Ошибка чтения bootanimation.zip: ${err.message}"
                                )
                            )
                        }
                    }
                }
            }
            entry.isImageCandidate -> {
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(
                            isActionBusy = true,
                            busyMessage = "Декодирование ${entry.name}…"
                        )
                    )
                }
                viewModelScope.launch {
                    val result = withContext(Dispatchers.IO) {
                        runCatching {
                            Ext4Engine.decodeImagePreview(viewer.imgFile, sb, entry)
                        }
                    }
                    result.onSuccess { (w, h, bmp) ->
                        _uiState.update { state ->
                            val cur = state.imgViewer ?: return@update state
                            state.copy(
                                imgViewer = cur.copy(
                                    isActionBusy = false,
                                    busyMessage = null,
                                    imagePreview = ImgImagePreviewState(
                                        title = entry.name,
                                        width = w,
                                        height = h,
                                        bitmap = bmp,
                                        ext4Entry = entry
                                    )
                                )
                            )
                        }
                    }.onFailure { err ->
                        _uiState.update { state ->
                            val cur = state.imgViewer ?: return@update state
                            state.copy(
                                imgViewer = cur.copy(
                                    isActionBusy = false,
                                    busyMessage = null,
                                    error = "Не удалось открыть изображение: ${err.message}"
                                )
                            )
                        }
                    }
                }
            }
            else -> {
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(
                            isActionBusy = true,
                            busyMessage = "Чтение ${entry.name}…"
                        )
                    )
                }
                viewModelScope.launch {
                    val result = withContext(Dispatchers.IO) {
                        runCatching {
                            Ext4Engine.readTextLimited(viewer.imgFile, sb, entry)
                        }
                    }
                    result.onSuccess { (text, truncated) ->
                        _uiState.update { state ->
                            val cur = state.imgViewer ?: return@update state
                            state.copy(
                                imgViewer = cur.copy(
                                    isActionBusy = false,
                                    busyMessage = null,
                                    textPreview = ImgTextPreviewState(
                                        title = entry.fullPath,
                                        text = text,
                                        isTruncated = truncated
                                    )
                                )
                            )
                        }
                    }.onFailure { err ->
                        _uiState.update { state ->
                            val cur = state.imgViewer ?: return@update state
                            state.copy(
                                imgViewer = cur.copy(
                                    isActionBusy = false,
                                    busyMessage = null,
                                    error = "Ошибка чтения ${entry.name}: ${err.message}"
                                )
                            )
                        }
                    }
                }
            }
        }
    }

    fun openApkFromExt4Entry(entry: Ext4Entry) {
        val viewer = _uiState.value.imgViewer
        val deb = _uiState.value.debloater
        val climate = _uiState.value.climateFinder
        val mcuCan = _uiState.value.mcuCanFinder
        val imgFile = viewer?.imgFile ?: deb?.imgFile ?: climate?.imgFile ?: mcuCan?.imgFile ?: return
        val sb = viewer?.ext4Superblock ?: deb?.superblock ?: climate?.superblock ?: mcuCan?.superblock ?: return

        _uiState.update {
            it.copy(
                apkEditor = createApkEditorState(
                    isLoading = true,
                    busyMessage = "Потоковое извлечение ${entry.name} из EXT4…"
                )
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    ApkEngine.openApkFromExt4Entry(app, imgFile, sb, entry)
                }
            }
            result.onSuccess { session ->
                _uiState.update {
                    it.copy(
                        apkEditor = createApkEditorState(session = session, isLoading = false),
                        logText = "Открыт APK из EXT4 (${entry.fullPath}): ${session.passport.appName} (${session.passport.packageName})"
                    )
                }
            }.onFailure { err ->
                val msg = "Не удалось открыть APK из EXT4: ${err.message}"
                _uiState.update {
                    it.copy(
                        apkEditor = createApkEditorState(isLoading = false, error = msg),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun exportExt4EntryToUri(entry: Ext4Entry, outputUri: Uri) {
        val viewer = _uiState.value.imgViewer ?: return
        val sb = viewer.ext4Superblock ?: return
        _uiState.update { state ->
            val cur = state.imgViewer ?: return@update state
            state.copy(
                imgViewer = cur.copy(
                    isActionBusy = true,
                    busyMessage = "Экспорт ${entry.name}…"
                )
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    Ext4Engine.exportEntryToUri(app, viewer.imgFile, sb, entry, outputUri)
                }
            }
            result.onSuccess { bytes ->
                val msg = "Экспортирован ${entry.name} ($bytes байт)"
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(isActionBusy = false, busyMessage = null),
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка экспорта ${entry.name}: ${err.message}"
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(isActionBusy = false, busyMessage = null),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun closeImgTextPreview() {
        _uiState.update { state ->
            val cur = state.imgViewer ?: return@update state
            state.copy(imgViewer = cur.copy(textPreview = null))
        }
    }

    fun closeImgImagePreview() {
        _uiState.update { state ->
            val cur = state.imgViewer ?: return@update state
            state.copy(imgViewer = cur.copy(imagePreview = null))
        }
    }

    fun closeImgBootAnimPreview() {
        _uiState.update { state ->
            val cur = state.imgViewer ?: return@update state
            state.copy(imgViewer = cur.copy(bootAnimPreview = null))
        }
    }

    fun exportBootKernelToUri(outputUri: Uri) {
        val viewer = _uiState.value.imgViewer ?: return
        val header = viewer.bootHeader ?: return
        _uiState.update { state ->
            val cur = state.imgViewer ?: return@update state
            state.copy(
                imgViewer = cur.copy(isActionBusy = true, busyMessage = "Экспорт kernel.img…")
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    BootImgEngine.exportRangeToUri(
                        context = app,
                        bootImgFile = viewer.imgFile,
                        offset = header.kernelOffset,
                        size = header.kernelSize,
                        outputUri = outputUri,
                        label = "kernel"
                    )
                }
            }
            result.onSuccess { bytes ->
                val msg = "Kernel экспортирован ($bytes байт)"
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(isActionBusy = false, busyMessage = null),
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка экспорта kernel: ${err.message}"
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(isActionBusy = false, busyMessage = null),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun exportBootRamdiskToUri(outputUri: Uri) {
        val viewer = _uiState.value.imgViewer ?: return
        val header = viewer.bootHeader ?: return
        _uiState.update { state ->
            val cur = state.imgViewer ?: return@update state
            state.copy(
                imgViewer = cur.copy(isActionBusy = true, busyMessage = "Экспорт ramdisk.cpio.gz…")
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    BootImgEngine.exportRangeToUri(
                        context = app,
                        bootImgFile = viewer.imgFile,
                        offset = header.ramdiskOffset,
                        size = header.ramdiskSize,
                        outputUri = outputUri,
                        label = "ramdisk"
                    )
                }
            }
            result.onSuccess { bytes ->
                val msg = "Ramdisk экспортирован ($bytes байт)"
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(isActionBusy = false, busyMessage = null),
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка экспорта ramdisk: ${err.message}"
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(isActionBusy = false, busyMessage = null),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun loadBootRamdiskEntries() {
        val viewer = _uiState.value.imgViewer ?: return
        val header = viewer.bootHeader ?: return
        if (viewer.isActionBusy) return
        _uiState.update { state ->
            val cur = state.imgViewer ?: return@update state
            state.copy(
                imgViewer = cur.copy(
                    isActionBusy = true,
                    busyMessage = "Распаковка заголовков ramdisk (CPIO)…",
                    error = null
                )
            )
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    BootImgEngine.listRamdiskCpioEntries(viewer.imgFile, header)
                }
            }
            result.onSuccess { entries ->
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(
                            isActionBusy = false,
                            busyMessage = null,
                            ramdiskLoaded = true,
                            ramdiskEntries = entries,
                            error = null
                        ),
                        snackbarMessage = "Файлов в ramdisk: ${entries.size}"
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка чтения ramdisk: ${err.message}"
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(
                            isActionBusy = false,
                            busyMessage = null,
                            error = msg
                        ),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun openRamdiskEntry(entry: RamdiskCpioEntry) {
        val viewer = _uiState.value.imgViewer ?: return
        val header = viewer.bootHeader ?: return
        if (viewer.isActionBusy) return
        _uiState.update { state ->
            val cur = state.imgViewer ?: return@update state
            state.copy(
                imgViewer = cur.copy(isActionBusy = true, busyMessage = "Чтение ${entry.path}…")
            )
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    BootImgEngine.readRamdiskTextEntry(viewer.imgFile, header, entry.path)
                }
            }
            result.onSuccess { (text, truncated) ->
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(
                            isActionBusy = false,
                            busyMessage = null,
                            textPreview = ImgTextPreviewState(
                                title = entry.path,
                                text = text,
                                isTruncated = truncated
                            )
                        )
                    )
                }
            }.onFailure { err ->
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(
                            isActionBusy = false,
                            busyMessage = null,
                            error = "Ошибка чтения из ramdisk: ${err.message}"
                        )
                    )
                }
            }
        }
    }

    fun exportRamdiskEntryToUri(entry: RamdiskCpioEntry, outputUri: Uri) {
        val viewer = _uiState.value.imgViewer ?: return
        val header = viewer.bootHeader ?: return
        _uiState.update { state ->
            val cur = state.imgViewer ?: return@update state
            state.copy(
                imgViewer = cur.copy(isActionBusy = true, busyMessage = "Экспорт ${entry.displayName}…")
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    BootImgEngine.exportRamdiskEntryToUri(app, viewer.imgFile, header, entry.path, outputUri)
                }
            }
            result.onSuccess { bytes ->
                val msg = "Экспортирован ${entry.displayName} ($bytes байт)"
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(isActionBusy = false, busyMessage = null),
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка экспорта из ramdisk: ${err.message}"
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(isActionBusy = false, busyMessage = null),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun closeImgViewer() {
        _uiState.update { it.copy(imgViewer = null) }
    }

    // ==================== Автопоиск приложения климата (HVAC / A/C) ====================

    fun openClimateFinderFromExt4() {
        val viewer = _uiState.value.imgViewer
        val existingClimate = _uiState.value.climateFinder
        val imgFile = viewer?.imgFile ?: existingClimate?.imgFile ?: return
        val imgTitle = viewer?.title ?: existingClimate?.imgTitle ?: imgFile.name
        val sb = viewer?.ext4Superblock ?: existingClimate?.superblock ?: return
        if (viewer?.isActionBusy == true || viewer?.batchAuditBusy == true || existingClimate?.isScanning == true) return

        _uiState.update {
            it.copy(
                climateFinder = ClimateFinderState(
                    imgFile = imgFile,
                    imgTitle = imgTitle,
                    superblock = sb,
                    isScanning = true,
                    progress = null,
                    progressMessage = "Поиск компонентов климата во всех APK и .bak…"
                )
            )
        }

        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    ClimateAppFinderEngine.findClimateAppsInExt4(
                        context = app,
                        imgFile = imgFile,
                        superblock = sb,
                        imageName = imgTitle
                    ) { frac, msg, foundSoFar ->
                        _uiState.update { state ->
                            val cur = state.climateFinder ?: return@update state
                            state.copy(
                                climateFinder = cur.copy(
                                    progress = frac,
                                    progressMessage = msg,
                                    foundCountSoFar = foundSoFar
                                )
                            )
                        }
                    }
                }
            }

            result.onSuccess { summary ->
                val summaryText = if (summary.candidates.isNotEmpty()) {
                    "Автопоиск климата ($imgTitle): найдено кандидатов — ${summary.candidates.size} " +
                        "(лучший: ${summary.candidates.first().packageName})"
                } else {
                    "Автопоиск климата ($imgTitle): прямых совпадений HVAC не найдено (проверено ${summary.scannedApksCount} APK)"
                }
                _uiState.update { state ->
                    val cur = state.climateFinder ?: return@update state
                    state.copy(
                        climateFinder = cur.copy(
                            isScanning = false,
                            progress = null,
                            progressMessage = null,
                            foundCountSoFar = summary.candidates.size,
                            summary = summary,
                            error = null
                        ),
                        logText = ClimateAppFinderEngine.formatReportText(summary),
                        snackbarMessage = summaryText
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка автопоиска климата: ${err.message}"
                _uiState.update { state ->
                    val cur = state.climateFinder ?: return@update state
                    state.copy(
                        climateFinder = cur.copy(
                            isScanning = false,
                            progress = null,
                            progressMessage = null,
                            error = msg
                        ),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun closeClimateFinder() {
        _uiState.update { it.copy(climateFinder = null) }
    }

    // ==================== Автопроверка MCU / CAN / Vehicle ====================

    fun openMcuCanFinderFromExt4() {
        val viewer = _uiState.value.imgViewer
        val existing = _uiState.value.mcuCanFinder
        val imgFile = viewer?.imgFile ?: existing?.imgFile ?: return
        val imgTitle = viewer?.title ?: existing?.sourceTitle ?: imgFile.name
        val sb = viewer?.ext4Superblock ?: existing?.superblock ?: return
        if (viewer?.isActionBusy == true || viewer?.batchAuditBusy == true || existing?.isScanning == true) return

        _uiState.update {
            it.copy(
                mcuCanFinder = McuCanFinderState(
                    sourceTitle = imgTitle,
                    isContainerBinScan = false,
                    imgFile = imgFile,
                    superblock = sb,
                    isScanning = true,
                    progress = null,
                    progressMessage = "Проверка HAL, конфигов, init.rc и APK…"
                )
            )
        }

        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    McuCanFinderEngine.scanExt4ForMcuCan(
                        context = app,
                        imgFile = imgFile,
                        superblock = sb,
                        imageName = imgTitle
                    ) { frac, msg, foundSoFar ->
                        _uiState.update { state ->
                            val cur = state.mcuCanFinder ?: return@update state
                            state.copy(
                                mcuCanFinder = cur.copy(
                                    progress = frac,
                                    progressMessage = msg,
                                    foundCountSoFar = foundSoFar
                                )
                            )
                        }
                    }
                }
            }

            result.onSuccess { summary ->
                _uiState.update { state ->
                    val cur = state.mcuCanFinder ?: return@update state
                    state.copy(
                        mcuCanFinder = cur.copy(
                            isScanning = false,
                            progress = null,
                            progressMessage = null,
                            foundCountSoFar = summary.findings.size,
                            summary = summary,
                            error = null
                        ),
                        logText = McuCanFinderEngine.formatReportText(summary),
                        snackbarMessage = "${summary.verdictTitle} (найдено: ${summary.findings.size})"
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка проверки MCU/CAN: ${err.message}"
                _uiState.update { state ->
                    val cur = state.mcuCanFinder ?: return@update state
                    state.copy(
                        mcuCanFinder = cur.copy(
                            isScanning = false,
                            progress = null,
                            progressMessage = null,
                            error = msg
                        ),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun openMcuCanFinderFromBin() {
        val analysis = _uiState.value.analysis ?: return
        val parts = _uiState.value.parts
        val origFile = FirmwareEngine.originalBinaryFile(getApplication())
        if (!origFile.exists()) return
        if (_uiState.value.isBusy || _uiState.value.mcuCanFinder?.isScanning == true) return

        _uiState.update {
            it.copy(
                mcuCanFinder = McuCanFinderState(
                    sourceTitle = analysis.fileName.ifBlank { origFile.name },
                    isContainerBinScan = true,
                    isScanning = true,
                    progress = null,
                    progressMessage = "Сканирование секций DESA / ZIP / payload…"
                )
            )
        }

        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    McuCanFinderEngine.scanFirmwareBinForMcuCan(
                        originalFile = origFile,
                        parts = parts,
                        payloadInfo = analysis.payloadInfo
                    ) { frac, msg, foundSoFar ->
                        _uiState.update { state ->
                            val cur = state.mcuCanFinder ?: return@update state
                            state.copy(
                                mcuCanFinder = cur.copy(
                                    progress = frac,
                                    progressMessage = msg,
                                    foundCountSoFar = foundSoFar
                                )
                            )
                        }
                    }
                }
            }

            result.onSuccess { summary ->
                _uiState.update { state ->
                    val cur = state.mcuCanFinder ?: return@update state
                    state.copy(
                        mcuCanFinder = cur.copy(
                            isScanning = false,
                            progress = null,
                            progressMessage = null,
                            foundCountSoFar = summary.findings.size,
                            summary = summary,
                            error = null
                        ),
                        logText = McuCanFinderEngine.formatReportText(summary),
                        snackbarMessage = "${summary.verdictTitle} (объектов: ${summary.findings.size})"
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка проверки секций MCU/CAN: ${err.message}"
                _uiState.update { state ->
                    val cur = state.mcuCanFinder ?: return@update state
                    state.copy(
                        mcuCanFinder = cur.copy(
                            isScanning = false,
                            progress = null,
                            progressMessage = null,
                            error = msg
                        ),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun retryMcuCanFinder() {
        val cur = _uiState.value.mcuCanFinder ?: return
        if (cur.isContainerBinScan) openMcuCanFinderFromBin() else openMcuCanFinderFromExt4()
    }

    fun closeMcuCanFinder() {
        _uiState.update { it.copy(mcuCanFinder = null) }
    }

    // ==================== Аудит «Ассистенты» (ADAS / Климат / CAN / MCU) ====================

    fun openAssistantsFromExt4() {
        val viewer = _uiState.value.imgViewer ?: return
        val sb = viewer.ext4Superblock ?: return
        if (viewer.isActionBusy) return

        val app = getApplication<Application>()
        val existingReport = AssistantsAuditEngine.reportFile(app).takeIf { it.exists() }
        val sameImg = _uiState.value.assistantsAudit.targetImgFile?.absolutePath == viewer.imgFile.absolutePath

        _uiState.update { state ->
            state.copy(
                assistantsDialogOpen = true,
                assistantsAudit = if (sameImg) {
                    state.assistantsAudit.copy(
                        targetImgFile = viewer.imgFile,
                        targetImgTitle = viewer.title,
                        superblock = sb,
                        savedReportFile = state.assistantsAudit.savedReportFile ?: existingReport,
                        error = null
                    )
                } else {
                    AssistantsAuditState(
                        targetImgFile = viewer.imgFile,
                        targetImgTitle = viewer.title,
                        superblock = sb,
                        savedReportFile = existingReport
                    )
                }
            )
        }
        refreshAvailableExt4Images()
    }

    fun closeAssistantsDialog() {
        _uiState.update { it.copy(assistantsDialogOpen = false) }
    }

    fun refreshAvailableExt4Images() {
        val app = getApplication<Application>()
        viewModelScope.launch {
            val found = withContext(Dispatchers.IO) {
                val list = mutableListOf<File>()
                val imgDir = workspaceImgDir(app)
                val workDir = FirmwareEngine.workDir(app)
                val extraImgDirs = listOf(
                    imgDir,
                    File(workDir, "parts"),
                    File(workDir, "payload_extract"),
                    File(workDir, FullFirmwareUnpacker.UNPACKED_ALL_DIR_NAME)
                )
                extraImgDirs.forEach { dir ->
                    if (dir.exists() && dir.isDirectory) {
                        dir.walkTopDown()
                            .filter {
                                it.isFile && it.length() > 4096L &&
                                    (it.name.endsWith(".img", ignoreCase = true) ||
                                        it.name.endsWith(".bin", ignoreCase = true)) &&
                                    FirmwareEngine.classifyUnopenableAsExt4OrBootReason(it) == null &&
                                    Ext4Engine.isExt4Image(it)
                            }
                            .sortedByDescending { it.lastModified() }
                            .forEach { f ->
                                if (list.none { it.absolutePath == f.absolutePath }) {
                                    list.add(f)
                                }
                            }
                    }
                }

                val orig = FirmwareEngine.originalBinaryFile(app)
                if (orig.exists() && orig.length() > 4096L &&
                    FirmwareEngine.classifyUnopenableAsExt4OrBootReason(orig) == null &&
                    Ext4Engine.isExt4Image(orig)
                ) {
                    if (list.none { it.absolutePath == orig.absolutePath }) {
                        list.add(orig)
                    }
                }
                list
            }

            val viewer = _uiState.value.imgViewer
            val curAudit = _uiState.value.assistantsAudit
            val reportFile = AssistantsAuditEngine.reportFile(app).takeIf { it.exists() }

            if (curAudit.targetImgFile == null) {
                val preferredFile = viewer?.takeIf { it.ext4Superblock != null }?.imgFile ?: found.firstOrNull()
                if (preferredFile != null) {
                    val preferredTitle = viewer?.takeIf { it.imgFile.absolutePath == preferredFile.absolutePath }?.title
                        ?: if (preferredFile.name == "original.bin") {
                            _uiState.value.analysis?.fileName ?: preferredFile.name
                        } else {
                            preferredFile.name
                        }
                    val sb = viewer?.takeIf { it.imgFile.absolutePath == preferredFile.absolutePath }?.ext4Superblock
                        ?: withContext(Dispatchers.IO) { runCatching { Ext4Engine.parseSuperblock(preferredFile) }.getOrNull() }
                    _uiState.update { state ->
                        state.copy(
                            availableExt4Images = found,
                            assistantsAudit = state.assistantsAudit.copy(
                                targetImgFile = preferredFile,
                                targetImgTitle = preferredTitle,
                                superblock = sb,
                                savedReportFile = state.assistantsAudit.savedReportFile ?: reportFile
                            )
                        )
                    }
                    return@launch
                }
            }

            _uiState.update { state ->
                state.copy(
                    availableExt4Images = found,
                    assistantsAudit = state.assistantsAudit.copy(
                        savedReportFile = state.assistantsAudit.savedReportFile ?: reportFile
                    )
                )
            }
        }
    }

    fun selectAssistantsImageFile(file: File) {
        if (_uiState.value.assistantsAudit.isScanning) return
        viewModelScope.launch {
            val sbResult = withContext(Dispatchers.IO) {
                runCatching {
                    FirmwareEngine.classifyUnopenableAsExt4OrBootReason(file)?.let { error(it) }
                    if (!Ext4Engine.isExt4Image(file)) {
                        error("Файл ${file.name} не является EXT4-образом (system.img / vendor.img).")
                    }
                    Ext4Engine.parseSuperblock(file)
                }
            }
            sbResult.onSuccess { sb ->
                val title = if (file.name == "original.bin") {
                    _uiState.value.analysis?.fileName ?: file.name
                } else {
                    file.name
                }
                _uiState.update { state ->
                    state.copy(
                        assistantsAudit = state.assistantsAudit.copy(
                            targetImgFile = file,
                            targetImgTitle = title,
                            superblock = sb,
                            summary = null,
                            error = null
                        )
                    )
                }
            }.onFailure { err ->
                _uiState.update { state ->
                    state.copy(
                        assistantsAudit = state.assistantsAudit.copy(
                            error = err.message ?: "Ошибка чтения EXT4-образа"
                        )
                    )
                }
            }
        }
    }

    fun openAssistantsImageFromUri(uri: Uri) {
        if (_uiState.value.assistantsAudit.isScanning) return
        val app = getApplication<Application>()
        _uiState.update { state ->
            state.copy(
                assistantsAudit = state.assistantsAudit.copy(
                    isScanning = true,
                    progress = null,
                    progressMessage = "Чтение выбранного .img образа…",
                    error = null
                )
            )
        }
        viewModelScope.launch {
            val copyResult = withContext(Dispatchers.IO) {
                runCatching {
                    val displayName = FirmwareEngine.resolveDisplayName(app, uri)
                    val safeName = displayName.replace(Regex("[^a-zA-Z0-9._-]"), "_")
                        .ifBlank { "assistants_target.img" }
                    val imgDir = workspaceImgDir(app)
                    val destFile = File(imgDir, "standalone_$safeName")
                    if (destFile.exists()) destFile.delete()

                    val buffer = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)
                    val totalSize = runCatching {
                        app.contentResolver.openAssetFileDescriptor(uri, "r")?.use { it.length } ?: -1L
                    }.getOrDefault(-1L)

                    var copied = 0L
                    app.contentResolver.openInputStream(uri)?.use { input ->
                        destFile.outputStream().use { out ->
                            while (true) {
                                val r = input.read(buffer)
                                if (r <= 0) break
                                out.write(buffer, 0, r)
                                copied += r.toLong()
                                if (totalSize > 0L) {
                                    val frac = (copied.toFloat() / totalSize.toFloat()).coerceIn(0f, 1f)
                                    _uiState.update { st ->
                                        st.copy(
                                            assistantsAudit = st.assistantsAudit.copy(
                                                progress = frac,
                                                progressMessage = "Копирование $displayName (${(copied * 100 / totalSize)}%)…"
                                            )
                                        )
                                    }
                                }
                            }
                        }
                    } ?: error("Не удалось открыть выбранный файл")

                    FirmwareEngine.classifyUnopenableAsExt4OrBootReason(destFile)?.let { error(it) }
                    if (!Ext4Engine.isExt4Image(destFile)) {
                        error("Файл $displayName не является EXT4-образом (system.img / vendor.img).")
                    }
                    val sb = Ext4Engine.parseSuperblock(destFile)
                    Triple(destFile, displayName, sb)
                }
            }

            copyResult.onSuccess { (destFile, displayName, sb) ->
                _uiState.update { state ->
                    state.copy(
                        assistantsAudit = state.assistantsAudit.copy(
                            targetImgFile = destFile,
                            targetImgTitle = displayName,
                            superblock = sb,
                            isScanning = false,
                            progress = null,
                            progressMessage = null,
                            summary = null,
                            error = null
                        ),
                        snackbarMessage = "Образ $displayName готов к проверке ассистентов"
                    )
                }
                refreshAvailableExt4Images()
            }.onFailure { err ->
                val msg = err.message ?: "Ошибка открытия .img"
                _uiState.update { state ->
                    state.copy(
                        assistantsAudit = state.assistantsAudit.copy(
                            isScanning = false,
                            progress = null,
                            progressMessage = null,
                            error = msg
                        ),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun selectAssistantsCategory(category: AssistantCategory) {
        _uiState.update { state ->
            state.copy(
                assistantsAudit = state.assistantsAudit.copy(selectedCategory = category)
            )
        }
    }

    fun runAssistantsAudit() {
        val audit = _uiState.value.assistantsAudit
        val imgFile = audit.targetImgFile ?: return
        if (audit.isScanning) return
        val app = getApplication<Application>()

        _uiState.update { state ->
            state.copy(
                assistantsAudit = state.assistantsAudit.copy(
                    isScanning = true,
                    progress = null,
                    progressMessage = "Подготовка анализа ${audit.targetImgTitle.ifBlank { imgFile.name }}…",
                    matchesSoFar = 0,
                    error = null
                )
            )
        }

        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val sb = audit.superblock ?: Ext4Engine.parseSuperblock(imgFile)
                    val summary = AssistantsAuditEngine.scanExt4Image(
                        context = app,
                        imgFile = imgFile,
                        superblock = sb,
                        imageName = audit.targetImgTitle.ifBlank { imgFile.name }
                    ) { frac, msg, matchesSoFar ->
                        _uiState.update { st ->
                            st.copy(
                                assistantsAudit = st.assistantsAudit.copy(
                                    progress = frac,
                                    progressMessage = msg,
                                    matchesSoFar = matchesSoFar
                                )
                            )
                        }
                    }
                    sb to summary
                }
            }

            result.onSuccess { (sb, summary) ->
                val bestCategory = AssistantCategory.entries.firstOrNull {
                    (summary.categoryCounts[it] ?: 0) > 0
                } ?: AssistantCategory.ACC

                val logSummary = buildString {
                    appendLine("[OK] Аудит «Ассистенты» завершён: ${summary.imageName}")
                    appendLine("Просканировано APK: ${summary.scannedApksCount}, конфигов: ${summary.scannedConfigFilesCount}, всего совпадений: ${summary.totalMatches}")
                    AssistantCategory.entries.forEach { cat ->
                        appendLine("  • ${cat.code}: ${summary.categoryCounts[cat] ?: 0}")
                    }
                }.trim()

                _uiState.update { state ->
                    state.copy(
                        assistantsAudit = state.assistantsAudit.copy(
                            superblock = sb,
                            isScanning = false,
                            progress = null,
                            progressMessage = null,
                            matchesSoFar = summary.totalMatches,
                            selectedCategory = bestCategory,
                            summary = summary,
                            error = null
                        ),
                        logText = logSummary,
                        snackbarMessage = "Проверка завершена: найдено ${summary.totalMatches} совпадений"
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка аудита ассистентов: ${err.message}"
                _uiState.update { state ->
                    state.copy(
                        assistantsAudit = state.assistantsAudit.copy(
                            isScanning = false,
                            progress = null,
                            progressMessage = null,
                            error = msg
                        ),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun exportAssistantsReportToWorkspace() {
        val summary = _uiState.value.assistantsAudit.summary ?: return
        val app = getApplication<Application>()
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching { AssistantsAuditEngine.saveReportToWorkspace(app, summary) }
            }
            res.onSuccess { file ->
                _uiState.update { state ->
                    state.copy(
                        assistantsAudit = state.assistantsAudit.copy(savedReportFile = file),
                        snackbarMessage = "Сохранено: workspace/${file.name} (${file.length() / 1024} КБ)"
                    )
                }
            }.onFailure { err ->
                showMessage("Ошибка сохранения JSON: ${err.message}")
            }
        }
    }

    fun exportAssistantsReportCopyToUri(uri: Uri) {
        val summary = _uiState.value.assistantsAudit.summary ?: return
        val app = getApplication<Application>()
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val jsonText = AssistantsAuditEngine.serializeReportJson(summary)
                    app.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(jsonText.toByteArray(StandardCharsets.UTF_8))
                    } ?: error("Не удалось открыть файл для записи")
                }
            }
            res.onSuccess {
                showMessage("Отчёт assistants_report.json экспортирован")
            }.onFailure { err ->
                showMessage("Ошибка экспорта JSON: ${err.message}")
            }
        }
    }

    // ==================== Бинарный поиск по прошивке ====================

    fun openBinarySearch(preferredImgFile: File? = null, preferredTitle: String? = null) {
        _uiState.update {
            it.copy(
                assistantsDialogOpen = false,
                selectedTab = ToolTab.BINARY_SEARCH
            )
        }
        refreshBinarySearchTargets(preferredImgFile = preferredImgFile, preferredTitle = preferredTitle)
    }

    fun refreshBinarySearchTargets(preferredImgFile: File? = null, preferredTitle: String? = null) {
        val app = getApplication<Application>()
        viewModelScope.launch {
            val options = withContext(Dispatchers.IO) {
                val list = mutableListOf<BinarySearchTargetOption>()
                val origBin = FirmwareEngine.originalBinaryFile(app)
                val analysis = _uiState.value.analysis
                if (origBin.exists() && origBin.isFile && origBin.length() > 0L) {
                    val label = analysis?.fileName?.takeIf { it.isNotBlank() } ?: "original.bin"
                    list.add(
                        BinarySearchTargetOption(
                            key = "orig_bin",
                            label = label,
                            files = listOf(origBin),
                            isCurrentBin = true
                        )
                    )
                }

                // Все доступные EXT4/IMG образы из workspace/img
                workspaceImgDir(app).listFiles()
                    ?.filter { it.isFile && it.length() > 0L }
                    ?.sortedByDescending { it.lastModified() }
                    ?.forEach { img ->
                        if (list.none { it.files.any { f -> f.absolutePath == img.absolutePath } }) {
                            list.add(
                                BinarySearchTargetOption(
                                    key = "img_${img.name.hashCode()}",
                                    label = img.name,
                                    files = listOf(img),
                                    isCurrentBin = false
                                )
                            )
                        }
                    }

                // Распакованные файлы (workspace/parts/)
                val unpackedParts = File(FirmwareEngine.workDir(app), "parts").listFiles()
                    ?.filter { it.isFile && it.length() > 0L }
                    ?.sortedBy { it.name.lowercase(Locale.US) }
                    .orEmpty()
                if (unpackedParts.isNotEmpty()) {
                    list.add(
                        BinarySearchTargetOption(
                            key = "unpacked_parts",
                            label = "Распакованные секции (${unpackedParts.size})",
                            files = unpackedParts,
                            isCurrentBin = false
                        )
                    )
                }
                list
            }

            val reportFile = BinarySearchEngine.reportFile(app).takeIf { it.exists() }
            _uiState.update { state ->
                val cur = state.binarySearch
                val preferredOption = when {
                    preferredImgFile != null -> options.firstOrNull { opt ->
                        opt.files.any { it.absolutePath == preferredImgFile.absolutePath }
                    } ?: BinarySearchTargetOption(
                        key = "preferred_${preferredImgFile.name.hashCode()}",
                        label = preferredTitle?.ifBlank { preferredImgFile.name } ?: preferredImgFile.name,
                        files = listOf(preferredImgFile),
                        isCurrentBin = false
                    )
                    cur.selectedTargetFiles.isEmpty() -> options.firstOrNull()
                    else -> options.firstOrNull { it.key == cur.selectedTargetKey }
                }

                val mergedOptions = if (preferredOption != null && options.none { it.key == preferredOption.key }) {
                    listOf(preferredOption) + options
                } else {
                    options
                }

                val nextState = if (preferredOption != null && (preferredImgFile != null || cur.selectedTargetFiles.isEmpty())) {
                    cur.copy(
                        selectedTargetKey = preferredOption.key,
                        selectedTargetLabel = preferredOption.label,
                        selectedTargetFiles = preferredOption.files,
                        selectedIsCurrentBin = preferredOption.isCurrentBin,
                        savedReportFile = cur.savedReportFile ?: reportFile
                    )
                } else {
                    cur.copy(savedReportFile = cur.savedReportFile ?: reportFile)
                }

                state.copy(
                    availableBinarySearchTargets = mergedOptions,
                    binarySearch = nextState
                )
            }
        }
    }

    fun selectBinarySearchTarget(option: BinarySearchTargetOption) {
        if (_uiState.value.binarySearch.isSearching) return
        _uiState.update { state ->
            state.copy(
                binarySearch = state.binarySearch.copy(
                    selectedTargetKey = option.key,
                    selectedTargetLabel = option.label,
                    selectedTargetFiles = option.files,
                    selectedIsCurrentBin = option.isCurrentBin,
                    error = null
                )
            )
        }
    }

    fun openBinarySearchExternalFileFromUri(uri: Uri) {
        if (_uiState.value.binarySearch.isSearching) return
        val app = getApplication<Application>()
        _uiState.update { state ->
            state.copy(
                binarySearch = state.binarySearch.copy(
                    isSearching = true,
                    progress = null,
                    currentFileLabel = "Чтение выбранного файла в кэш…",
                    error = null
                )
            )
        }
        viewModelScope.launch {
            val copyResult = withContext(Dispatchers.IO) {
                runCatching {
                    val displayName = FirmwareEngine.resolveDisplayName(app, uri)
                    val safeName = displayName.replace(Regex("[^a-zA-Z0-9._-]"), "_")
                        .ifBlank { "search_target.bin" }
                    val dir = File(FirmwareEngine.workDir(app), "search_inputs").apply { mkdirs() }
                    val destFile = File(dir, safeName)
                    if (destFile.exists()) destFile.delete()

                    val buf = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)
                    val totalSize = runCatching {
                        app.contentResolver.openAssetFileDescriptor(uri, "r")?.use { it.length } ?: -1L
                    }.getOrDefault(-1L)

                    var copied = 0L
                    app.contentResolver.openInputStream(uri)?.use { input ->
                        destFile.outputStream().use { out ->
                            while (true) {
                                val r = input.read(buf)
                                if (r <= 0) break
                                out.write(buf, 0, r)
                                copied += r.toLong()
                                if (totalSize > 0L) {
                                    _uiState.update { st ->
                                        st.copy(
                                            binarySearch = st.binarySearch.copy(
                                                progress = (copied.toFloat() / totalSize.toFloat()).coerceIn(0f, 1f),
                                                readBytes = copied,
                                                totalBytes = totalSize,
                                                currentFileLabel = "Копирование $displayName…"
                                            )
                                        )
                                    }
                                }
                            }
                        }
                    } ?: error("Не удалось открыть выбранный файл")

                    BinarySearchTargetOption(
                        key = "external_${destFile.name.hashCode()}",
                        label = displayName,
                        files = listOf(destFile),
                        isCurrentBin = false
                    )
                }
            }

            copyResult.onSuccess { opt ->
                _uiState.update { state ->
                    val updatedList = (listOf(opt) + state.availableBinarySearchTargets.filter { it.key != opt.key })
                    state.copy(
                        availableBinarySearchTargets = updatedList,
                        binarySearch = state.binarySearch.copy(
                            selectedTargetKey = opt.key,
                            selectedTargetLabel = opt.label,
                            selectedTargetFiles = opt.files,
                            selectedIsCurrentBin = false,
                            isSearching = false,
                            progress = null,
                            readBytes = 0L,
                            totalBytes = 0L,
                            currentFileLabel = "",
                            error = null
                        ),
                        snackbarMessage = "Файл ${opt.label} выбран для бинарного поиска"
                    )
                }
            }.onFailure { err ->
                _uiState.update { state ->
                    state.copy(
                        binarySearch = state.binarySearch.copy(
                            isSearching = false,
                            progress = null,
                            error = err.message ?: "Ошибка чтения файла"
                        )
                    )
                }
            }
        }
    }

    fun updateBinarySearchQuery(query: String) {
        _uiState.update { state ->
            state.copy(binarySearch = state.binarySearch.copy(queryInput = query, error = null))
        }
    }

    fun applyBinarySearchPreset(preset: String) {
        val current = _uiState.value.binarySearch.queryInput.trim()
        val parts = BinarySearchEngine.parseQueries(current)
        val next = when {
            parts.isEmpty() -> preset
            parts.any { it.equals(preset, ignoreCase = true) } -> {
                parts.filterNot { it.equals(preset, ignoreCase = true) }.joinToString(", ")
            }
            else -> "$current, $preset"
        }
        updateBinarySearchQuery(next)
    }

    fun selectBinarySearchMode(mode: BinarySearchMode) {
        if (_uiState.value.binarySearch.isSearching) return
        _uiState.update { state ->
            state.copy(binarySearch = state.binarySearch.copy(mode = mode, error = null))
        }
    }

    fun startBinarySearch() {
        val bs = _uiState.value.binarySearch
        if (bs.isSearching) return
        val targets = bs.selectedTargetFiles
        if (targets.isEmpty()) {
            _uiState.update {
                it.copy(binarySearch = bs.copy(error = "Выберите файл (.bin / .img) для сканирования."))
            }
            return
        }
        if (BinarySearchEngine.parseQueries(bs.queryInput).isEmpty()) {
            _uiState.update {
                it.copy(binarySearch = bs.copy(error = "Введите хотя бы одну фразу для поиска."))
            }
            return
        }

        val app = getApplication<Application>()
        val descriptors = targets.map { file ->
            BinarySearchTargetDescriptor(
                file = file,
                displayTitle = if (bs.selectedIsCurrentBin) bs.selectedTargetLabel.ifBlank { file.name } else file.name,
                parts = if (bs.selectedIsCurrentBin) _uiState.value.parts else emptyList()
            )
        }

        _uiState.update { state ->
            state.copy(
                binarySearch = state.binarySearch.copy(
                    isSearching = true,
                    progress = 0f,
                    readBytes = 0L,
                    totalBytes = targets.sumOf { it.length() }.coerceAtLeast(1L),
                    currentFileLabel = bs.selectedTargetLabel,
                    matchesSoFar = 0,
                    error = null
                )
            )
        }

        binarySearchJob?.cancel()
        binarySearchJob = viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    BinarySearchEngine.search(
                        context = app,
                        targets = descriptors,
                        rawQueryInput = bs.queryInput,
                        mode = bs.mode
                    ) { frac, readBytes, totalBytes, currentFile, matchesCount ->
                        _uiState.update { st ->
                            st.copy(
                                binarySearch = st.binarySearch.copy(
                                    progress = frac,
                                    readBytes = readBytes,
                                    totalBytes = totalBytes,
                                    currentFileLabel = currentFile,
                                    matchesSoFar = matchesCount
                                )
                            )
                        }
                    }
                }
            }

            res.onSuccess { summary ->
                val logSummary = buildString {
                    appendLine("[OK] Бинарный поиск (${summary.mode.label}): ${summary.targetTitle}")
                    appendLine("Запросы: ${summary.queries.joinToString(", ")}")
                    appendLine("Найдено: ${summary.totalMatches}, файлов: ${summary.scannedFilesCount}, время: ${summary.durationMs} мс")
                }.trim()
                _uiState.update { state ->
                    state.copy(
                        binarySearch = state.binarySearch.copy(
                            isSearching = false,
                            progress = null,
                            currentFileLabel = "",
                            matchesSoFar = summary.totalMatches,
                            summary = summary,
                            error = null
                        ),
                        logText = logSummary,
                        snackbarMessage = "Поиск завершён: найдено ${summary.totalMatches} совпадений"
                    )
                }
            }.onFailure { err ->
                if (err is kotlinx.coroutines.CancellationException) {
                    _uiState.update { state ->
                        state.copy(
                            binarySearch = state.binarySearch.copy(
                                isSearching = false,
                                progress = null,
                                currentFileLabel = ""
                            ),
                            snackbarMessage = "Бинарный поиск остановлен"
                        )
                    }
                } else {
                    val msg = "Ошибка бинарного поиска: ${err.message}"
                    _uiState.update { state ->
                        state.copy(
                            binarySearch = state.binarySearch.copy(
                                isSearching = false,
                                progress = null,
                                currentFileLabel = "",
                                error = msg
                            ),
                            snackbarMessage = msg
                        )
                    }
                }
            }
        }
    }

    fun stopBinarySearch() {
        binarySearchJob?.cancel()
        binarySearchJob = null
    }

    fun exportBinarySearchReportToWorkspace() {
        val summary = _uiState.value.binarySearch.summary ?: return
        val app = getApplication<Application>()
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching { BinarySearchEngine.saveReportToWorkspace(app, summary) }
            }
            res.onSuccess { file ->
                _uiState.update { state ->
                    state.copy(
                        binarySearch = state.binarySearch.copy(savedReportFile = file),
                        snackbarMessage = "Сохранено: workspace/${file.name} (${file.length() / 1024} КБ)"
                    )
                }
            }.onFailure { err ->
                showMessage("Ошибка сохранения JSON: ${err.message}")
            }
        }
    }

    fun exportBinarySearchReportCopyToUri(uri: Uri) {
        val summary = _uiState.value.binarySearch.summary ?: return
        val app = getApplication<Application>()
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val json = BinarySearchEngine.serializeReportJson(summary)
                    app.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(json.toByteArray(StandardCharsets.UTF_8))
                    } ?: error("Не удалось открыть файл для записи")
                }
            }
            res.onSuccess {
                showMessage("Отчёт binary_search_report.json экспортирован")
            }.onFailure { err ->
                showMessage("Ошибка экспорта JSON: ${err.message}")
            }
        }
    }

    // ==================== Карта прошивки (.bin) ====================

    fun openFirmwareMap(preferredFile: File? = null, preferredTitle: String? = null) {
        _uiState.update { state ->
            state.copy(selectedTab = ToolTab.FIRMWARE_MAP)
        }
        refreshFirmwareMapTargets(preferredFile = preferredFile, preferredTitle = preferredTitle)
    }

    fun refreshFirmwareMapTargets(preferredFile: File? = null, preferredTitle: String? = null) {
        val app = getApplication<Application>()
        viewModelScope.launch {
            val options = withContext(Dispatchers.IO) {
                val list = mutableListOf<FirmwareMapTargetOption>()
                val origBin = FirmwareEngine.originalBinaryFile(app)
                val analysis = _uiState.value.analysis
                if (origBin.exists() && origBin.isFile && origBin.length() > 0L) {
                    val label = analysis?.fileName?.takeIf { it.isNotBlank() } ?: "original.bin"
                    list.add(
                        FirmwareMapTargetOption(
                            key = "orig_bin",
                            label = label,
                            file = origBin,
                            isCurrentBin = true
                        )
                    )
                }

                workspaceImgDir(app).listFiles()
                    ?.filter { it.isFile && it.length() > 0L }
                    ?.sortedByDescending { it.lastModified() }
                    ?.forEach { img ->
                        if (list.none { it.file.absolutePath == img.absolutePath }) {
                            list.add(
                                FirmwareMapTargetOption(
                                    key = "img_${img.name.hashCode()}",
                                    label = img.name,
                                    file = img,
                                    isCurrentBin = false
                                )
                            )
                        }
                    }

                File(FirmwareEngine.workDir(app), "parts").listFiles()
                    ?.filter { it.isFile && it.length() > 0L }
                    ?.sortedBy { it.name.lowercase(Locale.US) }
                    ?.forEach { pf ->
                        if (list.none { it.file.absolutePath == pf.absolutePath }) {
                            list.add(
                                FirmwareMapTargetOption(
                                    key = "part_${pf.name.hashCode()}",
                                    label = pf.name,
                                    file = pf,
                                    isCurrentBin = false
                                )
                            )
                        }
                    }

                list
            }

            val reportFile = FirmwareFullMapper.reportFile(app).takeIf { it.exists() }
            val unpackReport = FullFirmwareUnpacker.summaryFile(app).takeIf { it.exists() }
            val indexTxt = UsefulArtifactsCollector.indexTxtFile(app).takeIf { it.exists() }
            val indexJson = UsefulArtifactsCollector.indexJsonFile(app).takeIf { it.exists() }
            val devPkgTxt = TargetPackagesCollector.indexTxtFile(app).takeIf { it.exists() }
            val devPkgJson = TargetPackagesCollector.indexJsonFile(app).takeIf { it.exists() }
            _uiState.update { state ->
                val cur = state.firmwareMap
                val preferredOption = when {
                    preferredFile != null -> options.firstOrNull {
                        it.file.absolutePath == preferredFile.absolutePath
                    } ?: FirmwareMapTargetOption(
                        key = "preferred_${preferredFile.name.hashCode()}",
                        label = preferredTitle?.ifBlank { preferredFile.name } ?: preferredFile.name,
                        file = preferredFile,
                        isCurrentBin = false
                    )
                    cur.selectedTargetFile == null -> options.firstOrNull()
                    else -> options.firstOrNull { it.key == cur.selectedTargetKey }
                }

                val mergedOptions = if (preferredOption != null && options.none { it.key == preferredOption.key }) {
                    listOf(preferredOption) + options
                } else {
                    options
                }

                val nextState = if (preferredOption != null && (preferredFile != null || cur.selectedTargetFile == null)) {
                    cur.copy(
                        selectedTargetKey = preferredOption.key,
                        selectedTargetLabel = preferredOption.label,
                        selectedTargetFile = preferredOption.file,
                        selectedIsCurrentBin = preferredOption.isCurrentBin,
                        savedReportFile = cur.savedReportFile ?: reportFile,
                        unpackReportFile = cur.unpackReportFile ?: unpackReport,
                        artifactsIndexTxtFile = cur.artifactsIndexTxtFile ?: indexTxt,
                        artifactsIndexJsonFile = cur.artifactsIndexJsonFile ?: indexJson,
                        devPackagesIndexTxtFile = cur.devPackagesIndexTxtFile ?: devPkgTxt,
                        devPackagesIndexJsonFile = cur.devPackagesIndexJsonFile ?: devPkgJson
                    )
                } else {
                    cur.copy(
                        savedReportFile = cur.savedReportFile ?: reportFile,
                        unpackReportFile = cur.unpackReportFile ?: unpackReport,
                        artifactsIndexTxtFile = cur.artifactsIndexTxtFile ?: indexTxt,
                        artifactsIndexJsonFile = cur.artifactsIndexJsonFile ?: indexJson,
                        devPackagesIndexTxtFile = cur.devPackagesIndexTxtFile ?: devPkgTxt,
                        devPackagesIndexJsonFile = cur.devPackagesIndexJsonFile ?: devPkgJson
                    )
                }

                state.copy(
                    availableFirmwareMapTargets = mergedOptions,
                    firmwareMap = nextState
                )
            }
        }
    }

    fun selectFirmwareMapTarget(option: FirmwareMapTargetOption) {
        if (_uiState.value.firmwareMap.isScanning || _uiState.value.firmwareMap.isUnpackingAll) return
        _uiState.update { state ->
            state.copy(
                firmwareMap = state.firmwareMap.copy(
                    selectedTargetKey = option.key,
                    selectedTargetLabel = option.label,
                    selectedTargetFile = option.file,
                    selectedIsCurrentBin = option.isCurrentBin,
                    error = null,
                    unpackError = null
                )
            )
        }
    }

    fun openFirmwareMapExternalFileFromUri(uri: Uri) {
        if (_uiState.value.firmwareMap.isScanning || _uiState.value.firmwareMap.isUnpackingAll) return
        val app = getApplication<Application>()
        _uiState.update { state ->
            state.copy(
                firmwareMap = state.firmwareMap.copy(
                    isScanning = true,
                    progress = null,
                    currentStageLabel = "Копирование выбранного файла…",
                    error = null
                )
            )
        }
        viewModelScope.launch {
            val copyResult = withContext(Dispatchers.IO) {
                runCatching {
                    val displayName = FirmwareEngine.resolveDisplayName(app, uri)
                    val safeName = displayName.replace(Regex("[^a-zA-Z0-9._-]"), "_")
                        .ifBlank { "firmware_map_input.bin" }
                    val extDir = File(FirmwareEngine.workDir(app), "firmware_map_inputs").apply { mkdirs() }
                    val destFile = File(extDir, safeName)
                    val buf = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)
                    val totalSize = runCatching {
                        app.contentResolver.openAssetFileDescriptor(uri, "r")?.use { it.length } ?: -1L
                    }.getOrDefault(-1L)

                    var copied = 0L
                    app.contentResolver.openInputStream(uri)?.use { input ->
                        destFile.outputStream().use { out ->
                            while (true) {
                                val r = input.read(buf)
                                if (r <= 0) break
                                out.write(buf, 0, r)
                                copied += r.toLong()
                                if (totalSize > 0L) {
                                    _uiState.update { st ->
                                        st.copy(
                                            firmwareMap = st.firmwareMap.copy(
                                                progress = (copied.toFloat() / totalSize.toFloat()).coerceIn(0f, 1f),
                                                readBytes = copied,
                                                totalBytes = totalSize,
                                                currentStageLabel = "Копирование $displayName…"
                                            )
                                        )
                                    }
                                }
                            }
                        }
                    } ?: error("Не удалось открыть выбранный файл")

                    FirmwareMapTargetOption(
                        key = "external_${destFile.name.hashCode()}",
                        label = displayName,
                        file = destFile,
                        isCurrentBin = false
                    )
                }
            }

            copyResult.onSuccess { opt ->
                _uiState.update { state ->
                    val updatedList = listOf(opt) + state.availableFirmwareMapTargets.filter { it.key != opt.key }
                    state.copy(
                        availableFirmwareMapTargets = updatedList,
                        firmwareMap = state.firmwareMap.copy(
                            selectedTargetKey = opt.key,
                            selectedTargetLabel = opt.label,
                            selectedTargetFile = opt.file,
                            selectedIsCurrentBin = false,
                            isScanning = false,
                            progress = null,
                            readBytes = 0L,
                            totalBytes = 0L,
                            currentStageLabel = "",
                            error = null
                        ),
                        snackbarMessage = "Файл ${opt.label} выбран для построения карты"
                    )
                }
            }.onFailure { err ->
                _uiState.update { state ->
                    state.copy(
                        firmwareMap = state.firmwareMap.copy(
                            isScanning = false,
                            progress = null,
                            error = err.message ?: "Ошибка чтения файла"
                        )
                    )
                }
            }
        }
    }

    fun updateFirmwareMapFilterQuery(query: String) {
        _uiState.update { state ->
            state.copy(firmwareMap = state.firmwareMap.copy(filterQuery = query))
        }
    }

    fun toggleFirmwareMapOnlyVagHmi() {
        _uiState.update { state ->
            state.copy(firmwareMap = state.firmwareMap.copy(onlyVagHmi = !state.firmwareMap.onlyVagHmi))
        }
    }

    fun selectFirmwareMapTypeFilter(type: FirmwareDetectedType?) {
        _uiState.update { state ->
            state.copy(firmwareMap = state.firmwareMap.copy(selectedTypeFilter = type))
        }
    }

    fun startFirmwareMapScan() {
        val fm = _uiState.value.firmwareMap
        if (fm.isScanning || fm.isUnpackingAll) return
        val targetFile = fm.selectedTargetFile
        if (targetFile == null || !targetFile.exists()) {
            _uiState.update {
                it.copy(firmwareMap = fm.copy(error = "Выберите файл прошивки (.bin / .img) для разбора."))
            }
            return
        }

        val partsHint = if (fm.selectedIsCurrentBin) _uiState.value.parts else emptyList()
        val displayTitle = fm.selectedTargetLabel.ifBlank { targetFile.name }

        _uiState.update { state ->
            state.copy(
                firmwareMap = state.firmwareMap.copy(
                    isScanning = true,
                    progress = 0f,
                    readBytes = 0L,
                    totalBytes = targetFile.length().coerceAtLeast(1L),
                    currentStageLabel = "Подготовка разбора $displayTitle…",
                    error = null
                )
            )
        }

        firmwareMapJob?.cancel()
        firmwareMapJob = viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    FirmwareFullMapper.mapFirmwareFile(
                        file = targetFile,
                        displayName = displayTitle,
                        manifestPartsHint = partsHint
                    ) { frac, readBytes, totalBytes, stageLabel ->
                        _uiState.update { st ->
                            st.copy(
                                firmwareMap = st.firmwareMap.copy(
                                    progress = frac,
                                    readBytes = readBytes,
                                    totalBytes = totalBytes,
                                    currentStageLabel = stageLabel
                                )
                            )
                        }
                    }
                }
            }

            res.onSuccess { mapResult ->
                val logSummary = buildString {
                    appendLine("[OK] Карта прошивки: ${mapResult.fileName} (${mapResult.containerKind})")
                    appendLine("Частей: ${mapResult.totalPartsCount}, вложенных файлов: ${mapResult.totalNestedEntriesCount}, RAW-сигнатур: ${mapResult.totalRawSignaturesCount}, VAG/HMI: ${mapResult.totalVagHmiMatchesCount} (${mapResult.durationMs} мс)")
                }.trim()
                _uiState.update { state ->
                    state.copy(
                        firmwareMap = state.firmwareMap.copy(
                            isScanning = false,
                            progress = null,
                            currentStageLabel = "",
                            mapResult = mapResult,
                            error = null
                        ),
                        logText = logSummary,
                        snackbarMessage = "Карта построена: частей ${mapResult.totalPartsCount}, VAG/HMI: ${mapResult.totalVagHmiMatchesCount}"
                    )
                }
            }.onFailure { err ->
                if (err is kotlinx.coroutines.CancellationException) {
                    _uiState.update { state ->
                        state.copy(
                            firmwareMap = state.firmwareMap.copy(
                                isScanning = false,
                                progress = null,
                                currentStageLabel = ""
                            ),
                            snackbarMessage = "Разбор прошивки остановлен"
                        )
                    }
                } else {
                    val msg = "Ошибка разбора прошивки: ${err.message}"
                    _uiState.update { state ->
                        state.copy(
                            firmwareMap = state.firmwareMap.copy(
                                isScanning = false,
                                progress = null,
                                currentStageLabel = "",
                                error = msg
                            ),
                            snackbarMessage = msg
                        )
                    }
                }
            }
        }
    }

    fun stopFirmwareMapScan() {
        firmwareMapJob?.cancel()
        firmwareMapJob = null
    }

    fun exportFirmwareMapToWorkspace() {
        val mapResult = _uiState.value.firmwareMap.mapResult ?: return
        val app = getApplication<Application>()
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching { FirmwareFullMapper.saveMapToWorkspace(app, mapResult) }
            }
            res.onSuccess { file ->
                _uiState.update { state ->
                    state.copy(
                        firmwareMap = state.firmwareMap.copy(savedReportFile = file),
                        snackbarMessage = "Сохранено: workspace/${file.name} (${file.length() / 1024} КБ)"
                    )
                }
            }.onFailure { err ->
                showMessage("Ошибка сохранения карты JSON: ${err.message}")
            }
        }
    }

    fun exportFirmwareMapCopyToUri(uri: Uri) {
        val mapResult = _uiState.value.firmwareMap.mapResult ?: return
        val app = getApplication<Application>()
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val json = FirmwareFullMapper.serializeMapJson(mapResult)
                    app.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(json.toByteArray(StandardCharsets.UTF_8))
                    } ?: error("Не удалось открыть файл для записи")
                }
            }
            res.onSuccess {
                showMessage("Карта firmware_full_map.json экспортирована")
            }.onFailure { err ->
                showMessage("Ошибка экспорта JSON: ${err.message}")
            }
        }
    }

    fun startFullUnpack() {
        val fm = _uiState.value.firmwareMap
        if (fm.isScanning || fm.isUnpackingAll) return
        val targetFile = fm.selectedTargetFile
        if (targetFile == null || !targetFile.exists()) {
            _uiState.update {
                it.copy(firmwareMap = fm.copy(unpackError = "Выберите файл прошивки (.bin) для полной распаковки."))
            }
            return
        }

        val partsHint = if (fm.selectedIsCurrentBin) _uiState.value.parts else emptyList()
        val displayTitle = fm.selectedTargetLabel.ifBlank { targetFile.name }
        val app = getApplication<Application>()

        _uiState.update { state ->
            state.copy(
                firmwareMap = state.firmwareMap.copy(
                    isUnpackingAll = true,
                    unpackProgress = 0.01f,
                    unpackStageLabel = "Подготовка полной распаковки $displayTitle…",
                    unpackError = null
                )
            )
        }

        fullUnpackJob?.cancel()
        fullUnpackJob = viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    FullFirmwareUnpacker.unpackAndSummarize(
                        context = app,
                        sourceFile = targetFile,
                        displayName = displayTitle,
                        manifestPartsHint = partsHint
                    ) { frac, stageLabel ->
                        _uiState.update { st ->
                            st.copy(
                                firmwareMap = st.firmwareMap.copy(
                                    unpackProgress = frac,
                                    unpackStageLabel = stageLabel
                                )
                            )
                        }
                    }
                }
            }

            res.onSuccess { summary ->
                val reportFile = File(summary.reportFilePath).takeIf { it.exists() }
                    ?: FullFirmwareUnpacker.summaryFile(app).takeIf { it.exists() }
                val logSummary = buildString {
                    appendLine("[OK] Полная распаковка завершена: ${summary.sourceFileName} (${summary.durationMs} мс)")
                    appendLine("Частей: ${summary.parts.size}, разделов payload.bin: ${summary.payloadPartitions.size}, строк AUTOSAR: ${summary.autosarStrings.size}, EXT4-образов: ${summary.systemAndVendorHighlights.scannedExt4Images.size}")
                    appendLine("Папка: workspace/${FullFirmwareUnpacker.UNPACKED_ALL_DIR_NAME}/ • Отчёт: workspace/${FullFirmwareUnpacker.SUMMARY_FILE_NAME}")
                }.trim()
                _uiState.update { state ->
                    state.copy(
                        firmwareMap = state.firmwareMap.copy(
                            isUnpackingAll = false,
                            unpackProgress = null,
                            unpackStageLabel = "",
                            unpackSummary = summary,
                            unpackReportFile = reportFile,
                            unpackError = null
                        ),
                        logText = logSummary,
                        snackbarMessage = "Распаковано в unpacked_all/, отчёт full_unpack_summary.json готов"
                    )
                }
                refreshFirmwareMapTargets()
            }.onFailure { err ->
                if (err is kotlinx.coroutines.CancellationException) {
                    _uiState.update { state ->
                        state.copy(
                            firmwareMap = state.firmwareMap.copy(
                                isUnpackingAll = false,
                                unpackProgress = null,
                                unpackStageLabel = ""
                            ),
                            snackbarMessage = "Полная распаковка остановлена"
                        )
                    }
                } else {
                    val msg = "Ошибка полной распаковки: ${err.message}"
                    _uiState.update { state ->
                        state.copy(
                            firmwareMap = state.firmwareMap.copy(
                                isUnpackingAll = false,
                                unpackProgress = null,
                                unpackStageLabel = "",
                                unpackError = msg
                            ),
                            snackbarMessage = msg
                        )
                    }
                }
            }
        }
    }

    fun stopFullUnpack() {
        fullUnpackJob?.cancel()
        fullUnpackJob = null
    }

    fun exportFullUnpackSummaryCopyToUri(uri: Uri) {
        val fm = _uiState.value.firmwareMap
        val app = getApplication<Application>()
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val json = fm.unpackSummary?.let { FullFirmwareUnpacker.serializeSummaryJson(it) }
                        ?: fm.unpackReportFile?.takeIf { it.exists() }?.readText(StandardCharsets.UTF_8)
                        ?: FullFirmwareUnpacker.summaryFile(app).takeIf { it.exists() }?.readText(StandardCharsets.UTF_8)
                        ?: error("Файл full_unpack_summary.json ещё не создан")
                    app.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(json.toByteArray(StandardCharsets.UTF_8))
                    } ?: error("Не удалось открыть файл для записи")
                }
            }
            res.onSuccess {
                showMessage("Отчёт full_unpack_summary.json сохранён")
            }.onFailure { err ->
                showMessage("Ошибка сохранения full_unpack_summary.json: ${err.message}")
            }
        }
    }

    fun collectUsefulArtifacts() {
        val fm = _uiState.value.firmwareMap
        if (fm.isScanning || fm.isUnpackingAll || fm.isCollectingArtifacts) return
        val app = getApplication<Application>()
        val extraImgs = _uiState.value.availableExt4Images.filter { it.exists() && it.isFile }

        _uiState.update { state ->
            state.copy(
                firmwareMap = state.firmwareMap.copy(
                    isCollectingArtifacts = true,
                    artifactsCollectProgress = 0.02f,
                    artifactsCollectStageLabel = "Подготовка отбора полезных артефактов…",
                    artifactsError = null
                )
            )
        }

        collectArtifactsJob?.cancel()
        collectArtifactsJob = viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    UsefulArtifactsCollector.collectFromContext(
                        context = app,
                        additionalExt4Images = extraImgs
                    ) { frac, stage ->
                        _uiState.update { st ->
                            st.copy(
                                firmwareMap = st.firmwareMap.copy(
                                    artifactsCollectProgress = frac,
                                    artifactsCollectStageLabel = stage
                                )
                            )
                        }
                    }
                }
            }

            res.onSuccess { summary ->
                val txtFile = File(summary.indexTxtFilePath).takeIf { it.exists() }
                val jsonFile = File(summary.indexJsonFilePath).takeIf { it.exists() }
                val logSummary = buildString {
                    appendLine("[OK] Собраны полезные артефакты: ${summary.totalCopiedCount} файлов (${summary.durationMs} мс)")
                    appendLine("APK: ${summary.apksCount} | XML/конфиги: ${summary.xmlConfigsCount} | OEM права: ${summary.permissionsCount} | Отчёты: ${summary.reportsCount} | Прочее: ${summary.miscFirmwareCount}")
                    appendLine("Отфильтровано стокового шума: ${summary.skippedStockNoiseCount}, пропущено зашифрованных/нераспакованных: ${summary.skippedEncryptedOrUnextractedCount}")
                    appendLine("Папка: workspace/${UsefulArtifactsCollector.USEFUL_ARTIFACTS_DIR_NAME}/ (INDEX.txt, INDEX.json)")
                }.trim()
                _uiState.update { state ->
                    state.copy(
                        firmwareMap = state.firmwareMap.copy(
                            isCollectingArtifacts = false,
                            artifactsCollectProgress = null,
                            artifactsCollectStageLabel = "",
                            artifactsCollectionSummary = summary,
                            artifactsIndexTxtFile = txtFile,
                            artifactsIndexJsonFile = jsonFile,
                            artifactsError = null
                        ),
                        logText = logSummary,
                        snackbarMessage = "Собрано ${summary.totalCopiedCount} файлов в useful_artifacts/"
                    )
                }
            }.onFailure { err ->
                if (err is kotlinx.coroutines.CancellationException) {
                    _uiState.update { state ->
                        state.copy(
                            firmwareMap = state.firmwareMap.copy(
                                isCollectingArtifacts = false,
                                artifactsCollectProgress = null,
                                artifactsCollectStageLabel = ""
                            ),
                            snackbarMessage = "Сбор полезных файлов остановлен"
                        )
                    }
                } else {
                    val msg = "Ошибка сбора артефактов: ${err.message}"
                    _uiState.update { state ->
                        state.copy(
                            firmwareMap = state.firmwareMap.copy(
                                isCollectingArtifacts = false,
                                artifactsCollectProgress = null,
                                artifactsCollectStageLabel = "",
                                artifactsError = msg
                            ),
                            snackbarMessage = msg
                        )
                    }
                }
            }
        }
    }

    fun exportUsefulArtifactsIndexCopyToUri(uri: Uri, asJson: Boolean) {
        val fm = _uiState.value.firmwareMap
        val app = getApplication<Application>()
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val text = if (asJson) {
                        fm.artifactsCollectionSummary?.let { UsefulArtifactsCollector.serializeIndexJson(it) }
                            ?: fm.artifactsIndexJsonFile?.takeIf { it.exists() }?.readText(StandardCharsets.UTF_8)
                            ?: UsefulArtifactsCollector.indexJsonFile(app).takeIf { it.exists() }?.readText(StandardCharsets.UTF_8)
                            ?: error("Файл INDEX.json ещё не создан")
                    } else {
                        fm.artifactsCollectionSummary?.let { UsefulArtifactsCollector.serializeIndexTxt(it) }
                            ?: fm.artifactsIndexTxtFile?.takeIf { it.exists() }?.readText(StandardCharsets.UTF_8)
                            ?: UsefulArtifactsCollector.indexTxtFile(app).takeIf { it.exists() }?.readText(StandardCharsets.UTF_8)
                            ?: error("Файл INDEX.txt ещё не создан")
                    }
                    app.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(text.toByteArray(StandardCharsets.UTF_8))
                    } ?: error("Не удалось открыть файл для записи")
                }
            }
            res.onSuccess {
                showMessage(if (asJson) "INDEX.json сохранён" else "INDEX.txt сохранён")
            }.onFailure { err ->
                showMessage("Ошибка экспорта индекса: ${err.message}")
            }
        }
    }

    fun collectTargetDevPackages() {
        val fm = _uiState.value.firmwareMap
        if (fm.isScanning || fm.isUnpackingAll || fm.isCollectingArtifacts || fm.isCollectingDevPackages) return
        val app = getApplication<Application>()
        val extraImgs = _uiState.value.availableExt4Images.filter { it.exists() && it.isFile }

        _uiState.update { state ->
            state.copy(
                firmwareMap = state.firmwareMap.copy(
                    isCollectingDevPackages = true,
                    devPackagesCollectProgress = 0.02f,
                    devPackagesCollectStageLabel = "Поиск 7 целевых пакетов (APK + конфиги)…",
                    devPackagesError = null
                )
            )
        }

        collectDevPackagesJob?.cancel()
        collectDevPackagesJob = viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    TargetPackagesCollector.collectFromContext(
                        context = app,
                        additionalExt4Images = extraImgs
                    ) { frac, stage ->
                        _uiState.update { st ->
                            st.copy(
                                firmwareMap = st.firmwareMap.copy(
                                    devPackagesCollectProgress = frac,
                                    devPackagesCollectStageLabel = stage
                                )
                            )
                        }
                    }
                }
            }

            res.onSuccess { summary ->
                val txtFile = File(summary.indexTxtFilePath).takeIf { it.exists() }
                val jsonFile = File(summary.indexJsonFilePath).takeIf { it.exists() }
                val foundPkgCount = summary.packageStatuses.count { it.totalCount > 0 }
                val logSummary = buildString {
                    appendLine("[OK] Сбор 7 пакетов разработки завершён: ${summary.totalCopiedCount} файлов (${summary.durationMs} мс)")
                    appendLine("Пакетов найдено: $foundPkgCount/${summary.packageStatuses.size} | APK: ${summary.apksCount} | Конфиги: ${summary.configsCount}")
                    summary.packageStatuses.forEach { st ->
                        appendLine("  • ${st.packageId}: ${st.statusLabel}")
                    }
                    appendLine("Папка с путями: workspace/${TargetPackagesCollector.DEV_PACKAGES_DIR_NAME}/ (INDEX.txt, INDEX.json)")
                }.trim()
                _uiState.update { state ->
                    state.copy(
                        firmwareMap = state.firmwareMap.copy(
                            isCollectingDevPackages = false,
                            devPackagesCollectProgress = null,
                            devPackagesCollectStageLabel = "",
                            devPackagesSummary = summary,
                            devPackagesIndexTxtFile = txtFile,
                            devPackagesIndexJsonFile = jsonFile,
                            devPackagesError = null
                        ),
                        logText = logSummary,
                        snackbarMessage = "Собрано ${summary.totalCopiedCount} файлов ($foundPkgCount/7 пакетов) в dev_packages/"
                    )
                }
            }.onFailure { err ->
                if (err is kotlinx.coroutines.CancellationException) {
                    _uiState.update { state ->
                        state.copy(
                            firmwareMap = state.firmwareMap.copy(
                                isCollectingDevPackages = false,
                                devPackagesCollectProgress = null,
                                devPackagesCollectStageLabel = ""
                            ),
                            snackbarMessage = "Сбор пакетов разработки остановлен"
                        )
                    }
                } else {
                    val msg = "Ошибка сбора пакетов разработки: ${err.message}"
                    _uiState.update { state ->
                        state.copy(
                            firmwareMap = state.firmwareMap.copy(
                                isCollectingDevPackages = false,
                                devPackagesCollectProgress = null,
                                devPackagesCollectStageLabel = "",
                                devPackagesError = msg
                            ),
                            snackbarMessage = msg
                        )
                    }
                }
            }
        }
    }

    fun exportDevPackagesIndexCopyToUri(uri: Uri, asJson: Boolean) {
        val fm = _uiState.value.firmwareMap
        val app = getApplication<Application>()
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val text = if (asJson) {
                        fm.devPackagesSummary?.let { TargetPackagesCollector.serializeIndexJson(it) }
                            ?: fm.devPackagesIndexJsonFile?.takeIf { it.exists() }?.readText(StandardCharsets.UTF_8)
                            ?: TargetPackagesCollector.indexJsonFile(app).takeIf { it.exists() }?.readText(StandardCharsets.UTF_8)
                            ?: error("Файл INDEX.json ещё не создан")
                    } else {
                        fm.devPackagesSummary?.let { TargetPackagesCollector.serializeIndexTxt(it) }
                            ?: fm.devPackagesIndexTxtFile?.takeIf { it.exists() }?.readText(StandardCharsets.UTF_8)
                            ?: TargetPackagesCollector.indexTxtFile(app).takeIf { it.exists() }?.readText(StandardCharsets.UTF_8)
                            ?: error("Файл INDEX.txt ещё не создан")
                    }
                    app.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(text.toByteArray(StandardCharsets.UTF_8))
                    } ?: error("Не удалось открыть файл для записи")
                }
            }
            res.onSuccess {
                showMessage(if (asJson) "dev_packages/INDEX.json сохранён" else "dev_packages/INDEX.txt сохранён")
            }.onFailure { err ->
                showMessage("Ошибка экспорта индекса пакетов: ${err.message}")
            }
        }
    }

    fun exportDevPackagesZipToUri(uri: Uri) {
        val app = getApplication<Application>()
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val dir = TargetPackagesCollector.targetDir(app)
                    app.contentResolver.openOutputStream(uri)?.use { out ->
                        TargetPackagesCollector.exportDirectoryToZip(dir, out)
                    } ?: error("Не удалось открыть архив для записи")
                }
            }
            res.onSuccess { count ->
                showMessage("Экспортировано в ZIP: $count файлов с сохранением путей")
            }.onFailure { err ->
                showMessage("Ошибка экспорта ZIP: ${err.message}")
            }
        }
    }

    // ==================== Вкладка «Макс» (Полный VAG / Драйверы / Подписи) ====================

    fun refreshMaxTargets() {
        refreshAvailableExt4Images()
        val app = getApplication<Application>()
        viewModelScope.launch {
            val (txt, json, dir) = withContext(Dispatchers.IO) {
                Triple(
                    MaxVagAnalysisEngine.indexTxtFile(app).takeIf { it.exists() },
                    MaxVagAnalysisEngine.indexJsonFile(app).takeIf { it.exists() },
                    MaxVagAnalysisEngine.collectedFilesDir(app).takeIf { it.exists() && it.isDirectory }
                )
            }
            _uiState.update { st ->
                st.copy(
                    maxAnalysis = st.maxAnalysis.copy(
                        indexTxtFile = st.maxAnalysis.indexTxtFile ?: txt,
                        indexJsonFile = st.maxAnalysis.indexJsonFile ?: json,
                        collectedDir = st.maxAnalysis.collectedDir ?: dir
                    )
                )
            }
        }
    }

    fun selectMaxCategory(tab: MaxCategoryTab) {
        _uiState.update { state ->
            state.copy(maxAnalysis = state.maxAnalysis.copy(selectedTab = tab))
        }
    }

    fun updateMaxSearchQuery(query: String) {
        _uiState.update { state ->
            state.copy(maxAnalysis = state.maxAnalysis.copy(searchQuery = query))
        }
    }

    fun toggleMaxCarSettingsFilter() {
        _uiState.update { state ->
            val nextOnly = !state.maxAnalysis.onlyCarSettingsFilter
            val nextTab = if (nextOnly &&
                state.maxAnalysis.selectedTab != MaxCategoryTab.APPS &&
                state.maxAnalysis.selectedTab != MaxCategoryTab.ALL_AND_RELATIONS &&
                state.maxAnalysis.selectedTab != MaxCategoryTab.LOGIC_DEX
            ) {
                MaxCategoryTab.APPS
            } else {
                state.maxAnalysis.selectedTab
            }
            state.copy(
                maxAnalysis = state.maxAnalysis.copy(
                    onlyCarSettingsFilter = nextOnly,
                    selectedTab = nextTab
                )
            )
        }
    }

    fun openMaxAppPassport(appFinding: MaxAppFinding) {
        val text = CarAppLaunchEngine.buildFiveSectionTechnicalReport(appFinding)
        _uiState.update { state ->
            state.copy(
                maxAnalysis = state.maxAnalysis.copy(
                    activePassportApp = appFinding,
                    activePassportText = text
                )
            )
        }
    }

    fun dismissMaxAppPassport() {
        _uiState.update { state ->
            state.copy(
                maxAnalysis = state.maxAnalysis.copy(
                    activePassportApp = null,
                    activePassportText = null
                )
            )
        }
    }

    fun prepareMaxSandboxApk(appFinding: MaxAppFinding) {
        if (appFinding.artifactKind.equals("JAR", ignoreCase = true)) {
            showMessage("JAR не является устанавливаемым APK — выберите APK из списка.")
            return
        }
        if (_uiState.value.maxAnalysis.isPreparingSandbox) return
        val app = getApplication<Application>()
        val extraImgs = buildList {
            addAll(_uiState.value.availableExt4Images)
            _uiState.value.imgViewer?.imgFile?.let { add(it) }
            workspaceImgDir(app).listFiles()?.filter { it.isFile && it.length() > 0L }?.let { addAll(it) }
        }.distinctBy { it.absolutePath }

        _uiState.update { state ->
            state.copy(
                maxAnalysis = state.maxAnalysis.copy(
                    isPreparingSandbox = true,
                    sandboxTargetPackage = appFinding.packageName,
                    sandboxResult = null,
                    sandboxError = null
                )
            )
        }

        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val workDir = FirmwareEngine.workDir(app)
                    val sandboxDir = File(MaxVagAnalysisEngine.maxAnalysisDir(app), "sandbox_apks").apply { mkdirs() }
                    val safePkg = appFinding.packageName.replace(Regex("[^a-zA-Z0-9._-]"), "_")
                        .ifBlank { "car_app" }
                    val extractedRaw = File(sandboxDir, "${safePkg}_raw_tmp.apk")
                    val outSandboxApk = File(sandboxDir, "${safePkg}_sandbox.apk")
                    val keyDir = File(app.filesDir, "apk_signing_keys").apply { mkdirs() }
                    try {
                        val extracted = MaxVagAnalysisEngine.extractAppArchiveToFile(
                            workDir = workDir,
                            additionalImages = extraImgs,
                            app = appFinding,
                            destFile = extractedRaw
                        )
                        require(extracted && extractedRaw.exists() && extractedRaw.length() > 22L) {
                            "Не удалось извлечь исходный APK (${appFinding.partition}:${appFinding.fullPath})"
                        }
                        CarAppLaunchEngine.prepareSandboxApk(
                            sourceApkFile = extractedRaw,
                            outApkFile = outSandboxApk,
                            keyDir = keyDir,
                            app = appFinding
                        )
                    } finally {
                        if (extractedRaw.exists()) runCatching { extractedRaw.delete() }
                    }
                }
            }

            res.onSuccess { sandbox ->
                _uiState.update { state ->
                    state.copy(
                        maxAnalysis = state.maxAnalysis.copy(
                            isPreparingSandbox = false,
                            sandboxTargetPackage = null,
                            sandboxResult = sandbox,
                            sandboxError = null
                        ),
                        logText = buildString {
                            appendLine("[SANDBOX APK ГОТОВ] ${sandbox.packageName} -> ${sandbox.outputApkFile.name}")
                            sandbox.appliedPatches.forEach { appendLine("  • $it") }
                            appendLine("  Команда установки: ${sandbox.adbInstallCommand}")
                            sandbox.adbLaunchCommands.drop(1).forEach { appendLine("  Запуск: $it") }
                        }.trim(),
                        snackbarMessage = "Sandbox APK собран и подписан: ${sandbox.outputApkFile.name}"
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка сборки Sandbox APK: ${err.message}"
                _uiState.update { state ->
                    state.copy(
                        maxAnalysis = state.maxAnalysis.copy(
                            isPreparingSandbox = false,
                            sandboxTargetPackage = null,
                            sandboxError = msg
                        ),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun dismissMaxSandboxDialog() {
        _uiState.update { state ->
            state.copy(
                maxAnalysis = state.maxAnalysis.copy(
                    sandboxResult = null,
                    sandboxError = null
                )
            )
        }
    }

    fun exportMaxSandboxApkToUri(uri: Uri) {
        val sandbox = _uiState.value.maxAnalysis.sandboxResult ?: return
        val app = getApplication<Application>()
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    require(sandbox.outputApkFile.exists()) { "Файл ${sandbox.outputApkFile.name} не найден" }
                    app.contentResolver.openOutputStream(uri)?.use { out ->
                        sandbox.outputApkFile.inputStream().use { inp -> inp.copyTo(out) }
                    } ?: error("Не удалось открыть URI для записи APK")
                }
            }
            res.onSuccess {
                showMessage("Sandbox APK сохранён: ${sandbox.outputApkFile.name}")
            }.onFailure { err ->
                showMessage("Ошибка сохранения Sandbox APK: ${err.message}")
            }
        }
    }

    private fun currentKnownChainApps(): List<MaxAppFinding> {
        return (_uiState.value.maxAnalysis.report?.appFindings.orEmpty() + chainSessionAppsCache.values)
            .distinctBy { it.packageName.lowercase(Locale.US) }
    }

    private fun activeExt4Source(): Pair<File, Ext4Superblock>? {
        val st = _uiState.value
        st.imgViewer?.let { v -> v.ext4Superblock?.let { sb -> return v.imgFile to sb } }
        st.climateFinder?.let { c -> return c.imgFile to c.superblock }
        st.debloater?.let { d -> return d.imgFile to d.superblock }
        st.mcuCanFinder?.let { m -> m.imgFile?.let { f -> m.superblock?.let { sb -> return f to sb } } }
        return null
    }

    private fun buildMaxAppFindingFromLocalApk(
        apkFile: File,
        partition: String,
        fullPath: String,
        scratchDir: File
    ): MaxAppFinding {
        val manifestBytes = runCatching {
            ZipFile(apkFile).use { zip ->
                zip.getEntry("AndroidManifest.xml")?.let { ze -> zip.getInputStream(ze).use { it.readBytes() } }
            }
        }.getOrNull()
        val manifest = manifestBytes?.let { MaxApkDeepParser.parseFullManifest(it) }
        val dexSignals = runCatching { MaxApkDeepParser.analyzeDexArchive(apkFile, scratchDir) }
            .getOrElse { com.example.fwtool.DexDeepSignals() }
        val uiResources = runCatching { MaxApkDeepParser.extractUiResourceSummary(apkFile) }
            .getOrElse { com.example.fwtool.ApkUiResourceSummary() }
        val certs = runCatching { MaxApkDeepParser.extractCertificates(apkFile) }.getOrElse { emptyList() }
        val pkgName = manifest?.packageName?.takeIf { it.isNotBlank() }
            ?: dexSignals.matchedPackageDescriptors.firstOrNull()
            ?: fullPath.substringAfterLast('/').removeSuffix(".apk").removeSuffix(".bak")
        val carSettingsClass = CarAppLaunchEngine.classifyCarSettings(
            packageName = pkgName,
            fullPath = fullPath,
            manifest = manifest,
            dexSignals = dexSignals,
            uiResources = uiResources
        )
        return MaxAppFinding(
            artifactKind = "APK",
            partition = partition,
            fullPath = fullPath,
            sizeBytes = apkFile.length(),
            packageName = pkgName,
            versionName = manifest?.versionName ?: "—",
            versionCode = manifest?.versionCode,
            sharedUserId = manifest?.sharedUserId,
            appLabel = manifest?.appLabel,
            matchedKeywords = carSettingsClass.categories.ifEmpty { listOf("apk") },
            activities = manifest?.activities.orEmpty(),
            services = manifest?.services.orEmpty(),
            receivers = manifest?.receivers.orEmpty(),
            providers = manifest?.providers.orEmpty(),
            metaData = manifest?.metaData.orEmpty(),
            usesPermissions = manifest?.usesPermissions.orEmpty(),
            declaredPermissions = manifest?.declaredPermissions.orEmpty(),
            manifestIntentActions = manifest?.intentActions.orEmpty(),
            certificates = certs,
            dexSignals = dexSignals,
            minSdk = manifest?.minSdk,
            targetSdk = manifest?.targetSdk,
            usesLibraries = manifest?.usesLibraries.orEmpty(),
            isCarSettingsApp = carSettingsClass.isCarSettingsApp,
            carSettingsScore = carSettingsClass.score,
            carSettingsCategories = carSettingsClass.categories,
            carSettingsReasons = carSettingsClass.reasons,
            uiLayouts = uiResources.layoutFiles,
            uiDialogsAndOverlays = uiResources.dialogAndOverlayLayouts,
            uiCarStrings = uiResources.carSettingsUiStrings
        )
    }

    fun launchChainFromExt4Entry(entry: Ext4Entry) {
        if (!entry.isApkOrBak) {
            showMessage("Выберите APK-файл для запуска по цепочке")
            return
        }
        val source = activeExt4Source() ?: run {
            showMessage("Не открыт EXT4-образ для извлечения ${entry.name}")
            return
        }
        val existingMatch = currentKnownChainApps().firstOrNull {
            !it.artifactKind.equals("JAR", ignoreCase = true) &&
                it.fullPath.equals(entry.fullPath, ignoreCase = true)
        }
        if (existingMatch != null) {
            launchMaxApkChainInApp(existingMatch)
            return
        }
        if (_uiState.value.maxAnalysis.isLoadingChainRunner) return
        val app = getApplication<Application>()
        _uiState.update { state ->
            state.copy(
                maxAnalysis = state.maxAnalysis.copy(
                    isLoadingChainRunner = true,
                    chainRunnerTargetPackage = entry.name,
                    chainRunnerError = null
                )
            )
        }
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val chainCacheDir = File(app.cacheDir, "chain_runner").apply { mkdirs() }
                    val scratchDir = File(app.cacheDir, "chain_scratch").apply { mkdirs() }
                    val safeName = entry.name.replace(Regex("[^a-zA-Z0-9._-]"), "_").ifBlank { "ext4_app.apk" }
                    val cachedApk = File(chainCacheDir, "ext4_${safeName}_${entry.size}.apk")
                    if (!cachedApk.exists() || cachedApk.length() <= 22L) {
                        Ext4Engine.extractEntryToTempFile(source.first, source.second, entry, cachedApk)
                    } else {
                        runCatching { cachedApk.setLastModified(System.currentTimeMillis()) }
                    }
                    require(cachedApk.exists() && cachedApk.length() > 22L) {
                        "Не удалось извлечь ${entry.fullPath} из ${source.first.name}"
                    }
                    val finding = buildMaxAppFindingFromLocalApk(
                        apkFile = cachedApk,
                        partition = source.first.nameWithoutExtension,
                        fullPath = entry.fullPath,
                        scratchDir = scratchDir
                    )
                    chainSessionAppsCache[finding.packageName.lowercase(Locale.US)] = finding
                    val allApps = (_uiState.value.maxAnalysis.report?.appFindings.orEmpty() + chainSessionAppsCache.values)
                        .distinctBy { it.packageName.lowercase(Locale.US) }
                    ApkChainRunnerEngine.buildChainSession(
                        apkFile = cachedApk,
                        appFinding = finding,
                        allFirmwareApps = allApps
                    )
                }
            }
            res.onSuccess { session ->
                _uiState.update { state ->
                    state.copy(
                        maxAnalysis = state.maxAnalysis.copy(
                            isLoadingChainRunner = false,
                            chainRunnerTargetPackage = null,
                            chainRunnerSession = session,
                            chainRunnerError = null
                        ),
                        logText = "[CHAIN LAUNCH EXT4] «${session.appTitle}» (${session.appFinding.packageName}) — разделов: ${session.nodes.size}"
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка запуска ${entry.name}: ${err.message}"
                _uiState.update { state ->
                    state.copy(
                        maxAnalysis = state.maxAnalysis.copy(
                            isLoadingChainRunner = false,
                            chainRunnerTargetPackage = null,
                            chainRunnerError = msg
                        ),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun launchChainFromAssistantMatch(entry: AssistantMatchEntry) {
        if (entry.sourceType == AssistantSourceType.PROP_ETC) {
            showMessage("Этот результат относится к системному конфигу, а не к APK")
            return
        }
        val pkgOrPath = entry.packageOrPath.trim()
        val known = currentKnownChainApps()
        val directMatch = known.firstOrNull { app ->
            !app.artifactKind.equals("JAR", ignoreCase = true) && (
                app.packageName.equals(pkgOrPath, ignoreCase = true) ||
                    app.fullPath.equals(pkgOrPath, ignoreCase = true) ||
                    pkgOrPath.contains(app.packageName, ignoreCase = true)
                )
        }
        if (directMatch != null) {
            launchMaxApkChainInApp(directMatch)
            return
        }
        if (_uiState.value.maxAnalysis.isLoadingChainRunner) return
        val app = getApplication<Application>()
        val targetImg = _uiState.value.assistantsAudit.targetImgFile
            ?: activeExt4Source()?.first
            ?: _uiState.value.availableExt4Images.firstOrNull { it.exists() && it.isFile }
        if (targetImg == null) {
            showMessage("Не найден образ EXT4 для открытия $pkgOrPath")
            return
        }
        _uiState.update { state ->
            state.copy(
                maxAnalysis = state.maxAnalysis.copy(
                    isLoadingChainRunner = true,
                    chainRunnerTargetPackage = pkgOrPath,
                    chainRunnerError = null
                )
            )
        }
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val sb = _uiState.value.imgViewer?.ext4Superblock?.takeIf {
                        _uiState.value.imgViewer?.imgFile?.absolutePath == targetImg.absolutePath
                    } ?: Ext4Engine.readSuperblock(targetImg)
                    val allApks = Ext4Engine.findAllApks(targetImg, sb, includeBak = false)
                    val chainCacheDir = File(app.cacheDir, "chain_runner").apply { mkdirs() }
                    val scratchDir = File(app.cacheDir, "chain_scratch").apply { mkdirs() }
                    val matchedEntry = resolveExt4ApkForPackageHint(targetImg, sb, allApks, pkgOrPath, chainCacheDir)
                        ?: error("APK для «$pkgOrPath» не найден в ${targetImg.name}")
                    val safeName = matchedEntry.name.replace(Regex("[^a-zA-Z0-9._-]"), "_").ifBlank { "assistant_app.apk" }
                    val cachedApk = File(chainCacheDir, "ext4_${safeName}_${matchedEntry.size}.apk")
                    if (!cachedApk.exists() || cachedApk.length() <= 22L) {
                        Ext4Engine.extractEntryToTempFile(targetImg, sb, matchedEntry, cachedApk)
                    }
                    val finding = buildMaxAppFindingFromLocalApk(
                        apkFile = cachedApk,
                        partition = targetImg.nameWithoutExtension,
                        fullPath = matchedEntry.fullPath,
                        scratchDir = scratchDir
                    )
                    chainSessionAppsCache[finding.packageName.lowercase(Locale.US)] = finding
                    ApkChainRunnerEngine.buildChainSession(
                        apkFile = cachedApk,
                        appFinding = finding,
                        allFirmwareApps = (_uiState.value.maxAnalysis.report?.appFindings.orEmpty() + chainSessionAppsCache.values)
                            .distinctBy { it.packageName.lowercase(Locale.US) }
                    )
                }
            }
            res.onSuccess { session ->
                _uiState.update { state ->
                    state.copy(
                        maxAnalysis = state.maxAnalysis.copy(
                            isLoadingChainRunner = false,
                            chainRunnerTargetPackage = null,
                            chainRunnerSession = session,
                            chainRunnerError = null
                        ),
                        logText = "[CHAIN LAUNCH ASSISTANTS] «${session.appTitle}» (${session.appFinding.packageName})"
                    )
                }
            }.onFailure { err ->
                val msg = "Не удалось открыть APK для ассистента: ${err.message}"
                _uiState.update { state ->
                    state.copy(
                        maxAnalysis = state.maxAnalysis.copy(
                            isLoadingChainRunner = false,
                            chainRunnerTargetPackage = null,
                            chainRunnerError = msg
                        ),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    private fun resolveExt4ApkForPackageHint(
        imgFile: File,
        sb: Ext4Superblock,
        apks: List<Ext4Entry>,
        pkgOrPath: String,
        tmpDir: File
    ): Ext4Entry? {
        val cleanHint = pkgOrPath.substringBefore(':').trim()
        val shortTail = cleanHint.substringAfterLast('.')
        // 1. Точное совпадение пути или имени файла
        apks.firstOrNull { it.fullPath.equals(cleanHint, ignoreCase = true) }?.let { return it }
        val scored = apks.sortedByDescending { e ->
            val pLow = e.fullPath.lowercase(Locale.US)
            val cLow = cleanHint.lowercase(Locale.US)
            val sLow = shortTail.lowercase(Locale.US)
            when {
                pLow.contains(cLow) -> 10
                sLow.length >= 4 && pLow.contains(sLow) -> 5
                else -> 0
            }
        }
        if (scored.firstOrNull()?.let {
                it.fullPath.contains(cleanHint, ignoreCase = true) ||
                    (shortTail.length >= 4 && it.fullPath.contains(shortTail, ignoreCase = true))
            } == true
        ) {
            // Быстрая проверка манифеста только для топ-кандидатов
            for (cand in scored.take(6)) {
                val tmp = File(tmpDir, "probe_${cand.inode}_${cand.size}.apk")
                val pkg = runCatching {
                    if (!tmp.exists() || tmp.length() <= 22L) {
                        Ext4Engine.extractEntryToTempFile(imgFile, sb, cand, tmp)
                    }
                    ZipFile(tmp).use { z ->
                        z.getEntry("AndroidManifest.xml")?.let { ze ->
                            MaxApkDeepParser.parseFullManifest(z.getInputStream(ze).readBytes())?.packageName
                        }
                    }
                }.getOrNull()
                if (pkg.equals(cleanHint, ignoreCase = true)) return cand
            }
            return scored.first()
        }
        // 2. Общий перебор APK в образе (по манифесту), если в пути нет совпадения
        for (cand in apks.take(40)) {
            val tmp = File(tmpDir, "probe_${cand.inode}_${cand.size}.apk")
            val pkg = runCatching {
                if (!tmp.exists() || tmp.length() <= 22L) {
                    Ext4Engine.extractEntryToTempFile(imgFile, sb, cand, tmp)
                }
                ZipFile(tmp).use { z ->
                    z.getEntry("AndroidManifest.xml")?.let { ze ->
                        MaxApkDeepParser.parseFullManifest(z.getInputStream(ze).readBytes())?.packageName
                    }
                }
            }.getOrNull()
            if (pkg.equals(cleanHint, ignoreCase = true)) return cand
        }
        return null
    }

    fun launchMaxApkChainInApp(
        appFinding: MaxAppFinding,
        preserveAppBackstack: List<ApkChainBackstackEntry>? = null,
        preservedMockBus: MockCarBusState? = null,
        restoreNodeIndex: Int = 0
    ) {
        if (appFinding.artifactKind.equals("JAR", ignoreCase = true)) {
            showMessage("JAR является библиотекой, а не запускаемым APK — выберите APK из списка.")
            return
        }
        if (_uiState.value.maxAnalysis.isLoadingChainRunner) return
        chainSessionAppsCache[appFinding.packageName.lowercase(Locale.US)] = appFinding
        val app = getApplication<Application>()
        val extraImgs = buildList {
            addAll(_uiState.value.availableExt4Images)
            _uiState.value.imgViewer?.imgFile?.let { add(it) }
            workspaceImgDir(app).listFiles()?.filter { it.isFile && it.length() > 0L }?.let { addAll(it) }
        }.distinctBy { it.absolutePath }
        val activeExt4 = activeExt4Source()
        val allFirmwareApps = currentKnownChainApps()

        _uiState.update { state ->
            state.copy(
                maxAnalysis = state.maxAnalysis.copy(
                    isLoadingChainRunner = true,
                    chainRunnerTargetPackage = appFinding.packageName,
                    chainRunnerError = null
                )
            )
        }

        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val workDir = FirmwareEngine.workDir(app)
                    val chainCacheDir = File(app.cacheDir, "chain_runner").apply { mkdirs() }
                    val safePkg = appFinding.packageName.replace(Regex("[^a-zA-Z0-9._-]"), "_")
                        .ifBlank { "car_app" }
                    val cachedApk = File(chainCacheDir, "${safePkg}_${appFinding.sizeBytes}.apk")
                    if (!cachedApk.exists() || cachedApk.length() <= 22L) {
                        var extracted = MaxVagAnalysisEngine.extractAppArchiveToFile(
                            workDir = workDir,
                            additionalImages = extraImgs,
                            app = appFinding,
                            destFile = cachedApk
                        )
                        if (!extracted && activeExt4 != null) {
                            val ext4Entry = runCatching {
                                Ext4Engine.findAllApks(activeExt4.first, activeExt4.second, includeBak = true)
                                    .firstOrNull { it.fullPath.equals(appFinding.fullPath, ignoreCase = true) }
                            }.getOrNull()
                            if (ext4Entry != null) {
                                runCatching {
                                    Ext4Engine.extractEntryToTempFile(activeExt4.first, activeExt4.second, ext4Entry, cachedApk)
                                    extracted = cachedApk.exists() && cachedApk.length() > 22L
                                }
                            }
                        }
                        require(extracted && cachedApk.exists() && cachedApk.length() > 22L) {
                            "Не удалось открыть APK (${appFinding.partition}:${appFinding.fullPath})"
                        }
                        // Ограничиваем LRU-кэш цепочки 12 последними APK
                        chainCacheDir.listFiles()
                            ?.filter { it.isFile && it.absolutePath != cachedApk.absolutePath }
                            ?.sortedByDescending { it.lastModified() }
                            ?.drop(11)
                            ?.forEach { old -> runCatching { old.delete() } }
                    } else {
                        runCatching { cachedApk.setLastModified(System.currentTimeMillis()) }
                    }
                    val baseSession = ApkChainRunnerEngine.buildChainSession(
                        apkFile = cachedApk,
                        appFinding = appFinding,
                        allFirmwareApps = allFirmwareApps,
                        previousAppBackstack = preserveAppBackstack ?: emptyList(),
                        initialMockBus = preservedMockBus ?: MockCarBusState()
                    )
                    if (restoreNodeIndex in baseSession.nodes.indices && restoreNodeIndex != 0) {
                        baseSession.copy(
                            currentNodeIndex = restoreNodeIndex,
                            visitedIndices = baseSession.visitedIndices + restoreNodeIndex
                        )
                    } else {
                        baseSession
                    }
                }
            }

            res.onSuccess { session ->
                _uiState.update { state ->
                    state.copy(
                        maxAnalysis = state.maxAnalysis.copy(
                            isLoadingChainRunner = false,
                            chainRunnerTargetPackage = null,
                            chainRunnerSession = session,
                            chainRunnerError = null,
                            activePassportApp = null,
                            activePassportText = null,
                            sandboxResult = null,
                            sandboxError = null
                        ),
                        logText = buildString {
                            appendLine("[CHAIN LAUNCH] «${session.appTitle}» (${session.appFinding.packageName}) — разделов: ${session.nodes.size}")
                            session.nodes.forEachIndexed { idx, n ->
                                appendLine("  ${idx + 1}. ${n.sectionTitle} [${n.componentKind}]")
                            }
                        }.trim()
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка встроенного запуска APK: ${err.message}"
                _uiState.update { state ->
                    state.copy(
                        maxAnalysis = state.maxAnalysis.copy(
                            isLoadingChainRunner = false,
                            chainRunnerTargetPackage = null,
                            chainRunnerError = msg
                        ),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun stepMaxChainToNode(targetIndex: Int, triggerReason: String = "Переход по цепочке") {
        _uiState.update { state ->
            val cur = state.maxAnalysis.chainRunnerSession ?: return@update state
            val updated = ApkChainRunnerEngine.stepToNode(cur, targetIndex, triggerReason)
            state.copy(
                maxAnalysis = state.maxAnalysis.copy(chainRunnerSession = updated)
            )
        }
    }

    fun stepMaxChainBack() {
        val cur = _uiState.value.maxAnalysis.chainRunnerSession ?: return
        if (cur.backstack.isNotEmpty()) {
            _uiState.update { state ->
                val session = state.maxAnalysis.chainRunnerSession ?: return@update state
                state.copy(
                    maxAnalysis = state.maxAnalysis.copy(
                        chainRunnerSession = ApkChainRunnerEngine.stepBack(session)
                    )
                )
            }
            return
        }
        if (cur.appBackstack.isNotEmpty()) {
            val prevEntry = cur.appBackstack.last()
            val restAppStack = cur.appBackstack.dropLast(1)
            val prevApp = currentKnownChainApps()
                .firstOrNull { it.packageName.equals(prevEntry.packageName, ignoreCase = true) }
            if (prevApp != null) {
                launchMaxApkChainInApp(
                    appFinding = prevApp,
                    preserveAppBackstack = restAppStack,
                    preservedMockBus = cur.mockBus,
                    restoreNodeIndex = prevEntry.nodeIndex
                )
                return
            }
        }
        dismissMaxChainRunner()
    }

    private fun findTargetAppForHandoff(
        apps: List<MaxAppFinding>,
        targetPackageName: String,
        currentPackageName: String? = null
    ): MaxAppFinding? {
        val candidates = apps.filter {
            !it.artifactKind.equals("JAR", ignoreCase = true) &&
                !it.packageName.equals(currentPackageName, ignoreCase = true)
        }
        val cleanTarget = targetPackageName.trim()
        val shortTarget = cleanTarget.substringAfterLast('.')
        return candidates.firstOrNull { it.packageName.equals(cleanTarget, ignoreCase = true) }
            ?: candidates.firstOrNull {
                shortTarget.length >= 3 &&
                    it.packageName.substringAfterLast('.').equals(shortTarget, ignoreCase = true)
            }
            ?: candidates.firstOrNull {
                shortTarget.length >= 4 &&
                    (it.packageName.contains(shortTarget, ignoreCase = true) ||
                        it.appLabel?.contains(shortTarget, ignoreCase = true) == true)
            }
    }

    fun handoffMaxChainToPackage(targetPackageName: String, intentAction: String) {
        val cur = _uiState.value.maxAnalysis.chainRunnerSession ?: return
        if (_uiState.value.maxAnalysis.isLoadingChainRunner) return
        val apps = currentKnownChainApps()
        val targetApp = findTargetAppForHandoff(
            apps = apps,
            targetPackageName = targetPackageName,
            currentPackageName = cur.appFinding.packageName
        )
        if (targetApp != null) {
            val nextAppBackstack = (cur.appBackstack + ApkChainBackstackEntry(
                packageName = cur.appFinding.packageName,
                appTitle = cur.appTitle,
                nodeIndex = cur.currentNodeIndex
            )).takeLast(12)
            launchMaxApkChainInApp(
                appFinding = targetApp,
                preserveAppBackstack = nextAppBackstack,
                preservedMockBus = cur.mockBus,
                restoreNodeIndex = 0
            )
            return
        }

        // Если «Макс» ещё не сканирован, пробуем найти целевой APK прямо в открытом EXT4-образе
        val ext4Src = activeExt4Source()
        if (ext4Src == null) {
            val msg = "Пакет $targetPackageName не найден среди извлечённых APK прошивки"
            _uiState.update { state ->
                state.copy(
                    maxAnalysis = state.maxAnalysis.copy(chainRunnerError = msg),
                    snackbarMessage = msg
                )
            }
            return
        }

        val app = getApplication<Application>()
        val nextAppBackstack = (cur.appBackstack + ApkChainBackstackEntry(
            packageName = cur.appFinding.packageName,
            appTitle = cur.appTitle,
            nodeIndex = cur.currentNodeIndex
        )).takeLast(12)
        _uiState.update { state ->
            state.copy(
                maxAnalysis = state.maxAnalysis.copy(
                    isLoadingChainRunner = true,
                    chainRunnerTargetPackage = targetPackageName,
                    chainRunnerError = null
                )
            )
        }
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val apks = Ext4Engine.findAllApks(ext4Src.first, ext4Src.second, includeBak = false)
                    val chainCacheDir = File(app.cacheDir, "chain_runner").apply { mkdirs() }
                    val scratchDir = File(app.cacheDir, "chain_scratch").apply { mkdirs() }
                    val matched = resolveExt4ApkForPackageHint(ext4Src.first, ext4Src.second, apks, targetPackageName, chainCacheDir)
                        ?: error("Пакет $targetPackageName не найден среди извлечённых APK прошивки")
                    val safeName = matched.name.replace(Regex("[^a-zA-Z0-9._-]"), "_").ifBlank { "handoff_app.apk" }
                    val cachedApk = File(chainCacheDir, "ext4_${safeName}_${matched.size}.apk")
                    if (!cachedApk.exists() || cachedApk.length() <= 22L) {
                        Ext4Engine.extractEntryToTempFile(ext4Src.first, ext4Src.second, matched, cachedApk)
                    }
                    val finding = buildMaxAppFindingFromLocalApk(
                        apkFile = cachedApk,
                        partition = ext4Src.first.nameWithoutExtension,
                        fullPath = matched.fullPath,
                        scratchDir = scratchDir
                    )
                    chainSessionAppsCache[finding.packageName.lowercase(Locale.US)] = finding
                    ApkChainRunnerEngine.buildChainSession(
                        apkFile = cachedApk,
                        appFinding = finding,
                        allFirmwareApps = (_uiState.value.maxAnalysis.report?.appFindings.orEmpty() + chainSessionAppsCache.values)
                            .distinctBy { it.packageName.lowercase(Locale.US) },
                        previousAppBackstack = nextAppBackstack,
                        initialMockBus = cur.mockBus
                    )
                }
            }
            res.onSuccess { session ->
                _uiState.update { state ->
                    state.copy(
                        maxAnalysis = state.maxAnalysis.copy(
                            isLoadingChainRunner = false,
                            chainRunnerTargetPackage = null,
                            chainRunnerSession = session,
                            chainRunnerError = null
                        )
                    )
                }
            }.onFailure { err ->
                val msg = err.message ?: "Пакет $targetPackageName не найден среди извлечённых APK прошивки"
                _uiState.update { state ->
                    state.copy(
                        maxAnalysis = state.maxAnalysis.copy(
                            isLoadingChainRunner = false,
                            chainRunnerTargetPackage = null,
                            chainRunnerError = msg
                        ),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun toggleMaxChainWidgetSwitch(widget: ApkChainWidget, checked: Boolean) {
        _uiState.update { state ->
            val cur = state.maxAnalysis.chainRunnerSession ?: return@update state
            state.copy(
                maxAnalysis = state.maxAnalysis.copy(
                    chainRunnerSession = ApkChainRunnerEngine.toggleWidgetSwitch(cur, widget, checked)
                )
            )
        }
    }

    fun updateMaxChainWidgetSlider(widget: ApkChainWidget, value: Float) {
        _uiState.update { state ->
            val cur = state.maxAnalysis.chainRunnerSession ?: return@update state
            state.copy(
                maxAnalysis = state.maxAnalysis.copy(
                    chainRunnerSession = ApkChainRunnerEngine.updateWidgetSlider(cur, widget, value)
                )
            )
        }
    }

    fun clickMaxChainWidgetButton(widget: ApkChainWidget) {
        val cur = _uiState.value.maxAnalysis.chainRunnerSession ?: return
        val targetPkg = widget.targetPackage
        if (widget.targetNodeIndex == null && !targetPkg.isNullOrBlank()) {
            val matched = findTargetAppForHandoff(
                apps = currentKnownChainApps(),
                targetPackageName = targetPkg,
                currentPackageName = cur.appFinding.packageName
            )
            handoffMaxChainToPackage(
                targetPackageName = matched?.packageName ?: targetPkg,
                intentAction = widget.targetAction ?: "Widget(${widget.label})"
            )
            return
        }
        _uiState.update { state ->
            val session = state.maxAnalysis.chainRunnerSession ?: return@update state
            state.copy(
                maxAnalysis = state.maxAnalysis.copy(
                    chainRunnerSession = ApkChainRunnerEngine.fireWidgetButton(session, widget)
                )
            )
        }
    }

    fun adjustMaxChainMockClimate(deltaTemp: Float) {
        _uiState.update { state ->
            val cur = state.maxAnalysis.chainRunnerSession ?: return@update state
            state.copy(
                maxAnalysis = state.maxAnalysis.copy(
                    chainRunnerSession = ApkChainRunnerEngine.adjustMockBusClimate(cur, deltaTemp)
                )
            )
        }
    }

    fun toggleMaxChainMockIgnition() {
        _uiState.update { state ->
            val cur = state.maxAnalysis.chainRunnerSession ?: return@update state
            state.copy(
                maxAnalysis = state.maxAnalysis.copy(
                    chainRunnerSession = ApkChainRunnerEngine.toggleMockIgnition(cur)
                )
            )
        }
    }

    fun dismissMaxChainRunnerError() {
        _uiState.update { state ->
            state.copy(
                maxAnalysis = state.maxAnalysis.copy(chainRunnerError = null)
            )
        }
    }

    fun dismissMaxChainRunner() {
        _uiState.update { state ->
            state.copy(
                maxAnalysis = state.maxAnalysis.copy(
                    isLoadingChainRunner = false,
                    chainRunnerTargetPackage = null,
                    chainRunnerSession = null,
                    chainRunnerError = null
                )
            )
        }
    }

    fun startMaxAnalysis(copyCollectedArtifacts: Boolean = true) {
        if (_uiState.value.maxAnalysis.isScanning) return
        val app = getApplication<Application>()
        val extraImgs = buildList {
            addAll(_uiState.value.availableExt4Images)
            _uiState.value.imgViewer?.imgFile?.let { add(it) }
            workspaceImgDir(app).listFiles()?.filter { it.isFile && it.length() > 0L }?.let { addAll(it) }
        }.distinctBy { it.absolutePath }

        _uiState.update { state ->
            state.copy(
                maxAnalysis = state.maxAnalysis.copy(
                    isScanning = true,
                    progress = 0.02f,
                    stageLabel = "Подготовка сквозного сканирования (Макс)…",
                    error = null
                )
            )
        }

        maxAnalysisJob?.cancel()
        maxAnalysisJob = viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    MaxVagAnalysisEngine.runFullAnalysisFromContext(
                        context = app,
                        additionalImages = extraImgs,
                        copyCollectedArtifacts = copyCollectedArtifacts
                    ) { frac, stage ->
                        _uiState.update { st ->
                            st.copy(
                                maxAnalysis = st.maxAnalysis.copy(
                                    progress = frac,
                                    stageLabel = stage
                                )
                            )
                        }
                    }
                }
            }

            res.onSuccess { report ->
                val txtFile = File(report.indexTxtFilePath).takeIf { it.exists() }
                val jsonFile = File(report.indexJsonFilePath).takeIf { it.exists() }
                val colDir = File(report.collectedFilesDirPath).takeIf { it.exists() }
                val logSummary = buildString {
                    appendLine("[OK] Полный разбор «Макс» завершён (${report.durationMs} мс)")
                    appendLine("Разделов проверено: ${report.partitionStatuses.size} | Приложений VAG/авто: ${report.appFindings.size} | Ключей подписи: ${report.certGroups.size}")
                    appendLine("XML/SELinux: ${report.xmlPrivilegeFindings.size} | .so/.ko/HAL: ${report.nativeDrivers.size} | Демонов: ${report.initDaemons.size} | /dev: ${report.devNodes.size}")
                    appendLine("Связей: ${report.relationChains.size} | Отчёты: firmware_workspace/${MaxVagAnalysisEngine.MAX_DIR_NAME}/")
                }.trim()
                _uiState.update { state ->
                    state.copy(
                        maxAnalysis = state.maxAnalysis.copy(
                            isScanning = false,
                            progress = null,
                            stageLabel = "",
                            report = report,
                            indexTxtFile = txtFile,
                            indexJsonFile = jsonFile,
                            collectedDir = colDir,
                            error = null
                        ),
                        logText = logSummary,
                        snackbarMessage = "Макс: найдено ${report.appFindings.size} прил., ${report.nativeDrivers.size} драйверов, ${report.relationChains.size} связей"
                    )
                }
            }.onFailure { err ->
                if (err is kotlinx.coroutines.CancellationException) {
                    _uiState.update { state ->
                        state.copy(
                            maxAnalysis = state.maxAnalysis.copy(
                                isScanning = false,
                                progress = null,
                                stageLabel = ""
                            ),
                            snackbarMessage = "Разбор «Макс» остановлен"
                        )
                    }
                } else {
                    val msg = "Ошибка разбора «Макс»: ${err.message}"
                    _uiState.update { state ->
                        state.copy(
                            maxAnalysis = state.maxAnalysis.copy(
                                isScanning = false,
                                progress = null,
                                stageLabel = "",
                                error = msg
                            ),
                            snackbarMessage = msg
                        )
                    }
                }
            }
        }
    }

    fun stopMaxAnalysis() {
        maxAnalysisJob?.cancel()
        maxAnalysisJob = null
    }

    fun exportMaxReportsToWorkspace() {
        val report = _uiState.value.maxAnalysis.report ?: return
        val app = getApplication<Application>()
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val dir = MaxVagAnalysisEngine.maxAnalysisDir(app).apply { mkdirs() }
                    val txtFile = File(dir, MaxVagAnalysisEngine.INDEX_TXT_NAME)
                    val jsonFile = File(dir, MaxVagAnalysisEngine.INDEX_JSON_NAME)
                    txtFile.writeText(MaxVagAnalysisEngine.serializeIndexTxt(report), StandardCharsets.UTF_8)
                    jsonFile.writeText(MaxVagAnalysisEngine.serializeIndexJson(report), StandardCharsets.UTF_8)
                    txtFile to jsonFile
                }
            }
            res.onSuccess { (txtFile, jsonFile) ->
                _uiState.update { st ->
                    st.copy(
                        maxAnalysis = st.maxAnalysis.copy(
                            indexTxtFile = txtFile,
                            indexJsonFile = jsonFile
                        ),
                        snackbarMessage = "Сохранено в firmware_workspace/max_analysis/: ${txtFile.name} и ${jsonFile.name}"
                    )
                }
            }.onFailure { err ->
                showMessage("Ошибка сохранения отчётов Макс: ${err.message}")
            }
        }
    }

    fun exportMaxIndexToUri(uri: Uri, asJson: Boolean) {
        val st = _uiState.value.maxAnalysis
        val app = getApplication<Application>()
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val text = if (asJson) {
                        st.report?.let { MaxVagAnalysisEngine.serializeIndexJson(it) }
                            ?: st.indexJsonFile?.takeIf { it.exists() }?.readText(StandardCharsets.UTF_8)
                            ?: MaxVagAnalysisEngine.indexJsonFile(app).takeIf { it.exists() }?.readText(StandardCharsets.UTF_8)
                            ?: error("Файл max_vag_analysis_INDEX.json ещё не создан")
                    } else {
                        st.report?.let { MaxVagAnalysisEngine.serializeIndexTxt(it) }
                            ?: st.indexTxtFile?.takeIf { it.exists() }?.readText(StandardCharsets.UTF_8)
                            ?: MaxVagAnalysisEngine.indexTxtFile(app).takeIf { it.exists() }?.readText(StandardCharsets.UTF_8)
                            ?: error("Файл max_vag_analysis_INDEX.txt ещё не создан")
                    }
                    app.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(text.toByteArray(StandardCharsets.UTF_8))
                    } ?: error("Не удалось открыть файл для записи")
                }
            }
            res.onSuccess {
                showMessage(if (asJson) "max_vag_analysis_INDEX.json сохранён" else "max_vag_analysis_INDEX.txt сохранён")
            }.onFailure { err ->
                showMessage("Ошибка экспорта отчёта Макс: ${err.message}")
            }
        }
    }

    fun exportMaxCollectedZipToUri(uri: Uri) {
        val app = getApplication<Application>()
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val dir = MaxVagAnalysisEngine.collectedFilesDir(app)
                    app.contentResolver.openOutputStream(uri)?.use { out ->
                        MaxVagAnalysisEngine.exportCollectedFilesToZip(dir, out)
                    } ?: error("Не удалось открыть ZIP для записи")
                }
            }
            res.onSuccess { count ->
                showMessage("Экспортировано в ZIP: $count файлов (с сохранением путей)")
            }.onFailure { err ->
                showMessage("Ошибка экспорта ZIP: ${err.message}")
            }
        }
    }

    // ==================== Анализатор и очистка ПО (Debloater) ====================

    fun openDebloaterFromExt4() {
        val viewer = _uiState.value.imgViewer ?: return
        val sb = viewer.ext4Superblock ?: return
        if (viewer.isActionBusy) return

        _uiState.update {
            it.copy(
                debloater = DebloaterState(
                    imgFile = viewer.imgFile,
                    imgTitle = viewer.title,
                    superblock = sb,
                    isScanning = true,
                    progress = null,
                    progressMessage = "Поиск APK в системных разделах…"
                )
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    DebloatAnalyzer.scanExt4ImageForDebloat(
                        context = app,
                        imgFile = viewer.imgFile,
                        superblock = sb
                    ) { frac, msg ->
                        _uiState.update { state ->
                            val cur = state.debloater ?: return@update state
                            state.copy(
                                debloater = cur.copy(progress = frac, progressMessage = msg)
                            )
                        }
                    }
                }
            }
            result.onSuccess { apps ->
                _uiState.update { state ->
                    val cur = state.debloater ?: return@update state
                    state.copy(
                        debloater = cur.copy(
                            isScanning = false,
                            progress = null,
                            progressMessage = null,
                            apps = apps,
                            error = null
                        ),
                        logText = "Debloat-сканирование ${viewer.title}: найдено APK = ${apps.size} " +
                            "(🟢 ${apps.count { it.risk == DebloatRisk.SAFE }}, " +
                            "🟡 ${apps.count { it.risk == DebloatRisk.CAUTION }}, " +
                            "🔴 ${apps.count { it.risk == DebloatRisk.CRITICAL }})"
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка анализа ПО: ${err.message}"
                _uiState.update { state ->
                    val cur = state.debloater ?: return@update state
                    state.copy(
                        debloater = cur.copy(
                            isScanning = false,
                            progress = null,
                            progressMessage = null,
                            error = msg
                        ),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun selectDebloatFilter(filter: DebloatRisk?) {
        _uiState.update { state ->
            val cur = state.debloater ?: return@update state
            state.copy(debloater = cur.copy(selectedFilter = filter))
        }
    }

    fun toggleDebloatAppSelected(app: DebloatAppItem) {
        _uiState.update { state ->
            val cur = state.debloater ?: return@update state
            val path = app.ext4Entry.fullPath
            if (app.risk == DebloatRisk.CRITICAL && path !in cur.unlockedCriticalPaths) {
                return@update state
            }
            val next = if (path in cur.selectedPaths) cur.selectedPaths - path else cur.selectedPaths + path
            state.copy(debloater = cur.copy(selectedPaths = next))
        }
    }

    fun unlockAndSelectCriticalDebloatApp(app: DebloatAppItem) {
        _uiState.update { state ->
            val cur = state.debloater ?: return@update state
            val path = app.ext4Entry.fullPath
            state.copy(
                debloater = cur.copy(
                    unlockedCriticalPaths = cur.unlockedCriticalPaths + path,
                    selectedPaths = cur.selectedPaths + path
                )
            )
        }
    }

    fun selectAllSafeDebloatApps() {
        _uiState.update { state ->
            val cur = state.debloater ?: return@update state
            val safePaths = cur.apps.filter { it.risk == DebloatRisk.SAFE }.map { it.ext4Entry.fullPath }.toSet()
            state.copy(debloater = cur.copy(selectedPaths = safePaths))
        }
    }

    fun clearDebloatSelection() {
        _uiState.update { state ->
            val cur = state.debloater ?: return@update state
            state.copy(debloater = cur.copy(selectedPaths = emptySet()))
        }
    }

    fun openDebloatAppInApkEditor(item: DebloatAppItem) {
        openApkFromExt4Entry(item.ext4Entry)
    }

    fun exportDebloatTerminalScript(outputUri: Uri) {
        val deb = _uiState.value.debloater ?: return
        val selectedApps = deb.apps.filter { it.ext4Entry.fullPath in deb.selectedPaths }
        if (selectedApps.isEmpty()) return
        val text = DebloatAnalyzer.buildHeadUnitTerminalScript(selectedApps)
        writeUtf8TextToUri(outputUri, text, "Скрипт для терминала ГУ (.sh) сохранён")
    }

    fun exportDebloatManualGuide(outputUri: Uri) {
        val deb = _uiState.value.debloater ?: return
        val selectedApps = deb.apps.filter { it.ext4Entry.fullPath in deb.selectedPaths }
        if (selectedApps.isEmpty()) return
        val text = DebloatAnalyzer.buildManualDisableGuide(selectedApps)
        writeUtf8TextToUri(outputUri, text, "Список для ручного отключения (.txt) сохранён")
    }

    fun exportDebloatRemovalPaths(outputUri: Uri) {
        val deb = _uiState.value.debloater ?: return
        val selectedApps = deb.apps.filter { it.ext4Entry.fullPath in deb.selectedPaths }
        if (selectedApps.isEmpty()) return
        val text = DebloatAnalyzer.buildSystemImgRemovalPaths(selectedApps)
        writeUtf8TextToUri(outputUri, text, "Список путей для удаления из .img сохранён")
    }

    private fun writeUtf8TextToUri(outputUri: Uri, content: String, successMessage: String) {
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    app.contentResolver.openOutputStream(outputUri)?.use { out ->
                        out.write(content.toByteArray(StandardCharsets.UTF_8))
                    } ?: error("Не удалось открыть файл для записи")
                }
            }
            result.onSuccess {
                _uiState.update { it.copy(logText = content, snackbarMessage = successMessage) }
            }.onFailure { err ->
                showMessage("Ошибка сохранения файла: ${err.message}")
            }
        }
    }

    fun closeDebloater() {
        _uiState.update { it.copy(debloater = null) }
    }

    // ==================== Безопасное отключение APK (Без ADB) ====================

    fun refreshDisabledAppsJournal() {
        val records = SafeDisableEngine.loadDisabledApps(getApplication())
        _uiState.update { it.copy(disabledAppRecords = records) }
    }

    fun openSafeDisableFromApkEditor() {
        val session = _uiState.value.apkEditor?.session ?: return
        val passport = session.passport
        val app = getApplication<Application>()
        val ext4Entry = session.ext4Entry
        val assessment = SafeDisableEngine.assessSafety(
            packageName = passport.packageName,
            sharedUserId = passport.sharedUserId,
            fileName = session.displayName,
            fullPath = ext4Entry?.fullPath.orEmpty()
        )
        val isFromImg = session.sourceKind == ApkSourceKind.EXT4_IMAGE_ENTRY
        val existingBackup = if (isFromImg && SafeDisableEngine.hasWorkspaceBackup(app, passport.packageName)) {
            SafeDisableEngine.backupFileForPackage(app, passport.packageName).absolutePath
        } else {
            null
        }
        _uiState.update {
            it.copy(
                safeDisableDialog = SafeDisableDialogState(
                    appName = passport.appName,
                    packageName = passport.packageName,
                    sharedUserId = passport.sharedUserId,
                    assessment = assessment,
                    isFromImg = isFromImg,
                    sourceApkFile = session.workingApkFile,
                    ext4Entry = ext4Entry,
                    ext4ImgFile = session.ext4ImgFile,
                    ext4Superblock = session.ext4Superblock,
                    ext4FullPath = ext4Entry?.fullPath,
                    isDisabledInImg = ext4Entry?.isBak == true,
                    backupSavedPath = existingBackup
                )
            )
        }
    }

    fun openSafeDisableFromDebloater(appItem: DebloatAppItem) {
        val deb = _uiState.value.debloater ?: return
        val app = getApplication<Application>()
        val assessment = SafeDisableEngine.assessSafety(
            packageName = appItem.packageName,
            sharedUserId = appItem.sharedUserId,
            fileName = appItem.ext4Entry.name,
            fullPath = appItem.ext4Entry.fullPath
        )
        val existingBackup = if (SafeDisableEngine.hasWorkspaceBackup(app, appItem.packageName)) {
            SafeDisableEngine.backupFileForPackage(app, appItem.packageName).absolutePath
        } else {
            null
        }
        _uiState.update {
            it.copy(
                safeDisableDialog = SafeDisableDialogState(
                    appName = appItem.appName,
                    packageName = appItem.packageName,
                    sharedUserId = appItem.sharedUserId,
                    assessment = assessment,
                    isFromImg = true,
                    ext4Entry = appItem.ext4Entry,
                    ext4ImgFile = deb.imgFile,
                    ext4Superblock = deb.superblock,
                    ext4FullPath = appItem.ext4Entry.fullPath,
                    isDisabledInImg = appItem.ext4Entry.isBak,
                    backupSavedPath = existingBackup
                )
            )
        }
    }

    fun toggleCurrentApkInExt4() {
        val dlg = _uiState.value.safeDisableDialog ?: return
        val imgFile = dlg.ext4ImgFile ?: return
        val fullPath = dlg.ext4FullPath ?: return
        if (dlg.isBusy) return
        val disable = !dlg.isDisabledInImg
        if (disable && dlg.assessment.isCriticalBlocked) return

        _uiState.update { state ->
            state.copy(
                safeDisableDialog = state.safeDisableDialog?.copy(
                    isBusy = true,
                    busyMessage = if (disable) {
                        "Точечное переименование .apk → .bak в EXT4…"
                    } else {
                        "Точечный возврат .bak → .apk в EXT4…"
                    },
                    statusMessage = null,
                    errorMessage = null
                )
            )
        }

        val prevPatchesSnapshot = ext4PatchesByFile[imgFile.absolutePath] ?: emptyList()

        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val toggleRes = Ext4Engine.toggleApkInExt4(imgFile, fullPath, disable)
                    val basePatches = if (prevPatchesSnapshot.isNotEmpty()) {
                        prevPatchesSnapshot
                    } else {
                        loadPatchRecordsForImg(imgFile)
                    }
                    val existingSame = basePatches.firstOrNull {
                        it.currentPath.equals(toggleRes.oldFullPath, ignoreCase = true) ||
                            it.originalPath.equals(toggleRes.oldFullPath, ignoreCase = true)
                    }
                    val nextPatches = basePatches.filterNot {
                        it.currentPath.equals(toggleRes.oldFullPath, ignoreCase = true) ||
                            it.originalPath.equals(toggleRes.oldFullPath, ignoreCase = true)
                    }.toMutableList()
                    if (existingSame != null && existingSame.isDisabled != toggleRes.isDisabled &&
                        existingSame.originalPath.equals(toggleRes.newFullPath, ignoreCase = true)
                    ) {
                        // Вернули обратно в исходное состояние
                    } else {
                        nextPatches.add(
                            Ext4PatchRecord(
                                originalPath = existingSame?.originalPath ?: toggleRes.oldFullPath,
                                currentPath = toggleRes.newFullPath,
                                isDisabled = toggleRes.isDisabled,
                                patchedByteOffset = toggleRes.patchedByteOffset,
                                summary = "${toggleRes.oldFullPath} → ${toggleRes.newFileName}"
                            )
                        )
                    }
                    savePatchRecordsForImg(imgFile, nextPatches)

                    val curViewer = _uiState.value.imgViewer
                    val activeSb = dlg.ext4Superblock ?: curViewer?.ext4Superblock
                    val updatedEntry = activeSb?.let { sb ->
                        Ext4Engine.resolveEntry(imgFile, sb, toggleRes.newFullPath)
                    }
                    val refreshedDirEntries = if (curViewer != null &&
                        curViewer.imgFile.absolutePath == imgFile.absolutePath &&
                        curViewer.ext4Superblock != null
                    ) {
                        Ext4Engine.listDirectory(imgFile, curViewer.ext4Superblock, curViewer.ext4CurrentPath)
                    } else {
                        null
                    }
                    val refreshedAllApks = if (curViewer != null &&
                        curViewer.imgFile.absolutePath == imgFile.absolutePath &&
                        curViewer.ext4Superblock != null &&
                        curViewer.allFoundApks.isNotEmpty()
                    ) {
                        Ext4Engine.findAllApks(imgFile, curViewer.ext4Superblock, includeBak = true)
                    } else {
                        null
                    }
                    Triple(toggleRes, updatedEntry, (refreshedDirEntries to refreshedAllApks) to nextPatches)
                }
            }

            res.onSuccess { (toggleRes, updatedEntry, listsAndPatches) ->
                val refreshedLists = listsAndPatches.first
                val nextPatches = listsAndPatches.second
                val key = imgFile.absolutePath
                ext4PatchesByFile[key] = nextPatches

                _uiState.update { state ->
                    val curViewer = state.imgViewer
                    val nextViewer = if (curViewer != null && curViewer.imgFile.absolutePath == key) {
                        curViewer.copy(
                            ext4Entries = refreshedLists.first ?: curViewer.ext4Entries,
                            allFoundApks = refreshedLists.second ?: curViewer.allFoundApks,
                            patchedEntries = nextPatches
                        )
                    } else {
                        curViewer
                    }

                    val curDeb = state.debloater
                    val nextDeb = if (curDeb != null && curDeb.imgFile.absolutePath == key && updatedEntry != null) {
                        val updatedApps = curDeb.apps.map { item ->
                            if (item.ext4Entry.fullPath.equals(toggleRes.oldFullPath, ignoreCase = true)) {
                                item.copy(ext4Entry = updatedEntry)
                            } else {
                                item
                            }
                        }
                        val nextSelected = curDeb.selectedPaths.map { p ->
                            if (p.equals(toggleRes.oldFullPath, ignoreCase = true)) toggleRes.newFullPath else p
                        }.toSet()
                        val nextUnlocked = curDeb.unlockedCriticalPaths.map { p ->
                            if (p.equals(toggleRes.oldFullPath, ignoreCase = true)) toggleRes.newFullPath else p
                        }.toSet()
                        curDeb.copy(
                            apps = updatedApps,
                            selectedPaths = nextSelected,
                            unlockedCriticalPaths = nextUnlocked
                        )
                    } else {
                        curDeb
                    }

                    val curApkEd = state.apkEditor
                    val nextApkEd = if (curApkEd?.session != null &&
                        curApkEd.session.ext4ImgFile?.absolutePath == key &&
                        curApkEd.session.ext4Entry?.fullPath.equals(toggleRes.oldFullPath, ignoreCase = true) &&
                        updatedEntry != null
                    ) {
                        curApkEd.copy(
                            session = curApkEd.session.copy(
                                displayName = updatedEntry.name,
                                ext4Entry = updatedEntry
                            )
                        )
                    } else {
                        curApkEd
                    }

                    state.copy(
                        imgViewer = nextViewer,
                        debloater = nextDeb,
                        apkEditor = nextApkEd,
                        safeDisableDialog = state.safeDisableDialog?.copy(
                            isBusy = false,
                            busyMessage = null,
                            ext4Entry = updatedEntry ?: state.safeDisableDialog.ext4Entry,
                            ext4FullPath = toggleRes.newFullPath,
                            isDisabledInImg = toggleRes.isDisabled,
                            imgPatchStatusText = toggleRes.message,
                            statusMessage = toggleRes.message,
                            errorMessage = null
                        ),
                        logText = "${toggleRes.message} (${toggleRes.newFullPath}, offset=0x${toggleRes.patchedByteOffset.toString(16)})",
                        snackbarMessage = toggleRes.message
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка правки EXT4: ${err.message}"
                _uiState.update { state ->
                    state.copy(
                        safeDisableDialog = state.safeDisableDialog?.copy(
                            isBusy = false,
                            busyMessage = null,
                            errorMessage = msg
                        ),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun backupApkInSafeDisableDialog() {
        val dlg = _uiState.value.safeDisableDialog ?: return
        if (dlg.isBusy) return
        _uiState.update { state ->
            state.copy(
                safeDisableDialog = state.safeDisableDialog?.copy(
                    isBusy = true,
                    busyMessage = "Сохранение копии .apk в workspace/backups/…",
                    errorMessage = null
                )
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val dest = when {
                        dlg.ext4Entry != null && dlg.ext4ImgFile != null && dlg.ext4Superblock != null -> {
                            SafeDisableEngine.backupExt4ApkToWorkspace(
                                context = app,
                                imgFile = dlg.ext4ImgFile,
                                superblock = dlg.ext4Superblock,
                                ext4Entry = dlg.ext4Entry,
                                packageName = dlg.packageName
                            )
                        }
                        dlg.sourceApkFile != null -> {
                            SafeDisableEngine.backupApkFileToWorkspace(
                                context = app,
                                sourceApkFile = dlg.sourceApkFile,
                                packageName = dlg.packageName
                            )
                        }
                        else -> error("Не найден источник APK для бэкапа")
                    }
                    dest
                }
            }
            result.onSuccess { dest ->
                val msg = "[OK] Бэкап сохранён: workspace/backups/${dest.name} (${dest.length() / 1024} КБ)"
                _uiState.update { state ->
                    state.copy(
                        safeDisableDialog = state.safeDisableDialog?.copy(
                            isBusy = false,
                            busyMessage = null,
                            backupSavedPath = "workspace/backups/${dest.name}",
                            statusMessage = msg,
                            errorMessage = null
                        ),
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка создания бэкапа: ${err.message}"
                _uiState.update { state ->
                    state.copy(
                        safeDisableDialog = state.safeDisableDialog?.copy(
                            isBusy = false,
                            busyMessage = null,
                            errorMessage = msg
                        ),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun openSystemDisableForCurrentApp() {
        val dlg = _uiState.value.safeDisableDialog ?: return
        if (dlg.isBusy || dlg.assessment.isCriticalBlocked) return
        val app = getApplication<Application>()

        if (!SafeDisableEngine.isValidPackageName(dlg.packageName)) {
            _uiState.update { state ->
                state.copy(
                    safeDisableDialog = state.safeDisableDialog?.copy(
                        errorMessage = "Некорректный packageName: ${dlg.packageName}"
                    )
                )
            }
            return
        }

        if (!SafeDisableEngine.isPackageInstalledOnDevice(app, dlg.packageName)) {
            val hint = SafeDisableEngine.NOT_INSTALLED_ON_DEVICE_MESSAGE
            _uiState.update { state ->
                state.copy(
                    safeDisableDialog = state.safeDisableDialog?.copy(
                        statusMessage = null,
                        errorMessage = hint
                    ),
                    snackbarMessage = hint
                )
            }
            return
        }

        runCatching {
            app.startActivity(SafeDisableEngine.buildAppSettingsIntent(dlg.packageName))
        }.onSuccess {
            val msg = "Открыта системная страница приложения ${dlg.packageName}"
            _uiState.update { state ->
                state.copy(
                    safeDisableDialog = state.safeDisableDialog?.copy(
                        statusMessage = msg,
                        errorMessage = null
                    )
                )
            }
        }.onFailure { err ->
            val msg = "Не удалось открыть настройки приложения: ${err.message}"
            _uiState.update { state ->
                state.copy(
                    safeDisableDialog = state.safeDisableDialog?.copy(errorMessage = msg),
                    snackbarMessage = msg
                )
            }
        }
    }

    fun disableCurrentAppViaShell() {
        val dlg = _uiState.value.safeDisableDialog ?: return
        if (dlg.isBusy || dlg.assessment.isCriticalBlocked) return

        _uiState.update { state ->
            state.copy(
                safeDisableDialog = state.safeDisableDialog?.copy(
                    isBusy = true,
                    busyMessage = "Выполнение pm disable-user --user 0 ${dlg.packageName}…",
                    statusMessage = null,
                    errorMessage = null
                )
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val res = withContext(Dispatchers.IO) {
                SafeDisableEngine.disableViaLocalShell(dlg.packageName)
            }
            if (res.success) {
                val updatedRecords = SafeDisableEngine.recordDisabledApp(
                    context = app,
                    packageName = dlg.packageName,
                    appName = dlg.appName
                )
                _uiState.update { state ->
                    state.copy(
                        disabledAppRecords = updatedRecords,
                        safeDisableDialog = state.safeDisableDialog?.copy(
                            isBusy = false,
                            busyMessage = null,
                            statusMessage = res.userMessage,
                            errorMessage = null
                        ),
                        logText = "${res.userMessage} (${dlg.packageName})",
                        snackbarMessage = res.userMessage
                    )
                }
            } else {
                _uiState.update { state ->
                    state.copy(
                        safeDisableDialog = state.safeDisableDialog?.copy(
                            isBusy = false,
                            busyMessage = null,
                            statusMessage = null,
                            errorMessage = res.userMessage
                        ),
                        logText = res.userMessage,
                        snackbarMessage = res.userMessage
                    )
                }
            }
        }
    }

    fun exportSafeDisableScriptToUri(outputUri: Uri) {
        val dlg = _uiState.value.safeDisableDialog ?: return
        val script = SafeDisableEngine.buildSafeDisableScript(dlg.appName, dlg.packageName)
        writeUtf8TextToUri(outputUri, script, "Скрипт отключения и отката (.sh) сохранён")
        _uiState.update { state ->
            state.copy(
                safeDisableDialog = state.safeDisableDialog?.copy(
                    statusMessage = "[OK] Скрипт отключения и отката сохранён (.sh)",
                    errorMessage = null
                )
            )
        }
    }

    fun closeSafeDisableDialog() {
        _uiState.update { it.copy(safeDisableDialog = null) }
    }

    fun openDisabledAppsJournal() {
        refreshDisabledAppsJournal()
        _uiState.update {
            it.copy(
                disabledAppsJournal = DisabledAppsJournalState(isOpen = true)
            )
        }
    }

    fun closeDisabledAppsJournal() {
        _uiState.update {
            it.copy(disabledAppsJournal = DisabledAppsJournalState(isOpen = false))
        }
    }

    fun reEnableDisabledApp(record: DisabledAppRecord) {
        if (_uiState.value.disabledAppsJournal.busyPackageName != null) return
        _uiState.update { state ->
            state.copy(
                disabledAppsJournal = state.disabledAppsJournal.copy(
                    busyPackageName = record.packageName,
                    statusMessage = null,
                    errorMessage = null
                )
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val res = withContext(Dispatchers.IO) {
                SafeDisableEngine.enableViaLocalShell(record.packageName)
            }
            if (res.success) {
                val updated = SafeDisableEngine.removeDisabledApp(app, record.packageName)
                _uiState.update { state ->
                    state.copy(
                        disabledAppRecords = updated,
                        disabledAppsJournal = state.disabledAppsJournal.copy(
                            busyPackageName = null,
                            statusMessage = res.userMessage,
                            errorMessage = null
                        ),
                        logText = res.userMessage,
                        snackbarMessage = res.userMessage
                    )
                }
            } else {
                _uiState.update { state ->
                    state.copy(
                        disabledAppsJournal = state.disabledAppsJournal.copy(
                            busyPackageName = null,
                            statusMessage = null,
                            errorMessage = res.userMessage
                        ),
                        snackbarMessage = res.userMessage
                    )
                }
            }
        }
    }

    fun openDisabledAppInAndroid(record: DisabledAppRecord) {
        val app = getApplication<Application>()
        runCatching {
            app.startActivity(SafeDisableEngine.buildAppSettingsIntent(record.packageName))
        }.onFailure { err ->
            val msg = "Не удалось открыть настройки Android: ${err.message}"
            _uiState.update { state ->
                state.copy(
                    disabledAppsJournal = state.disabledAppsJournal.copy(errorMessage = msg),
                    snackbarMessage = msg
                )
            }
        }
    }

    fun showMessage(msg: String) {
        _uiState.update { it.copy(snackbarMessage = msg) }
    }

    // ==================== Сохранение .img и Авто-упаковка (Auto-Repack) ====================

    fun exportPatchedImgToUri(outputUri: Uri) {
        val viewer = _uiState.value.imgViewer ?: return
        if (viewer.isActionBusy) return
        _uiState.update { state ->
            val cur = state.imgViewer ?: return@update state
            state.copy(
                imgViewer = cur.copy(
                    isActionBusy = true,
                    busyMessage = "Сохранение ${viewer.title} (0%)…"
                )
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    Ext4Engine.exportImgFileToUri(app, viewer.imgFile, outputUri) { frac ->
                        _uiState.update { state ->
                            val cur = state.imgViewer ?: return@update state
                            state.copy(
                                imgViewer = cur.copy(
                                    busyMessage = "Сохранение ${viewer.title} (${(frac * 100).toInt()}%)…"
                                )
                            )
                        }
                    }
                }
            }
            res.onSuccess { bytes ->
                val msg = "[OK] Изменённый образ сохранён: ${viewer.title} ($bytes байт)"
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(isActionBusy = false, busyMessage = null),
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка сохранения .img: ${err.message}"
                _uiState.update { state ->
                    val cur = state.imgViewer ?: return@update state
                    state.copy(
                        imgViewer = cur.copy(isActionBusy = false, busyMessage = null),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun startAutoRepackToBin() {
        val viewer = _uiState.value.imgViewer ?: return
        if (_uiState.value.autoRepack?.isRunning == true) return
        if (viewer.patchedEntries.isEmpty()) {
            showMessage("Нет правок в EXT4-образе для сборки")
            return
        }
        val origPayload = viewer.sourcePayloadFile
        val partName = viewer.sourcePayloadPartitionName
        if (origPayload == null || partName.isNullOrBlank()) {
            _uiState.update {
                it.copy(
                    autoRepack = AutoRepackState(
                        isRunning = false,
                        currentStage = 1,
                        stageTitle = "Требуется исходный payload.bin / DESA",
                        appliedEdits = viewer.patchedEntries.map { p -> p.summary },
                        errorMessage = "Этот .img открыт как отдельный файл без исходного CrAU payload.bin. " +
                            "Используйте кнопку «Сохранить .img» или откройте раздел через DESA / payload.bin."
                    )
                )
            }
            return
        }

        val editsSummary = viewer.patchedEntries.map { it.summary }
        val modifiedOffsets = viewer.patchedEntries.map { it.patchedByteOffset }.toSet()
        val desaPart = viewer.sourceDesaZipPart

        _uiState.update {
            it.copy(
                autoRepack = AutoRepackState(
                    isRunning = true,
                    currentStage = 1,
                    stageTitle = "Этап 1/4: Проверка свободного места и пересборка payload.bin…",
                    progress = 0f,
                    detailMessage = "Проверка наличия 2.5 ГБ свободного места…",
                    appliedEdits = editsSummary
                )
            )
        }

        viewModelScope.launch {
            val app = getApplication<Application>()
            val repackDir = File(app.cacheDir, "auto_repack").apply { mkdirs() }
            var currentStage = 1

            val result = withContext(Dispatchers.IO) {
                runCatching {
                    repackDir.listFiles()?.forEach { runCatching { it.delete() } }
                    PayloadRepackEngine.checkFreeSpaceForAutoRepack(app.filesDir)

                    val newPayloadTmp = File(repackDir, "payload_repacked.bin")
                    val props = PayloadRepackEngine.repackPartitionIntoPayload(
                        origPayload = origPayload,
                        patchedImg = viewer.imgFile,
                        partitionName = partName,
                        modifiedBlockOffsets = modifiedOffsets,
                        outPayload = newPayloadTmp
                    ) { detail, frac ->
                        _uiState.update { state ->
                            val cur = state.autoRepack ?: return@update state
                            state.copy(
                                autoRepack = cur.copy(
                                    currentStage = 1,
                                    stageTitle = "Этап 1/4: Пересборка payload.bin…",
                                    progress = frac,
                                    detailMessage = detail
                                )
                            )
                        }
                    }

                    val hasDesa = desaPart != null && FirmwareEngine.isDesaWorkspace(app)
                    if (!hasDesa) {
                        return@runCatching Triple<File, PayloadProps, WorkspaceRepackOutcome?>(
                            newPayloadTmp,
                            props,
                            null
                        )
                    }

                    currentStage = 2
                    _uiState.update { state ->
                        val cur = state.autoRepack ?: return@update state
                        state.copy(
                            autoRepack = cur.copy(
                                currentStage = 2,
                                stageTitle = "Этап 2/4: Обновление ${desaPart!!.name}…",
                                progress = 0f,
                                detailMessage = "Извлечение исходного OTA ZIP…"
                            )
                        )
                    }
                    val origZip = FirmwareEngine.ensurePartExtractedToWorkspace(app, desaPart!!)
                    val newZipTmp = File(repackDir, "${desaPart.name}.repack_tmp")
                    PayloadRepackEngine.repackOtaZip(
                        origZip = origZip,
                        newPayload = newPayloadTmp,
                        props = props,
                        outZip = newZipTmp
                    ) { detail, frac ->
                        _uiState.update { state ->
                            val cur = state.autoRepack ?: return@update state
                            state.copy(
                                autoRepack = cur.copy(
                                    currentStage = 2,
                                    stageTitle = "Этап 2/4: Упаковка ${desaPart.name} (STORE)…",
                                    progress = frac,
                                    detailMessage = detail
                                )
                            )
                        }
                    }
                    runCatching { if (newPayloadTmp.exists()) newPayloadTmp.delete() }
                    FirmwareEngine.replaceWorkspacePartFromFile(app, desaPart.name, newZipTmp)
                    runCatching { if (newZipTmp.exists()) newZipTmp.delete() }

                    currentStage = 3
                    _uiState.update { state ->
                        val cur = state.autoRepack ?: return@update state
                        state.copy(
                            autoRepack = cur.copy(
                                currentStage = 3,
                                stageTitle = "Этап 3/4: Сборка итогового DESA .bin…",
                                progress = 0f,
                                detailMessage = "Запись секций, проверка подписи и контрольной суммы DESA…"
                            )
                        )
                    }
                    val outBinTmp = File(repackDir, "update_patched.bin")
                    val outcome = FirmwareEngine.repackWorkspaceToTempFile(app, outBinTmp) { frac ->
                        _uiState.update { state ->
                            val cur = state.autoRepack ?: return@update state
                            state.copy(
                                autoRepack = cur.copy(
                                    currentStage = 3,
                                    stageTitle = "Этап 3/4: Сборка DESA .bin (${(frac * 100).toInt()}%)…",
                                    progress = frac,
                                    detailMessage = "Потоковая запись контейнера DESA…"
                                )
                            )
                        }
                    }
                    Triple<File, PayloadProps, WorkspaceRepackOutcome?>(outBinTmp, props, outcome)
                }
            }

            result.onSuccess { (readyFile, props, desaOutcome) ->
                val isPayloadOnly = desaOutcome == null
                val desaWarn = desaOutcome?.desaCrcResult?.warningMessage
                val desaFormulaLog = desaOutcome?.desaCrcResult?.formulaLog
                val desaSigReport = desaOutcome?.desaSignatureReport
                val suggestedName = if (isPayloadOnly) "payload_patched.bin" else "update_patched.bin"
                val refreshedParts = withContext(Dispatchers.IO) {
                    runCatching { FirmwareEngine.readManifestParts(app) }.getOrNull()
                }
                val refreshedManifest = withContext(Dispatchers.IO) {
                    runCatching { File(FirmwareEngine.workDir(app), "manifest.json").readText() }.getOrNull()
                }
                _uiState.update { state ->
                    state.copy(
                        parts = refreshedParts ?: state.parts,
                        manifestDraft = refreshedManifest ?: state.manifestDraft,
                        autoRepack = state.autoRepack?.copy(
                            isRunning = false,
                            currentStage = 4,
                            stageTitle = "Этап 4/4: Выберите место сохранения $suggestedName",
                            progress = null,
                            detailMessage = null,
                            readyTempBinFile = readyFile,
                            readyIsPayloadOnly = isPayloadOnly,
                            shouldLaunchSavePicker = true,
                            suggestedOutputFileName = suggestedName,
                            payloadProps = props,
                            desaCrcWarning = desaWarn,
                            desaCrcFormulaLog = desaFormulaLog,
                            desaSignatureReport = desaSigReport,
                            errorMessage = null
                        ),
                        logText = buildString {
                            appendLine("[OK] Авто-сборка подготовлена: $suggestedName (${readyFile.length()} байт)")
                            appendLine("Изменения: ${editsSummary.joinToString("; ")}")
                            if (!desaFormulaLog.isNullOrBlank()) {
                                appendLine(desaFormulaLog)
                            }
                            if (!desaWarn.isNullOrBlank()) {
                                appendLine(desaWarn)
                            }
                            if (desaSigReport != null && desaSigReport.hasPart0Signature) {
                                appendLine(desaSigReport.diagnosticMessage)
                            }
                            append(props.toPropertiesText().trimEnd())
                        }
                    )
                }
            }.onFailure { err ->
                runCatching { repackDir.listFiles()?.forEach { it.delete() } }
                val msg = err.message ?: "Ошибка авто-сборки прошивки"
                _uiState.update { state ->
                    state.copy(
                        autoRepack = state.autoRepack?.copy(
                            isRunning = false,
                            currentStage = currentStage,
                            stageTitle = "Ошибка на этапе $currentStage/4",
                            progress = null,
                            detailMessage = null,
                            errorMessage = msg
                        ),
                        logText = "Ошибка авто-сборки: $msg",
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun importTestkeyPk8FromUri(uri: Uri) {
        val ar = _uiState.value.autoRepack
        if (ar?.isRunning == true) return

        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val keyBytes = app.contentResolver.openInputStream(uri)?.use { input ->
                        input.readBytes()
                    } ?: error("Не удалось прочитать файл testkey.pk8")
                    val saveMsg = DesayPacker.validateAndSaveTestkeyPk8(app, keyBytes).getOrThrow()

                    // Если AutoRepack ожидает сохранения готового DESA .bin, сразу переподписываем и пересобираем
                    val currentAr = _uiState.value.autoRepack
                    if (currentAr != null && !currentAr.readyIsPayloadOnly && !currentAr.savedDone &&
                        FirmwareEngine.isDesaWorkspace(app)
                    ) {
                        _uiState.update { state ->
                            state.copy(
                                autoRepack = state.autoRepack?.copy(
                                    isRunning = true,
                                    currentStage = 3,
                                    stageTitle = "Переподпись desa_part_0.zip ключом testkey.pk8…",
                                    progress = 0f,
                                    detailMessage = "Обновление подписи sign и контрольной суммы DESA…",
                                    errorMessage = null
                                )
                            )
                        }
                        val repackDir = File(app.cacheDir, "auto_repack").apply { mkdirs() }
                        val outBinTmp = File(repackDir, "update_patched.bin")
                        val outcome = FirmwareEngine.repackWorkspaceToTempFile(app, outBinTmp) { frac ->
                            _uiState.update { state ->
                                val cur = state.autoRepack ?: return@update state
                                state.copy(
                                    autoRepack = cur.copy(
                                        progress = frac,
                                        detailMessage = "Пересборка DESA .bin (${(frac * 100).toInt()}%)…"
                                    )
                                )
                            }
                        }
                        saveMsg to (outBinTmp to outcome)
                    } else {
                        saveMsg to null
                    }
                }
            }

            result.onSuccess { (saveMsg, rebuilt) ->
                if (rebuilt != null) {
                    val (outBinTmp, outcome) = rebuilt
                    val refreshedParts = withContext(Dispatchers.IO) {
                        runCatching { FirmwareEngine.readManifestParts(app) }.getOrNull()
                    }
                    val refreshedManifest = withContext(Dispatchers.IO) {
                        runCatching { File(FirmwareEngine.workDir(app), "manifest.json").readText() }.getOrNull()
                    }
                    val statusBanner = outcome.desaSignatureReport?.statusBanner ?: saveMsg
                    _uiState.update { state ->
                        state.copy(
                            parts = refreshedParts ?: state.parts,
                            manifestDraft = refreshedManifest ?: state.manifestDraft,
                            autoRepack = state.autoRepack?.copy(
                                isRunning = false,
                                currentStage = 4,
                                stageTitle = "Этап 4/4: Готово к сохранению ${state.autoRepack.suggestedOutputFileName}",
                                progress = null,
                                detailMessage = null,
                                readyTempBinFile = outBinTmp,
                                desaCrcWarning = outcome.desaCrcResult?.warningMessage,
                                desaCrcFormulaLog = outcome.desaCrcResult?.formulaLog,
                                desaSignatureReport = outcome.desaSignatureReport,
                                errorMessage = null
                            ),
                            logText = buildString {
                                appendLine(saveMsg)
                                outcome.desaCrcResult?.formulaLog?.let { appendLine(it) }
                                outcome.desaSignatureReport?.diagnosticMessage?.let { append(it) }
                            },
                            snackbarMessage = statusBanner
                        )
                    }
                } else {
                    _uiState.update { state ->
                        state.copy(
                            logText = saveMsg,
                            snackbarMessage = saveMsg
                        )
                    }
                }
            }.onFailure { err ->
                val msg = err.message ?: "Ошибка импорта ключа testkey.pk8"
                _uiState.update { state ->
                    state.copy(
                        autoRepack = state.autoRepack?.copy(
                            isRunning = false,
                            progress = null,
                            detailMessage = null,
                            errorMessage = msg
                        ),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun consumeAutoRepackSavePickerTrigger() {
        _uiState.update { state ->
            state.copy(
                autoRepack = state.autoRepack?.copy(shouldLaunchSavePicker = false)
            )
        }
    }

    fun saveAutoRepackedBinToUri(outputUri: Uri) {
        val ar = _uiState.value.autoRepack ?: return
        val tmpFile = ar.readyTempBinFile ?: return
        if (ar.isRunning) return

        _uiState.update { state ->
            state.copy(
                autoRepack = state.autoRepack?.copy(
                    isRunning = true,
                    currentStage = 4,
                    stageTitle = "Этап 4/4: Сохранение ${ar.suggestedOutputFileName}…",
                    progress = 0f,
                    detailMessage = "Потоковая запись на устройство…"
                )
            )
        }

        viewModelScope.launch {
            val app = getApplication<Application>()
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val out = FirmwareEngine.exportFileToUriWithProgress(app, tmpFile, outputUri) { frac ->
                        _uiState.update { state ->
                            val cur = state.autoRepack ?: return@update state
                            state.copy(
                                autoRepack = cur.copy(
                                    progress = frac,
                                    detailMessage = "Сохранение ${ar.suggestedOutputFileName} (${(frac * 100).toInt()}%)…"
                                )
                            )
                        }
                    }
                    runCatching { if (tmpFile.exists()) tmpFile.delete() }
                    out
                }
            }

            res.onSuccess { (bytes, crcHex, sha256) ->
                val msg = "[OK] Собрано и сохранено: ${ar.suggestedOutputFileName} ($bytes байт, CRC32=$crcHex)"
                _uiState.update { state ->
                    state.copy(
                        autoRepack = state.autoRepack?.copy(
                            isRunning = false,
                            currentStage = 4,
                            stageTitle = "Готово: ${ar.suggestedOutputFileName} сохранён",
                            progress = null,
                            detailMessage = null,
                            readyTempBinFile = null,
                            savedBytes = bytes,
                            savedDone = true,
                            errorMessage = null
                        ),
                        logText = "$msg\nSHA256: $sha256",
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка сохранения файла: ${err.message}"
                _uiState.update { state ->
                    state.copy(
                        autoRepack = state.autoRepack?.copy(
                            isRunning = false,
                            stageTitle = "Ошибка сохранения",
                            progress = null,
                            detailMessage = null,
                            errorMessage = msg
                        ),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun closeAutoRepackDialog() {
        val ar = _uiState.value.autoRepack ?: return
        if (ar.isRunning) return
        val tmp = ar.readyTempBinFile
        _uiState.update { it.copy(autoRepack = null) }
        if (tmp != null) {
            viewModelScope.launch(Dispatchers.IO) {
                runCatching { if (tmp.exists()) tmp.delete() }
            }
        }
    }

    private fun formatAnalysisLog(
        r: AnalysisResult,
        parts: List<ManifestPart>,
        restored: Boolean
    ): String {
        val sigs = if (r.signatures.isEmpty()) {
            "  Не найдены"
        } else {
            r.signatures.joinToString("\n") {
                "  0x%08X — %s".format(Locale.US, it.first, it.second)
            }
        }
        val classified = if (parts.isEmpty()) {
            "  Нет разделов"
        } else {
            parts.joinToString("\n") { p ->
                "  [${p.risk.label} | ${p.category.displayName}] ${p.friendlyTitle} (${p.name}) — ${p.summary}"
            }
        }
        return buildString {
            appendLine(if (restored) "Восстановлен образ из рабочей области:" else "Оригинал сохранён!")
            appendLine("Файл:   ${r.fileName}")
            appendLine("Размер: ${r.size} байт")
            appendLine("CRC32:  ${r.crc32}")
            appendLine("SHA256: ${r.sha256.take(24)}...")
            r.desaInfo?.let { desa ->
                appendLine("Формат контейнера: DESA (секций: ${desa.partCount}, версия: ${desa.version})")
                appendLine("После таблицы (0x%04X): ${desa.postTableHex}".format(Locale.US, desa.postTableOffset))
            }
            r.payloadInfo?.let { crau ->
                appendLine("Формат контейнера: CrAU (Android A/B OTA v${crau.fileFormatVersion}, блок: ${crau.blockSize} Б, разделов: ${crau.partitions.size})")
            }
            appendLine()
            appendLine("Заголовок (64 Б):")
            appendLine(r.headerHex)
            appendLine()
            appendLine("Сигнатуры:")
            appendLine(sigs)
            appendLine()
            appendLine("Классификация разделов:")
            append(classified)
        }
    }
}

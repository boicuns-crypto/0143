package com.example.ui

import androidx.compose.ui.graphics.ImageBitmap
import com.example.fwtool.ApkExecutionChainSession
import com.example.fwtool.ArscStringItem
import com.example.fwtool.ArscTranslateSettings
import com.example.fwtool.AssistantCategory
import com.example.fwtool.AssistantsAuditSummary
import com.example.fwtool.BatchImportResult
import com.example.fwtool.BinarySearchMode
import com.example.fwtool.BinarySearchSummary
import com.example.fwtool.BootImgHeaderInfo
import com.example.fwtool.ClimateScanSummary
import com.example.fwtool.DebloatAppItem
import com.example.fwtool.DebloatRisk
import com.example.fwtool.DesaSignatureReport
import com.example.fwtool.Ext4Entry
import com.example.fwtool.Ext4Superblock
import com.example.fwtool.FirmwareDetectedType
import com.example.fwtool.FirmwareFullMapResult
import com.example.fwtool.FullUnpackSummary
import com.example.fwtool.ManifestPart
import com.example.fwtool.MaxAppFinding
import com.example.fwtool.MaxCategoryTab
import com.example.fwtool.MaxVagAnalysisReport
import com.example.fwtool.McuCanScanSummary
import com.example.fwtool.PayloadProps
import com.example.fwtool.RamdiskCpioEntry
import com.example.fwtool.SandboxApkResult
import com.example.fwtool.TargetPackagesCollectionSummary
import com.example.fwtool.UsefulArtifactsCollectionSummary
import com.example.fwtool.ZipSectionEntry
import java.io.File

data class Ext4PatchRecord(
    val originalPath: String,
    val currentPath: String,
    val isDisabled: Boolean,
    val patchedByteOffset: Long,
    val summary: String
)

data class ImgTextPreviewState(
    val title: String,
    val text: String,
    val isTruncated: Boolean = false
)

data class ImgImagePreviewState(
    val title: String,
    val width: Int,
    val height: Int,
    val bitmap: ImageBitmap?,
    val ext4Entry: Ext4Entry? = null
)

data class ImgBootAnimationPreviewState(
    val entry: Ext4Entry,
    val descText: String,
    val entries: List<ZipSectionEntry>
)

data class ImgViewerState(
    val imgFile: File,
    val title: String,
    val isLoading: Boolean = false,
    val isActionBusy: Boolean = false,
    val busyMessage: String? = null,
    val ext4Superblock: Ext4Superblock? = null,
    val ext4CurrentPath: String = "/",
    val ext4QuickPaths: List<String> = emptyList(),
    val ext4Entries: List<Ext4Entry> = emptyList(),
    val showingAllApks: Boolean = false,
    val allFoundApks: List<Ext4Entry> = emptyList(),
    val bootHeader: BootImgHeaderInfo? = null,
    val ramdiskLoaded: Boolean = false,
    val ramdiskEntries: List<RamdiskCpioEntry> = emptyList(),
    val textPreview: ImgTextPreviewState? = null,
    val imagePreview: ImgImagePreviewState? = null,
    val bootAnimPreview: ImgBootAnimationPreviewState? = null,
    val sourcePayloadFile: File? = null,
    val sourcePayloadPartitionName: String? = null,
    val sourceDesaZipPart: ManifestPart? = null,
    val patchedEntries: List<Ext4PatchRecord> = emptyList(),
    val batchAuditBusy: Boolean = false,
    val batchAuditProgress: Float? = null,
    val batchAuditMessage: String? = null,
    val batchImportResult: BatchImportResult? = null,
    val error: String? = null
)

data class AutoRepackState(
    val isRunning: Boolean = false,
    val currentStage: Int = 0, // 1..4
    val stageTitle: String = "",
    val progress: Float? = null,
    val detailMessage: String? = null,
    val readyTempBinFile: File? = null,
    val readyIsPayloadOnly: Boolean = false,
    val shouldLaunchSavePicker: Boolean = false,
    val suggestedOutputFileName: String = "update_patched.bin",
    val appliedEdits: List<String> = emptyList(),
    val payloadProps: PayloadProps? = null,
    val desaCrcWarning: String? = null,
    val desaCrcFormulaLog: String? = null,
    val desaSignatureReport: DesaSignatureReport? = null,
    val savedBytes: Long? = null,
    val savedDone: Boolean = false,
    val errorMessage: String? = null
)

data class DebloaterState(
    val imgFile: File,
    val imgTitle: String,
    val superblock: Ext4Superblock,
    val isScanning: Boolean = false,
    val progress: Float? = null,
    val progressMessage: String? = null,
    val apps: List<DebloatAppItem> = emptyList(),
    val selectedFilter: DebloatRisk? = null,
    val selectedPaths: Set<String> = emptySet(),
    val unlockedCriticalPaths: Set<String> = emptySet(),
    val error: String? = null
)

data class ClimateFinderState(
    val imgFile: File,
    val imgTitle: String,
    val superblock: Ext4Superblock,
    val isScanning: Boolean = false,
    val progress: Float? = null,
    val progressMessage: String? = null,
    val foundCountSoFar: Int = 0,
    val summary: ClimateScanSummary? = null,
    val error: String? = null
)

data class McuCanFinderState(
    val sourceTitle: String,
    val isContainerBinScan: Boolean = false,
    val imgFile: File? = null,
    val superblock: Ext4Superblock? = null,
    val isScanning: Boolean = false,
    val progress: Float? = null,
    val progressMessage: String? = null,
    val foundCountSoFar: Int = 0,
    val summary: McuCanScanSummary? = null,
    val error: String? = null
)

enum class AssistantSourceFilter(val label: String) {
    ALL("Все"),
    UI("Интерфейс"),
    DEX("Код DEX"),
    CONFIGS("Конфиги")
}

data class AssistantsAuditState(
    val targetImgFile: File? = null,
    val targetImgTitle: String = "",
    val superblock: Ext4Superblock? = null,
    val isScanning: Boolean = false,
    val progress: Float? = null,
    val progressMessage: String? = null,
    val matchesSoFar: Int = 0,
    val selectedCategory: AssistantCategory = AssistantCategory.ACC,
    val summary: AssistantsAuditSummary? = null,
    val savedReportFile: File? = null,
    val error: String? = null
)

data class BinarySearchTargetOption(
    val key: String,
    val label: String,
    val files: List<File>,
    val isCurrentBin: Boolean = false
)

data class BinarySearchState(
    val selectedTargetKey: String = "",
    val selectedTargetLabel: String = "",
    val selectedTargetFiles: List<File> = emptyList(),
    val selectedIsCurrentBin: Boolean = false,
    val queryInput: String = "",
    val mode: BinarySearchMode = BinarySearchMode.RAW,
    val isSearching: Boolean = false,
    val progress: Float? = null,
    val readBytes: Long = 0L,
    val totalBytes: Long = 0L,
    val currentFileLabel: String = "",
    val matchesSoFar: Int = 0,
    val summary: BinarySearchSummary? = null,
    val savedReportFile: File? = null,
    val error: String? = null
)

data class FirmwareMapTargetOption(
    val key: String,
    val label: String,
    val file: File,
    val isCurrentBin: Boolean = false
)

data class FirmwareMapState(
    val selectedTargetKey: String = "",
    val selectedTargetLabel: String = "",
    val selectedTargetFile: File? = null,
    val selectedIsCurrentBin: Boolean = false,
    val isScanning: Boolean = false,
    val progress: Float? = null,
    val readBytes: Long = 0L,
    val totalBytes: Long = 0L,
    val currentStageLabel: String = "",
    val mapResult: FirmwareFullMapResult? = null,
    val savedReportFile: File? = null,
    val filterQuery: String = "",
    val onlyVagHmi: Boolean = false,
    val selectedTypeFilter: FirmwareDetectedType? = null,
    val error: String? = null,
    val isUnpackingAll: Boolean = false,
    val unpackProgress: Float? = null,
    val unpackStageLabel: String = "",
    val unpackSummary: FullUnpackSummary? = null,
    val unpackReportFile: File? = null,
    val unpackError: String? = null,
    val isCollectingArtifacts: Boolean = false,
    val artifactsCollectProgress: Float? = null,
    val artifactsCollectStageLabel: String = "",
    val artifactsCollectionSummary: UsefulArtifactsCollectionSummary? = null,
    val artifactsIndexTxtFile: File? = null,
    val artifactsIndexJsonFile: File? = null,
    val artifactsError: String? = null,
    val isCollectingDevPackages: Boolean = false,
    val devPackagesCollectProgress: Float? = null,
    val devPackagesCollectStageLabel: String = "",
    val devPackagesSummary: TargetPackagesCollectionSummary? = null,
    val devPackagesIndexTxtFile: File? = null,
    val devPackagesIndexJsonFile: File? = null,
    val devPackagesError: String? = null
)

data class MaxAnalysisState(
    val selectedTab: MaxCategoryTab = MaxCategoryTab.ALL_AND_RELATIONS,
    val searchQuery: String = "",
    val onlyCarSettingsFilter: Boolean = false,
    val isScanning: Boolean = false,
    val progress: Float? = null,
    val stageLabel: String = "",
    val report: MaxVagAnalysisReport? = null,
    val indexTxtFile: File? = null,
    val indexJsonFile: File? = null,
    val collectedDir: File? = null,
    val activePassportApp: MaxAppFinding? = null,
    val activePassportText: String? = null,
    val isPreparingSandbox: Boolean = false,
    val sandboxTargetPackage: String? = null,
    val sandboxResult: SandboxApkResult? = null,
    val sandboxError: String? = null,
    val isLoadingChainRunner: Boolean = false,
    val chainRunnerTargetPackage: String? = null,
    val chainRunnerSession: ApkExecutionChainSession? = null,
    val chainRunnerError: String? = null,
    val error: String? = null
)

data class ArscTranslatorState(
    val items: List<ArscStringItem> = emptyList(),
    val onlyUntranslated: Boolean = true,
    val onlyUiStrings: Boolean = true,
    val onlyChinese: Boolean = false,
    val isLoading: Boolean = false,
    val isTranslating: Boolean = false,
    val translateProgress: Float? = null,
    val translateProgressMessage: String? = null,
    val translatedCountSoFar: Int = 0,
    val translateTotalTarget: Int = 0,
    val skippedTechnicalCount: Int = 0,
    val settings: ArscTranslateSettings = ArscTranslateSettings(),
    val error: String? = null
)

data class SafeDisableDialogState(
    val appName: String,
    val packageName: String,
    val sharedUserId: String? = null,
    val assessment: com.example.fwtool.SafeDisableSafetyAssessment,
    val isFromImg: Boolean = false,
    val sourceApkFile: File? = null,
    val ext4Entry: Ext4Entry? = null,
    val ext4ImgFile: File? = null,
    val ext4Superblock: Ext4Superblock? = null,
    val ext4FullPath: String? = null,
    val isDisabledInImg: Boolean = false,
    val imgPatchStatusText: String? = null,
    val backupSavedPath: String? = null,
    val isBusy: Boolean = false,
    val busyMessage: String? = null,
    val statusMessage: String? = null,
    val errorMessage: String? = null
)

data class DisabledAppsJournalState(
    val isOpen: Boolean = false,
    val busyPackageName: String? = null,
    val statusMessage: String? = null,
    val errorMessage: String? = null
)

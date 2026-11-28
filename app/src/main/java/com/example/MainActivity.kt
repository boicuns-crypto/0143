package com.example

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.getValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.example.ui.FirmwareToolScreen
import com.example.ui.FirmwareViewModel
import com.example.ui.theme.FirmwareToolTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            val viewModel: FirmwareViewModel = viewModel()
            val uiState by viewModel.uiState.collectAsStateWithLifecycle()
            FirmwareToolTheme(darkTheme = uiState.isDarkTheme) {
                FirmwareToolScreen(viewModel = viewModel)
            }
        }
    }
}

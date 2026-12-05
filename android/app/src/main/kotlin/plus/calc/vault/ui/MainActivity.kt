package plus.calc.vault.ui

import android.app.Application
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import plus.calc.vault.VaultManager

class VaultApp : Application() {
    override fun onCreate() {
        super.onCreate()
        // Auto-lock: the moment the whole app goes to background, drop the DEK from RAM.
        ProcessLifecycleOwner.get().lifecycle.addObserver(object : DefaultLifecycleObserver {
            override fun onStop(owner: LifecycleOwner) = VaultManager.lock()
        })
    }
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // FLAG_SECURE: blocks screenshots, screen recording, and blanks the app-switcher preview.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        // Own subfolder: other libraries also write to filesDir, and the vault needs a dedicated dir.
        setContent { VaultTheme { VaultNavHost(java.io.File(filesDir, "vault")) } }
    }

    override fun onStop() {
        super.onStop()
        VaultManager.lock() // belt-and-braces alongside the process observer
    }
}

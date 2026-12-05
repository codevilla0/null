package plus.calc.vault.ui

import android.Manifest
import android.content.pm.PackageManager
import android.graphics.BitmapFactory
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.view.PreviewView
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import plus.calc.core.VaultEntry
import plus.calc.vault.VaultManager
import plus.calc.vault.camera.VaultCamera

@Composable
fun VaultTheme(content: @Composable () -> Unit) =
    MaterialTheme(colorScheme = darkColorScheme(), content = content)

private enum class Screen { SETUP, UNLOCK, GALLERY, CAMERA }

private enum class LegalDoc(val title: String, val res: Int) {
    PRIVACY("Privacy Policy", plus.calc.vault.R.raw.privacy_policy),
    TERMS("Terms & Conditions", plus.calc.vault.R.raw.terms),
}

/**
 * Minimal single-activity navigation. Openly a private photo vault — no disguise. The decoy PIN
 * is an optional duress feature set during setup.
 */
@Composable
fun VaultNavHost(filesDir: File) {
    var screen by remember { mutableStateOf(if (VaultManager.vaultExists(filesDir)) Screen.UNLOCK else Screen.SETUP) }
    var viewing by remember { mutableStateOf<VaultEntry?>(null) }
    var galleryVersion by remember { mutableIntStateOf(0) }
    var legal by remember { mutableStateOf<LegalDoc?>(null) }

    // Auto-lock wipes the key when the app is backgrounded; on return, demand the PIN again.
    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_START && !VaultManager.isUnlocked &&
                (screen == Screen.GALLERY || screen == Screen.CAMERA)) {
                viewing = null
                screen = Screen.UNLOCK
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    // Legal pages sit on top of whichever screen opened them; Back returns there.
    legal?.let { doc ->
        LegalScreen(doc) { legal = null }
        return
    }

    when (screen) {
        Screen.SETUP -> SetupScreen(filesDir, onLegal = { legal = it }, onCreatedLocked = { screen = Screen.UNLOCK }) {
            screen = Screen.GALLERY
        }
        Screen.UNLOCK -> UnlockScreen(filesDir, onLegal = { legal = it }) { screen = Screen.GALLERY }
        Screen.GALLERY -> GalleryScreen(
            version = galleryVersion,
            onAddPhoto = { screen = Screen.CAMERA },
            onLock = { VaultManager.lock(); screen = Screen.UNLOCK },
            onOpen = { viewing = it },
            onLegal = { legal = it },
        )
        Screen.CAMERA -> CameraScreen(onDone = { screen = Screen.GALLERY })
    }

    viewing?.let { entry -> ViewerDialog(entry) { viewing = null; galleryVersion++ } }
}

@Composable
private fun SetupScreen(
    filesDir: File,
    onLegal: (LegalDoc) -> Unit,
    onCreatedLocked: () -> Unit,
    onDone: () -> Unit,
) {
    var pin by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var decoy by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    Column(Modifier.fillMaxSize().padding(24.dp), verticalArrangement = Arrangement.Center) {
        Text("NULL — The Minimal Vault", style = MaterialTheme.typography.titleMedium, color = Color.Gray)
        Spacer(Modifier.height(8.dp))
        Text("Create your vault", style = MaterialTheme.typography.headlineSmall)
        Spacer(Modifier.height(4.dp))
        Text("There is no cloud and no password reset. If you forget this PIN, the photos are gone for good.",
            style = MaterialTheme.typography.bodySmall, color = Color.Gray)
        Spacer(Modifier.height(20.dp))
        PinField("PIN (6+ digits)", pin) { pin = it }
        PinField("Confirm PIN", confirm) { confirm = it }
        Spacer(Modifier.height(12.dp))
        Text("Optional duress PIN: opens a separate vault. Add a few ordinary photos to it so it " +
            "looks used. The app's total storage size still counts both vaults.",
            style = MaterialTheme.typography.bodySmall, color = Color.Gray)
        PinField("Duress PIN (optional)", decoy) { decoy = it }
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        Spacer(Modifier.height(20.dp))
        Button(
            onClick = {
                when {
                    pin.length < 6 -> error = "Use at least 6 digits."
                    pin != confirm -> error = "PINs do not match."
                    decoy.isNotEmpty() && decoy == pin -> error = "Duress PIN must differ."
                    else -> {
                        busy = true
                        scope.launch {
                            val created = withContext(Dispatchers.Default) {
                                runCatching {
                                    VaultManager.create(filesDir, pin.toCharArray(), decoy.ifEmpty { null }?.toCharArray())
                                }.isSuccess
                            }
                            val opened = created && withContext(Dispatchers.Default) {
                                runCatching { VaultManager.unlock(filesDir, pin.toCharArray()) }.getOrNull() ==
                                    VaultManager.UnlockOutcome.Opened
                            }
                            busy = false
                            when {
                                opened -> onDone()
                                // Vault exists but the app was locked mid-unlock: ask for the PIN normally.
                                created -> onCreatedLocked()
                                else -> error = "Could not create the vault. Try again."
                            }
                        }
                    }
                }
            },
            enabled = !busy,
            modifier = Modifier.fillMaxWidth(),
        ) { Text(if (busy) "Securing… (a few seconds)" else "Create vault") }
        Spacer(Modifier.height(8.dp))
        Text("By creating a vault you agree to the Terms & Conditions and Privacy Policy.",
            style = MaterialTheme.typography.bodySmall, color = Color.Gray)
        LegalLinks(onLegal)
    }
}

@Composable
private fun UnlockScreen(filesDir: File, onLegal: (LegalDoc) -> Unit, onUnlocked: () -> Unit) {
    var pin by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var waitMillis by remember { mutableLongStateOf(VaultManager.remainingWaitMillis(filesDir)) }
    var waitTick by remember { mutableIntStateOf(0) }
    val scope = rememberCoroutineScope()

    // Count down any lockout wait. The gate enforces it; this only shows it.
    LaunchedEffect(waitTick) {
        waitMillis = VaultManager.remainingWaitMillis(filesDir)
        while (waitMillis > 0) {
            delay(1_000)
            waitMillis = VaultManager.remainingWaitMillis(filesDir)
        }
    }
    val waiting = waitMillis > 0

    Column(Modifier.fillMaxSize().padding(24.dp), verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally) {
        Text("NULL", style = MaterialTheme.typography.headlineMedium)
        Text("The Minimal Vault", style = MaterialTheme.typography.bodySmall, color = Color.Gray)
        Spacer(Modifier.height(24.dp))
        Text("Enter PIN", style = MaterialTheme.typography.titleMedium)
        Spacer(Modifier.height(20.dp))
        PinField("PIN", pin, enabled = !busy && !waiting) { pin = it; error = null }
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        if (waiting) Text("Too many wrong PINs. Try again in ${formatWait(waitMillis)}.",
            color = MaterialTheme.colorScheme.error)
        Spacer(Modifier.height(20.dp))
        Button(
            enabled = !busy && !waiting && pin.isNotEmpty(),
            onClick = {
                busy = true
                scope.launch {
                    val outcome = withContext(Dispatchers.Default) {
                        runCatching { VaultManager.unlock(filesDir, pin.toCharArray()) }.getOrNull()
                    }
                    busy = false
                    when (outcome) {
                        VaultManager.UnlockOutcome.Opened -> onUnlocked()
                        is VaultManager.UnlockOutcome.Wrong -> { error = "Wrong PIN."; pin = "" }
                        is VaultManager.UnlockOutcome.MustWait -> pin = ""
                        // Locked while checking (app was backgrounded): stay here and ask again.
                        VaultManager.UnlockOutcome.Cancelled -> pin = ""
                        null -> { error = "Could not check the PIN on this device."; pin = "" }
                    }
                    waitTick++
                }
            },
            modifier = Modifier.fillMaxWidth(),
        ) { Text(if (busy) "Checking…" else "Unlock") }
        Spacer(Modifier.height(24.dp))
        LegalLinks(onLegal)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun GalleryScreen(
    version: Int,
    onAddPhoto: () -> Unit,
    onLock: () -> Unit,
    onOpen: (VaultEntry) -> Unit,
    onLegal: (LegalDoc) -> Unit,
) {
    var menuOpen by remember { mutableStateOf(false) }
    var items by remember { mutableStateOf(emptyList<VaultEntry>()) }
    LaunchedEffect(version) {
        items = withContext(Dispatchers.Default) { runCatching { VaultManager.list() }.getOrDefault(emptyList()) }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("NULL · ${items.size}") },
                actions = {
                    TextButton(onClick = onLock) { Text("Lock") }
                    Box {
                        TextButton(onClick = { menuOpen = true }) { Text("⋮") }
                        DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                            LegalDoc.entries.forEach { doc ->
                                DropdownMenuItem(text = { Text(doc.title) }, onClick = { menuOpen = false; onLegal(doc) })
                            }
                        }
                    }
                },
            )
        },
        floatingActionButton = { FloatingActionButton(onClick = onAddPhoto) { Text("+") } },
    ) { pad ->
        if (items.isEmpty()) {
            Box(Modifier.fillMaxSize().padding(pad), contentAlignment = Alignment.Center) {
                Text("No photos yet. Tap + to take one.", color = Color.Gray)
            }
        } else {
            LazyVerticalGrid(
                columns = GridCells.Fixed(3),
                contentPadding = pad,
                modifier = Modifier.fillMaxSize(),
            ) {
                items(items, key = { it.fileId.contentHashCode() }) { entry ->
                    Thumbnail(entry, Modifier.padding(1.dp).aspectRatio(1f).clickable { onOpen(entry) })
                }
            }
        }
    }
}

@Composable
private fun Thumbnail(entry: VaultEntry, modifier: Modifier) {
    var bitmap by remember(entry.fileId) { mutableStateOf<androidx.compose.ui.graphics.ImageBitmap?>(null) }
    LaunchedEffect(entry.fileId) {
        bitmap = withContext(Dispatchers.Default) {
            runCatching {
                val bytes = if (entry.hasThumbnail) VaultManager.openThumbnail(entry.fileId) else VaultManager.open(entry.fileId)
                try { BitmapFactory.decodeByteArray(bytes, 0, bytes.size)?.asImageBitmap() } finally { bytes.fill(0) }
            }.getOrNull()
        }
    }
    Box(modifier.background(Color.DarkGray)) {
        bitmap?.let { Image(it, contentDescription = null, contentScale = ContentScale.Crop, modifier = Modifier.fillMaxSize()) }
    }
}

@Composable
private fun ViewerDialog(entry: VaultEntry, onDismiss: () -> Unit) {
    var bitmap by remember(entry.fileId) { mutableStateOf<androidx.compose.ui.graphics.ImageBitmap?>(null) }
    LaunchedEffect(entry.fileId) {
        bitmap = withContext(Dispatchers.Default) {
            runCatching {
                val bytes = VaultManager.open(entry.fileId)
                // Decrypted JPEG bytes are wiped as soon as the bitmap exists.
                try { BitmapFactory.decodeByteArray(bytes, 0, bytes.size)?.asImageBitmap() } finally { bytes.fill(0) }
            }.getOrNull()
        }
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        confirmButton = { TextButton(onClick = onDismiss) { Text("Close") } },
        dismissButton = {
            TextButton(onClick = { runCatching { VaultManager.delete(entry.fileId) }; onDismiss() }) {
                Text("Delete", color = MaterialTheme.colorScheme.error)
            }
        },
        title = { Text(entry.name) },
        text = { bitmap?.let { Image(it, contentDescription = entry.name, modifier = Modifier.fillMaxWidth()) } },
    )
}

@Composable
private fun CameraScreen(onDone: () -> Unit) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val camera = remember { VaultCamera(context, lifecycleOwner) }
    val previewView = remember { PreviewView(context) }
    val scope = rememberCoroutineScope()
    var capturing by remember { mutableStateOf(false) }
    var savedCount by remember { mutableIntStateOf(0) }
    var hasPermission by remember {
        mutableStateOf(ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED)
    }
    val permissionLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { hasPermission = it }

    LaunchedEffect(Unit) { if (!hasPermission) permissionLauncher.launch(Manifest.permission.CAMERA) }

    if (!hasPermission) {
        Column(Modifier.fillMaxSize().padding(24.dp), verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally) {
            Text("Camera access is needed to take photos straight into the vault.\n" +
                "Photos never go to your gallery.", color = Color.Gray)
            Spacer(Modifier.height(16.dp))
            Button(onClick = { permissionLauncher.launch(Manifest.permission.CAMERA) }) { Text("Allow camera") }
            TextButton(onClick = onDone) { Text("Back") }
        }
        return
    }

    DisposableEffect(Unit) {
        camera.start(previewView)
        onDispose { camera.stop() }
    }

    Box(Modifier.fillMaxSize().background(Color.Black)) {
        AndroidView(factory = { previewView }, modifier = Modifier.fillMaxSize())
        Row(
            Modifier.align(Alignment.BottomCenter).fillMaxWidth().padding(24.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            TextButton(onClick = onDone) { Text(if (savedCount > 0) "Done ($savedCount)" else "Done", color = Color.White) }
            Box(
                Modifier.size(72.dp).clip(CircleShape).background(if (capturing) Color.Gray else Color.White)
                    .clickable(enabled = !capturing) {
                        capturing = true
                        camera.capture(
                            onPhoto = { jpeg, rotation ->
                                scope.launch {
                                    val ok = withContext(Dispatchers.Default) {
                                        runCatching { VaultManager.importPhoto(jpeg, rotation, "IMG_${System.currentTimeMillis()}.jpg") }.isSuccess
                                    }
                                    if (ok) savedCount++
                                    capturing = false
                                }
                            },
                            onFailure = { capturing = false },
                        )
                    },
            )
            TextButton(onClick = { camera.switchLens(previewView) }) { Text("Flip", color = Color.White) }
        }
    }
}

private fun formatWait(millis: Long): String {
    val s = (millis + 999) / 1000
    return if (s >= 60) "${s / 60}m ${s % 60}s" else "${s}s"
}

@Composable
private fun PinField(label: String, value: String, enabled: Boolean = true, onChange: (String) -> Unit) {
    OutlinedTextField(
        value = value,
        onValueChange = { onChange(it.filter(Char::isDigit)) },
        label = { Text(label) },
        singleLine = true,
        enabled = enabled,
        visualTransformation = PasswordVisualTransformation(),
        keyboardOptions = androidx.compose.foundation.text.KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp).clip(RoundedCornerShape(8.dp)),
    )
}

@Composable
private fun LegalLinks(onLegal: (LegalDoc) -> Unit) {
    Row(horizontalArrangement = Arrangement.Center, modifier = Modifier.fillMaxWidth()) {
        LegalDoc.entries.forEach { doc ->
            TextButton(onClick = { onLegal(doc) }) { Text(doc.title, style = MaterialTheme.typography.bodySmall) }
        }
    }
}

/** Renders a bundled text document: "# " title, "## " section headings, plain paragraphs. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun LegalScreen(doc: LegalDoc, onBack: () -> Unit) {
    val context = LocalContext.current
    val lines = remember(doc) { context.resources.openRawResource(doc.res).bufferedReader().use { it.readLines() } }
    BackHandler(onBack = onBack)
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(doc.title) },
                navigationIcon = { TextButton(onClick = onBack) { Text("←") } },
            )
        },
    ) { pad ->
        Column(
            Modifier.fillMaxSize().padding(pad).verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 8.dp),
        ) {
            for (line in lines) {
                when {
                    line.startsWith("# ") -> Unit // already shown in the top bar
                    line.startsWith("## ") -> {
                        Spacer(Modifier.height(16.dp))
                        Text(line.removePrefix("## "), style = MaterialTheme.typography.titleMedium)
                        Spacer(Modifier.height(4.dp))
                    }
                    line.isBlank() -> Spacer(Modifier.height(4.dp))
                    else -> Text(line, style = MaterialTheme.typography.bodyMedium)
                }
            }
            Spacer(Modifier.height(24.dp))
        }
    }
}

package org.aegira.layer3.executor

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.PixelFormat
import android.graphics.Rect
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraManager
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import org.aegira.layer1.gate.PresenceMonitor
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.resume
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.suspendCancellableCoroutine

/**
 * Live bridge exposing AEGIRA's AccessibilityService instance safely in-process.
 * Monotonic stop/revocation epochs are guarded under [stateLock] so concurrent task startup
 * can never overwrite a newer emergency stop or revocation latch.
 */
object AegiraAccessibilityBridge {
    private val stateLock = Any()

    @Volatile
    var serviceInstance: AegiraAccessibilityService? = null
        internal set

    val isEnabled: Boolean
        get() = serviceInstance != null

    val emergencyStopRequested = AtomicBoolean(false)
    val revocationStopRequested = AtomicBoolean(false)

    private var stopEpoch: Long = 0L
    private var revocationEpoch: Long = 0L

    /** Callback wired by AegiraRuntime to IMMEDIATELY cancel active coroutine Job + unload AI. */
    @Volatile
    var onEmergencyStopCallback: (() -> Unit)? = null

    fun currentStopEpoch(): Long = synchronized(stateLock) { stopEpoch }

    fun currentRevocationEpoch(): Long = synchronized(stateLock) { revocationEpoch }

    fun isStopOrRevoked(): Boolean =
        emergencyStopRequested.get() || revocationStopRequested.get()

    /**
     * Atomically marks emergency stop requested and advances [stopEpoch] BEFORE invoking callbacks.
     * Repeated calls always advance [stopEpoch] and invoke [onEmergencyStopCallback] (when enabled).
     */
    fun requestEmergencyStop(invokeCallback: Boolean = true): Long {
        val newEpoch = synchronized(stateLock) {
            emergencyStopRequested.set(true)
            stopEpoch += 1L
            stopEpoch
        }
        serviceInstance?.overlayController?.hideAll()
        if (invokeCallback) {
            onEmergencyStopCallback?.invoke()
        }
        return newEpoch
    }

    fun requestRevocationStop(): Long {
        val newEpoch = synchronized(stateLock) {
            revocationStopRequested.set(true)
            revocationEpoch += 1L
            revocationEpoch
        }
        serviceInstance?.overlayController?.hideAll()
        return newEpoch
    }

    /**
     * Atomically clears prior stop/revocation latches ONLY when no newer emergency stop
     * or revocation has occurred since [expectedStopEpoch] and [expectedRevocationEpoch]
     * were captured.
     */
    fun clearPriorStopIfEpochMatches(
        expectedStopEpoch: Long,
        expectedRevocationEpoch: Long? = null
    ): Boolean =
        synchronized(stateLock) {
            if (stopEpoch != expectedStopEpoch) return@synchronized false
            if (expectedRevocationEpoch != null && revocationEpoch != expectedRevocationEpoch) {
                return@synchronized false
            }
            emergencyStopRequested.set(false)
            revocationStopRequested.set(false)
            true
        }

    /**
     * Explicit test/harness reset only; production task execution must use
     * [clearPriorStopIfEpochMatches] atomically at task registration instead of blind resets.
     */
    fun clearEmergencyStop() {
        synchronized(stateLock) {
            emergencyStopRequested.set(false)
            revocationStopRequested.set(false)
        }
    }
}

/**
 * Grounded AccessibilityService (NO MediaProjection / NO screen recording).
 * - Reports human interactions to PresenceMonitor so AEGIRA never interrupts an active owner.
 * - Reads UI node tree labels + bounds to verify targets before & after touching.
 * - Renders visible Burnished Copper ripple + Step Pill + floating STOP button via TYPE_ACCESSIBILITY_OVERLAY.
 */
class AegiraAccessibilityService : AccessibilityService() {

    lateinit var overlayController: TouchOverlayController
        private set

    override fun onServiceConnected() {
        super.onServiceConnected()
        overlayController = TouchOverlayController(this)
        AegiraAccessibilityBridge.serviceInstance = this
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        val ev = event ?: return
        // Update owner-active timestamp whenever the human physically touches or scrolls
        if (ev.eventType == AccessibilityEvent.TYPE_VIEW_CLICKED ||
            ev.eventType == AccessibilityEvent.TYPE_VIEW_SCROLLED ||
            ev.eventType == AccessibilityEvent.TYPE_TOUCH_INTERACTION_START
        ) {
            if (ev.packageName?.toString() != packageName) {
                PresenceMonitor.recordOwnerInteraction()
            }
        }
    }

    override fun onInterrupt() {
        AegiraAccessibilityBridge.requestEmergencyStop()
    }

    override fun onDestroy() {
        if (::overlayController.isInitialized) {
            overlayController.hideAll()
        }
        AegiraAccessibilityBridge.serviceInstance = null
        super.onDestroy()
    }

    suspend fun performVisibleTap(x: Float, y: Float, stepLabel: String): Boolean {
        if (AegiraAccessibilityBridge.isStopOrRevoked() || !currentCoroutineContext().isActive) return false
        overlayController.showTouchRipple(x, y, stepLabel)
        val path = Path().apply { moveTo(x, y) }
        val stroke = GestureDescription.StrokeDescription(path, 0L, 110L)
        val gesture = GestureDescription.Builder().addStroke(stroke).build()
        return dispatchGestureAwait(gesture)
    }

    suspend fun performVisibleSwipe(
        startX: Float,
        startY: Float,
        endX: Float,
        endY: Float,
        durationMs: Long,
        stepLabel: String
    ): Boolean {
        if (AegiraAccessibilityBridge.isStopOrRevoked() || !currentCoroutineContext().isActive) return false
        overlayController.showSwipeTrail(startX, startY, endX, endY, stepLabel)
        val path = Path().apply {
            moveTo(startX, startY)
            lineTo(endX, endY)
        }
        val stroke = GestureDescription.StrokeDescription(path, 0L, durationMs)
        val gesture = GestureDescription.Builder().addStroke(stroke).build()
        return dispatchGestureAwait(gesture)
    }

    /**
     * Note on Android OS Binder boundary: once AccessibilityService.dispatchGesture() is accepted by
     * Android system_server, that individual dispatched gesture executes asynchronously in OS UI;
     * pre-dispatch checks ensure revoked tasks never initiate new gestures.
     */
    private suspend fun dispatchGestureAwait(gesture: GestureDescription): Boolean {
        if (AegiraAccessibilityBridge.isStopOrRevoked() || !currentCoroutineContext().isActive) return false
        return suspendCancellableCoroutine { cont ->
            val ok = dispatchGesture(
                gesture,
                object : GestureResultCallback() {
                    override fun onCompleted(gestureDescription: GestureDescription?) {
                        if (cont.isActive) cont.resume(true)
                    }

                    override fun onCancelled(gestureDescription: GestureDescription?) {
                        if (cont.isActive) cont.resume(false)
                    }
                },
                Handler(Looper.getMainLooper())
            )
            if (!ok && cont.isActive) cont.resume(false)
        }
    }
}

/**
 * Visible Touch Overlay using TYPE_ACCESSIBILITY_OVERLAY (zero extra overlay permissions).
 * Draws:
 * 1. Animated Burnished Copper (#C45A32) ripple + center crosshair at exact emulated touch point.
 * 2. Top Step Pill ("Step 2/4 · Mobile Data").
 * 3. Persistent Crimson Clay (#A62639) Emergency STOP button.
 */
class TouchOverlayController(private val service: AccessibilityService) {
    private val mainHandler = Handler(Looper.getMainLooper())
    private val wm = service.getSystemService(Context.WINDOW_SERVICE) as WindowManager

    private var hudView: View? = null
    private var hudLabel: TextView? = null
    private var rippleView: View? = null

    fun showHud(stepText: String, onStopClick: () -> Unit = { AegiraAccessibilityBridge.requestEmergencyStop() }) {
        mainHandler.post {
            if (hudView != null) {
                hudLabel?.text = stepText
                return@post
            }
            val bg = android.graphics.drawable.GradientDrawable().apply {
                setColor(Color.parseColor("#F21C2321"))
                cornerRadius = 48f
                setStroke(3, Color.parseColor("#C45A32"))
            }
            val container = LinearLayout(service).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(32, 18, 22, 18)
                background = bg
                elevation = 24f
            }
            val label = TextView(service).apply {
                text = stepText
                textSize = 14f
                setTextColor(Color.parseColor("#FFFDF8"))
                setPadding(0, 0, 24, 0)
                maxWidth = (service.resources.displayMetrics.widthPixels * 0.56f).toInt()
            }
            val stopBg = android.graphics.drawable.GradientDrawable().apply {
                setColor(Color.parseColor("#C42639"))
                cornerRadius = 36f
            }
            val stopBtn = Button(service).apply {
                text = "STOP"
                textSize = 15f
                isAllCaps = true
                setTypeface(null, android.graphics.Typeface.BOLD)
                setTextColor(Color.WHITE)
                background = stopBg
                minWidth = 170
                minHeight = 96
                setPadding(28, 12, 28, 12)
                setOnClickListener { onStopClick() }
                setOnTouchListener { _, ev ->
                    if (ev.action == android.view.MotionEvent.ACTION_DOWN) {
                        onStopClick()
                        true
                    } else false
                }
            }
            container.addView(label)
            container.addView(stopBtn)

            // Placed cleanly near the bottom-center (above gesture bar) so:
            // 1) Never covered by status bar cutout or top NotificationShade header
            // 2) Easy one-thumb emergency tap at any moment
            val params = WindowManager.LayoutParams(
                WindowManager.LayoutParams.WRAP_CONTENT,
                WindowManager.LayoutParams.WRAP_CONTENT,
                WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                    WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL or
                    WindowManager.LayoutParams.FLAG_WATCH_OUTSIDE_TOUCH or
                    WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                PixelFormat.TRANSLUCENT
            ).apply {
                gravity = Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL
                y = 140
            }
            runCatching { wm.addView(container, params) }
            hudView = container
            hudLabel = label
        }
    }

    fun showTouchRipple(x: Float, y: Float, stepText: String) {
        showHud(stepText)
        mainHandler.post {
            rippleView?.let { runCatching { wm.removeView(it) } }
            val sizePx = 220
            val marker = RippleMarkerView(service)
            val params = WindowManager.LayoutParams(
                sizePx,
                sizePx,
                WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                    WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE or
                    WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                PixelFormat.TRANSLUCENT
            ).apply {
                gravity = Gravity.TOP or Gravity.START
                this.x = (x - sizePx / 2f).toInt()
                this.y = (y - sizePx / 2f).toInt()
            }
            runCatching { wm.addView(marker, params) }
            rippleView = marker
            mainHandler.postDelayed({
                if (rippleView === marker) {
                    runCatching { wm.removeView(marker) }
                    rippleView = null
                }
            }, 950L)
        }
    }

    fun showSwipeTrail(startX: Float, startY: Float, endX: Float, endY: Float, stepText: String) {
        showHud(stepText)
        mainHandler.post {
            rippleView?.let { runCatching { wm.removeView(it) } }
            val dm = service.resources.displayMetrics
            val trail = SwipeTrailView(service, startX, startY, endX, endY)
            val params = WindowManager.LayoutParams(
                dm.widthPixels,
                dm.heightPixels,
                WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                    WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE or
                    WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                PixelFormat.TRANSLUCENT
            ).apply {
                gravity = Gravity.TOP or Gravity.START
                x = 0
                y = 0
            }
            runCatching { wm.addView(trail, params) }
            rippleView = trail
            mainHandler.postDelayed({
                if (rippleView === trail) {
                    runCatching { wm.removeView(trail) }
                    rippleView = null
                }
            }, 850L)
        }
    }

    fun hideAll() {
        mainHandler.post {
            rippleView?.let { runCatching { wm.removeView(it) } }
            rippleView = null
            hudView?.let { runCatching { wm.removeView(it) } }
            hudView = null
            hudLabel = null
        }
    }

    private class RippleMarkerView(context: Context) : View(context) {
        private val ringPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            style = Paint.Style.STROKE
            strokeWidth = 12f
            color = Color.parseColor("#C45A32") // Burnished Copper
        }
        private val outerPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            style = Paint.Style.STROKE
            strokeWidth = 4f
            color = Color.parseColor("#AAFFFDF8")
        }
        private val fillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            style = Paint.Style.FILL
            color = Color.parseColor("#66C45A32")
        }
        private val dotPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            style = Paint.Style.FILL
            color = Color.parseColor("#FFFDF8")
        }

        override fun onDraw(canvas: Canvas) {
            val cx = width / 2f
            val cy = height / 2f
            canvas.drawCircle(cx, cy, 86f, fillPaint)
            canvas.drawCircle(cx, cy, 82f, ringPaint)
            canvas.drawCircle(cx, cy, 92f, outerPaint)
            canvas.drawCircle(cx, cy, 14f, dotPaint)
            val crossPaint = Paint(ringPaint).apply { strokeWidth = 5f }
            canvas.drawLine(cx - 34f, cy, cx + 34f, cy, crossPaint)
            canvas.drawLine(cx, cy - 34f, cx, cy + 34f, crossPaint)
        }
    }

    private class SwipeTrailView(
        context: Context,
        private val sx: Float,
        private val sy: Float,
        private val ex: Float,
        private val ey: Float
    ) : View(context) {
        private val linePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            style = Paint.Style.STROKE
            strokeWidth = 16f
            strokeCap = Paint.Cap.ROUND
            color = Color.parseColor("#CCC45A32")
        }
        private val startDot = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            style = Paint.Style.FILL
            color = Color.parseColor("#FFFFFDF8")
        }
        private val endRing = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            style = Paint.Style.STROKE
            strokeWidth = 10f
            color = Color.parseColor("#FFC45A32")
        }

        override fun onDraw(canvas: Canvas) {
            canvas.drawLine(sx, sy, ex, ey, linePaint)
            canvas.drawCircle(sx, sy, 22f, startDot)
            canvas.drawCircle(sx, sy, 28f, endRing)
            canvas.drawCircle(ex, ey, 34f, endRing)
        }
    }
}

/**
 * Universal Torch / Flashlight controller using official CameraManager API.
 * Works across ALL Android brands (Vivo, Samsung, Xiaomi, Pixel, etc.),
 * even while the phone is locked, with zero touch failure and minimal battery.
 */
open class TorchController(private val context: Context) {
    private val cameraManager by lazy { context.getSystemService(Context.CAMERA_SERVICE) as CameraManager }
    @Volatile
    private var lastKnownTorchOn: Boolean = false
    @Volatile
    private var observedTorchState: Boolean? = null

    open fun readTorchState(): Boolean? = observedTorchState

    open fun setTorch(desiredOn: Boolean): Boolean {
        return runCatching {
            val camId = cameraManager.cameraIdList.firstOrNull { id ->
                val chars = cameraManager.getCameraCharacteristics(id)
                chars.get(CameraCharacteristics.FLASH_INFO_AVAILABLE) == true &&
                    chars.get(CameraCharacteristics.LENS_FACING) == CameraCharacteristics.LENS_FACING_BACK
            } ?: return false
            cameraManager.setTorchMode(camId, desiredOn)
            lastKnownTorchOn = desiredOn
            observedTorchState = desiredOn
            true
        }.getOrDefault(false)
    }

    open fun toggle(): Boolean = setTorch(!lastKnownTorchOn)
}

/**
 * Ultra-compact screen serializer for fast whole-phone navigation on mobile chips.
 * Strips invisible/empty/decorative wrappers and keeps only numbered interactive/labeled controls
 * (~60-150 tokens instead of 2,000+ raw XML tokens!).
 */
data class CompactScreenSnapshot(
    val packageName: String,
    val compactText: String,
    val indexedBounds: Map<Int, Rect>,
    val indexedEditable: Set<Int>
)

object CompactScreenSerializer {
    fun serialize(root: AccessibilityNodeInfo?, maxItems: Int = 36): CompactScreenSnapshot {
        if (root == null) {
            return CompactScreenSnapshot("", "", emptyMap(), emptySet())
        }
        val pkg = root.packageName?.toString().orEmpty()
        val sb = StringBuilder()
        val boundsMap = linkedMapOf<Int, Rect>()
        val editableIds = mutableSetOf<Int>()
        val queue = ArrayDeque<AccessibilityNodeInfo>()
        queue.add(root)
        var visited = 0
        var nextId = 1

        while (queue.isNotEmpty() && visited < 450 && nextId <= maxItems) {
            val n = queue.removeFirst()
            visited++
            val label = (n.text?.toString()?.trim().orEmpty())
                .ifEmpty { n.contentDescription?.toString()?.trim().orEmpty() }
                .take(40)
            val isActionable = n.isClickable || n.isEditable || n.isScrollable
            if (isActionable && label.isNotEmpty()) {
                val rect = Rect()
                n.getBoundsInScreen(rect)
                if (rect.width() > 0 && rect.height() > 0) {
                    val role = when {
                        n.isEditable -> "input"
                        n.isScrollable -> "list"
                        n.className?.toString()?.contains("Button") == true -> "btn"
                        n.className?.toString()?.contains("Switch") == true -> "switch"
                        else -> "item"
                    }
                    sb.append("[$nextId]\"$label\"($role)\n")
                    boundsMap[nextId] = rect
                    if (n.isEditable) editableIds += nextId
                    nextId++
                }
            }
            for (i in 0 until n.childCount) {
                n.getChild(i)?.let { queue.add(it) }
            }
        }
        return CompactScreenSnapshot(
            packageName = pkg,
            compactText = sb.toString().trim(),
            indexedBounds = boundsMap,
            indexedEditable = editableIds
        )
    }

    fun findEditableNode(root: AccessibilityNodeInfo?): AccessibilityNodeInfo? {
        root ?: return null
        val q = ArrayDeque<AccessibilityNodeInfo>()
        q.add(root)
        var visited = 0
        while (q.isNotEmpty() && visited < 400) {
            val n = q.removeFirst()
            visited++
            if (n.isEditable) return n
            for (i in 0 until n.childCount) {
                n.getChild(i)?.let { q.add(it) }
            }
        }
        return null
    }
}

/**
 * Grounded UI Node Tree inspector (zero screen recording).
 */
data class FoundUiNode(
    val text: String,
    val contentDescription: String,
    val stateDescription: String,
    val bounds: Rect,
    val isCheckedState: Boolean?,
    val packageName: String
)

object NodeTreeInspector {
    fun findMatchingNode(
        root: AccessibilityNodeInfo?,
        keywords: List<String>
    ): FoundUiNode? {
        root ?: return null
        val queue = ArrayDeque<AccessibilityNodeInfo>()
        queue.add(root)
        var visited = 0
        while (queue.isNotEmpty() && visited < 500) {
            val node = queue.removeFirst()
            visited++
            val t = node.text?.toString().orEmpty()
            val cd = node.contentDescription?.toString().orEmpty()
            val sd = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.R) {
                node.stateDescription?.toString().orEmpty()
            } else ""
            val combined = "$t $cd".lowercase()
            if (keywords.any { kw -> combined.contains(kw.lowercase()) }) {
                val rect = Rect()
                // On split Quick Settings tiles (Vivo Funtouch OS, OxygenOS, HyperOS, One UI),
                // tapping the LEFT clickable icon circle toggles ON/OFF directly, whereas tapping
                // the center/right label ("2.71 GB" / arrow) can open a sub-panel or do nothing!
                val preferredTarget = findClickableIconChild(node) ?: node
                preferredTarget.getBoundsInScreen(rect)
                if (rect.width() > 0 && rect.height() > 0) {
                    // Trust ONLY explicit stateDescription ("On"/"Off") or checkable state.
                    // Never trust OEM action verbs like Vivo's static "Disable" text (Vivo leaves it "Disable" even when ON!).
                    val stateText = sd.lowercase()
                    val parsedState: Boolean? = when {
                        Regex("\\b(on|enabled|active)\\b").containsMatchIn(stateText) -> true
                        Regex("\\b(off|disabled|inactive)\\b").containsMatchIn(stateText) -> false
                        else -> null
                    }
                    return FoundUiNode(
                        text = t,
                        contentDescription = cd,
                        stateDescription = sd,
                        bounds = rect,
                        isCheckedState = parsedState,
                        packageName = node.packageName?.toString().orEmpty()
                    )
                }
            }
            for (i in 0 until node.childCount) {
                node.getChild(i)?.let { queue.add(it) }
            }
        }
        return null
    }

    private fun findClickableIconChild(root: AccessibilityNodeInfo): AccessibilityNodeInfo? {
        val q = ArrayDeque<AccessibilityNodeInfo>()
        q.add(root)
        var count = 0
        while (q.isNotEmpty() && count < 25) {
            val n = q.removeFirst()
            count++
            val id = n.viewIdResourceName?.lowercase().orEmpty()
            if (n !== root && n.isClickable && (id.contains("icon_container") || id.contains("tile_icon"))) {
                return n
            }
            for (i in 0 until n.childCount) {
                n.getChild(i)?.let { q.add(it) }
            }
        }
        return null
    }
}

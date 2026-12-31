# AEGIRA

AEGIRA is a 100% offline, air-gapped Android AI assistant built to help trusted family members check status, share location, toggle quick hardware settings, or locate/call contacts on your behalf through visible, grounded on-screen touch gestures — with zero internet access and zero screen recording.

## Architecture

AEGIRA is organized into seven Gradle modules across three zero-trust layers:

- **`:core-model`** — Closed action vocabulary (`ActionType`), 2-line plain-English error model (`AegiraError`), `CommandEnvelope`, `TrustedContact`, `PhoneContact`, `IconAnchor`, and `SkillConfig`.
- **`:core-security`** — Hardware-backed `KeystoreCipher` (AES-256-GCM), `AegiraDatabase` (encrypted Room store holding only trusted contact metadata, icon anchor coordinates, and privacy-safe activity summaries), `InputSanitizer`, `WakePhraseMatcher`, `ReplayAndRateLimiter`, `EphemeralPin`, `RedLinePolicy`, and `Sha256Verifier`.
- **`:core-design`** — Warm Limestone & Burnished Copper UI theme (`AegiraTheme`) with high-contrast dark mode and accessible components (`TwoLineErrorCard`, `ShieldStatusHero`, `SectionCard`).
- **`:layer1-gate`** — Event-driven `AegiraNotificationListenerService` (SMS, chat, email), trusted-contact allowlist + optional secret code word (`ContactMatcher`), Human-Active guard (`PresenceMonitor`), zero-knowledge PIN extraction (`PinRedactor`), and deterministic `RemoteInput` / offline `SmsManager` responder (`DeterministicResponder`).
- **`:layer2-brain`** — Air-gapped, amnesiac on-device planner (`LiteRtLmPlannerEngine` backed by `com.google.ai.edge.litertlm:litertlm-android` for Gemma 4 E2B `.litertlm`, plus `DeterministicMockPlanner` for dry runs) and strict JSON plan validator (`PlanJsonParser`).
- **`:layer3-executor`** — Grounded `AegiraAccessibilityService` (`canPerformGestures`, `canRetrieveWindowContent`, zero video/screen capture), visible burnished-copper touch trails & bottom **STOP** pill (`TouchOverlayController`), `TorchController`, `CompactScreenSerializer`, and `GroundedActionExecutor`.
- **`:app`** — Compose UI (`Shield`, `People`, `Skills`, `Activity` tabs), runtime orchestrator (`AegiraRuntime`), and `:app:verifyAirGapManifest` build verification.

## Hard Air-Gap & Safety Guarantees

- **Zero Network & Zero Screen Recording:** `app/src/main/AndroidManifest.xml` explicitly removes `INTERNET`, `ACCESS_NETWORK_STATE`, `ACCESS_WIFI_STATE`, `FOREGROUND_SERVICE_MEDIA_PROJECTION`, and `CAPTURE_VIDEO_OUTPUT` via `tools:node="remove"`, verified on every build by `./gradlew :app:verifyAirGapManifest` (or `gradle :app:verifyAirGapManifest`).
- **Red-Line Policy:** Banking, UPI, wallets, password managers, Play Store/installers, Device Admin, OTP/URL commands are permanently blocked in `RedLinePolicy`.
- **Ephemeral PIN Handling:** Emergency unlock codes (off by default; requires per-contact opt-in + secret code word) are redacted into `[PIN_REDACTED]` before Layer 2 runs and zero-filled (`'\u0000'`) immediately after use.
- **Amnesiac AI Lifecycle:** The local LLM initializes lazily for a request and unloads/wipes immediately afterward, storing no chat history or user data.

## Offline Model Setup

Model weights are excluded from Git because `gemma-4-E2B-it.litertlm` (~2.37 GB) exceeds GitHub's 100 MB file limit.

1. Place `gemma-4-E2B-it.litertlm` on the device (or under `models/` locally).
2. Open AEGIRA → **Skills** → **Offline Brain** and import the `.litertlm` file using the system file picker (verified via SHA-256).
3. Until a model is imported, AEGIRA can still run deterministic dry-run and basic task planning via `DeterministicMockPlanner`.

## Build & Verify

- **Requirements:** JDK 17+, Android SDK (`compileSdk 37`, `targetSdk 35`, `minSdk 26`), Gradle `9.6.0` (configured in `gradle/wrapper/gradle-wrapper.properties`). Set `sdk.dir` in `local.properties` or `ANDROID_HOME`.
- **Run unit tests, air-gap check, and debug APK build:**

```bash
./gradlew :core-security:test :layer1-gate:test :layer2-brain:test :app:verifyAirGapManifest :app:assembleDebug
```

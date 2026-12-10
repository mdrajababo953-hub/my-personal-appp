package com.example.network

import android.util.Base64
import java.net.URI
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.Certificate
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.CertificatePinner
import okhttp3.ConnectionSpec
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject

import com.example.firebase.AdminLockoutRecord
import com.example.firebase.AppUserRecord
import com.example.firebase.BlockedDeviceRecord
import com.example.firebase.GlobalAppConfigRecord
import com.example.firebase.TamperAlertRecord
import com.example.firebase.VipFreePostRecord
import com.google.firebase.Timestamp
import java.util.Date

data class VercelVerifyResult(
  val ok: Boolean,
  val normalizedUrl: String = "",
  val certPinsCsv: String = "",
  val masterKeyReady: Boolean = false,
  val requestPassConfigured: Boolean = false,
  val message: String = "",
)

data class VercelSealResult(
  val ok: Boolean,
  val sealedVaultBlob: String = "",
  val vaultVersion: Long = 0L,
  val savedToFirestore: Boolean = false,
  val message: String = "",
)

data class VercelUnlockResult(
  val ok: Boolean,
  val secret: String = "",
  val errorCode: String = "",
  val message: String = "",
  val deviceBlocked: Boolean = false,
  val capturedPinsCsv: String = "",
)

data class VercelNotifPayload(
  val enabled: Boolean = false,
  val title: String = "",
  val message: String = "",
  val accent: String = "CYAN",
)

data class VercelRunGateResult(
  val ok: Boolean,
  val blocked: Boolean = false,
  val errorCode: String = "",
  val message: String = "",
  val activeUsersCount: Long = 0L,
  val blockedCount: Long = 0L,
  val crackAttemptsCount: Long = 0L,
  val syncedToFirestore: Boolean = false,
  val capturedPinsCsv: String = "",
  val notif: VercelNotifPayload? = null,
  val appSyncConfig: GlobalAppConfigRecord? = null,
  val appSyncPost: VipFreePostRecord? = null,
)

data class VercelCheckInResult(
  val ok: Boolean,
  val blocked: Boolean = false,
  val vipValid: Boolean = true,
  val vipCode: String = "OK",
  val vipError: String = "",
  val errorCode: String = "",
  val message: String = "",
  val activeUsersCount: Long = 0L,
  val syncedToFirestore: Boolean = false,
  val capturedPinsCsv: String = "",
  val notif: VercelNotifPayload? = null,
  val appSyncConfig: GlobalAppConfigRecord? = null,
  val appSyncPost: VipFreePostRecord? = null,
)

data class VercelPanelTelemetry(
  val ok: Boolean,
  val users: List<AppUserRecord> = emptyList(),
  val blockedDevices: List<BlockedDeviceRecord> = emptyList(),
  val tamperAlerts: List<TamperAlertRecord> = emptyList(),
  val lockouts: List<AdminLockoutRecord> = emptyList(),
  val errorMessage: String = "",
)

object VercelApiClient {

  const val REQUIRED_GATEWAY_REV = 3
  private const val MIN_SUPPORTED_VERSION_CODE = 5
  private const val GCM_IV_LEN = 12
  private const val GCM_TAG_BITS = 128
  private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()
  private val secureRandom = SecureRandom()

  fun normalizeVercelEndpoint(rawUrl: String): String {
    val trimmed = rawUrl.trim()
    if (trimmed.isEmpty()) return ""
    val withScheme = when {
      trimmed.startsWith("https://", ignoreCase = true) -> trimmed
      trimmed.startsWith("http://", ignoreCase = true) -> "https://" + trimmed.substring(7)
      else -> "https://$trimmed"
    }
    return try {
      val uri = URI(withScheme)
      if (!uri.scheme.equals("https", ignoreCase = true)) return ""
      val host = uri.host?.trim()?.lowercase().orEmpty()
      if (host.isEmpty() || !host.contains('.') || isDisallowedHost(host)) return ""
      val rawPath = uri.path?.trim().orEmpty()
      val finalPath = when {
        rawPath.isEmpty() || rawPath == "/" -> "/api/v5"
        rawPath.endsWith("/") -> rawPath.dropLast(1)
        else -> rawPath
      }
      val portSuffix = if (uri.port != -1 && uri.port != 443) ":${uri.port}" else ""
      "https://$host$portSuffix$finalPath"
    } catch (_: Throwable) {
      ""
    }
  }

  private fun isDisallowedHost(host: String): Boolean {
    val clean = host.removePrefix("[").removeSuffix("]").lowercase()
    if (clean == "localhost" || clean.endsWith(".local") || clean.endsWith(".internal") || clean.endsWith(".localhost")) {
      return true
    }
    if (clean == "::1" || clean.startsWith("fe80:") || clean.startsWith("fc") || clean.startsWith("fd")) {
      return true
    }
    val ipv4 = Regex("""^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$""").matchEntire(clean)
    if (ipv4 != null) {
      val a = ipv4.groupValues[1].toIntOrNull() ?: return true
      val b = ipv4.groupValues[2].toIntOrNull() ?: return true
      if (a == 0 || a == 10 || a == 127) return true
      if (a == 169 && b == 254) return true
      if (a == 172 && b in 16..31) return true
      if (a == 192 && b == 168) return true
    }
    return false
  }

  fun extractHost(endpointUrl: String): String {
    return try {
      URI(endpointUrl).host?.trim()?.lowercase().orEmpty()
    } catch (_: Throwable) {
      ""
    }
  }

  fun parsePinsList(certPinsCsv: String): List<String> {
    return certPinsCsv.split(',')
      .map { it.trim() }
      .filter { it.startsWith("sha256/") && it.length >= 50 }
      .distinct()
  }

  fun buildPinnedClient(host: String, certPinsCsv: String): OkHttpClient {
    return buildPinnedClientWithTimeouts(
      host = host,
      certPinsCsv = certPinsCsv,
      connectSec = 12L,
      readSec = 18L,
      writeSec = 12L,
      callSec = 25L,
    )
  }

  private fun buildFastWatchdogClient(host: String, certPinsCsv: String): OkHttpClient {
    return buildPinnedClientWithTimeouts(
      host = host,
      certPinsCsv = certPinsCsv,
      connectSec = 3L,
      readSec = 4L,
      writeSec = 3L,
      callSec = 5L,
    )
  }

  private fun buildPinnedClientWithTimeouts(
    host: String,
    certPinsCsv: String,
    connectSec: Long,
    readSec: Long,
    writeSec: Long,
    callSec: Long,
  ): OkHttpClient {
    val pins = parsePinsList(certPinsCsv)
    val builder = OkHttpClient.Builder()
      .connectionSpecs(listOf(ConnectionSpec.MODERN_TLS))
      .connectTimeout(connectSec, TimeUnit.SECONDS)
      .readTimeout(readSec, TimeUnit.SECONDS)
      .writeTimeout(writeSec, TimeUnit.SECONDS)
      .callTimeout(callSec, TimeUnit.SECONDS)
      .followRedirects(false)
      .followSslRedirects(false)

    if (host.isNotBlank() && pins.isNotEmpty()) {
      val pinner = CertificatePinner.Builder().apply {
        for (pin in pins) {
          add(host, pin)
        }
      }.build()
      builder.certificatePinner(pinner)
    }
    return builder.build()
  }

  fun extractPinsCsv(certificates: List<Certificate>): String {
    if (certificates.isEmpty()) return ""
    return certificates.take(3)
      .mapNotNull { cert ->
        runCatching { CertificatePinner.pin(cert) }.getOrNull()
      }
      .distinct()
      .joinToString(",")
  }

  fun generateNonceHex(numBytes: Int = 16): String {
    val bytes = ByteArray(numBytes.coerceIn(8, 32))
    secureRandom.nextBytes(bytes)
    return bytes.joinToString("") { "%02x".format(it) }
  }

  fun hmacSha256Hex(secret: String, message: String): String {
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(secret.toByteArray(Charsets.UTF_8), "HmacSHA256"))
    val digest = mac.doFinal(message.toByteArray(Charsets.UTF_8))
    return digest.joinToString("") { "%02x".format(it) }
  }

  fun sha256Hex(input: String): String {
    val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
    return digest.joinToString("") { "%02x".format(it) }
  }

  fun constantTimeEquals(a: String, b: String): Boolean {
    val ab = a.toByteArray(Charsets.UTF_8)
    val bb = b.toByteArray(Charsets.UTF_8)
    return MessageDigest.isEqual(ab, bb)
  }

  private fun parseSignedNotifPayload(
    json: JSONObject,
    hmacSecret: String,
    nonce: String,
  ): VercelNotifPayload? {
    val notifObj = json.optJSONObject("notif") ?: return null
    val notifSig = json.optString("notifSig", "").trim()
    if (notifSig.isBlank()) return null
    val enabled = notifObj.optBoolean("enabled", false)
    val rawTitle = notifObj.optString("title", "")
    val rawMessage = notifObj.optString("message", "")
    val rawAccent = notifObj.optString("accent", "CYAN")
    val flag = if (enabled) "1" else "0"
    val expectedSig = hmacSha256Hex(
      hmacSecret,
      "V5_NOTIF|$nonce|$flag|$rawTitle|$rawMessage|$rawAccent",
    )
    if (!constantTimeEquals(notifSig, expectedSig)) return null
    val cleanAccent = rawAccent.trim().uppercase().takeIf {
      it in setOf("GOLD", "CYAN", "EMERALD", "CRIMSON")
    } ?: "CYAN"
    return VercelNotifPayload(
      enabled = enabled,
      title = rawTitle.trim().take(100),
      message = rawMessage.trim().take(400),
      accent = cleanAccent,
    )
  }

  internal fun parseSignedAppSync(
    json: JSONObject,
    hmacSecret: String,
    gatewayRev: Int,
    serverTs: Long,
    nonce: String,
  ): Pair<GlobalAppConfigRecord, VipFreePostRecord>? {
    val rawSync = json.optString("appSyncJson", "").trim()
    val syncSig = json.optString("appSyncSig", "").trim()
    if (rawSync.isEmpty() || syncSig.isEmpty()) return null
    val expectedSig = hmacSha256Hex(
      hmacSecret,
      "V5_SYNC|$gatewayRev|$serverTs|$nonce|${sha256Hex(rawSync)}",
    )
    if (!constantTimeEquals(syncSig, expectedSig)) return null
    return try {
      val syncObj = JSONObject(rawSync)
      val c = syncObj.optJSONObject("config")
      val p = syncObj.optJSONObject("post")
      val cfg = if (c != null) {
        GlobalAppConfigRecord(
          maintenanceMode = c.optBoolean("maintenanceMode", false),
          maintenanceMessage = c.optString("maintenanceMessage", ""),
          vipOnlyLaunch = c.optBoolean("vipOnlyLaunch", false),
          terminalInputLocked = c.optBoolean("terminalInputLocked", false),
          blockNewRedemptions = c.optBoolean("blockNewRedemptions", false),
          allowDismissUpdate = c.optBoolean("allowDismissUpdate", true),
          forceUpdateTitle = c.optString("forceUpdateTitle", ""),
          announcement = c.optString("announcement", ""),
          bannerAccent = c.optString("bannerAccent", "GOLD"),
          notifEnabled = c.optBoolean("notifEnabled", false),
          notifTitle = c.optString("notifTitle", ""),
          notifMessage = c.optString("notifMessage", ""),
          notifAccent = c.optString("notifAccent", "CYAN"),
          forceUpdateUrl = c.optString("forceUpdateUrl", ""),
          supportUrl = c.optString("supportUrl", ""),
          channelUrl = c.optString("channelUrl", ""),
          appTitleOverride = c.optString("appTitleOverride", ""),
          appSubtitleOverride = c.optString("appSubtitleOverride", ""),
          terminalFontSizeSp = c.optInt("terminalFontSizeSp", 9).coerceIn(8, 16),
          maxTerminalLines = c.optInt("maxTerminalLines", 120).coerceIn(60, 2000),
          autoClearTopLogs = c.optBoolean("autoClearTopLogs", true),
          terminalLineSpacing = c.optString("terminalLineSpacing", "NORMAL"),
          showLineNumbers = c.optBoolean("showLineNumbers", false),
          terminalWordWrap = c.optBoolean("terminalWordWrap", false),
          showCopyLogBtn = c.optBoolean("showCopyLogBtn", true),
          confirmDeleteAccount = c.optBoolean("confirmDeleteAccount", true),
          lightingMode = c.optString("lightingMode", "STANDARD"),
          vipWingsEnabled = c.optBoolean("vipWingsEnabled", true),
          vipWelcomeNote = c.optString("vipWelcomeNote", ""),
          macro1Label = c.optString("macro1Label", "Input 1"),
          macro1Command = c.optString("macro1Command", "1"),
          macro2Label = c.optString("macro2Label", "Input 2"),
          macro2Command = c.optString("macro2Command", "2"),
          showLiveCounter = c.optBoolean("showLiveCounter", false),
          allowFloatingWindow = c.optBoolean("allowFloatingWindow", true),
          showQuickMacros = c.optBoolean("showQuickMacros", true),
          showDeleteAccountBtn = c.optBoolean("showDeleteAccountBtn", true),
          autoScrollTerminal = c.optBoolean("autoScrollTerminal", true),
          autoClearOnRestart = c.optBoolean("autoClearOnRestart", false),
          compactHeaderMode = c.optBoolean("compactHeaderMode", false),
          freeVaultVersion = c.optLong("freeVaultVersion", 0L).coerceAtLeast(0L),
          vipVaultVersion = c.optLong("vipVaultVersion", 0L).coerceAtLeast(0L),
          pinnedCertHashes = c.optString("pinnedCertHashes", ""),
          minAppVersionCode = c.optInt("minAppVersionCode", 5).coerceAtLeast(5),
        )
      } else {
        GlobalAppConfigRecord()
      }
      val post = if (p != null) {
        VipFreePostRecord(
          enabled = p.optBoolean("enabled", false),
          title = p.optString("title", "vip key free"),
          content = p.optString("content", ""),
          linkUrl = p.optString("linkUrl", ""),
        )
      } else {
        VipFreePostRecord()
      }
      cfg to post
    } catch (_: Throwable) {
      null
    }
  }

  fun deriveEphemeralResponseKey(
    hmacSecret: String,
    nonce: String,
    ts: Long,
    deviceId: String,
  ): ByteArray {
    val material = "ARIYAN_V5_RESP|$hmacSecret|$nonce|$ts|$deviceId"
    return MessageDigest.getInstance("SHA-256").digest(material.toByteArray(Charsets.UTF_8))
  }

  fun encryptEphemeralEnvelope(
    keyBytes: ByteArray,
    plaintext: String,
    aad: String,
  ): Triple<String, String, String> {
    val iv = ByteArray(GCM_IV_LEN)
    secureRandom.nextBytes(iv)
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
    cipher.updateAAD(aad.toByteArray(Charsets.UTF_8))
    val out = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
    val ct = out.copyOfRange(0, out.size - 16)
    val tag = out.copyOfRange(out.size - 16, out.size)
    return Triple(
      Base64.encodeToString(iv, Base64.NO_WRAP),
      Base64.encodeToString(ct, Base64.NO_WRAP),
      Base64.encodeToString(tag, Base64.NO_WRAP),
    )
  }

  fun decryptEphemeralEnvelope(
    keyBytes: ByteArray,
    ivB64: String,
    ctB64: String,
    tagB64: String,
    aad: String,
  ): String? {
    return try {
      val iv = Base64.decode(ivB64, Base64.NO_WRAP)
      val ct = Base64.decode(ctB64, Base64.NO_WRAP)
      val tag = Base64.decode(tagB64, Base64.NO_WRAP)
      if (iv.size != GCM_IV_LEN || tag.size != 16 || ct.isEmpty()) return null
      val combined = ByteArray(ct.size + tag.size)
      System.arraycopy(ct, 0, combined, 0, ct.size)
      System.arraycopy(tag, 0, combined, ct.size, tag.size)
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
      cipher.updateAAD(aad.toByteArray(Charsets.UTF_8))
      val plain = cipher.doFinal(combined)
      val text = String(plain, Charsets.UTF_8)
      plain.fill(0)
      text
    } catch (_: Throwable) {
      null
    }
  }

  suspend fun verifyAndPinEndpoint(
    rawUrl: String,
    hmacSecret: String,
    adminSecret: String,
    requestPass: String,
  ): VercelVerifyResult = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    if (endpoint.isBlank()) {
      return@withContext VercelVerifyResult(ok = false, message = "Enter a valid Vercel HTTPS URL.")
    }
    if (hmacSecret.trim().length < 16 || adminSecret.trim().length < 12) {
      return@withContext VercelVerifyResult(
        ok = false,
        message = "Enter HMAC Secret (16+ chars) and Admin Secret (12+ chars) first.",
      )
    }
    val host = extractHost(endpoint)
    val ts = System.currentTimeMillis()
    val nonce = generateNonceHex()
    val cleanHmac = hmacSecret.trim()
    val cleanAdmin = adminSecret.trim()
    val cleanReqPass = requestPass.trim()
    val adminDigest = sha256Hex("ARIYAN_V5_ADMIN|$cleanAdmin")
    val reqPassDigest = sha256Hex("ARIYAN_V5_REQ|$cleanReqPass")
    val canonical = "V5_VERIFY|$ts|$nonce|$adminDigest|$reqPassDigest"
    val sig = hmacSha256Hex(cleanHmac, canonical)

    val bodyJson = JSONObject().apply {
      put("op", "verify")
      put("ts", ts)
      put("nonce", nonce)
      put("versionCode", MIN_SUPPORTED_VERSION_CODE)
      put("adminDigest", adminDigest)
      put("requestPassDigest", reqPassDigest)
    }.toString()

    val client = buildPinnedClient(host, "")
    val request = Request.Builder()
      .url("$endpoint?op=verify")
      .header("Content-Type", "application/json")
      .header("X-Ariyan-Version", MIN_SUPPORTED_VERSION_CODE.toString())
      .header("X-Ariyan-Ts", ts.toString())
      .header("X-Ariyan-Nonce", nonce)
      .header("X-Ariyan-Sig", sig)
      .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
      .build()

    try {
      client.newCall(request).execute().use { resp ->
        val pinsCsv = extractPinsCsv(resp.handshake?.peerCertificates.orEmpty())
        val rawBody = resp.body?.string().orEmpty()
        val json = runCatching { JSONObject(rawBody) }.getOrNull()
        if (!resp.isSuccessful || json == null) {
          val rawErr = json?.optString("error")?.takeIf { it.isNotBlank() }.orEmpty()
          val errCode = json?.optString("code").orEmpty()
          val errMsg = when {
            resp.code == 404 ->
              "/api/v5 not found on Vercel (HTTP 404). Place the file at 'api/v5.js' in your project and redeploy."
            json == null && (resp.code == 401 || resp.code == 403) ->
              "Vercel Deployment Protection or SSO Auth is enabled (HTTP ${resp.code}). Disable Deployment Protection in Vercel Settings."
            resp.code == 405 ->
              "This endpoint is not running as a Serverless Function (HTTP 405). Deploy 'api/v5.js' and 'vercel.json' properly."
            resp.code == 503 || rawErr.contains("incomplete", ignoreCase = true) ->
              "An outdated or unconfigured api/v5.js is deployed here. Save/Copy the latest 'api/v5.js' above, redeploy to Vercel, and tap Verify."
            errCode == "EXPIRED_NONCE" ->
              "Device clock is off by more than 90 seconds. Set phone Date & Time to 'Automatic' and retry Verify."
            resp.code == 401 || resp.code == 403 ->
              "Hidden Passport mismatch with deployed api/v5.js ($rawErr). Redeploy the latest 'api/v5.js' to Vercel."
            else ->
              rawErr.ifBlank { "Vercel server error (HTTP ${resp.code})" }
          }
          return@withContext VercelVerifyResult(ok = false, message = errMsg)
        }
        val okFlag = json.optBoolean("ok", false)
        val gatewayRev = json.optInt("gatewayRev", 0)
        if (gatewayRev < REQUIRED_GATEWAY_REV) {
          return@withContext VercelVerifyResult(
            ok = false,
            message = "Outdated api/v5.js deployed (rev $gatewayRev < $REQUIRED_GATEWAY_REV). Save/Copy the latest api/v5.js and redeploy to Vercel.",
          )
        }
        val echoNonce = json.optString("nonce")
        val serverTs = json.optLong("serverTs", 0L)
        val masterReady = json.optBoolean("masterKeyReady", false)
        val reqPassOk = json.optBoolean("requestPassMatched", false)
        val respSig = json.optString("sig")
        val expectedRespSig = hmacSha256Hex(
          cleanHmac,
          "V5_VERIFY_RESP|$gatewayRev|$serverTs|$echoNonce|$masterReady|$reqPassOk",
        )
        if (!okFlag || echoNonce != nonce || !constantTimeEquals(respSig, expectedRespSig)) {
          return@withContext VercelVerifyResult(
            ok = false,
            message = "Vercel response signature or Hidden Passport HMAC mismatch. Redeploy latest api/v5.js and retry.",
          )
        }
        if (!masterReady) {
          return@withContext VercelVerifyResult(
            ok = false,
            message = "ARIYAN_VAULT_MASTER_KEY is not configured in Vercel api/v5.js.",
          )
        }
        if (!reqPassOk) {
          return@withContext VercelVerifyResult(
            ok = false,
            message = "ARIYAN_REQUEST_PASS on Vercel does not match this app's Request Password.",
          )
        }
        if (pinsCsv.isBlank()) {
          return@withContext VercelVerifyResult(
            ok = false,
            message = "Could not capture TLS certificate pin.",
          )
        }
        VercelVerifyResult(
          ok = true,
          normalizedUrl = endpoint,
          certPinsCsv = pinsCsv,
          masterKeyReady = true,
          requestPassConfigured = true,
          message = "Vercel API verified and TLS certificate pinned successfully!",
        )
      }
    } catch (t: Throwable) {
      val detail = t.message?.takeIf { it.isNotBlank() }?.take(120) ?: t.javaClass.simpleName
      VercelVerifyResult(
        ok = false,
        message = "Failed to connect to Vercel server ($detail).",
      )
    }
  }

  suspend fun sealVaultViaVercel(
    rawUrl: String,
    certPinsCsv: String,
    hmacSecret: String,
    adminSecret: String,
    freePass: String,
    vipPass: String,
    vaultVersion: Long,
  ): VercelSealResult = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    if (endpoint.isBlank()) {
      return@withContext VercelSealResult(ok = false, message = "Vercel URL is not configured.")
    }
    val cleanHmac = hmacSecret.trim()
    val cleanAdmin = adminSecret.trim()
    if (cleanHmac.length < 16 || cleanAdmin.length < 12) {
      return@withContext VercelSealResult(ok = false, message = "HMAC Secret or Admin Secret is invalid.")
    }
    val host = extractHost(endpoint)
    val ts = System.currentTimeMillis()
    val nonce = generateNonceHex()
    val adminDigest = sha256Hex("ARIYAN_V5_ADMIN|$cleanAdmin")
    val canonical = "V5_SEAL|$ts|$nonce|$adminDigest|$vaultVersion"
    val sig = hmacSha256Hex(cleanHmac, canonical)

    // Encrypt admin payload for transit using SHA-256(hmac + adminSecret + nonce + ts)
    val transportKey = MessageDigest.getInstance("SHA-256")
      .digest("ARIYAN_V5_SEAL_REQ|$cleanHmac|$cleanAdmin|$nonce|$ts".toByteArray(Charsets.UTF_8))
    val plainPayload = JSONObject().apply {
      put("freePass", freePass)
      put("vipPass", vipPass)
      put("vaultVersion", vaultVersion)
    }.toString()
    val (ivB64, ctB64, tagB64) = encryptEphemeralEnvelope(
      keyBytes = transportKey,
      plaintext = plainPayload,
      aad = "$nonce|$ts|SEAL",
    )

    val bodyJson = JSONObject().apply {
      put("op", "seal-vault")
      put("ts", ts)
      put("nonce", nonce)
      put("versionCode", MIN_SUPPORTED_VERSION_CODE)
      put("vaultVersion", vaultVersion)
      put("adminDigest", adminDigest)
      put("iv", ivB64)
      put("ct", ctB64)
      put("tag", tagB64)
    }.toString()

    val client = buildPinnedClient(host, certPinsCsv)
    val request = Request.Builder()
      .url("$endpoint?op=seal-vault")
      .header("Content-Type", "application/json")
      .header("X-Ariyan-Version", MIN_SUPPORTED_VERSION_CODE.toString())
      .header("X-Ariyan-Ts", ts.toString())
      .header("X-Ariyan-Nonce", nonce)
      .header("X-Ariyan-Sig", sig)
      .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
      .build()

    try {
      client.newCall(request).execute().use { resp ->
        val rawBody = resp.body?.string().orEmpty()
        val json = runCatching { JSONObject(rawBody) }.getOrNull()
        if (!resp.isSuccessful || json == null) {
          val err = json?.optString("error")?.takeIf { it.isNotBlank() } ?: "Seal failed (${resp.code})"
          return@withContext VercelSealResult(ok = false, message = err)
        }
        val okFlag = json.optBoolean("ok", false)
        val echoNonce = json.optString("nonce")
        val sealedBlob = json.optString("sealedVaultBlob")
        val savedFirestore = json.optBoolean("savedToFirestore", false)
        val respVersion = json.optLong("vaultVersion", vaultVersion)
        val respSig = json.optString("sig")
        val expectedSig = hmacSha256Hex(
          cleanHmac,
          "V5_SEAL_RESP|$echoNonce|$respVersion|${sha256Hex(sealedBlob)}",
        )
        if (!okFlag || echoNonce != nonce || sealedBlob.isBlank() || !constantTimeEquals(respSig, expectedSig)) {
          return@withContext VercelSealResult(ok = false, message = "Vercel vault seal signature verification failed.")
        }
        VercelSealResult(
          ok = true,
          sealedVaultBlob = sealedBlob,
          vaultVersion = respVersion,
          savedToFirestore = savedFirestore,
          message = "Vault passwords encrypted with Vercel Master Key.",
        )
      }
    } catch (t: Throwable) {
      val detail = t.message?.takeIf { it.isNotBlank() }?.take(120) ?: t.javaClass.simpleName
      VercelSealResult(ok = false, message = "Vercel seal error ($detail).")
    }
  }

  suspend fun requestRuntimeUnlock(
    rawUrl: String,
    certPinsCsv: String,
    hmacSecret: String,
    requestPass: String,
    deviceId: String,
    deviceName: String,
    mode: String,
    vipKeyId: String,
    apkCertSha256: String,
    integrityToken: String,
    sealedVaultBlob: String,
  ): VercelUnlockResult = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    if (endpoint.isBlank()) {
      return@withContext VercelUnlockResult(ok = false, errorCode = "NO_ENDPOINT", message = "Gateway endpoint is not configured.")
    }
    val pins = parsePinsList(certPinsCsv)
    val cleanHmac = hmacSecret.trim()
    val cleanReqPass = requestPass.trim()
    if (cleanHmac.length < 16 || cleanReqPass.isEmpty()) {
      return@withContext VercelUnlockResult(ok = false, errorCode = "NO_CRED", message = "API request credentials are missing.")
    }

    val host = extractHost(endpoint)
    val ts = System.currentTimeMillis()
    val nonce = generateNonceHex()
    val cleanMode = mode.trim().uppercase()
    val cleanVipKey = vipKeyId.trim()
    val canonical = "V5_UNLOCK|$ts|$nonce|$deviceId|$cleanMode|$cleanVipKey|$apkCertSha256|$cleanReqPass"
    val sig = hmacSha256Hex(cleanHmac, canonical)

    val bodyJson = JSONObject().apply {
      put("op", "unlock")
      put("ts", ts)
      put("nonce", nonce)
      put("versionCode", MIN_SUPPORTED_VERSION_CODE)
      put("deviceId", deviceId)
      put("deviceName", deviceName.take(64))
      put("mode", cleanMode)
      put("vipKeyId", cleanVipKey)
      put("requestPass", cleanReqPass)
      put("apkCertSha256", apkCertSha256)
      put("integrityToken", integrityToken)
      if (sealedVaultBlob.isNotBlank()) {
        put("sealedVaultBlob", sealedVaultBlob)
      }
    }.toString()

    val client = buildPinnedClient(host, certPinsCsv)
    val request = Request.Builder()
      .url("$endpoint?op=unlock")
      .header("Content-Type", "application/json")
      .header("X-Ariyan-Version", MIN_SUPPORTED_VERSION_CODE.toString())
      .header("X-Ariyan-Ts", ts.toString())
      .header("X-Ariyan-Nonce", nonce)
      .header("X-Ariyan-Sig", sig)
      .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
      .build()

    try {
      client.newCall(request).execute().use { resp ->
        val rawBody = resp.body?.string().orEmpty()
        val json = runCatching { JSONObject(rawBody) }.getOrNull()
          ?: return@withContext VercelUnlockResult(ok = false, errorCode = "BAD_JSON", message = "Invalid server response.")

        val blocked = json.optBoolean("blocked", false)
        if (blocked) {
          return@withContext VercelUnlockResult(
            ok = false,
            errorCode = "DEVICE_BLOCKED",
            message = json.optString("error", "Device blocked by server."),
            deviceBlocked = true,
          )
        }
        if (!resp.isSuccessful || !json.optBoolean("ok", false)) {
          return@withContext VercelUnlockResult(
            ok = false,
            errorCode = json.optString("code", "HTTP_${resp.code}"),
            message = json.optString("error", "Unlock denied (${resp.code})"),
          )
        }

        val echoNonce = json.optString("nonce")
        val serverTs = json.optLong("serverTs", 0L)
        val ivB64 = json.optString("iv")
        val ctB64 = json.optString("ct")
        val tagB64 = json.optString("tag")
        val respSig = json.optString("sig")

        val expectedSig = hmacSha256Hex(
          cleanHmac,
          "V5_UNLOCK_RESP|$serverTs|$echoNonce|$deviceId|$cleanMode|$ivB64|$ctB64|$tagB64",
        )
        if (echoNonce != nonce || !constantTimeEquals(respSig, expectedSig)) {
          return@withContext VercelUnlockResult(
            ok = false,
            errorCode = "SIG_MISMATCH",
            message = "Server signature mismatch!",
          )
        }

        val ephKey = deriveEphemeralResponseKey(cleanHmac, nonce, ts, deviceId)
        val plain = decryptEphemeralEnvelope(
          keyBytes = ephKey,
          ivB64 = ivB64,
          ctB64 = ctB64,
          tagB64 = tagB64,
          aad = "$nonce|$ts|$deviceId|$cleanMode",
        )
        ephKey.fill(0)

        if (plain.isNullOrEmpty()) {
          return@withContext VercelUnlockResult(
            ok = false,
            errorCode = "DECRYPT_FAIL",
            message = "Failed to decrypt runtime secret.",
          )
        }
        val capturedPins = if (pins.isEmpty()) extractPinsCsv(resp.handshake?.peerCertificates.orEmpty()) else ""
        VercelUnlockResult(ok = true, secret = plain, capturedPinsCsv = capturedPins)
      }
    } catch (t: Throwable) {
      val detail = t.message?.takeIf { it.isNotBlank() }?.take(120) ?: t.javaClass.simpleName
      VercelUnlockResult(
        ok = false,
        errorCode = "NETWORK_FAIL",
        message = "Failed to connect to gateway server ($detail).",
      )
    }
  }

  suspend fun verifyPreRun(
    rawUrl: String,
    certPinsCsv: String,
    hmacSecret: String,
    requestPass: String,
    deviceId: String,
    deviceName: String,
    mode: String,
    vipKeyId: String,
    apkCertSha256: String,
    appVersion: String,
  ): VercelRunGateResult = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    if (endpoint.isBlank()) {
      return@withContext VercelRunGateResult(ok = false, errorCode = "NO_ENDPOINT", message = "Gateway endpoint is not configured.")
    }
    val pins = parsePinsList(certPinsCsv)
    val cleanHmac = hmacSecret.trim()
    val cleanReqPass = requestPass.trim()
    if (cleanHmac.length < 16 || cleanReqPass.isEmpty()) {
      return@withContext VercelRunGateResult(ok = false, errorCode = "NO_CRED", message = "API credentials unavailable.")
    }

    val host = extractHost(endpoint)
    val ts = System.currentTimeMillis()
    val nonce = generateNonceHex()
    val cleanMode = mode.trim().uppercase()
    val cleanVipKey = vipKeyId.trim()
    val canonical = "V5_RUN_GATE|$ts|$nonce|$deviceId|$cleanMode|$cleanVipKey|$apkCertSha256|$cleanReqPass"
    val sig = hmacSha256Hex(cleanHmac, canonical)

    val bodyJson = JSONObject().apply {
      put("op", "verify-run")
      put("ts", ts)
      put("nonce", nonce)
      put("versionCode", MIN_SUPPORTED_VERSION_CODE)
      put("deviceId", deviceId)
      put("deviceName", deviceName.take(64))
      put("appVersion", appVersion.take(24))
      put("mode", cleanMode)
      put("vipKeyId", cleanVipKey)
      put("requestPass", cleanReqPass)
      put("apkCertSha256", apkCertSha256)
    }.toString()

    val client = buildFastWatchdogClient(host, certPinsCsv)
    val request = Request.Builder()
      .url("$endpoint?op=verify-run")
      .header("Content-Type", "application/json")
      .header("X-Ariyan-Version", MIN_SUPPORTED_VERSION_CODE.toString())
      .header("X-Ariyan-Ts", ts.toString())
      .header("X-Ariyan-Nonce", nonce)
      .header("X-Ariyan-Sig", sig)
      .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
      .build()

    try {
      client.newCall(request).execute().use { resp ->
        val rawBody = resp.body?.string().orEmpty()
        val json = runCatching { JSONObject(rawBody) }.getOrNull()
        if (json == null) {
          val errCode = if (resp.code == 404 || resp.code == 405) "OUTDATED_GATEWAY" else "HTTP_${resp.code}"
          val errMsg = when (resp.code) {
            404, 405 -> "Server gateway endpoint unavailable (HTTP ${resp.code})."
            else -> "Invalid server response (HTTP ${resp.code})."
          }
          return@withContext VercelRunGateResult(ok = false, errorCode = errCode, message = errMsg)
        }

        val blocked = json.optBoolean("blocked", false)
        if (blocked) {
          return@withContext VercelRunGateResult(
            ok = false,
            blocked = true,
            errorCode = json.optString("code", "DEVICE_BLOCKED"),
            message = json.optString("error", "This device is permanently blocked."),
          )
        }
        if (!resp.isSuccessful || !json.optBoolean("ok", false)) {
          return@withContext VercelRunGateResult(
            ok = false,
            errorCode = json.optString("code", "HTTP_${resp.code}"),
            message = json.optString("error", "Server verification denied (${resp.code})."),
          )
        }

        val gatewayRev = json.optInt("gatewayRev", 0)
        if (gatewayRev < REQUIRED_GATEWAY_REV) {
          return@withContext VercelRunGateResult(
            ok = false,
            errorCode = "OUTDATED_GATEWAY",
            message = "Server update required (rev $gatewayRev < $REQUIRED_GATEWAY_REV).",
          )
        }

        val echoNonce = json.optString("nonce")
        val serverTs = json.optLong("serverTs", 0L)
        val allowed = json.optBoolean("allowed", false)
        val respBlocked = json.optBoolean("blocked", false)
        val respSig = json.optString("sig")
        val expectedSig = hmacSha256Hex(
          cleanHmac,
          "V5_RUN_GATE_RESP|$gatewayRev|$serverTs|$echoNonce|$deviceId|$allowed|$respBlocked",
        )
        if (echoNonce != nonce || !allowed || !constantTimeEquals(respSig, expectedSig)) {
          return@withContext VercelRunGateResult(
            ok = false,
            errorCode = "SIG_MISMATCH",
            message = "Gateway signature mismatch.",
          )
        }
        val capturedPins = if (pins.isEmpty()) extractPinsCsv(resp.handshake?.peerCertificates.orEmpty()) else ""
        val parsedNotif = parseSignedNotifPayload(json, cleanHmac, nonce)
        val parsedSync = parseSignedAppSync(json, cleanHmac, gatewayRev, serverTs, nonce)
        VercelRunGateResult(
          ok = true,
          blocked = false,
          activeUsersCount = json.optLong("activeUsersCount", 0L),
          blockedCount = json.optLong("blockedCount", 0L),
          crackAttemptsCount = json.optLong("crackAttemptsCount", 0L),
          syncedToFirestore = json.optBoolean("syncedToFirestore", false),
          capturedPinsCsv = capturedPins,
          notif = parsedNotif,
          appSyncConfig = parsedSync?.first,
          appSyncPost = parsedSync?.second,
        )
      }
    } catch (t: Throwable) {
      val detail = t.message?.takeIf { it.isNotBlank() }?.take(120) ?: t.javaClass.simpleName
      VercelRunGateResult(
        ok = false,
        errorCode = "NETWORK_FAIL",
        message = "Gateway verification failed ($detail). Check internet connection.",
      )
    }
  }

  suspend fun reportMemberCheckIn(
    rawUrl: String,
    certPinsCsv: String,
    hmacSecret: String,
    requestPass: String,
    deviceId: String,
    deviceName: String,
    appVersion: String,
    vipActive: Boolean,
    vipKeyId: String,
    apkCertSha256: String,
  ): VercelCheckInResult = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    val pins = parsePinsList(certPinsCsv)
    val cleanHmac = hmacSecret.trim()
    val cleanReqPass = requestPass.trim()
    if (endpoint.isBlank() || cleanHmac.length < 16 || cleanReqPass.isEmpty()) {
      return@withContext VercelCheckInResult(ok = false, errorCode = "NO_CONFIG", message = "Gateway config missing.")
    }

    val host = extractHost(endpoint)
    val ts = System.currentTimeMillis()
    val nonce = generateNonceHex()
    val vipFlag = if (vipActive) "1" else "0"
    val canonical = "V5_CHECKIN|$ts|$nonce|$deviceId|$vipFlag|$apkCertSha256|$cleanReqPass"
    val sig = hmacSha256Hex(cleanHmac, canonical)

    val bodyJson = JSONObject().apply {
      put("op", "checkin")
      put("ts", ts)
      put("nonce", nonce)
      put("versionCode", MIN_SUPPORTED_VERSION_CODE)
      put("deviceId", deviceId)
      put("deviceName", deviceName.take(120))
      put("appVersion", appVersion.take(24))
      put("vipActive", vipActive)
      put("vipKeyId", vipKeyId.trim())
      put("requestPass", cleanReqPass)
      put("apkCertSha256", apkCertSha256)
    }.toString()

    val client = buildFastWatchdogClient(host, certPinsCsv)
    val request = Request.Builder()
      .url("$endpoint?op=checkin")
      .header("Content-Type", "application/json")
      .header("X-Ariyan-Version", MIN_SUPPORTED_VERSION_CODE.toString())
      .header("X-Ariyan-Ts", ts.toString())
      .header("X-Ariyan-Nonce", nonce)
      .header("X-Ariyan-Sig", sig)
      .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
      .build()

    try {
      client.newCall(request).execute().use { resp ->
        val rawBody = resp.body?.string().orEmpty()
        val json = runCatching { JSONObject(rawBody) }.getOrNull()
          ?: return@withContext VercelCheckInResult(ok = false, errorCode = "HTTP_${resp.code}", message = "Invalid response.")

        if (json.optBoolean("blocked", false)) {
          return@withContext VercelCheckInResult(
            ok = false,
            blocked = true,
            errorCode = json.optString("code", "DEVICE_BLOCKED"),
            message = json.optString("error", "This device is blocked."),
          )
        }
        val gatewayRev = json.optInt("gatewayRev", 0)
        if (!resp.isSuccessful || !json.optBoolean("ok", false) || gatewayRev < REQUIRED_GATEWAY_REV) {
          return@withContext VercelCheckInResult(
            ok = false,
            errorCode = json.optString("code", "HTTP_${resp.code}"),
            message = json.optString("error", "Check-in rejected (${resp.code})."),
          )
        }
        val echoNonce = json.optString("nonce")
        val serverTs = json.optLong("serverTs", 0L)
        val respBlocked = json.optBoolean("blocked", false)
        val vipValid = json.optBoolean("vipValid", true)
        val vipCode = json.optString("vipCode", "OK")
        val vipError = json.optString("vipError", "")
        val respSig = json.optString("sig")
        val expectedSig = hmacSha256Hex(
          cleanHmac,
          "V5_CHECKIN_RESP|$gatewayRev|$serverTs|$echoNonce|$deviceId|$respBlocked|$vipValid|$vipCode",
        )
        if (echoNonce != nonce || !constantTimeEquals(respSig, expectedSig)) {
          return@withContext VercelCheckInResult(ok = false, errorCode = "SIG_MISMATCH", message = "Signature mismatch.")
        }
        val capturedPins = if (pins.isEmpty()) extractPinsCsv(resp.handshake?.peerCertificates.orEmpty()) else ""
        val parsedNotif = parseSignedNotifPayload(json, cleanHmac, nonce)
        val parsedSync = parseSignedAppSync(json, cleanHmac, gatewayRev, serverTs, nonce)
        VercelCheckInResult(
          ok = true,
          vipValid = vipValid,
          vipCode = vipCode,
          vipError = vipError,
          activeUsersCount = json.optLong("activeUsersCount", 0L),
          syncedToFirestore = json.optBoolean("syncedToFirestore", false),
          capturedPinsCsv = capturedPins,
          notif = parsedNotif,
          appSyncConfig = parsedSync?.first,
          appSyncPost = parsedSync?.second,
        )
      }
    } catch (t: Throwable) {
      VercelCheckInResult(ok = false, errorCode = "NETWORK_FAIL", message = t.message.orEmpty())
    }
  }

  suspend fun fetchPanelStatus(
    rawUrl: String,
    certPinsCsv: String,
    adminSecret: String,
  ): VercelPanelTelemetry = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    val cleanAdmin = adminSecret.trim()
    if (endpoint.isBlank() || cleanAdmin.isEmpty()) {
      return@withContext VercelPanelTelemetry(ok = false, errorMessage = "Vercel endpoint or admin secret missing.")
    }
    val host = extractHost(endpoint)
    val bodyJson = JSONObject().apply {
      put("op", "panel-status")
      put("adminSecret", cleanAdmin)
    }.toString()
    val client = buildPinnedClient(host, certPinsCsv)
    val request = Request.Builder()
      .url("$endpoint?op=panel-status")
      .header("Content-Type", "application/json")
      .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
      .build()
    try {
      client.newCall(request).execute().use { resp ->
        val rawBody = resp.body?.string().orEmpty()
        val json = runCatching { JSONObject(rawBody) }.getOrNull()
          ?: return@withContext VercelPanelTelemetry(ok = false, errorMessage = "Invalid JSON response.")
        if (!resp.isSuccessful || !json.optBoolean("ok", false)) {
          return@withContext VercelPanelTelemetry(
            ok = false,
            errorMessage = json.optString("error", "Panel fetch failed (${resp.code})"),
          )
        }
        val telemetry = json.optJSONObject("telemetry")
          ?: return@withContext VercelPanelTelemetry(ok = true)

        fun tsFromMs(ms: Long): Timestamp? = if (ms > 0L) Timestamp(Date(ms)) else null

        val usersArr = telemetry.optJSONArray("users")
        val users = buildList {
          if (usersArr != null) {
            for (i in 0 until usersArr.length()) {
              val o = usersArr.optJSONObject(i) ?: continue
              val devId = o.optString("deviceId", "").trim().lowercase()
              if (devId.isEmpty()) continue
              val lastMs = o.optLong("lastSeen", 0L)
              val firstMs = o.optLong("firstSeen", lastMs)
              add(
                AppUserRecord(
                  id = devId,
                  deviceId = devId,
                  deviceName = o.optString("deviceName", "Android Device"),
                  appVersion = o.optString("appVersion", "5.0"),
                  vipActive = o.optBoolean("vipActive", false),
                  firstSeenAt = tsFromMs(firstMs),
                  lastSeenAt = tsFromMs(lastMs),
                ),
              )
            }
          }
        }

        val blockedArr = telemetry.optJSONArray("blockedDevices")
        val blockedDevices = buildList {
          if (blockedArr != null) {
            for (i in 0 until blockedArr.length()) {
              val o = blockedArr.optJSONObject(i) ?: continue
              val devId = o.optString("deviceId", "").trim().lowercase()
              if (devId.isEmpty()) continue
              add(
                BlockedDeviceRecord(
                  id = devId,
                  deviceId = devId,
                  deviceName = o.optString("deviceName", "Android Device"),
                  reason = o.optString("reason", ""),
                  source = o.optString("source", "ADMIN"),
                  appVersion = o.optString("appVersion", ""),
                  blocked = true,
                  blockedAt = tsFromMs(o.optLong("blockedAt", 0L)),
                  updatedAt = tsFromMs(o.optLong("updatedAt", 0L)),
                ),
              )
            }
          }
        }

        val alertsArr = telemetry.optJSONArray("crackAlerts")
        val tamperAlerts = buildList {
          if (alertsArr != null) {
            for (i in 0 until alertsArr.length()) {
              val o = alertsArr.optJSONObject(i) ?: continue
              val aid = o.optString("alertId", o.optString("_docId", "")).trim()
              if (aid.isEmpty()) continue
              val createdMs = o.optLong("createdAt", o.optLong("ts", 0L))
              add(
                TamperAlertRecord(
                  id = aid,
                  alertId = aid,
                  deviceId = o.optString("deviceId", "").trim().lowercase(),
                  deviceName = o.optString("deviceName", "Android Device"),
                  reason = o.optString("reason", ""),
                  source = o.optString("source", "TAMPER_SHIELD"),
                  appVersion = o.optString("appVersion", "5.0"),
                  read = o.optBoolean("read", false),
                  createdAt = tsFromMs(createdMs),
                  updatedAt = tsFromMs(o.optLong("updatedAt", createdMs)),
                ),
              )
            }
          }
        }

        val lockoutsArr = telemetry.optJSONArray("lockouts")
        val lockouts = buildList {
          if (lockoutsArr != null) {
            for (i in 0 until lockoutsArr.length()) {
              val o = lockoutsArr.optJSONObject(i) ?: continue
              val devId = o.optString("deviceId", "").trim().lowercase()
              if (devId.isEmpty()) continue
              add(
                AdminLockoutRecord(
                  id = devId,
                  deviceId = devId,
                  deviceName = o.optString("deviceName", "Android Device"),
                  failedAttempts = o.optInt("failedAttempts", 0),
                  locked = o.optBoolean("locked", false),
                  reason = o.optString("reason", ""),
                  lastAttemptAt = tsFromMs(o.optLong("lastAttemptAt", 0L)),
                  lockedAt = tsFromMs(o.optLong("lockedAt", 0L)),
                  updatedAt = tsFromMs(o.optLong("updatedAt", 0L)),
                ),
              )
            }
          }
        }

        VercelPanelTelemetry(
          ok = true,
          users = users,
          blockedDevices = blockedDevices,
          tamperAlerts = tamperAlerts,
          lockouts = lockouts,
        )
      }
    } catch (t: Throwable) {
      VercelPanelTelemetry(ok = false, errorMessage = t.message.orEmpty())
    }
  }

  suspend fun reportCrackAttempt(
    rawUrl: String,
    certPinsCsv: String,
    hmacSecret: String,
    requestPass: String,
    deviceId: String,
    deviceName: String,
    reason: String,
    apkCertSha256: String,
    appVersion: String,
  ): Boolean = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    val cleanHmac = hmacSecret.trim()
    val cleanReqPass = requestPass.trim()
    if (endpoint.isBlank() || cleanHmac.length < 16 || cleanReqPass.isEmpty() || deviceId.isBlank()) {
      return@withContext false
    }
    val host = extractHost(endpoint)
    val ts = System.currentTimeMillis()
    val nonce = generateNonceHex()
    val canonical = "V5_CRACK_REPORT|$ts|$nonce|$deviceId|$cleanReqPass"
    val sig = hmacSha256Hex(cleanHmac, canonical)

    val bodyJson = JSONObject().apply {
      put("op", "report-crack")
      put("ts", ts)
      put("nonce", nonce)
      put("versionCode", MIN_SUPPORTED_VERSION_CODE)
      put("deviceId", deviceId)
      put("deviceName", deviceName.take(120))
      put("reason", reason.take(200))
      put("apkCertSha256", apkCertSha256)
      put("appVersion", appVersion.take(24))
      put("requestPass", cleanReqPass)
    }.toString()

    return@withContext try {
      val client = buildFastWatchdogClient(host, certPinsCsv)
      val request = Request.Builder()
        .url("$endpoint?op=report-crack")
        .header("Content-Type", "application/json")
        .header("X-Ariyan-Version", MIN_SUPPORTED_VERSION_CODE.toString())
        .header("X-Ariyan-Ts", ts.toString())
        .header("X-Ariyan-Nonce", nonce)
        .header("X-Ariyan-Sig", sig)
        .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
        .build()
      client.newCall(request).execute().use { it.isSuccessful }
    } catch (_: Throwable) {
      false
    }
  }

  suspend fun pushRemoteNotificationConfig(
    rawUrl: String,
    certPinsCsv: String,
    hmacSecret: String,
    adminSecret: String,
    notifEnabled: Boolean,
    notifTitle: String,
    notifMessage: String,
    notifAccent: String,
  ): Boolean = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    val cleanHmac = hmacSecret.trim()
    val cleanAdmin = adminSecret.trim()
    if (endpoint.isBlank() || cleanHmac.length < 16 || cleanAdmin.length < 12) {
      return@withContext false
    }
    val host = extractHost(endpoint)
    val ts = System.currentTimeMillis()
    val nonce = generateNonceHex()
    val adminDigest = sha256Hex("ARIYAN_V5_ADMIN|$cleanAdmin")
    val canonical = "V5_PUSH_CFG|$ts|$nonce|$adminDigest"
    val sig = hmacSha256Hex(cleanHmac, canonical)

    val bodyJson = JSONObject().apply {
      put("op", "push-config")
      put("ts", ts)
      put("nonce", nonce)
      put("versionCode", MIN_SUPPORTED_VERSION_CODE)
      put("adminDigest", adminDigest)
      put("notifEnabled", notifEnabled)
      put("notifTitle", notifTitle.trim().take(100))
      put("notifMessage", notifMessage.trim().take(400))
      put("notifAccent", notifAccent.trim().uppercase().ifBlank { "CYAN" })
    }.toString()

    return@withContext try {
      val client = buildFastWatchdogClient(host, certPinsCsv)
      val request = Request.Builder()
        .url("$endpoint?op=push-config")
        .header("Content-Type", "application/json")
        .header("X-Ariyan-Version", MIN_SUPPORTED_VERSION_CODE.toString())
        .header("X-Ariyan-Ts", ts.toString())
        .header("X-Ariyan-Nonce", nonce)
        .header("X-Ariyan-Sig", sig)
        .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
        .build()
      client.newCall(request).execute().use { it.isSuccessful }
    } catch (_: Throwable) {
      false
    }
  }
}

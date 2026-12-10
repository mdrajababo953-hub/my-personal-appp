package com.example.firebase

import android.content.Context
import com.example.python.PyLockCipher
import com.example.python.RuntimeVault
import com.example.security.NativeShieldBridge
import com.google.firebase.FirebaseApp
import com.google.firebase.FirebaseOptions
import com.google.firebase.firestore.FirebaseFirestore
import java.nio.charset.StandardCharsets
import org.json.JSONObject

internal data class PersonalFirebaseConfig(
  val projectId: String,
  val projectNumber: String,
  val googleAppId: String,
  val apiKey: String,
  val storageBucket: String,
  val defaultWebClientId: String,
  val firestoreDatabaseId: String,
)

internal object PersonalVaultLoader {
  private const val DECOY_MIN_COUNT = 250
  private const val EXPECTED_SWARM_FILE_LEN = 512
  private const val ENTRY_FILE_NAME = "personal.json"
  private const val MIN_ENCRYPTED_BYTES = 64

  @Volatile
  private var cachedConfig: PersonalFirebaseConfig? = null

  private val lock = Any()

  internal fun sealConfigBytes(
    config: PersonalFirebaseConfig,
    masterKey32: ByteArray,
  ): ByteArray {
    val json = JSONObject().apply {
      put("project_id", config.projectId.trim())
      put("project_number", config.projectNumber.trim())
      put("google_app_id", config.googleAppId.trim())
      put("api_key", config.apiKey.trim())
      put("storage_bucket", config.storageBucket.trim())
      put("default_web_client_id", config.defaultWebClientId.trim())
      put("firestore_database_id", config.firestoreDatabaseId.trim())
    }.toString()
    return PyLockCipher.encryptA9xBytes(
      rawBytes = json.toByteArray(Charsets.UTF_8),
      originalFileName = ENTRY_FILE_NAME,
      masterKey32 = masterKey32,
      validityDays = 0,
    )
  }

  internal fun unsealConfigBytes(
    sealedBytes: ByteArray,
    masterKey32: ByteArray,
  ): PersonalFirebaseConfig? {
    if (sealedBytes.size < MIN_ENCRYPTED_BYTES || masterKey32.size != 32) return null
    val unlocked = PyLockCipher.tryUnlockA9xBytes(sealedBytes, masterKey32) ?: return null
    return try {
      val jsonText = String(unlocked.rawBytes, Charsets.UTF_8)
      unlocked.rawBytes.fill(0)
      val obj = JSONObject(jsonText)
      val cfg = PersonalFirebaseConfig(
        projectId = obj.optString("project_id", "").trim(),
        projectNumber = obj.optString("project_number", "").trim(),
        googleAppId = obj.optString("google_app_id", "").trim(),
        apiKey = obj.optString("api_key", "").trim(),
        storageBucket = obj.optString("storage_bucket", "").trim(),
        defaultWebClientId = obj.optString("default_web_client_id", "").trim(),
        firestoreDatabaseId = obj.optString("firestore_database_id", "").trim(),
      )
      if (
        cfg.projectId.isBlank() ||
        cfg.googleAppId.isBlank() ||
        cfg.apiKey.isBlank() ||
        cfg.defaultWebClientId.isBlank() ||
        cfg.firestoreDatabaseId.isBlank() ||
        !RuntimeVault.isFirebaseProjectDigestValid(cfg.projectId) ||
        !RuntimeVault.isGoogleAppIdDigestValid(cfg.googleAppId) ||
        !RuntimeVault.isFirestoreDbDigestValid(cfg.firestoreDatabaseId)
      ) {
        null
      } else {
        cfg
      }
    } catch (_: Throwable) {
      null
    }
  }

  internal fun verifyRobolectricAssetOnly(context: Context): Boolean {
    return try {
      val assetMgr = context.applicationContext.assets
      val a9xFiles = assetMgr.list("")?.filter { it.endsWith(".A9x", ignoreCase = true) }.orEmpty()
      if (a9xFiles.size < DECOY_MIN_COUNT) return false
      val forbidden = arrayOf(
        "firebase",
        "apps.googleusercontent.com",
        "personal.json",
        "project_id",
        "gen-lang-client",
        "AIzaSy",
        "A9X_HDR",
        "ai-studio-android-a9xbdais",
        "ai-studio-android-ariyangl",
      )
      for (name in a9xFiles) {
        val bytes = assetMgr.open(name).use { it.readBytes() }
        if (bytes.size != EXPECTED_SWARM_FILE_LEN) return false
        val iso = String(bytes, StandardCharsets.ISO_8859_1)
        val trimmed = iso.trim()
        if (
          (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
          (trimmed.startsWith("[") && trimmed.endsWith("]")) ||
          runCatching { JSONObject(trimmed); true }.getOrDefault(false)
        ) {
          return false
        }
        if (forbidden.any { iso.contains(it, ignoreCase = false) }) return false
      }
      true
    } catch (_: Throwable) {
      false
    }
  }

  fun loadVerifiedConfig(context: Context): PersonalFirebaseConfig? {
    cachedConfig?.let { return it }
    if (NativeShieldBridge.isRobolectricHost()) return null
    synchronized(lock) {
      cachedConfig?.let { return it }
      val appCtx = context.applicationContext
      val hiddenAsset = RuntimeVault.resolveHiddenVaultAssetName(appCtx) ?: return null
      val masterKey = RuntimeVault.resolveAppExclusiveMasterKeyRaw(appCtx) ?: return null
      return try {
        val sealedBytes = appCtx.assets.open(hiddenAsset).use { it.readBytes() }
        val decoded = unsealConfigBytes(sealedBytes, masterKey)
        if (decoded != null) {
          cachedConfig = decoded
        }
        decoded
      } catch (_: Throwable) {
        null
      } finally {
        masterKey.fill(0)
      }
    }
  }

  fun ensureFirebaseInitialized(context: Context): Boolean {
    val appCtx = context.applicationContext
    if (FirebaseApp.getApps(appCtx).isNotEmpty()) return true
    synchronized(lock) {
      if (FirebaseApp.getApps(appCtx).isNotEmpty()) return true
      if (NativeShieldBridge.isRobolectricHost()) {
        return runCatching {
          val testOptions = FirebaseOptions.Builder()
            .setProjectId("robolectric-test-project")
            .setApplicationId("1:100000000000:android:0000000000000000000000")
            .setApiKey("RobolectricTestApiKey000000000000000000")
            .build()
          FirebaseApp.initializeApp(appCtx, testOptions)
          true
        }.getOrDefault(FirebaseApp.getApps(appCtx).isNotEmpty())
      }
      val cfg = loadVerifiedConfig(appCtx) ?: return false
      return try {
        val builder = FirebaseOptions.Builder()
          .setProjectId(cfg.projectId)
          .setApplicationId(cfg.googleAppId)
          .setApiKey(cfg.apiKey)
        if (cfg.projectNumber.isNotBlank()) {
          builder.setGcmSenderId(cfg.projectNumber)
        }
        if (cfg.storageBucket.isNotBlank()) {
          builder.setStorageBucket(cfg.storageBucket)
        }
        FirebaseApp.initializeApp(appCtx, builder.build())
        true
      } catch (_: IllegalStateException) {
        FirebaseApp.getApps(appCtx).isNotEmpty()
      } catch (_: Throwable) {
        false
      }
    }
  }

  fun getFirestoreDatabaseId(context: Context): String {
    return loadVerifiedConfig(context)?.firestoreDatabaseId.orEmpty()
  }

  fun getProjectId(context: Context): String {
    return loadVerifiedConfig(context)?.projectId
      ?: runCatching { FirebaseApp.getInstance().options.projectId.orEmpty() }.getOrDefault("")
  }

  fun getWebClientId(context: Context): String {
    return loadVerifiedConfig(context)?.defaultWebClientId.orEmpty()
  }

  fun getFirestore(context: Context): FirebaseFirestore {
    val appCtx = context.applicationContext
    ensureFirebaseInitialized(appCtx)
    val dbId = getFirestoreDatabaseId(appCtx)
    return if (dbId.isNotBlank()) {
      FirebaseFirestore.getInstance(dbId)
    } else {
      FirebaseFirestore.getInstance()
    }
  }
}

package com.example

import android.content.Context
import android.os.SystemClock
import androidx.test.core.app.ApplicationProvider
import com.example.firebase.GlobalAppConfigRecord
import com.example.firebase.LocalVipVaultStore
import com.example.firebase.RailwaySessionRecord
import com.example.network.RailwayApiClient
import com.example.network.RailwayServerGenerator
import com.example.network.VercelApiClient
import com.example.network.VercelApiGenerator
import com.example.python.IntegrityGuard
import com.example.python.PackageInstallStatus
import com.example.python.PyLockCipher
import com.example.python.PythonRuntimeManager
import com.example.python.RuntimeVault
import com.example.security.NativeShieldBridge
import java.io.File
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class SecurityHardeningRobolectricTest {

  private fun loadCyberLut(context: Context): ByteArray {
    return RuntimeVault.loadLutAssetBytes(context)
  }

  @Test
  fun `runtime vault transport seal and unseal binds aad to slot kind version and app identity`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val lut = loadCyberLut(context)

    val freeBlob = RuntimeVault.sealArchiveSecretWithLut(
      appName = "ARIYAN GLORY PRO",
      packageName = "com.aistudio.pyrunner.kxqzmp",
      lut = lut,
      slotId = "free_slot",
      kind = "FREE",
      vaultVersion = 3L,
      plaintextSecret = "FreePass_#991",
    )
    assertNotNull(freeBlob)
    assertFalse(freeBlob!!.contains("FreePass_#991"))

    assertEquals(
      "FreePass_#991",
      RuntimeVault.unsealArchiveSecretWithLut(
        appName = "ARIYAN GLORY PRO",
        packageName = "com.aistudio.pyrunner.kxqzmp",
        lut = lut,
        slotId = "free_slot",
        kind = "FREE",
        vaultVersion = 3L,
        encryptedBlobB64 = freeBlob,
      ),
    )

    // Mismatched AAD or app identity must reject decryption
    assertNull(
      RuntimeVault.unsealArchiveSecretWithLut(
        appName = "ARIYAN GLORY PRO",
        packageName = "com.aistudio.pyrunner.kxqzmp",
        lut = lut,
        slotId = "other_slot",
        kind = "FREE",
        vaultVersion = 3L,
        encryptedBlobB64 = freeBlob,
      ),
    )
    assertNull(
      RuntimeVault.unsealArchiveSecretWithLut(
        appName = "ARIYAN GLORY PRO",
        packageName = "com.aistudio.pyrunner.kxqzmp",
        lut = lut,
        slotId = "free_slot",
        kind = "VIP",
        vaultVersion = 3L,
        encryptedBlobB64 = freeBlob,
      ),
    )
    assertNull(
      RuntimeVault.unsealArchiveSecretWithLut(
        appName = "ARIYAN GLORY PRO",
        packageName = "com.aistudio.pyrunner.kxqzmp",
        lut = lut,
        slotId = "free_slot",
        kind = "FREE",
        vaultVersion = 2L,
        encryptedBlobB64 = freeBlob,
      ),
    )
    assertNull(
      RuntimeVault.unsealArchiveSecretWithLut(
        appName = "Fake Clone",
        packageName = "com.aistudio.pyrunner.kxqzmp",
        lut = lut,
        slotId = "free_slot",
        kind = "FREE",
        vaultVersion = 3L,
        encryptedBlobB64 = freeBlob,
      ),
    )
  }

  @Test
  fun `local vip vault store enforces 30 day cap, purges device password caches, and keeps secrets outside shared prefs`() {
    assertEquals(720L, LocalVipVaultStore.MAX_VIP_HOURS)
    val context = ApplicationProvider.getApplicationContext<Context>()
    val vaultDir = File(context.noBackupFilesDir, ".a9/.k").apply { mkdirs() }
    val legacyFreeSlot = File(vaultDir, "f_s5.bin").apply { writeText("legacy_free_secret") }
    val legacyVipSlot = File(vaultDir, "v_s5.bin").apply { writeText("legacy_vip_secret") }
    assertTrue(legacyFreeSlot.exists())
    assertTrue(legacyVipSlot.exists())

    val store = LocalVipVaultStore(context)
    // Passwords stay server-only; any legacy on-device slots must be purged on init
    assertFalse(legacyFreeSlot.exists())
    assertFalse(legacyVipSlot.exists())

    val deviceId = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

    val now = System.currentTimeMillis()
    val forgedExpiry = now + 31249L * 24L * 3_600_000L // Forged 31249d crack attempt
    val saved = store.saveVipGrant(
      deviceId = deviceId,
      keyId = "ARIYAN-TEST-KEY1",
      redeemedAtMs = now,
      expiresAtMs = forgedExpiry,
      durationHours = 749_976L,
      serverClockOffsetMs = 0L,
      anchorServerMs = now,
      anchorElapsedMs = SystemClock.elapsedRealtime(),
    )

    assertEquals(LocalVipVaultStore.MAX_VIP_HOURS, saved.durationHours)
    assertTrue(saved.expiresAtMs - now <= LocalVipVaultStore.MAX_VIP_HOURS * 3_600_000L + 60_000L)

    val loaded = store.loadValidVipGrant(deviceId)
    assertNotNull(loaded)
    assertEquals(LocalVipVaultStore.MAX_VIP_HOURS, loaded!!.durationHours)

    // SharedPreferences must never contain plaintext grant keys
    val prefs = context.getSharedPreferences("vip_grant_v5_prefs", Context.MODE_PRIVATE)
    val allEntries = prefs.all.toString()
    assertFalse(allEntries.contains("ARIYAN-TEST-KEY1"))

    // Quota protection TTLs must remain 2.5h (9,000,000 ms) to prevent daily Spark quota exhaustion
    assertEquals(9_000_000L, LocalVipVaultStore.CONFIG_TTL_MS)
    assertEquals(9_000_000L, LocalVipVaultStore.POST_TTL_MS)
    assertEquals(9_000_000L, LocalVipVaultStore.BLOCKED_TTL_MS)
    assertTrue(LocalVipVaultStore.USER_CHECKIN_TTL_MS >= 24L * 3_600_000L)

    // Armed Vercel fallback persists monotonically and ignores blank overwrites
    store.saveGlobalConfig(
      com.example.firebase.GlobalAppConfigRecord(
        vercelApiUrl = "https://ariyan-shield.vercel.app/api/v5",
        vercelCertPins = "pin123",
      ),
    )
    store.saveGlobalConfig(com.example.firebase.GlobalAppConfigRecord())
    val (armedUrl, armedPins) = store.loadArmedVercelEndpoint()
    assertEquals("https://ariyan-shield.vercel.app/api/v5", armedUrl)
    assertEquals("pin123", armedPins)
  }

  @Test
  fun `pylock cipher encrypts to PYLOCK01 loader, decrypts in RAM, and rejects wrong password`() {
    val originalSource = """
      # -*- coding: utf-8 -*-
      def greet(name):
          return f"স্বাগতম {name}!"

      if __name__ == "__main__":
          print(greet("ARIYAN"))
    """.trimIndent() + "\n"

    val loaderScript = PyLockCipher.encryptToLoaderScript(
      sourceText = originalSource,
      password = "MyStrong#VipPassword2026",
    )

    assertTrue(PyLockCipher.isPyLockScript(loaderScript))
    assertFalse(loaderScript.contains("MyStrong#VipPassword2026"))
    assertFalse(loaderScript.contains("def greet"))
    assertTrue(loaderScript.contains("PYLOCK01"))

    val unlocked = PyLockCipher.tryUnlockLoader(loaderScript, "MyStrong#VipPassword2026")
    assertEquals(originalSource, unlocked)

    val wrong = PyLockCipher.tryUnlockLoader(loaderScript, "WrongPassword123")
    assertNull(wrong)
  }

  @Test
  fun `integrity guard tamper lock persists and clears cleanly`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    IntegrityGuard.clearTamperLockForRobolectric(context)
    assertFalse(IntegrityGuard.isTamperLocked(context))
    assertNull(IntegrityGuard.permanentLockReason.value)

    IntegrityGuard.triggerPermanentCrackBlock(context, "TEST_TAMPER_DETECTED")
    assertTrue(IntegrityGuard.isTamperLocked(context))
    assertFalse(IntegrityGuard.isServerSyncedLockOnly(context))
    assertNotNull(IntegrityGuard.permanentLockReason.value)
    assertEquals("TEST_TAMPER_DETECTED", IntegrityGuard.getPendingTamperReport(context)?.first)

    // Admin unblock only clears server-synced locks, never raw local tamper locks unless cleared explicitly
    IntegrityGuard.clearServerSyncedLockOnUnblock(context)
    assertTrue(IntegrityGuard.isTamperLocked(context))

    IntegrityGuard.clearTamperLockForRobolectric(context)
    assertFalse(IntegrityGuard.isTamperLocked(context))
    assertNull(IntegrityGuard.permanentLockReason.value)
    assertNull(IntegrityGuard.getPendingTamperReport(context))

    // Server-synced ban lock on clean APK reinstall clears when Admin unblocks device
    IntegrityGuard.triggerServerBanLock(context, "SERVER_BAN_ACTIVE")
    assertTrue(IntegrityGuard.isTamperLocked(context))
    assertTrue(IntegrityGuard.isServerSyncedLockOnly(context))
    IntegrityGuard.clearServerSyncedLockOnUnblock(context)
    assertFalse(IntegrityGuard.isTamperLocked(context))
    assertNull(IntegrityGuard.permanentLockReason.value)
  }

  @Test
  fun `vercel api client normalizes urls and round-trips ephemeral aes-gcm envelope`() {
    assertEquals(
      "https://ariyan-shield.vercel.app/api/v5",
      VercelApiClient.normalizeVercelEndpoint("http://ariyan-shield.vercel.app"),
    )
    assertEquals(
      "https://ariyan-shield.vercel.app/api/v5",
      VercelApiClient.normalizeVercelEndpoint("https://ariyan-shield.vercel.app/api/v5/"),
    )
    assertEquals("", VercelApiClient.normalizeVercelEndpoint("https://localhost/api/v5"))
    assertEquals("", VercelApiClient.normalizeVercelEndpoint("https://192.168.1.50/api/v5"))
    assertEquals("", VercelApiClient.normalizeVercelEndpoint("https://172.16.0.1/api/v5"))
    assertEquals("", VercelApiClient.normalizeVercelEndpoint("https://169.254.169.254/api/v5"))
    assertEquals("", VercelApiClient.normalizeVercelEndpoint("https://[::1]/api/v5"))

    val hmac = VercelApiGenerator.generateHexSecret(32)
    val nonce = VercelApiClient.generateNonceHex(16)
    val ts = 1770000000000L
    val deviceId = "device_abc123"
    val key = VercelApiClient.deriveEphemeralResponseKey(hmac, nonce, ts, deviceId)
    val aad = "$nonce|$ts|$deviceId|VIP"
    val (iv, ct, tag) = VercelApiClient.encryptEphemeralEnvelope(key, "SuperSecretZipPass!#5", aad)

    assertEquals(
      "SuperSecretZipPass!#5",
      VercelApiClient.decryptEphemeralEnvelope(key, iv, ct, tag, aad),
    )
    assertNull(
      VercelApiClient.decryptEphemeralEnvelope(key, iv, ct, tag, "$nonce|$ts|$deviceId|FREE"),
    )
  }

  @Test
  fun `vercel api generator produces valid v5 handler, config, and env checklist`() {
    val hmac = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
    val reqPass = "ReqPass@V5Shield99"
    val adminSecret = "AdminSecret#V5Shield"
    val masterKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

    val js = VercelApiGenerator.generateApiHandlerJs(
      firestoreProjectId = "demo-project",
      firestoreDatabaseId = "custom-db",
      hmacSecret = hmac,
      requestPass = reqPass,
      adminSecret = adminSecret,
      masterKey = masterKey,
    )
    assertTrue(js.contains("const MIN_VERSION_CODE = 5"))
    assertTrue(js.contains("const GATEWAY_REV = 3"))
    assertEquals(3, VercelApiClient.REQUIRED_GATEWAY_REV)
    assertTrue(js.contains("v5_blocked_devices"))
    assertTrue(js.contains("v5_vip_keys"))
    assertTrue(js.contains("v5_app_users"))
    assertTrue(js.contains("v5_vercel_vault"))
    assertTrue(js.contains("resolveRuntimeConfig"))
    assertTrue(js.contains("renderBuiltInAdminHtml"))
    assertTrue(js.contains("op === 'panel-status'"))
    assertTrue(js.contains("op === 'panel-action'"))
    assertTrue(js.contains("op === 'checkin'"))
    assertTrue(js.contains("op === 'verify-run'"))
    assertTrue(js.contains("op === 'report-crack'"))
    assertTrue(js.contains("op === 'push-config'"))
    assertTrue(js.contains("resolveActiveRemoteNotif"))
    assertTrue(js.contains("resolveAppSyncBundle"))
    assertTrue(js.contains("validateVipAccessForDevice"))
    assertTrue(js.contains("V5_SYNC|"))
    assertTrue(js.contains("V5_CHECKIN_RESP|"))
    assertTrue(js.contains("signNotifBundle"))
    assertTrue(js.contains("cNotifTitle"))
    assertTrue(js.contains("cNotifMsg"))
    assertTrue(js.contains("deviceRegistry"))
    assertTrue(js.contains("crackRegistry"))
    assertTrue(js.contains("syncedToFirestore"))
    assertTrue(js.contains("(3s/50m Enforced)"))
    assertTrue(js.contains("patchFirestoreDoc"))
    assertTrue(js.contains("nextPageToken"))
    assertFalse(js.contains("sortedUsers.slice(0, 150)"))
    assertTrue(js.contains("demo-project"))
    assertTrue(js.contains("custom-db"))
    // Secrets are XOR-masked rather than emitted as raw plaintext strings
    assertFalse(js.contains(hmac))
    assertFalse(js.contains(reqPass))
    assertFalse(js.contains(adminSecret))
    assertFalse(js.contains(masterKey))

    val vercelJson = VercelApiGenerator.generateVercelJson()
    assertTrue(vercelJson.contains("api/v5.js"))

    val env = VercelApiGenerator.generateEnvChecklist(
      hmacSecret = "hmac1234",
      requestPass = "reqpass",
      adminSecret = "adminsec",
      masterKey = "masterkey",
      firestoreProjectId = "demo-project",
      firestoreDatabaseId = "custom-db",
    )
    assertTrue(env.contains("ARIYAN_HMAC_SECRET=hmac1234"))
    assertTrue(env.contains("ARIYAN_VAULT_MASTER_KEY=masterkey"))
    assertTrue(env.contains("FIRESTORE_DB_ID=custom-db"))
  }

  @Test
  fun `builtin gateway passport derives identical credentials deterministically per firebase project`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val first = RuntimeVault.resolveBuiltinGatewaySecrets(
      context = context,
      firebaseProjectId = "gen-lang-client-0896667825",
      firestoreDbId = "ai-studio-android-ariyangl-c47083f6-b24f-4fab-b2b9-ca856be6e0f0",
      adminEmail = "mdariyan47484@gmail.com",
    )
    val second = RuntimeVault.resolveBuiltinGatewaySecrets(
      context = context,
      firebaseProjectId = "gen-lang-client-0896667825",
      firestoreDbId = "ai-studio-android-ariyangl-c47083f6-b24f-4fab-b2b9-ca856be6e0f0",
      adminEmail = "mdariyan47484@gmail.com",
    )
    assertNotNull(first)
    assertEquals(first, second)
    assertEquals(64, first!!.hmacSecret.length)
    assertEquals(64, first.masterKey.length)
    assertEquals(24, first.requestPass.length)
    assertEquals(26, first.adminSecret.length)
  }

  @Test
  fun `arlock01 universal cipher encrypts any binary file, verifies auth tag, and rejects wrong password`() {
    val sampleBinary = ByteArray(2048) { idx -> ((idx * 37 + 11) and 0xFF).toByte() }
    val locked = PyLockCipher.encryptAnyFileBytes(
      rawBytes = sampleBinary,
      originalFileName = "secret_bundle.zip",
      password = "VaultPassword@#5",
    )

    assertTrue(PyLockCipher.isArLockBytes(locked))
    val unlocked = PyLockCipher.tryUnlockAnyFileBytes(locked, "VaultPassword@#5")
    assertNotNull(unlocked)
    assertEquals("secret_bundle.zip", unlocked!!.originalFileName)
    assertTrue(sampleBinary.contentEquals(unlocked.rawBytes))

    // Wrong password or tampered ciphertext must fail GCM tag verification
    assertNull(PyLockCipher.tryUnlockAnyFileBytes(locked, "WrongPassword!"))
    val tampered = locked.copyOf()
    tampered[tampered.lastIndex] = (tampered[tampered.lastIndex].toInt() xor 0xFF).toByte()
    assertNull(PyLockCipher.tryUnlockAnyFileBytes(tampered, "VaultPassword@#5"))
  }

  @Test
  fun `native shield language bundle, firestore db, and admin email match expected digests`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val langBundle = NativeShieldBridge.buildLanguageDigestInput(context)
    val digestHex = MessageDigest.getInstance("SHA-256")
      .digest(langBundle.toByteArray(Charsets.UTF_8))
      .joinToString("") { "%02x".format(it) }
    assertFalse(digestHex.isBlank())
    assertTrue(langBundle.startsWith("ARIYAN GLORY PRO|"))
    assertTrue(RuntimeVault.isFirestoreDbDigestValid("ai-studio-android-ariyangl-c47083f6-b24f-4fab-b2b9-ca856be6e0f0"))
    assertFalse(RuntimeVault.isFirestoreDbDigestValid("ai-studio-android-a9xbdais-1da66726-842a-456d-858f-b146c03acaae"))
    assertTrue(RuntimeVault.isAdminEmailDigestValid("mdariyan47484@gmail.com"))
    assertFalse(RuntimeVault.isAdminEmailDigestValid("mdrajababof239@gmail.com"))
    assertTrue(RuntimeVault.isFirebaseProjectDigestValid("gen-lang-client-0896667825"))
    assertFalse(RuntimeVault.isFirebaseProjectDigestValid("gen-lang-client-0296115453"))
    assertTrue(RuntimeVault.isGoogleAppIdDigestValid("1:309765120616:android:3254accb13af656fd651dd"))
    assertFalse(RuntimeVault.isGoogleAppIdDigestValid("1:1040643683716:android:3e9227d30dfddb480ed9d1"))
    assertFalse(RuntimeVault.isFirebaseProjectDigestValid("wrong-project-id"))
    assertTrue(RuntimeVault.verifyVisualAssetsRawIntegrity(context))
    assertEquals(
      "mdariyan47484@gmail.com",
      RuntimeVault.resolveAdminEmail(context),
    )
    assertEquals("https://railway.com/login", RailwayApiClient.getLoginUrl(context))
    assertEquals("https://railway.com/account/tokens", RailwayApiClient.getTokensUrl(context))
    assertEquals("https://backboard.railway.app/graphql/v2", RuntimeVault.resolveRailwayGraphQlUrl(context))
  }

  @Test
  fun `arapp501 passwordless app-exclusive cipher blocks external execution and unlocks strictly via slot 9 key`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val masterKey = RuntimeVault.resolveAppExclusiveMasterKey(context)
    assertNotNull(masterKey)
    assertEquals(32, masterKey!!.size)

    val secretScript = """
      print("ARIYAN_RAM_ONLY")
      token = "top-secret-token"
    """.trimIndent() + "\n"

    val wrapped = PyLockCipher.encryptToAppExclusivePyScript(secretScript, "main.py", masterKey)
    assertTrue(PyLockCipher.isArAppScript(wrapped))
    assertTrue(wrapped.contains("Termux"))
    assertTrue(wrapped.contains("sys.exit(1)"))
    assertFalse(wrapped.contains("top-secret-token"))
    assertFalse(wrapped.contains("ARIYAN_RAM_ONLY"))

    val recovered = PyLockCipher.tryUnlockAppExclusivePyScript(wrapped, masterKey)
    assertNotNull(recovered)
    assertEquals("main.py", recovered!!.originalFileName)
    assertEquals(secretScript, String(recovered.rawBytes, Charsets.UTF_8))

    val wrongKey = ByteArray(32) { 0x5A }
    assertNull(PyLockCipher.tryUnlockAppExclusivePyScript(wrapped, wrongKey))

    val rawAsset = ByteArray(1024) { idx -> ((idx * 19 + 5) and 0xFF).toByte() }
    val sealedBytes = PyLockCipher.encryptAppExclusiveBytes(rawAsset, "hidden_asset.zip", masterKey)
    assertTrue(PyLockCipher.isArAppBytes(sealedBytes))
    val unsealed = PyLockCipher.tryUnlockAppExclusiveBytes(sealedBytes, masterKey)
    assertNotNull(unsealed)
    assertEquals("hidden_asset.zip", unsealed!!.originalFileName)
    assertTrue(rawAsset.contentEquals(unsealed.rawBytes))
    assertNull(PyLockCipher.tryUnlockAppExclusiveBytes(sealedBytes, wrongKey))
  }

  @Test
  fun `a9xbd opaque passwordless cloaking hides all format clues and unlocks strictly via slot 9 key`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val masterKey = RuntimeVault.resolveAppExclusiveMasterKey(context)!!
    val pyCode = """
      import os
      def secret_engine():
          return "HIDDEN_A9XBD_PAYLOAD"
    """.trimIndent() + "\n"
    val rawBytes = pyCode.toByteArray(Charsets.UTF_8)

    val cloaked = PyLockCipher.encryptA9xbdBytes(
      rawBytes = rawBytes,
      originalFileName = "myfil.py",
      masterKey32 = masterKey,
    )
    assertTrue(PyLockCipher.isA9xbdBytes(cloaked, masterKey))

    val cloakedText = String(cloaked, Charsets.ISO_8859_1)
    assertFalse(cloakedText.contains("PYLOCK"))
    assertFalse(cloakedText.contains("ARLOCK"))
    assertFalse(cloakedText.contains("ARAPP"))
    assertFalse(cloakedText.contains("A9XBD"))
    assertFalse(cloakedText.contains("myfil.py"))
    assertFalse(cloakedText.contains("secret_engine"))
    assertFalse(cloakedText.contains("HIDDEN_A9XBD_PAYLOAD"))

    val recovered = PyLockCipher.tryUnlockA9xbdBytes(cloaked, masterKey)
    assertNotNull(recovered)
    assertEquals("myfil.py", recovered!!.originalFileName)
    assertTrue(rawBytes.contentEquals(recovered.rawBytes))

    val wrongKey = ByteArray(32) { 0x3C }
    assertNull(PyLockCipher.tryUnlockA9xbdBytes(cloaked, wrongKey))

    val flipped = cloaked.copyOf()
    flipped[flipped.lastIndex] = (flipped[flipped.lastIndex].toInt() xor 0x01).toByte()
    assertNull(PyLockCipher.tryUnlockA9xbdBytes(flipped, masterKey))
  }

  @Test
  fun `a9x v7 opaque passwordless cloaking hides all format clues and rejects legacy v6 containers`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val masterKey = RuntimeVault.resolveAppExclusiveMasterKey(context)!!
    val pyCode = """
      import os
      def v7_engine():
          return "HIDDEN_A9X_V7_PAYLOAD"
    """.trimIndent() + "\n"
    val rawBytes = pyCode.toByteArray(Charsets.UTF_8)

    val cloaked = PyLockCipher.encryptA9xBytes(
      rawBytes = rawBytes,
      originalFileName = "main.py",
      masterKey32 = masterKey,
    )
    assertTrue(PyLockCipher.isA9xBytes(cloaked, masterKey))
    assertFalse(PyLockCipher.isA9xbdBytes(cloaked, masterKey))

    val cloakedText = String(cloaked, Charsets.ISO_8859_1)
    assertFalse(cloakedText.contains("PYLOCK"))
    assertFalse(cloakedText.contains("ARLOCK"))
    assertFalse(cloakedText.contains("ARAPP"))
    assertFalse(cloakedText.contains("A9X"))
    assertFalse(cloakedText.contains("main.py"))
    assertFalse(cloakedText.contains("v7_engine"))
    assertFalse(cloakedText.contains("HIDDEN_A9X_V7_PAYLOAD"))

    val recovered = PyLockCipher.tryUnlockA9xBytes(cloaked, masterKey)
    assertNotNull(recovered)
    assertEquals("main.py", recovered!!.originalFileName)
    assertTrue(rawBytes.contentEquals(recovered.rawBytes))

    val wrongKey = ByteArray(32) { 0x7E }
    assertNull(PyLockCipher.tryUnlockA9xBytes(cloaked, wrongKey))

    val flipped = cloaked.copyOf()
    flipped[flipped.lastIndex] = (flipped[flipped.lastIndex].toInt() xor 0x01).toByte()
    assertNull(PyLockCipher.tryUnlockA9xBytes(flipped, masterKey))

    // Construct a legacy V6-labeled header tag and verify V7 rejects it strictly
    val legacySalt = cloaked.copyOfRange(8, 24)
    val mac = Mac.getInstance("HmacSHA256").apply {
      init(SecretKeySpec(masterKey, "HmacSHA256"))
      update("A9X_HDR_V6|".toByteArray(Charsets.US_ASCII))
    }.doFinal(legacySalt).copyOfRange(0, 8)
    val forgedV6 = cloaked.copyOf()
    System.arraycopy(mac, 0, forgedV6, 0, 8)
    assertFalse(PyLockCipher.isA9xBytes(forgedV6, masterKey))
    assertEquals(
      PyLockCipher.A9xUnlockResult.Invalid,
      PyLockCipher.tryUnlockA9xResult(forgedV6, masterKey),
    )
  }

  @Test
  fun `persistent device shield id is deterministic across calls`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val id1 = com.example.firebase.VipAndPresenceRepository.computePersistentDeviceShieldId(context)
    val id2 = com.example.firebase.VipAndPresenceRepository.computePersistentDeviceShieldId(context)
    assertEquals(64, id1.length)
    assertEquals(id1, id2)
  }

  @Test
  fun `watchdog cooldown enforces strict 50 minute window, rollback detection, and vip mode reset`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val store = LocalVipVaultStore(context)
    assertEquals(50L * 60_000L, LocalVipVaultStore.WATCHDOG_COOLDOWN_MS)

    val startElapsed = 100_000L
    val startWall = 1_780_000_000_000L
    store.markWatchdogPassed(isVip = false, nowElapsedMs = startElapsed, nowWallMs = startWall)

    // Still within 50m (< 3,000,000 ms)
    assertTrue(
      store.isWatchdogCooldownActive(
        isVip = false,
        nowElapsedMs = startElapsed + 2_999_000L,
        nowWallMs = startWall + 2_999_000L,
      ),
    )

    // Switching VIP status invalidates cooldown immediately
    assertFalse(
      store.isWatchdogCooldownActive(
        isVip = true,
        nowElapsedMs = startElapsed + 10_000L,
        nowWallMs = startWall + 10_000L,
      ),
    )

    // Wall clock rollback invalidates cooldown
    assertFalse(
      store.isWatchdogCooldownActive(
        isVip = false,
        nowElapsedMs = startElapsed + 10_000L,
        nowWallMs = startWall - 60_000L,
      ),
    )

    // Expired after 50m (>= 3,000,000 ms)
    assertFalse(
      store.isWatchdogCooldownActive(
        isVip = false,
        nowElapsedMs = startElapsed + LocalVipVaultStore.WATCHDOG_COOLDOWN_MS,
        nowWallMs = startWall + LocalVipVaultStore.WATCHDOG_COOLDOWN_MS,
      ),
    )

    // Manual reset clears cooldown
    store.markWatchdogPassed(isVip = true, nowElapsedMs = startElapsed, nowWallMs = startWall)
    store.clearWatchdogCooldown()
    assertFalse(
      store.isWatchdogCooldownActive(
        isVip = true,
        nowElapsedMs = startElapsed + 1_000L,
        nowWallMs = startWall + 1_000L,
      ),
    )
  }

  @Test
  fun `embedded vercel endpoint resolver validates digest and tamper lock strings exist`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    RuntimeVault.robolectricVercelEndpointOverride = null
    assertNull(RuntimeVault.resolveEmbeddedVercelUrl(context))

    RuntimeVault.robolectricVercelEndpointOverride = "https://tampered.vercel.app/api/v5"
    assertNull(RuntimeVault.resolveEmbeddedVercelUrl(context))

    val expectedHost = listOf("ariyan", "glory", "pro", "v7").joinToString("-") + ".vercel.app"
    val validUrl = "https://$expectedHost/api/v5"
    RuntimeVault.robolectricVercelEndpointOverride = validUrl
    assertEquals(validUrl, RuntimeVault.resolveEmbeddedVercelUrl(context))

    val store = LocalVipVaultStore(context)
    val embeddedPin = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    val staleFirebasePin = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    store.saveGlobalConfig(
      com.example.firebase.GlobalAppConfigRecord(
        vercelApiUrl = "https://old-firebase.vercel.app/api/v5",
        vercelCertPins = staleFirebasePin,
      ),
    )
    store.saveArmedVercelEndpoint(validUrl, embeddedPin)
    val (armedUrl, armedPins) = store.loadArmedVercelEndpoint()
    assertEquals(validUrl, armedUrl)
    assertEquals(embeddedPin, armedPins)

    RuntimeVault.robolectricVercelEndpointOverride = null

    assertTrue(context.getString(R.string.crack_lock_uninstall_title).isNotBlank())
    assertTrue(context.getString(R.string.crack_lock_uninstall_message).isNotBlank())
    assertTrue(context.getString(R.string.crack_lock_alarm_active).isNotBlank())
    assertEquals("Connected", context.getString(R.string.header_connected))
    assertTrue(context.getString(R.string.cd_connected_indicator).isNotBlank())
  }

  @Test
  fun `stop deletes all workspace and ephemeral files except top-level accounts_json`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val ws = PythonRuntimeManager.getWorkspaceDir(context)
    val accountsFile = File(ws, "accounts.json").apply {
      writeText("""{"user":"ariyan"}""")
    }
    val extraFile = File(ws, "session_token.txt").apply { writeText("secret") }
    val hiddenTmp = File(ws, ".tmp/cache.bin").apply {
      parentFile?.mkdirs()
      writeText("tmp")
    }
    val nestedDir = File(ws, "nested/sub").apply {
      mkdirs()
      File(this, "accounts.json").writeText("nested-must-delete")
    }
    val readOnlyFile = File(ws, "locked_dump.log").apply {
      writeText("dump")
      setReadOnly()
    }
    val ephemeralFile = File(context.noBackupFilesDir, ".sys/.v3/temp.dat").apply {
      parentFile?.mkdirs()
      writeText("ephemeral")
    }

    PythonRuntimeManager.stopPythonSession(context, keepOverlayIfShowing = false)
    PythonRuntimeManager.stopAndWaitWithWatchdog(context, timeoutMs = 80L)

    val remaining = ws.listFiles()?.map { it.name }.orEmpty()
    assertEquals(listOf("accounts.json"), remaining)
    assertTrue(accountsFile.exists())
    assertEquals("""{"user":"ariyan"}""", accountsFile.readText())
    assertFalse(extraFile.exists())
    assertFalse(hiddenTmp.exists())
    assertFalse(nestedDir.parentFile!!.exists())
    assertFalse(readOnlyFile.exists())
    assertFalse(ephemeralFile.exists())
  }

  @Test
  fun `a9x defaults to 1 day validity and rejects expired files`() {
    assertEquals(1, PyLockCipher.DEFAULT_A9X_VALIDITY_DAYS)
    val context = ApplicationProvider.getApplicationContext<Context>()
    val masterKey = RuntimeVault.resolveAppExclusiveMasterKey(context)!!
    val t0 = 1_780_000_000_000L
    val payload = "print('VALID_FOR_1_DAY')".toByteArray(Charsets.UTF_8)

    val locked = PyLockCipher.encryptA9xBytes(
      rawBytes = payload,
      originalFileName = "main.py",
      masterKey32 = masterKey,
      nowEpochMs = t0,
    )

    // Still valid 23h59m later
    val ok = PyLockCipher.tryUnlockA9xResult(
      lockedBytes = locked,
      masterKey32 = masterKey,
      nowEpochMs = t0 + 86_400_000L - 1_000L,
    )
    assertTrue(ok is PyLockCipher.A9xUnlockResult.Success)
    assertEquals(1, (ok as PyLockCipher.A9xUnlockResult.Success).validityDays)
    assertTrue(payload.contentEquals(ok.data.rawBytes))

    // Expired at exact 1-day mark -> Session Failed
    val expired = PyLockCipher.tryUnlockA9xResult(
      lockedBytes = locked,
      masterKey32 = masterKey,
      nowEpochMs = t0 + 86_400_000L,
    )
    assertTrue(expired is PyLockCipher.A9xUnlockResult.Expired)
    assertNull(
      PyLockCipher.tryUnlockA9xBytes(
        lockedBytes = locked,
        masterKey32 = masterKey,
        nowEpochMs = t0 + 86_400_000L,
      ),
    )
  }

  @Test
  fun `personal vault loader verifies opaque asset and round-trips firebase config`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    assertTrue(com.example.firebase.PersonalVaultLoader.verifyRobolectricAssetOnly(context))
    val key = RuntimeVault.resolveAppExclusiveMasterKey(context)!!
    val cfg = com.example.firebase.PersonalFirebaseConfig(
      projectId = "gen-lang-client-0896667825",
      projectNumber = "309765120616",
      googleAppId = "1:309765120616:android:3254accb13af656fd651dd",
      apiKey = "AIzaSyD-test-key",
      storageBucket = "gen-lang-client-0896667825.firebasestorage.app",
      defaultWebClientId = "309765120616-test.apps.googleusercontent.com",
      firestoreDatabaseId = "ai-studio-android-ariyangl-c47083f6-b24f-4fab-b2b9-ca856be6e0f0",
    )
    val sealed = com.example.firebase.PersonalVaultLoader.sealConfigBytes(cfg, key)
    val unsealed = com.example.firebase.PersonalVaultLoader.unsealConfigBytes(sealed, key)
    assertNotNull(unsealed)
    assertEquals(cfg, unsealed)
  }

  @Test
  fun `integrity guard accepts legitimate multidex apks while still blocking injected crack artifacts`() {
    val tempDir = File.createTempFile("apk_scan_", "_dir").apply {
      delete()
      mkdirs()
    }
    try {
      fun createZipApk(name: String, vararg entries: String): File {
        val f = File(tempDir, name)
        java.util.zip.ZipOutputStream(f.outputStream()).use { zos ->
          for (entry in entries) {
            zos.putNextEntry(java.util.zip.ZipEntry(entry))
            zos.write(byteArrayOf(1, 2, 3))
            zos.closeEntry()
          }
        }
        return f
      }

      val cleanMultiDex = createZipApk(
        "clean_multidex.apk",
        "classes.dex",
        "classes2.dex",
        "classes3.dex",
        "lib/arm64-v8a/libariyan_shield.so",
      )
      assertTrue(IntegrityGuard.verifyApkFilesClean(listOf(cleanMultiDex)))

      val splitBase = createZipApk("base.apk", "AndroidManifest.xml", "lib/arm64-v8a/libariyan_shield.so")
      val splitCode = createZipApk("split_dex.apk", "classes.dex", "classes2.dex")
      assertTrue(IntegrityGuard.verifyApkFilesClean(listOf(splitBase, splitCode)))

      val lspatchApk = createZipApk("lspatch.apk", "classes.dex", "assets/lspatch/config.json")
      assertFalse(IntegrityGuard.verifyApkFilesClean(listOf(lspatchApk)))

      val sigKillerApk = createZipApk("sigkiller.apk", "classes.dex", "assets/SignatureKiller/origin.apk")
      assertFalse(IntegrityGuard.verifyApkFilesClean(listOf(sigKillerApk)))

      val fridaApk = createZipApk("frida.apk", "classes.dex", "lib/arm64-v8a/libfrida-gadget.so")
      assertFalse(IntegrityGuard.verifyApkFilesClean(listOf(fridaApk)))

      val noDexApk = createZipApk("nodex.apk", "AndroidManifest.xml")
      assertFalse(IntegrityGuard.verifyApkFilesClean(listOf(noDexApk)))
    } finally {
      tempDir.deleteRecursively()
    }
  }

  @Test
  fun `integrity guard recovers stale false-positive local marker only when live checks pass and preserves real crack locks`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    IntegrityGuard.clearTamperLockForRobolectric(context)

    IntegrityGuard.triggerPermanentCrackBlock(
      context,
      "Unauthorized APK library, language, or bytecode injection detected.",
    )
    assertTrue(IntegrityGuard.isTamperLocked(context))
    assertNull(IntegrityGuard.verifyWithReason(context))
    assertFalse(IntegrityGuard.isTamperLocked(context))
    assertNull(IntegrityGuard.permanentLockReason.value)

    IntegrityGuard.triggerPermanentCrackBlock(
      context,
      "Modified or unreadable encrypted Firebase vault.",
    )
    assertTrue(IntegrityGuard.isTamperLocked(context))
    assertNull(IntegrityGuard.verifyWithReason(context))
    assertFalse(IntegrityGuard.isTamperLocked(context))

    // Real crack locks (e.g. re-signed clone or hook framework) must never auto-clear
    IntegrityGuard.triggerPermanentCrackBlock(
      context,
      "APK signature mismatch (re-signed clone detected).",
    )
    assertTrue(IntegrityGuard.isTamperLocked(context))
    assertEquals(
      "APK signature mismatch (re-signed clone detected).",
      IntegrityGuard.verifyWithReason(context),
    )
    assertTrue(IntegrityGuard.isTamperLocked(context))
    IntegrityGuard.clearTamperLockForRobolectric(context)
  }

  @Test
  fun `dismissed notification signature persists across store instances until new message arrives`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val firstStore = LocalVipVaultStore(context)
    assertNull(firstStore.loadDismissedNotifSignature())

    val sig1 = "Maintenance Update|Server upgrade tonight|CYAN"
    firstStore.saveDismissedNotifSignature(sig1)

    val restartedStore = LocalVipVaultStore(context)
    assertEquals(sig1, restartedStore.loadDismissedNotifSignature())

    val sig2 = "New Broadcast|Fresh announcement message|GOLD"
    assertFalse(sig2 == restartedStore.loadDismissedNotifSignature())
    restartedStore.saveDismissedNotifSignature(sig2)
    assertEquals(sig2, LocalVipVaultStore(context).loadDismissedNotifSignature())
  }

  @Test
  fun `railway api client normalizes runner urls, blocks private targets, and validates token format`() {
    assertEquals(
      "https://ariyan-runner.up.railway.app",
      RailwayApiClient.normalizeRunnerBaseUrl("http://ariyan-runner.up.railway.app/"),
    )
    assertEquals(
      "https://custom-runner.up.railway.app/v1",
      RailwayApiClient.normalizeRunnerBaseUrl("custom-runner.up.railway.app/v1/"),
    )
    assertEquals("", RailwayApiClient.normalizeRunnerBaseUrl(""))
    assertEquals("", RailwayApiClient.normalizeRunnerBaseUrl("https://localhost:8080"))
    assertEquals("", RailwayApiClient.normalizeRunnerBaseUrl("https://127.0.0.1:8080"))
    assertEquals("", RailwayApiClient.normalizeRunnerBaseUrl("https://10.0.0.5"))
    assertEquals("", RailwayApiClient.normalizeRunnerBaseUrl("https://172.16.4.2"))
    assertEquals("", RailwayApiClient.normalizeRunnerBaseUrl("https://192.168.1.10"))
    assertEquals("", RailwayApiClient.normalizeRunnerBaseUrl("https://[::1]/setup"))

    assertFalse(RailwayApiClient.isTokenFormatPlausible("short"))
    assertFalse(RailwayApiClient.isTokenFormatPlausible("has space in token 1234567890"))
    assertTrue(RailwayApiClient.isTokenFormatPlausible("rw_test_token_0123456789abcdef"))
  }

  @Test
  fun `local vip vault store seals railway session outside shared prefs and persists railway config`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val store = LocalVipVaultStore(context)
    val deviceId = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
    store.clearRailwaySession()
    assertNull(store.loadRailwaySession(deviceId))

    val secretToken = "rw_secret_token_9876543210abcdef"
    val session = RailwaySessionRecord(
      apiToken = secretToken,
      accountEmail = "runner@example.com",
      accountName = "Glory User",
      userId = "usr_12345",
      projectId = "proj_99",
      serviceId = "svc_77",
      runnerUrl = "https://glory-runner.up.railway.app",
      modulesReady = true,
      verifiedAtMs = 1_780_000_000_000L,
    )
    store.saveRailwaySession(deviceId, session)

    val loaded = store.loadRailwaySession(deviceId)
    assertNotNull(loaded)
    assertEquals(secretToken, loaded!!.apiToken)
    assertEquals("runner@example.com", loaded.accountEmail)
    assertEquals("https://glory-runner.up.railway.app", loaded.runnerUrl)
    assertTrue(loaded.modulesReady)

    // Ensure token is sealed in HardwareCryptoVault slot rather than SharedPreferences
    val prefs = context.getSharedPreferences("vip_grant_v5_prefs", Context.MODE_PRIVATE)
    assertFalse(prefs.all.toString().contains(secretToken))
    val sealedSlot = File(context.noBackupFilesDir, ".a9/.k/rw5_s.bin")
    assertTrue(sealedSlot.exists())
    assertFalse(sealedSlot.readText().contains(secretToken))

    store.saveGlobalConfig(
      GlobalAppConfigRecord(
        railwayRunnerUrl = "https://shared-glory.up.railway.app",
        railwayRunnerImage = "ghcr.io/ariyan/glory-runner:latest",
        railwayRunnerRepo = "ariyan/glory-runner",
      ),
    )
    val cachedCfg = store.loadCachedGlobalConfig()
    assertEquals("https://shared-glory.up.railway.app", cachedCfg.railwayRunnerUrl)
    assertEquals("ghcr.io/ariyan/glory-runner:latest", cachedCfg.railwayRunnerImage)
    assertEquals("ariyan/glory-runner", cachedCfg.railwayRunnerRepo)

    store.clearRailwaySession()
    assertNull(store.loadRailwaySession(deviceId))
  }

  @Test
  fun `railway server generator produces v7 container unsealing backend and runtime avoids local pip installs`() {
    val serverPy = RailwayServerGenerator.generateServerPy()
    assertTrue(serverPy.contains("A9X_HDR_V7|"))
    assertTrue(serverPy.contains("@app.get(\"/health\")"))
    assertTrue(serverPy.contains("@app.post(\"/setup\")"))
    assertTrue(serverPy.contains("@app.get(\"/setup/status\")"))
    assertTrue(serverPy.contains("@app.post(\"/session/start\")"))
    assertTrue(serverPy.contains("@app.get(\"/session/logs\")"))
    assertTrue(serverPy.contains("@app.post(\"/session/stdin\")"))
    assertTrue(serverPy.contains("@app.post(\"/session/stop\")"))

    val reqs = RailwayServerGenerator.generateRequirementsTxt()
    assertTrue(reqs.contains("flask"))
    assertTrue(reqs.contains("pycryptodome"))

    val dockerfile = RailwayServerGenerator.generateDockerfile()
    assertTrue(dockerfile.contains("railway_server:app"))

    val bootB64 = RailwayServerGenerator.generateCompressedBootstrapB64()
    assertTrue(bootB64.isNotBlank() && bootB64.length < 24_000)
    assertFalse(bootB64.contains('\n'))
    val decodedBytes = java.util.Base64.getDecoder().decode(bootB64)
    val decompressed = java.util.zip.GZIPInputStream(decodedBytes.inputStream()).use {
      String(it.readBytes(), Charsets.UTF_8)
    }
    assertEquals(serverPy, decompressed)

    assertEquals(PackageInstallStatus.READY, PythonRuntimeManager.packageInstallStatus.value)
  }

  @Test
  fun `vip runtime attestation binds active key and tamper lock purges internal sandbox data while preserving lock marker`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    IntegrityGuard.clearTamperLockForRobolectric(context)

    val futureMs = System.currentTimeMillis() + 3_600_000L
    PythonRuntimeManager.setVipAccessGrant(
      active = true,
      expiresAtServerMs = futureMs,
      serverClockOffsetMs = 0L,
      anchorServerMs = System.currentTimeMillis(),
      anchorElapsedMs = SystemClock.elapsedRealtime(),
      vipKeyId = "ARIYAN-KEY-VIP",
    )
    assertTrue(PythonRuntimeManager.isVipLaunchPermitted())

    val sensitiveFile = File(context.filesDir, "vip_cache.dat").apply {
      parentFile?.mkdirs()
      writeText("sensitive_session_data")
    }
    val wsSecret = File(PythonRuntimeManager.getWorkspaceDir(context), "token.json").apply {
      writeText("secret_token")
    }
    assertTrue(sensitiveFile.exists())
    assertTrue(wsSecret.exists())

    IntegrityGuard.triggerPermanentCrackBlock(context, "VIP_BYPASS_TEST")
    assertTrue(IntegrityGuard.isTamperLocked(context))
    assertFalse(PythonRuntimeManager.isVipLaunchPermitted())
    assertFalse(sensitiveFile.exists())
    assertFalse(wsSecret.exists())

    IntegrityGuard.clearTamperLockForRobolectric(context)
  }

  @Test
  fun `masked app shield password unmasks cleanly in memory to 96 chars and matches hmac stream`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val masterKey = RuntimeVault.resolveAppExclusiveMasterKey(context)!!

    val actualDigest = PyLockCipher.withUnmaskedAppShieldPassword { pwd ->
      assertEquals(96, pwd.length)
      assertTrue(pwd.all { it in '!'..'~' })
      MessageDigest.getInstance("SHA-256").digest(pwd.toByteArray(Charsets.UTF_8))
        .joinToString("") { "%02x".format(it) }
    }

    val shieldKeyB64 = PyLockCipher.computeMaskedShieldKeyB64(masterKey)
    assertTrue(shieldKeyB64.isNotBlank())
    val rawMasked = java.util.Base64.getDecoder().decode(shieldKeyB64)
    assertEquals(96, rawMasked.size)
    val stream = Mac.getInstance("HmacSHA256").apply {
      init(SecretKeySpec(masterKey, "HmacSHA256"))
    }.doFinal("A9X_RW_SHIELD_PASS".toByteArray(Charsets.US_ASCII))
    val unmaskedBytes = ByteArray(rawMasked.size) { i ->
      ((rawMasked[i].toInt() and 0xFF) xor (stream[i % stream.size].toInt() and 0xFF)).toByte()
    }
    val recoveredDigest = MessageDigest.getInstance("SHA-256").digest(unmaskedBytes)
      .joinToString("") { "%02x".format(it) }
    assertEquals(actualDigest, recoveredDigest)
  }

  @Test
  fun `stealth py shield has zero markers, waits 3s silently on stdin, wipes itself externally, and enforces expiry`() {
    val secretPy = """
      # -*- coding: utf-8 -*-
      import os
      def run_bot():
          print("RAILWAY_A9X_SECRET_OK")
      if __name__ == "__main__":
          run_bot()
    """.trimIndent() + "\n"
    val t0 = 1_780_000_000_000L

    val lockedPy = PyLockCipher.encryptToRailwayA9xScript(
      sourceText = secretPy,
      originalFileName = "bot.py",
      validityDays = 3,
      nowEpochMs = t0,
      iterations = 5_000,
    )

    assertTrue(PyLockCipher.isRailwayA9xScript(lockedPy))
    assertFalse(lockedPy.contains("RAILWAY_A9X_SECRET_OK"))
    assertFalse(lockedPy.contains("def run_bot"))
    assertFalse(lockedPy.contains("A9XRW2"))
    assertFalse(lockedPy.contains("_EXP"))
    assertFalse(lockedPy.contains("_DAYS"))
    assertFalse(lockedPy.contains("TERMUX_VERSION"))
    assertFalse(lockedPy.contains("com.termux"))
    assertFalse(lockedPy.contains("COLAB_RELEASE_TAG"))
    assertFalse(lockedPy.contains("ARIYAN_AUTH_FD"))
    assertFalse(lockedPy.contains("Session Failed"))
    assertFalse(lockedPy.contains("getpass"))
    assertTrue(lockedPy.contains("_sl.select([_sy.stdin], [], [], 3.0)"))
    assertTrue(lockedPy.contains("_wipe()"))
    assertTrue(lockedPy.contains("except SystemExit:\n        raise\n    except Exception:\n        _"))
    assertEquals(t0 + 3L * 86_400_000L, PyLockCipher.extractRailwayA9xExpiryMs(lockedPy))

    val unlocked = PyLockCipher.tryUnlockRailwayA9xScript(
      scriptText = lockedPy,
      nowEpochMs = t0 + 3_600_000L,
    )
    assertTrue(unlocked is PyLockCipher.A9xUnlockResult.Success)
    val ok = unlocked as PyLockCipher.A9xUnlockResult.Success
    assertEquals("bot.py", ok.data.originalFileName)
    assertEquals(3, ok.validityDays)
    assertEquals(secretPy, String(ok.data.rawBytes, Charsets.UTF_8))

    // Wrong custom password fails
    assertEquals(
      PyLockCipher.A9xUnlockResult.Invalid,
      PyLockCipher.tryUnlockRailwayA9xScript(
        scriptText = lockedPy,
        passwordOverride = "WrongSecretPass",
        nowEpochMs = t0 + 3_600_000L,
      ),
    )

    // Expired after 3 days -> Expired
    val expired = PyLockCipher.tryUnlockRailwayA9xScript(
      scriptText = lockedPy,
      nowEpochMs = t0 + 3L * 86_400_000L,
    )
    assertTrue(expired is PyLockCipher.A9xUnlockResult.Expired)

    // Real python3 execution without sending password must wait 3.0s silently, wipe file, and exit(1) with 0 output
    val tempPy = File.createTempFile("stealth_wipe_test_", ".py")
    tempPy.writeText(lockedPy, Charsets.UTF_8)
    assertTrue(tempPy.exists())
    val pb = ProcessBuilder("python3", tempPy.absolutePath)
    val proc = pb.start()
    // Keep stdin open without writing anything for >3.0s to verify silent select(3.0) timeout + self-wipe
    val exited = proc.waitFor(10, java.util.concurrent.TimeUnit.SECONDS)
    assertTrue("python3 stealth stub did not exit within timeout", exited)
    assertEquals(1, proc.exitValue())
    assertEquals(0, proc.inputStream.readBytes().size)
    assertEquals(0, proc.errorStream.readBytes().size)
    assertFalse("Stealth script must wipe and delete itself after 3s timeout", tempPy.exists())
  }

  @Test
  fun `vercel parseSignedAppSync validates hmac signature and parses config plus post`() {
    val hmac = VercelApiGenerator.generateHexSecret(32)
    val serverTs = 1_780_000_123_000L
    val nonce = VercelApiClient.generateNonceHex(16)
    val syncObj = org.json.JSONObject().apply {
      put(
        "config",
        org.json.JSONObject().apply {
          put("maintenanceMode", true)
          put("vipOnlyLaunch", false)
          put("appTitleOverride", "ARIYAN TEST")
          put("minAppVersionCode", 5)
          put("maxTerminalLines", 150)
          put("autoClearTopLogs", false)
        },
      )
      put(
        "post",
        org.json.JSONObject().apply {
          put("enabled", true)
          put("title", "Notice Title")
          put("content", "Hello Free & VIP")
          put("linkUrl", "https://t.me/test")
        },
      )
    }
    val rawJson = syncObj.toString()
    val rawHash = MessageDigest.getInstance("SHA-256")
      .digest(rawJson.toByteArray(Charsets.UTF_8))
      .joinToString("") { "%02x".format(it) }
    val sig = Mac.getInstance("HmacSHA256").apply {
      init(SecretKeySpec(hmac.toByteArray(Charsets.UTF_8), "HmacSHA256"))
    }.doFinal("V5_SYNC|3|$serverTs|$nonce|$rawHash".toByteArray(Charsets.UTF_8))
      .joinToString("") { "%02x".format(it) }

    val validRespJson = org.json.JSONObject().apply {
      put("appSyncJson", rawJson)
      put("appSyncSig", sig)
    }
    val parsed = VercelApiClient.parseSignedAppSync(
      json = validRespJson,
      hmacSecret = hmac,
      gatewayRev = 3,
      serverTs = serverTs,
      nonce = nonce,
    )
    assertNotNull(parsed)
    val (cfg, post) = parsed!!
    assertTrue(cfg.maintenanceMode)
    assertEquals("ARIYAN TEST", cfg.appTitleOverride)
    assertEquals(150, cfg.maxTerminalLines)
    assertFalse(cfg.autoClearTopLogs)
    assertTrue(post.enabled)
    assertEquals("Notice Title", post.title)
    assertEquals("Hello Free & VIP", post.content)

    val badRespJson = org.json.JSONObject().apply {
      put("appSyncJson", rawJson)
      put("appSyncSig", "0".repeat(64))
    }
    val badParsed = VercelApiClient.parseSignedAppSync(
      json = badRespJson,
      hmacSecret = hmac,
      gatewayRev = 3,
      serverTs = serverTs,
      nonce = nonce,
    )
    assertNull(badParsed)
  }

  @Test
  fun `railway server generator embeds stealth stdin delivery and immediate stop cleanup`() {
    val serverPy = RailwayServerGenerator.generateServerPy()
    assertTrue(serverPy.contains("_unmask_shield_key"))
    assertTrue(serverPy.contains("_is_stealth_py_stub"))
    assertTrue(serverPy.contains("eff_pwd = shield_pwd or secret"))
    assertTrue(serverPy.contains("proc.stdin.write((eff_pwd + \"\\n\").encode(\"utf-8\"))"))
    assertTrue(serverPy.contains("import select"))
    assertTrue(serverPy.contains("os.read(fd, 4096)"))
    assertTrue(serverPy.contains("\"rev\": ${RailwayServerGenerator.SERVER_REV}"))
    assertTrue(serverPy.contains("_extract_zip_into"))
    assertTrue(serverPy.contains("_get_persistent_workdir"))
    assertTrue(serverPy.contains("_terminate_session_proc"))
    assertTrue(serverPy.contains("\"accounts.json\""))
    assertFalse(serverPy.contains("_check_a9xrw_expired"))
    assertFalse(serverPy.contains("ARIYAN_AUTH_FD"))
  }

  @Test
  fun `railway token re-login reuses existing workspace server without creating new project or service`() =
    kotlinx.coroutines.runBlocking {
      val context = ApplicationProvider.getApplicationContext<Context>()
      val operations = mutableListOf<String>()
      val server = com.sun.net.httpserver.HttpServer.create(java.net.InetSocketAddress("127.0.0.1", 0), 0)
      server.createContext("/graphql/v2") { ex ->
        val body = ex.requestBody.readBytes().toString(Charsets.UTF_8)
        val reqObj = org.json.JSONObject(body)
        val q = reqObj.optString("query", "")
        operations.add(q)
        val respJson = when {
          q.contains("VerifyRailwayAccount") -> """
            {
              "data": {
                "me": {
                  "id": "usr_existing_1",
                  "email": "user@example.com",
                  "name": "Existing User",
                  "workspaces": [{ "id": "ws_team_1", "name": "Personal Workspace" }],
                  "projects": { "edges": [] }
                }
              }
            }
          """.trimIndent()
          q.contains("WorkspaceProjects") -> """
            {
              "data": {
                "projects": {
                  "edges": [{
                    "node": {
                      "id": "proj_existing_77",
                      "name": "ariyan-glory-runner",
                      "environments": { "edges": [{ "node": { "id": "env_prod_77", "name": "production" } }] },
                      "services": {
                        "edges": [{
                          "node": {
                            "id": "svc_existing_77",
                            "name": "glory-cloud-runner",
                            "serviceInstances": {
                              "edges": [{
                                "node": {
                                  "environmentId": "env_prod_77",
                                  "domains": { "serviceDomains": [{ "domain": "existing-glory-runner.up.railway.app" }] }
                                }
                              }]
                            }
                          }
                        }]
                      }
                    }
                  }]
                }
              }
            }
          """.trimIndent()
          else -> """{"data":{}}"""
        }
        val bytes = respJson.toByteArray(Charsets.UTF_8)
        ex.responseHeaders.add("Content-Type", "application/json")
        ex.sendResponseHeaders(200, bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
      }
      server.start()
      try {
        RailwayApiClient.robolectricGraphQlUrlOverride = "http://127.0.0.1:${server.address.port}/graphql/v2"
        RailwayApiClient.robolectricHealthProbeOverride = { url ->
          url == "https://existing-glory-runner.up.railway.app"
        }

        val info = RailwayApiClient.verifyTokenAndResolveRunner(
          context = context,
          rawToken = "rw_test_relogin_token_1234567890",
        )
        assertTrue(info.ok)
        assertFalse(info.newlyProvisioned)
        assertEquals("proj_existing_77", info.projectId)
        assertEquals("svc_existing_77", info.serviceId)
        assertEquals("https://existing-glory-runner.up.railway.app", info.runnerUrl)
        assertFalse(operations.any { it.contains("projectCreate") || it.contains("serviceCreate") || it.contains("serviceInstanceDeploy") })
      } finally {
        RailwayApiClient.robolectricGraphQlUrlOverride = null
        RailwayApiClient.robolectricHealthProbeOverride = null
        server.stop(0)
      }
    }

  @Test
  fun `railway workspace token succeeds when me returns Not Authorized and reuses project`() =
    kotlinx.coroutines.runBlocking {
      val context = ApplicationProvider.getApplicationContext<Context>()
      val server = com.sun.net.httpserver.HttpServer.create(java.net.InetSocketAddress("127.0.0.1", 0), 0)
      server.createContext("/graphql/v2") { ex ->
        val body = ex.requestBody.readBytes().toString(Charsets.UTF_8)
        val q = org.json.JSONObject(body).optString("query", "")
        val respJson = when {
          q.contains("VerifyRailwayAccount") -> """
            {
              "data": { "me": null },
              "errors": [{ "message": "Not Authorized" }]
            }
          """.trimIndent()
          q.contains("VerifyTokenProjects") -> """
            {
              "data": {
                "projects": {
                  "edges": [{
                    "node": {
                      "id": "proj_ws_99",
                      "name": "ariyan-glory-runner",
                      "environments": { "edges": [{ "node": { "id": "env_ws_99", "name": "production" } }] },
                      "services": {
                        "edges": [{
                          "node": {
                            "id": "svc_ws_99",
                            "name": "glory-cloud-runner",
                            "serviceInstances": {
                              "edges": [{
                                "node": {
                                  "environmentId": "env_ws_99",
                                  "domains": { "serviceDomains": [{ "domain": "ws-glory-runner.up.railway.app" }] }
                                }
                              }]
                            }
                          }
                        }]
                      }
                    }
                  }]
                }
              }
            }
          """.trimIndent()
          else -> """{"data":{}}"""
        }
        val bytes = respJson.toByteArray(Charsets.UTF_8)
        ex.responseHeaders.add("Content-Type", "application/json")
        ex.sendResponseHeaders(200, bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
      }
      server.start()
      try {
        RailwayApiClient.robolectricGraphQlUrlOverride = "http://127.0.0.1:${server.address.port}/graphql/v2"
        RailwayApiClient.robolectricHealthProbeOverride = { url ->
          url == "https://ws-glory-runner.up.railway.app"
        }

        val info = RailwayApiClient.verifyTokenAndResolveRunner(
          context = context,
          rawToken = "12345678-1234-1234-1234-1234567890ab",
        )
        assertTrue(info.ok)
        assertEquals("WORKSPACE", info.tokenType)
        assertFalse(info.newlyProvisioned)
        assertEquals("proj_ws_99", info.projectId)
        assertEquals("svc_ws_99", info.serviceId)
        assertEquals("https://ws-glory-runner.up.railway.app", info.runnerUrl)
      } finally {
        RailwayApiClient.robolectricGraphQlUrlOverride = null
        RailwayApiClient.robolectricHealthProbeOverride = null
        server.stop(0)
      }
    }

  @Test
  fun `railway new user deploys official linux template two-workspaces linux 930f607 via templateDeployV2`() =
    kotlinx.coroutines.runBlocking {
      val context = ApplicationProvider.getApplicationContext<Context>()
      val recordedBodies = mutableListOf<String>()
      val server = com.sun.net.httpserver.HttpServer.create(java.net.InetSocketAddress("127.0.0.1", 0), 0)
      server.createContext("/graphql/v2") { ex ->
        val body = ex.requestBody.readBytes().toString(Charsets.UTF_8)
        recordedBodies.add(body)
        val reqObj = org.json.JSONObject(body)
        val q = reqObj.optString("query", "")
        val respJson = when {
          q.contains("VerifyRailwayAccount") -> """
            {
              "data": {
                "me": {
                  "id": "usr_new_1",
                  "email": "new@example.com",
                  "name": "New User",
                  "workspaces": [{ "id": "ws_new_1", "name": "Personal" }],
                  "projects": { "edges": [] }
                }
              }
            }
          """.trimIndent()
          q.contains("CreateProject") -> """
            {
              "data": {
                "projectCreate": {
                  "id": "proj_linux_tpl_1",
                  "environments": { "edges": [{ "node": { "id": "env_prod_1", "name": "production" } }] }
                }
              }
            }
          """.trimIndent()
          q.contains("GetLinuxTemplate") -> """
            {
              "data": {
                "template": {
                  "id": "tpl_linux_official",
                  "name": "Linux",
                  "serializedConfig": {
                    "services": {
                      "svc_cfg_1": {
                        "name": "linux",
                        "source": { "image": "two-workspaces/linux:930f607" },
                        "volumeMounts": {
                          "vol_1": { "mountPath": "/data" }
                        }
                      }
                    }
                  }
                }
              }
            }
          """.trimIndent()
          q.contains("DeployLinuxTemplate") -> """
            {
              "data": {
                "templateDeployV2": {
                  "projectId": "proj_linux_tpl_1",
                  "workflowId": "wf_linux_1"
                }
              }
            }
          """.trimIndent()
          q.contains("SingleProject") -> """
            {
              "data": {
                "project": {
                  "id": "proj_linux_tpl_1",
                  "environments": { "edges": [{ "node": { "id": "env_prod_1", "name": "production" } }] },
                  "services": {
                    "edges": [{
                      "node": {
                        "id": "svc_linux_official_1",
                        "name": "linux",
                        "serviceInstances": {
                          "edges": [{
                            "node": {
                              "environmentId": "env_prod_1",
                              "domains": { "serviceDomains": [] }
                            }
                          }]
                        }
                      }
                    }]
                  }
                }
              }
            }
          """.trimIndent()
          q.contains("UpsertVars") -> """{"data":{"variableCollectionUpsert":true}}"""
          q.contains("UpdateServiceInstance") -> """{"data":{"serviceInstanceUpdate":true}}"""
          q.contains("CreateDomain") -> """
            {
              "data": {
                "serviceDomainCreate": {
                  "id": "dom_1",
                  "domain": "linux-tpl-user.up.railway.app"
                }
              }
            }
          """.trimIndent()
          q.contains("DeployService") -> """{"data":{"serviceInstanceDeploy":true}}"""
          else -> """{"data":{}}"""
        }
        val bytes = respJson.toByteArray(Charsets.UTF_8)
        ex.responseHeaders.add("Content-Type", "application/json")
        ex.sendResponseHeaders(200, bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
      }
      server.start()
      try {
        RailwayApiClient.robolectricGraphQlUrlOverride = "http://127.0.0.1:${server.address.port}/graphql/v2"
        RailwayApiClient.robolectricHealthProbeOverride = null

        val info = RailwayApiClient.verifyTokenAndResolveRunner(
          context = context,
          rawToken = "rw_test_new_user_token_1234567890",
        )
        assertTrue(info.ok)
        assertTrue(info.newlyProvisioned)
        assertEquals("proj_linux_tpl_1", info.projectId)
        assertEquals("svc_linux_official_1", info.serviceId)
        assertEquals("https://linux-tpl-user.up.railway.app", info.runnerUrl)
        val normalizedBodies = recordedBodies.map { it.replace("\\/", "/") }
        assertTrue(normalizedBodies.any { it.contains("DeployLinuxTemplate") && it.contains("tpl_linux_official") })
        assertTrue(normalizedBodies.any { it.contains("ARIYAN_SERVER_IMAGE") && it.contains("ghcr.io/two-workspaces/linux:930f607") })
        assertTrue(normalizedBodies.any { it.contains("APP_PORT") && it.contains("\"PORT\":\"7681\"") })
        assertTrue(normalizedBodies.any { it.contains("UpdateServiceInstance") && it.contains("\"healthcheckPath\":\"/health\"") })
        assertFalse(normalizedBodies.any { it.contains("serviceCreate") })
        assertFalse(normalizedBodies.any { it.contains("ubuntu:24.04") })
      } finally {
        RailwayApiClient.robolectricGraphQlUrlOverride = null
        RailwayApiClient.robolectricHealthProbeOverride = null
        server.stop(0)
      }
    }

  @Test
  fun `railway ignores stale runner image config and upgrades legacy linux-runner to two-workspaces linux 930f607`() =
    kotlinx.coroutines.runBlocking {
      val context = ApplicationProvider.getApplicationContext<Context>()
      val recordedBodies = mutableListOf<String>()
      val server = com.sun.net.httpserver.HttpServer.create(java.net.InetSocketAddress("127.0.0.1", 0), 0)
      server.createContext("/graphql/v2") { ex ->
        val body = ex.requestBody.readBytes().toString(Charsets.UTF_8)
        recordedBodies.add(body)
        val reqObj = org.json.JSONObject(body)
        val q = reqObj.optString("query", "")
        val respJson = when {
          q.contains("VerifyRailwayAccount") -> """
            {
              "data": {
                "me": {
                  "id": "usr_leg_1",
                  "email": "leg@example.com",
                  "name": "Legacy User",
                  "workspaces": [{ "id": "ws_leg_1", "name": "Personal" }],
                  "projects": {
                    "edges": [{
                      "node": {
                        "id": "proj_leg_1",
                        "name": "linux-server",
                        "environments": { "edges": [{ "node": { "id": "env_leg_1", "name": "production" } }] },
                        "services": {
                          "edges": [{
                            "node": {
                              "id": "svc_old_runner",
                              "name": "linux-runner",
                              "serviceInstances": { "edges": [] }
                            }
                          }]
                        }
                      }
                    }]
                  }
                }
              }
            }
          """.trimIndent()
          q.contains("GetLinuxTemplate") -> """{"data":{"template":null}}"""
          q.contains("CreateService") -> """
            {
              "data": {
                "serviceCreate": {
                  "id": "svc_new_linux_1",
                  "name": "linux"
                }
              }
            }
          """.trimIndent()
          q.contains("CreatePersistentLinuxVolume") -> """{"data":{"volumeCreate":{"id":"vol_data_1"}}}"""
          q.contains("UpsertVars") -> """{"data":{"variableCollectionUpsert":true}}"""
          q.contains("UpdateServiceInstance") -> """{"data":{"serviceInstanceUpdate":true}}"""
          q.contains("CreateDomain") -> """
            {
              "data": {
                "serviceDomainCreate": {
                  "id": "dom_new_1",
                  "domain": "linux-upgraded.up.railway.app"
                }
              }
            }
          """.trimIndent()
          q.contains("DeployService") -> """{"data":{"serviceInstanceDeploy":true}}"""
          else -> """{"data":{}}"""
        }
        val bytes = respJson.toByteArray(Charsets.UTF_8)
        ex.responseHeaders.add("Content-Type", "application/json")
        ex.sendResponseHeaders(200, bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
      }
      server.start()
      try {
        RailwayApiClient.robolectricGraphQlUrlOverride = "http://127.0.0.1:${server.address.port}/graphql/v2"
        RailwayApiClient.robolectricHealthProbeOverride = null

        val info = RailwayApiClient.verifyTokenAndResolveRunner(
          context = context,
          rawToken = "rw_test_legacy_token_1234567890",
          configuredRunnerImage = "ubuntu:24.04",
          configuredRunnerRepo = "https://github.com/stale/repo",
        )
        assertTrue(info.ok)
        assertTrue(info.newlyProvisioned)
        assertEquals("proj_leg_1", info.projectId)
        assertEquals("svc_new_linux_1", info.serviceId)
        assertEquals("https://linux-upgraded.up.railway.app", info.runnerUrl)
        val normalizedBodies = recordedBodies.map { it.replace("\\/", "/") }
        assertTrue(
          normalizedBodies.any {
            it.contains("CreateService") &&
              it.contains("\"name\":\"linux\"") &&
              it.contains("ghcr.io/two-workspaces/linux:930f607")
          },
        )
        assertTrue(normalizedBodies.any { it.contains("CreatePersistentLinuxVolume") && it.contains("/data") })
        assertTrue(normalizedBodies.any { it.contains("UpdateServiceInstance") && it.contains("ghcr.io/two-workspaces/linux:930f607") })
        assertFalse(normalizedBodies.any { it.contains("ubuntu:24.04") })
      } finally {
        RailwayApiClient.robolectricGraphQlUrlOverride = null
        RailwayApiClient.robolectricHealthProbeOverride = null
        server.stop(0)
      }
    }

  @Test
  fun `railway connects pre-opened linux template service preserving targetPort 7681 and keeping existing region`() =
    kotlinx.coroutines.runBlocking {
      val context = ApplicationProvider.getApplicationContext<Context>()
      val recordedBodies = mutableListOf<String>()
      val server = com.sun.net.httpserver.HttpServer.create(java.net.InetSocketAddress("127.0.0.1", 0), 0)
      server.createContext("/graphql/v2") { ex ->
        val body = ex.requestBody.readBytes().toString(Charsets.UTF_8)
        recordedBodies.add(body)
        val q = org.json.JSONObject(body).optString("query", "")
        val respJson = when {
          q.contains("VerifyRailwayAccount") -> """
            {
              "data": {
                "me": {
                  "id": "usr_pre_1",
                  "email": "user@gmail.com",
                  "name": "Gmail User",
                  "workspaces": [{ "id": "ws_pre_1", "name": "Personal" }],
                  "projects": {
                    "edges": [{
                      "node": {
                        "id": "proj_pre_1",
                        "name": "respectful-prosperity",
                        "environments": { "edges": [{ "node": { "id": "env_pre_1", "name": "production" } }] },
                        "services": {
                          "edges": [{
                            "node": {
                              "id": "svc_preopened_linux",
                              "name": "linux",
                              "serviceInstances": {
                                "edges": [{
                                  "node": {
                                    "environmentId": "env_pre_1",
                                    "domains": {
                                      "serviceDomains": [{
                                        "domain": "linux-production-023cbd80.up.railway.app",
                                        "targetPort": 7681
                                      }]
                                    }
                                  }
                                }]
                              }
                            }
                          }]
                        }
                      }
                    }]
                  }
                }
              }
            }
          """.trimIndent()
          q.contains("ServiceInstanceSource") -> """
            {
              "data": {
                "serviceInstance": {
                  "id": "si_pre_1",
                  "source": {
                    "image": "ghcr.io/two-workspaces/linux:930f607",
                    "repo": null
                  }
                }
              }
            }
          """.trimIndent()
          q.contains("GetLinuxTemplate") -> """
            {
              "data": {
                "template": {
                  "id": "tpl_linux_official",
                  "name": "Linux",
                  "serializedConfig": {
                    "services": {
                      "svc_cfg_1": {
                        "name": "linux",
                        "source": { "image": "ghcr.io/two-workspaces/linux:930f607" },
                        "volumeMounts": { "vol_1": { "mountPath": "/data" } }
                      }
                    }
                  }
                }
              }
            }
          """.trimIndent()
          q.contains("UpsertVars") -> """{"data":{"variableCollectionUpsert":true}}"""
          q.contains("UpdateServiceInstance") -> """{"data":{"serviceInstanceUpdate":true}}"""
          q.contains("DeployService") -> """{"data":{"serviceInstanceDeploy":true}}"""
          else -> """{"data":{}}"""
        }
        val bytes = respJson.toByteArray(Charsets.UTF_8)
        ex.responseHeaders.add("Content-Type", "application/json")
        ex.sendResponseHeaders(200, bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
      }
      server.start()
      try {
        RailwayApiClient.robolectricGraphQlUrlOverride = "http://127.0.0.1:${server.address.port}/graphql/v2"
        RailwayApiClient.robolectricHealthProbeOverride = { false }

        val info = RailwayApiClient.verifyTokenAndResolveRunner(
          context = context,
          rawToken = "rw_test_preopened_gmail_1234567890",
        )
        assertTrue(info.ok)
        assertEquals("proj_pre_1", info.projectId)
        assertEquals("svc_preopened_linux", info.serviceId)
        assertEquals("https://linux-production-023cbd80.up.railway.app", info.runnerUrl)

        val normalizedBodies = recordedBodies.map { it.replace("\\/", "/") }
        assertFalse(normalizedBodies.any { it.contains("projectCreate") })
        assertFalse(normalizedBodies.any { it.contains("serviceCreate") })
        assertFalse(normalizedBodies.any { it.contains("DeployLinuxTemplate") })
        assertFalse(normalizedBodies.any { it.contains("serviceDomainCreate") })
        assertTrue(
          normalizedBodies.any {
            it.contains("UpsertVars") &&
              it.contains("\"PORT\":\"7681\"") &&
              it.contains("\"APP_PORT\":\"8080\"") &&
              it.contains("\"RAILWAY_HEALTHCHECK_TIMEOUT_SEC\":\"600\"") &&
              it.contains("ghcr.io/two-workspaces/linux:930f607")
          },
        )
        assertTrue(
          normalizedBodies.any {
            it.contains("UpdateServiceInstance") &&
              it.contains("\"healthcheckPath\":\"/health\"") &&
              it.contains("--bind-args") &&
              !it.contains("\"region\"")
          },
        )
        assertTrue(normalizedBodies.any { it.contains("DeployService") && it.contains("svc_preopened_linux") })
      } finally {
        RailwayApiClient.robolectricGraphQlUrlOverride = null
        RailwayApiClient.robolectricHealthProbeOverride = null
        server.stop(0)
      }
    }
}

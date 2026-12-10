package com.example.python

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.Base64
import java.util.zip.Deflater
import java.util.zip.Inflater
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

data class ArLockDecrypted(
  val originalFileName: String,
  val rawBytes: ByteArray,
)

/**
 * Triple cipher engine:
 * 1. `PYLOCK01`: self-extracting PBKDF2-HMAC-SHA256 + zlib + HMAC-SHA256 counter-mode cipher for `.py` scripts.
 * 2. `ARLOCK01`: authenticated AES-256-GCM + zlib + 200k PBKDF2-HMAC-SHA256 universal container for any file type.
 * 3. `ARAPP501`: passwordless app-exclusive AES-256-GCM + native `.so` slot-9 bound container & Termux-blocking `.py` stub.
 */
object PyLockCipher {
  const val MAGIC_TEXT = "PYLOCK01"
  const val ARLOCK_MAGIC_TEXT = "ARLOCK01"
  const val ARAPP_MAGIC_TEXT = "ARAPP501"
  private val MAGIC_BYTES = MAGIC_TEXT.toByteArray(Charsets.US_ASCII)
  private val ARLOCK_MAGIC_BYTES = ARLOCK_MAGIC_TEXT.toByteArray(Charsets.US_ASCII)
  private val ARAPP_MAGIC_BYTES = ARAPP_MAGIC_TEXT.toByteArray(Charsets.US_ASCII)
  const val PBKDF2_ITERATIONS = 200_000
  const val SALT_SIZE = 16
  private const val GCM_IV_LEN = 12
  private const val GCM_TAG_BITS = 128

  private val SALT_REGEX = Regex("""SALT\s*=\s*bytes\.fromhex\(\s*["']([0-9a-fA-F]+)["']\s*\)""")
  private val ENC_REGEX = Regex("""ENCRYPTED\s*=\s*base64\.b64decode\(\s*(?:\"\"\"|'''|\"|')([A-Za-z0-9+/=\s]+)(?:\"\"\"|'''|\"|')\s*\)""")
  private val ITER_REGEX = Regex("""ITERATIONS\s*=\s*(\d+)""")
  private val ARAPP_PAYLOAD_REGEX = Regex("""ARAPP501_PAYLOAD\s*=\s*(?:\"\"\"|'''|\"|')([A-Za-z0-9+/=\s]+)(?:\"\"\"|'''|\"|')""")

  private val random = SecureRandom()

  fun deriveKey(
    password: String,
    salt: ByteArray,
    iterations: Int = PBKDF2_ITERATIONS,
  ): ByteArray {
    val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
    val spec = PBEKeySpec(password.toCharArray(), salt, iterations, 256)
    return try {
      factory.generateSecret(spec).encoded
    } finally {
      spec.clearPassword()
    }
  }

  fun keystream(key: ByteArray, length: Int): ByteArray {
    if (length <= 0) return ByteArray(0)
    val out = ByteArray(length)
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(key, "HmacSHA256"))
    val counterBuf = ByteArray(8)
    var offset = 0
    var counter = 0L
    while (offset < length) {
      for (i in 7 downTo 0) {
        counterBuf[i] = ((counter ushr ((7 - i) * 8)) and 0xFF).toByte()
      }
      val block = mac.doFinal(counterBuf)
      val toCopy = minOf(block.size, length - offset)
      System.arraycopy(block, 0, out, offset, toCopy)
      offset += toCopy
      counter++
    }
    return out
  }

  fun compressZlibLevel9(input: ByteArray): ByteArray {
    val deflater = Deflater(Deflater.BEST_COMPRESSION)
    deflater.setInput(input)
    deflater.finish()
    val out = ByteArrayOutputStream(maxOf(64, input.size / 2))
    val buf = ByteArray(4096)
    try {
      while (!deflater.finished()) {
        val count = deflater.deflate(buf)
        if (count <= 0) break
        out.write(buf, 0, count)
      }
    } finally {
      deflater.end()
    }
    return out.toByteArray()
  }

  fun decompressZlib(input: ByteArray): ByteArray {
    val inflater = Inflater()
    inflater.setInput(input)
    val out = ByteArrayOutputStream(maxOf(128, input.size * 2))
    val buf = ByteArray(4096)
    try {
      while (!inflater.finished()) {
        val count = inflater.inflate(buf)
        if (count == 0) {
          if (inflater.needsInput() || inflater.needsDictionary()) {
            throw IllegalStateException("Incomplete zlib stream")
          }
          break
        }
        out.write(buf, 0, count)
      }
    } finally {
      inflater.end()
    }
    return out.toByteArray()
  }

  fun encryptToLoaderScript(
    sourceText: String,
    password: String,
    iterations: Int = PBKDF2_ITERATIONS,
  ): String {
    require(sourceText.isNotEmpty()) { "Python script cannot be empty." }
    require(password.length >= 4) { "Password must be at least 4 characters." }
    require(iterations in 1_000..1_000_000) { "Invalid PBKDF2 iteration count." }

    val sourceBytes = sourceText.toByteArray(Charsets.UTF_8)
    val compressed = compressZlibLevel9(sourceBytes)
    val payload = ByteArray(MAGIC_BYTES.size + compressed.size)
    System.arraycopy(MAGIC_BYTES, 0, payload, 0, MAGIC_BYTES.size)
    System.arraycopy(compressed, 0, payload, MAGIC_BYTES.size, compressed.size)

    val salt = ByteArray(SALT_SIZE)
    random.nextBytes(salt)

    val key = deriveKey(password, salt, iterations)
    val ks = keystream(key, payload.size)
    val encrypted = ByteArray(payload.size)
    for (i in payload.indices) {
      encrypted[i] = (payload[i].toInt() xor ks[i].toInt()).toByte()
    }
    key.fill(0)
    ks.fill(0)
    payload.fill(0)

    val saltHex = salt.joinToString("") { "%02x".format(it) }
    val b64 = Base64.getEncoder().encodeToString(encrypted)

    return buildString(b64.length + 1400) {
      append("# -*- coding: utf-8 -*-\n")
      append("# ARIYAN GLORY PRO — Protected Python Runtime Script (PYLOCK01)\n")
      append("import base64\n")
      append("import getpass\n")
      append("import hashlib\n")
      append("import hmac\n")
      append("import sys\n")
      append("import zlib\n\n")
      append("MAGIC = b'").append(MAGIC_TEXT).append("'\n")
      append("SALT = bytes.fromhex(\"").append(saltHex).append("\")\n")
      append("ENCRYPTED = base64.b64decode('").append(b64).append("')\n")
      append("ITERATIONS = ").append(iterations).append('\n')
      append('\n')
      append("def _derive_key(password: str, salt: bytes) -> bytes:\n")
      append("    return hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, ITERATIONS, dklen=32)\n")
      append('\n')
      append("def _xor_bytes(data: bytes, key: bytes) -> bytes:\n")
      append("    blocks = []\n")
      append("    total = len(data)\n")
      append("    counter = 0\n")
      append("    while len(blocks) * 32 < total:\n")
      append("        blocks.append(hmac.new(key, counter.to_bytes(8, 'big'), hashlib.sha256).digest())\n")
      append("        counter += 1\n")
      append("    ks = b''.join(blocks)[:total]\n")
      append("    return bytes(a ^ b for a, b in zip(data, ks))\n")
      append('\n')
      append("def _unlock(pwd: str) -> bytes:\n")
      append("    key = _derive_key(pwd, SALT)\n")
      append("    dec = _xor_bytes(ENCRYPTED, key)\n")
      append("    if not dec.startswith(MAGIC):\n")
      append("        raise ValueError('Wrong password!')\n")
      append("    return zlib.decompress(dec[len(MAGIC):])\n")
      append('\n')
      append("def _run():\n")
      append("    for _ in range(3):\n")
      append("        try:\n")
      append("            pwd = getpass.getpass('Password: ')\n")
      append("        except Exception:\n")
      append("            pwd = input('Password: ')\n")
      append("        try:\n")
      append("            raw = _unlock(pwd)\n")
      append("            code = compile(raw.decode('utf-8'), __file__, 'exec')\n")
      append("            exec(code, {'__name__': '__main__', '__file__': __file__})\n")
      append("            return\n")
      append("        except Exception:\n")
      append("            print('Wrong password!')\n")
      append("    sys.exit(1)\n")
      append('\n')
      append("if __name__ == '__main__':\n")
      append("    _run()\n")
    }
  }

  fun isPyLockScript(text: String): Boolean {
    return text.contains(MAGIC_TEXT) &&
      SALT_REGEX.containsMatchIn(text) &&
      ENC_REGEX.containsMatchIn(text)
  }

  fun tryUnlockLoader(loaderText: String, password: String): String? {
    val saltMatch = SALT_REGEX.find(loaderText) ?: return null
    val encMatch = ENC_REGEX.find(loaderText) ?: return null
    val iterMatch = ITER_REGEX.find(loaderText)
    val saltHex = saltMatch.groupValues[1]
    if (saltHex.length % 2 != 0 || saltHex.isEmpty()) return null
    val salt = ByteArray(saltHex.length / 2) { idx ->
      saltHex.substring(idx * 2, idx * 2 + 2).toInt(16).toByte()
    }
    val b64Clean = encMatch.groupValues[1].replace(Regex("\\s+"), "")
    val encrypted = try {
      Base64.getDecoder().decode(b64Clean)
    } catch (_: IllegalArgumentException) {
      return null
    }
    val iterations = (iterMatch?.groupValues?.get(1)?.toIntOrNull() ?: PBKDF2_ITERATIONS)
      .coerceIn(1_000, 1_000_000)

    val key = deriveKey(password, salt, iterations)
    val ks = keystream(key, encrypted.size)
    val decrypted = ByteArray(encrypted.size)
    for (i in encrypted.indices) {
      decrypted[i] = (encrypted[i].toInt() xor ks[i].toInt()).toByte()
    }
    key.fill(0)
    ks.fill(0)

    if (decrypted.size < MAGIC_BYTES.size) return null
    for (i in MAGIC_BYTES.indices) {
      if (decrypted[i] != MAGIC_BYTES[i]) return null
    }
    val compressed = decrypted.copyOfRange(MAGIC_BYTES.size, decrypted.size)
    return try {
      String(decompressZlib(compressed), Charsets.UTF_8)
    } catch (_: Throwable) {
      null
    }
  }

  fun isArLockBytes(rawBytes: ByteArray): Boolean {
    if (rawBytes.size < ARLOCK_MAGIC_BYTES.size + SALT_SIZE + 4 + GCM_IV_LEN + 2 + 16) return false
    for (i in ARLOCK_MAGIC_BYTES.indices) {
      if (rawBytes[i] != ARLOCK_MAGIC_BYTES[i]) return false
    }
    return true
  }

  fun encryptAnyFileBytes(
    rawBytes: ByteArray,
    originalFileName: String,
    password: String,
    iterations: Int = PBKDF2_ITERATIONS,
  ): ByteArray {
    require(rawBytes.isNotEmpty()) { "Selected file cannot be empty." }
    require(password.length >= 4) { "Password must be at least 4 characters." }
    require(iterations in 1_000..1_000_000) { "Invalid PBKDF2 iteration count." }

    val cleanName = originalFileName.trim().take(120).ifBlank { "locked_file.bin" }
    val nameBytes = cleanName.toByteArray(Charsets.UTF_8)
    require(nameBytes.size <= 240) { "File name is too long." }

    val compressed = compressZlibLevel9(rawBytes)
    val salt = ByteArray(SALT_SIZE)
    val iv = ByteArray(GCM_IV_LEN)
    random.nextBytes(salt)
    random.nextBytes(iv)

    val key = deriveKey(password, salt, iterations)
    return try {
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
      cipher.updateAAD("$ARLOCK_MAGIC_TEXT|$iterations|$cleanName".toByteArray(Charsets.UTF_8))
      val ciphertext = cipher.doFinal(compressed)

      val headerSize = ARLOCK_MAGIC_BYTES.size + SALT_SIZE + 4 + GCM_IV_LEN + 2 + nameBytes.size
      val out = ByteBuffer.allocate(headerSize + ciphertext.size)
      out.put(ARLOCK_MAGIC_BYTES)
      out.put(salt)
      out.putInt(iterations)
      out.put(iv)
      out.putShort(nameBytes.size.toShort())
      out.put(nameBytes)
      out.put(ciphertext)
      out.array()
    } finally {
      key.fill(0)
    }
  }

  fun tryUnlockAnyFileBytes(
    lockedBytes: ByteArray,
    password: String,
  ): ArLockDecrypted? {
    if (!isArLockBytes(lockedBytes) || password.isEmpty()) return null
    return try {
      val buf = ByteBuffer.wrap(lockedBytes)
      val magic = ByteArray(ARLOCK_MAGIC_BYTES.size)
      buf.get(magic)
      if (!magic.contentEquals(ARLOCK_MAGIC_BYTES)) return null

      val salt = ByteArray(SALT_SIZE)
      buf.get(salt)
      val iterations = buf.int
      if (iterations !in 1_000..2_000_000) return null

      val iv = ByteArray(GCM_IV_LEN)
      buf.get(iv)

      val nameLen = buf.short.toInt() and 0xFFFF
      if (nameLen > 240 || buf.remaining() <= nameLen + 16) return null
      val nameBytes = ByteArray(nameLen)
      buf.get(nameBytes)
      val origName = String(nameBytes, Charsets.UTF_8)

      val ciphertext = ByteArray(buf.remaining())
      buf.get(ciphertext)

      val key = deriveKey(password, salt, iterations)
      try {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.updateAAD("$ARLOCK_MAGIC_TEXT|$iterations|$origName".toByteArray(Charsets.UTF_8))
        val compressed = cipher.doFinal(ciphertext)
        val raw = decompressZlib(compressed)
        ArLockDecrypted(
          originalFileName = origName.ifBlank { "unlocked_file.bin" },
          rawBytes = raw,
        )
      } finally {
        key.fill(0)
      }
    } catch (_: Throwable) {
      null
    }
  }

  private fun deriveArAppFileKey(masterKey32: ByteArray, salt: ByteArray): ByteArray {
    require(masterKey32.size == 32) { "Invalid app-exclusive master key length." }
    require(salt.size == SALT_SIZE) { "Invalid salt length." }
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(masterKey32, "HmacSHA256"))
    mac.update("ARAPP501_FILE_V1|".toByteArray(Charsets.US_ASCII))
    return mac.doFinal(salt)
  }

  fun isArAppBytes(rawBytes: ByteArray): Boolean {
    if (rawBytes.size < ARAPP_MAGIC_BYTES.size + SALT_SIZE + GCM_IV_LEN + 2 + 16) return false
    for (i in ARAPP_MAGIC_BYTES.indices) {
      if (rawBytes[i] != ARAPP_MAGIC_BYTES[i]) return false
    }
    return true
  }

  fun isArAppScript(text: String): Boolean {
    return text.contains(ARAPP_MAGIC_TEXT) && ARAPP_PAYLOAD_REGEX.containsMatchIn(text)
  }

  fun encryptAppExclusiveBytes(
    rawBytes: ByteArray,
    originalFileName: String,
    masterKey32: ByteArray,
  ): ByteArray {
    require(rawBytes.isNotEmpty()) { "Selected file cannot be empty." }
    require(masterKey32.size == 32) { "App-exclusive native shield key unavailable." }

    val cleanName = originalFileName.trim().take(120).ifBlank { "locked_file.bin" }
    val nameBytes = cleanName.toByteArray(Charsets.UTF_8)
    require(nameBytes.size <= 240) { "File name is too long." }

    val compressed = compressZlibLevel9(rawBytes)
    val salt = ByteArray(SALT_SIZE)
    val iv = ByteArray(GCM_IV_LEN)
    random.nextBytes(salt)
    random.nextBytes(iv)

    val fileKey = deriveArAppFileKey(masterKey32, salt)
    return try {
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(fileKey, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
      cipher.updateAAD("$ARAPP_MAGIC_TEXT|$cleanName".toByteArray(Charsets.UTF_8))
      val ciphertext = cipher.doFinal(compressed)

      val headerSize = ARAPP_MAGIC_BYTES.size + SALT_SIZE + GCM_IV_LEN + 2 + nameBytes.size
      val out = ByteBuffer.allocate(headerSize + ciphertext.size)
      out.put(ARAPP_MAGIC_BYTES)
      out.put(salt)
      out.put(iv)
      out.putShort(nameBytes.size.toShort())
      out.put(nameBytes)
      out.put(ciphertext)
      out.array()
    } finally {
      fileKey.fill(0)
    }
  }

  fun tryUnlockAppExclusiveBytes(
    lockedBytes: ByteArray,
    masterKey32: ByteArray,
  ): ArLockDecrypted? {
    if (!isArAppBytes(lockedBytes) || masterKey32.size != 32) return null
    return try {
      val buf = ByteBuffer.wrap(lockedBytes)
      val magic = ByteArray(ARAPP_MAGIC_BYTES.size)
      buf.get(magic)
      if (!magic.contentEquals(ARAPP_MAGIC_BYTES)) return null

      val salt = ByteArray(SALT_SIZE)
      buf.get(salt)

      val iv = ByteArray(GCM_IV_LEN)
      buf.get(iv)

      val nameLen = buf.short.toInt() and 0xFFFF
      if (nameLen > 240 || buf.remaining() <= nameLen + 16) return null
      val nameBytes = ByteArray(nameLen)
      buf.get(nameBytes)
      val origName = String(nameBytes, Charsets.UTF_8)

      val ciphertext = ByteArray(buf.remaining())
      buf.get(ciphertext)

      val fileKey = deriveArAppFileKey(masterKey32, salt)
      try {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(fileKey, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.updateAAD("$ARAPP_MAGIC_TEXT|$origName".toByteArray(Charsets.UTF_8))
        val compressed = cipher.doFinal(ciphertext)
        val raw = decompressZlib(compressed)
        ArLockDecrypted(
          originalFileName = origName.ifBlank { "unlocked_file.bin" },
          rawBytes = raw,
        )
      } finally {
        fileKey.fill(0)
      }
    } catch (_: Throwable) {
      null
    }
  }

  fun encryptToAppExclusivePyScript(
    sourceText: String,
    originalFileName: String,
    masterKey32: ByteArray,
  ): String {
    require(sourceText.isNotEmpty()) { "Python script cannot be empty." }
    require(masterKey32.size == 32) { "App-exclusive native shield key unavailable." }
    val cleanName = originalFileName.trim().take(120).ifBlank { "main.py" }
    val sealedContainer = encryptAppExclusiveBytes(
      rawBytes = sourceText.toByteArray(Charsets.UTF_8),
      originalFileName = cleanName,
      masterKey32 = masterKey32,
    )
    val b64 = Base64.getEncoder().encodeToString(sealedContainer)
    return buildString(b64.length + 420) {
      append("# -*- coding: utf-8 -*-\n")
      append("# ARIYAN GLORY PRO — App-Exclusive Protected Python Script (ARAPP501)\n")
      append("# Runs strictly inside ARIYAN GLORY PRO RAM. External/Termux execution blocked.\n")
      append("import sys\n\n")
      append("ARAPP501_PAYLOAD = \"\"\"").append(b64).append("\"\"\"\n\n")
      append("if __name__ == \"__main__\":\n")
      append("    sys.stderr.write(\"[!] Access Denied: Runs strictly inside ARIYAN GLORY PRO RAM. External/Termux execution blocked.\\n\")\n")
      append("    sys.exit(1)\n")
    }
  }

  fun tryUnlockAppExclusivePyScript(
    scriptText: String,
    masterKey32: ByteArray,
  ): ArLockDecrypted? {
    if (!isArAppScript(scriptText) || masterKey32.size != 32) return null
    val match = ARAPP_PAYLOAD_REGEX.find(scriptText) ?: return null
    val cleanB64 = match.groupValues[1].replace(Regex("\\s+"), "")
    val blob = try {
      Base64.getDecoder().decode(cleanB64)
    } catch (_: IllegalArgumentException) {
      return null
    }
    return tryUnlockAppExclusiveBytes(blob, masterKey32)
  }

  // --- Proprietary .a9xbd zero-magic stealth container (bound to native slot-9 key) ---
  private const val A9XBD_TAG_SIZE = 8
  private const val A9XBD_MIN_LEN = A9XBD_TAG_SIZE + SALT_SIZE + GCM_IV_LEN + 16 + 1

  private fun hmacSha256(key: ByteArray, label: ByteArray, data: ByteArray): ByteArray {
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(key, "HmacSHA256"))
    mac.update(label)
    return mac.doFinal(data)
  }

  private fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
    if (a.size != b.size) return false
    var diff = 0
    for (i in a.indices) {
      diff = diff or (a[i].toInt() xor b[i].toInt())
    }
    return diff == 0
  }

  fun isA9xbdBytes(rawBytes: ByteArray, masterKey32: ByteArray): Boolean {
    if (rawBytes.size < A9XBD_MIN_LEN || masterKey32.size != 32) return false
    return try {
      val actualTag = rawBytes.copyOfRange(0, A9XBD_TAG_SIZE)
      val salt = rawBytes.copyOfRange(A9XBD_TAG_SIZE, A9XBD_TAG_SIZE + SALT_SIZE)
      val expectedFull = hmacSha256(
        key = masterKey32,
        label = "A9XBD_HDR_V5|".toByteArray(Charsets.US_ASCII),
        data = salt,
      )
      val expectedTag = expectedFull.copyOfRange(0, A9XBD_TAG_SIZE)
      constantTimeEquals(actualTag, expectedTag)
    } catch (_: Throwable) {
      false
    }
  }

  fun encryptA9xbdBytes(
    rawBytes: ByteArray,
    originalFileName: String,
    masterKey32: ByteArray,
  ): ByteArray {
    require(rawBytes.isNotEmpty()) { "Selected file cannot be empty." }
    require(masterKey32.size == 32) { "Native shield key unavailable." }

    val cleanName = originalFileName.trim().take(120).ifBlank { "locked_file.bin" }
    val nameBytes = cleanName.toByteArray(Charsets.UTF_8)
    require(nameBytes.size <= 240) { "File name is too long." }

    val envelope = ByteBuffer.allocate(2 + nameBytes.size + rawBytes.size)
    envelope.putShort(nameBytes.size.toShort())
    envelope.put(nameBytes)
    envelope.put(rawBytes)
    val compressed = compressZlibLevel9(envelope.array())

    val salt = ByteArray(SALT_SIZE)
    val iv = ByteArray(GCM_IV_LEN)
    random.nextBytes(salt)
    random.nextBytes(iv)

    val maskedTag = hmacSha256(
      key = masterKey32,
      label = "A9XBD_HDR_V5|".toByteArray(Charsets.US_ASCII),
      data = salt,
    ).copyOfRange(0, A9XBD_TAG_SIZE)
    val aesKey = hmacSha256(
      key = masterKey32,
      label = "A9XBD_AES_V5|".toByteArray(Charsets.US_ASCII),
      data = salt,
    )
    val whKey = hmacSha256(
      key = masterKey32,
      label = "A9XBD_WH_V5|".toByteArray(Charsets.US_ASCII),
      data = iv,
    )
    val aadLabel = "A9XBD_V5".toByteArray(Charsets.US_ASCII)
    val aad = ByteArray(salt.size + maskedTag.size + aadLabel.size)
    System.arraycopy(salt, 0, aad, 0, salt.size)
    System.arraycopy(maskedTag, 0, aad, salt.size, maskedTag.size)
    System.arraycopy(aadLabel, 0, aad, salt.size + maskedTag.size, aadLabel.size)

    return try {
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
      cipher.updateAAD(aad)
      val gcmOut = cipher.doFinal(compressed)
      val wStream = keystream(whKey, gcmOut.size)
      val whitened = ByteArray(gcmOut.size)
      for (i in gcmOut.indices) {
        val x = (gcmOut[i].toInt() and 0xFF) xor (wStream[i].toInt() and 0xFF)
        val shift = (i * 29 + (iv[i % GCM_IV_LEN].toInt() and 0xFF)) and 0xFF
        val s = (x + shift) and 0xFF
        whitened[i] = (((s and 0x0F) shl 4) or (s ushr 4)).toByte()
      }
      wStream.fill(0)

      val totalLen = maskedTag.size + salt.size + iv.size + whitened.size
      val out = ByteBuffer.allocate(totalLen)
      out.put(maskedTag)
      out.put(salt)
      out.put(iv)
      out.put(whitened)
      out.array()
    } finally {
      aesKey.fill(0)
      whKey.fill(0)
    }
  }

  fun tryUnlockA9xbdBytes(
    lockedBytes: ByteArray,
    masterKey32: ByteArray,
  ): ArLockDecrypted? {
    if (!isA9xbdBytes(lockedBytes, masterKey32)) return null
    val maskedTag = lockedBytes.copyOfRange(0, A9XBD_TAG_SIZE)
    val salt = lockedBytes.copyOfRange(A9XBD_TAG_SIZE, A9XBD_TAG_SIZE + SALT_SIZE)
    val ivStart = A9XBD_TAG_SIZE + SALT_SIZE
    val iv = lockedBytes.copyOfRange(ivStart, ivStart + GCM_IV_LEN)
    val whitened = lockedBytes.copyOfRange(ivStart + GCM_IV_LEN, lockedBytes.size)

    val aesKey = hmacSha256(
      key = masterKey32,
      label = "A9XBD_AES_V5|".toByteArray(Charsets.US_ASCII),
      data = salt,
    )
    val whKey = hmacSha256(
      key = masterKey32,
      label = "A9XBD_WH_V5|".toByteArray(Charsets.US_ASCII),
      data = iv,
    )
    val wStream = keystream(whKey, whitened.size)
    return try {
      val gcmOut = ByteArray(whitened.size)
      for (i in whitened.indices) {
        val b = whitened[i].toInt() and 0xFF
        val u = ((b and 0x0F) shl 4) or (b ushr 4)
        val shift = (i * 29 + (iv[i % GCM_IV_LEN].toInt() and 0xFF)) and 0xFF
        val s = (u - shift) and 0xFF
        gcmOut[i] = (s xor (wStream[i].toInt() and 0xFF)).toByte()
      }

      val aadLabel = "A9XBD_V5".toByteArray(Charsets.US_ASCII)
      val aad = ByteArray(salt.size + maskedTag.size + aadLabel.size)
      System.arraycopy(salt, 0, aad, 0, salt.size)
      System.arraycopy(maskedTag, 0, aad, salt.size, maskedTag.size)
      System.arraycopy(aadLabel, 0, aad, salt.size + maskedTag.size, aadLabel.size)

      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
      cipher.updateAAD(aad)
      val compressed = cipher.doFinal(gcmOut)
      val envelope = decompressZlib(compressed)
      if (envelope.size < 2) return null
      val buf = ByteBuffer.wrap(envelope)
      val nameLen = buf.short.toInt() and 0xFFFF
      if (nameLen > 240 || buf.remaining() < nameLen) return null
      val nameBytes = ByteArray(nameLen)
      buf.get(nameBytes)
      val origName = String(nameBytes, Charsets.UTF_8)
      val raw = ByteArray(buf.remaining())
      buf.get(raw)
      ArLockDecrypted(
        originalFileName = origName.ifBlank { "unlocked_file.bin" },
        rawBytes = raw,
      )
    } catch (_: Throwable) {
      null
    } finally {
      aesKey.fill(0)
      whKey.fill(0)
      wStream.fill(0)
    }
  }

  // --- Proprietary .A9X zero-magic V7 stealth container (bound to native split-key shield) ---
  private const val A9X_TAG_SIZE = 8
  private const val A9X_MIN_LEN = A9X_TAG_SIZE + SALT_SIZE + GCM_IV_LEN + 16 + 1
  private const val A9X_META_SENTINEL = 0xE719
  private const val MS_PER_DAY = 86_400_000L
  const val DEFAULT_A9X_VALIDITY_DAYS = 1

  sealed class A9xUnlockResult {
    data class Success(
      val data: ArLockDecrypted,
      val createdAtMs: Long,
      val expiresAtMs: Long,
      val validityDays: Int,
    ) : A9xUnlockResult()

    data class Expired(
      val expiresAtMs: Long,
      val validityDays: Int,
    ) : A9xUnlockResult()

    data object Invalid : A9xUnlockResult()
  }

  fun isA9xBytes(rawBytes: ByteArray, masterKey32: ByteArray): Boolean {
    if (rawBytes.size < A9X_MIN_LEN || masterKey32.size != 32) return false
    return try {
      val actualTag = rawBytes.copyOfRange(0, A9X_TAG_SIZE)
      val salt = rawBytes.copyOfRange(A9X_TAG_SIZE, A9X_TAG_SIZE + SALT_SIZE)
      val expectedFull = hmacSha256(
        key = masterKey32,
        label = "A9X_HDR_V7|".toByteArray(Charsets.US_ASCII),
        data = salt,
      )
      val expectedTag = expectedFull.copyOfRange(0, A9X_TAG_SIZE)
      constantTimeEquals(actualTag, expectedTag)
    } catch (_: Throwable) {
      false
    }
  }

  fun encryptA9xBytes(
    rawBytes: ByteArray,
    originalFileName: String,
    masterKey32: ByteArray,
    validityDays: Int = DEFAULT_A9X_VALIDITY_DAYS,
    nowEpochMs: Long = System.currentTimeMillis(),
  ): ByteArray {
    require(rawBytes.isNotEmpty()) { "Selected file cannot be empty." }
    require(masterKey32.size == 32) { "Native shield key unavailable." }

    val cleanName = originalFileName.trim().take(120).ifBlank { "locked_file.bin" }
    val nameBytes = cleanName.toByteArray(Charsets.UTF_8)
    require(nameBytes.size <= 240) { "File name is too long." }

    val compressed = if (validityDays > 0) {
      val safeDays = validityDays.coerceIn(1, 3650)
      val createdMs = nowEpochMs.coerceAtLeast(1L)
      val expiresMs = createdMs + safeDays.toLong() * MS_PER_DAY
      val envelope = ByteBuffer.allocate(24 + nameBytes.size + rawBytes.size)
      envelope.putShort(A9X_META_SENTINEL.toShort())
      envelope.putLong(createdMs)
      envelope.putLong(expiresMs)
      envelope.putInt(safeDays)
      envelope.putShort(nameBytes.size.toShort())
      envelope.put(nameBytes)
      envelope.put(rawBytes)
      compressZlibLevel9(envelope.array())
    } else {
      val envelope = ByteBuffer.allocate(2 + nameBytes.size + rawBytes.size)
      envelope.putShort(nameBytes.size.toShort())
      envelope.put(nameBytes)
      envelope.put(rawBytes)
      compressZlibLevel9(envelope.array())
    }

    val salt = ByteArray(SALT_SIZE)
    val iv = ByteArray(GCM_IV_LEN)
    random.nextBytes(salt)
    random.nextBytes(iv)

    val maskedTag = hmacSha256(
      key = masterKey32,
      label = "A9X_HDR_V7|".toByteArray(Charsets.US_ASCII),
      data = salt,
    ).copyOfRange(0, A9X_TAG_SIZE)
    val aesKey = hmacSha256(
      key = masterKey32,
      label = "A9X_AES_V7|".toByteArray(Charsets.US_ASCII),
      data = salt,
    )
    val whNonceInput = ByteArray(iv.size + maskedTag.size)
    System.arraycopy(iv, 0, whNonceInput, 0, iv.size)
    System.arraycopy(maskedTag, 0, whNonceInput, iv.size, maskedTag.size)
    val whKey = hmacSha256(
      key = masterKey32,
      label = "A9X_WH_V7|".toByteArray(Charsets.US_ASCII),
      data = whNonceInput,
    )
    val aadLabel = "A9X_V7".toByteArray(Charsets.US_ASCII)
    val aad = ByteArray(salt.size + maskedTag.size + aadLabel.size)
    System.arraycopy(salt, 0, aad, 0, salt.size)
    System.arraycopy(maskedTag, 0, aad, salt.size, maskedTag.size)
    System.arraycopy(aadLabel, 0, aad, salt.size + maskedTag.size, aadLabel.size)

    return try {
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
      cipher.updateAAD(aad)
      val gcmOut = cipher.doFinal(compressed)
      val wStream = keystream(whKey, gcmOut.size)
      val whitened = ByteArray(gcmOut.size)
      for (i in gcmOut.indices) {
        val x = (gcmOut[i].toInt() and 0xFF) xor (wStream[i].toInt() and 0xFF)
        val rot = ((x shl 3) or (x ushr 5)) and 0xFF
        val tweak = (i * 53 + (iv[i % GCM_IV_LEN].toInt() and 0xFF) * 7 + (salt[i % SALT_SIZE].toInt() and 0xFF)) and 0xFF
        whitened[i] = ((rot + tweak) and 0xFF).toByte()
      }
      wStream.fill(0)

      val totalLen = maskedTag.size + salt.size + iv.size + whitened.size
      val out = ByteBuffer.allocate(totalLen)
      out.put(maskedTag)
      out.put(salt)
      out.put(iv)
      out.put(whitened)
      out.array()
    } finally {
      aesKey.fill(0)
      whKey.fill(0)
    }
  }

  fun tryUnlockA9xResult(
    lockedBytes: ByteArray,
    masterKey32: ByteArray,
    nowEpochMs: Long = System.currentTimeMillis(),
  ): A9xUnlockResult {
    if (!isA9xBytes(lockedBytes, masterKey32)) return A9xUnlockResult.Invalid
    val maskedTag = lockedBytes.copyOfRange(0, A9X_TAG_SIZE)
    val salt = lockedBytes.copyOfRange(A9X_TAG_SIZE, A9X_TAG_SIZE + SALT_SIZE)
    val ivStart = A9X_TAG_SIZE + SALT_SIZE
    val iv = lockedBytes.copyOfRange(ivStart, ivStart + GCM_IV_LEN)
    val whitened = lockedBytes.copyOfRange(ivStart + GCM_IV_LEN, lockedBytes.size)

    val aesKey = hmacSha256(
      key = masterKey32,
      label = "A9X_AES_V7|".toByteArray(Charsets.US_ASCII),
      data = salt,
    )
    val whNonceInput = ByteArray(iv.size + maskedTag.size)
    System.arraycopy(iv, 0, whNonceInput, 0, iv.size)
    System.arraycopy(maskedTag, 0, whNonceInput, iv.size, maskedTag.size)
    val whKey = hmacSha256(
      key = masterKey32,
      label = "A9X_WH_V7|".toByteArray(Charsets.US_ASCII),
      data = whNonceInput,
    )
    val wStream = keystream(whKey, whitened.size)
    return try {
      val gcmOut = ByteArray(whitened.size)
      for (i in whitened.indices) {
        val b = whitened[i].toInt() and 0xFF
        val tweak = (i * 53 + (iv[i % GCM_IV_LEN].toInt() and 0xFF) * 7 + (salt[i % SALT_SIZE].toInt() and 0xFF)) and 0xFF
        val rot = (b - tweak) and 0xFF
        val x = ((rot ushr 3) or (rot shl 5)) and 0xFF
        gcmOut[i] = (x xor (wStream[i].toInt() and 0xFF)).toByte()
      }

      val aadLabel = "A9X_V7".toByteArray(Charsets.US_ASCII)
      val aad = ByteArray(salt.size + maskedTag.size + aadLabel.size)
      System.arraycopy(salt, 0, aad, 0, salt.size)
      System.arraycopy(maskedTag, 0, aad, salt.size, maskedTag.size)
      System.arraycopy(aadLabel, 0, aad, salt.size + maskedTag.size, aadLabel.size)

      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
      cipher.updateAAD(aad)
      val compressed = cipher.doFinal(gcmOut)
      val envelope = decompressZlib(compressed)
      if (envelope.size < 2) return A9xUnlockResult.Invalid
      val buf = ByteBuffer.wrap(envelope)
      val firstShort = buf.short.toInt() and 0xFFFF
      val createdMs: Long
      val expiresMs: Long
      val validityDays: Int
      val nameLen: Int
      if (firstShort == A9X_META_SENTINEL) {
        if (buf.remaining() < 22) return A9xUnlockResult.Invalid
        createdMs = buf.long
        expiresMs = buf.long
        validityDays = buf.int
        nameLen = buf.short.toInt() and 0xFFFF
        if (expiresMs > 0L && nowEpochMs >= expiresMs) {
          return A9xUnlockResult.Expired(expiresAtMs = expiresMs, validityDays = validityDays)
        }
      } else {
        createdMs = 0L
        expiresMs = 0L
        validityDays = 0
        nameLen = firstShort
      }
      if (nameLen > 240 || buf.remaining() < nameLen) return A9xUnlockResult.Invalid
      val nameBytes = ByteArray(nameLen)
      buf.get(nameBytes)
      val origName = String(nameBytes, Charsets.UTF_8)
      val raw = ByteArray(buf.remaining())
      buf.get(raw)
      A9xUnlockResult.Success(
        data = ArLockDecrypted(
          originalFileName = origName.ifBlank { "unlocked_file.bin" },
          rawBytes = raw,
        ),
        createdAtMs = createdMs,
        expiresAtMs = expiresMs,
        validityDays = validityDays,
      )
    } catch (_: Throwable) {
      A9xUnlockResult.Invalid
    } finally {
      aesKey.fill(0)
      whKey.fill(0)
      wStream.fill(0)
    }
  }

  fun tryUnlockA9xBytes(
    lockedBytes: ByteArray,
    masterKey32: ByteArray,
    nowEpochMs: Long = System.currentTimeMillis(),
  ): ArLockDecrypted? {
    return (tryUnlockA9xResult(lockedBytes, masterKey32, nowEpochMs) as? A9xUnlockResult.Success)?.data
  }

  // --- Masked Built-in App Shield Key (decoded transiently in RAM only) ---
  private val MASKED_APP_SHIELD_KEY = intArrayOf(
    0x92, 0x67, 0x7E, 0x30, 0x38, 0x37, 0x65, 0x74, 0x8B, 0xAA, 0xDB, 0xF1,
    0x46, 0x5F, 0x2C, 0x34, 0x72, 0x6B, 0x6C, 0x99, 0x93, 0xF0, 0x7A, 0x54,
    0xF4, 0xEF, 0x14, 0x4C, 0x52, 0xE5, 0xED, 0xD6, 0xC9, 0x76, 0xCC, 0xF5,
    0x3D, 0x22, 0x7B, 0xEA, 0xE6, 0xA0, 0x99, 0x77, 0x98, 0xDC, 0x09, 0x11,
    0x62, 0x1F, 0x8A, 0xF9, 0x85, 0x54, 0x84, 0xF6, 0xCC, 0x7D, 0x08, 0x71,
    0xE3, 0x82, 0xAC, 0xAA, 0x87, 0xC4, 0xE5, 0x39, 0x36, 0x50, 0x73, 0xCB,
    0x85, 0xC3, 0xA8, 0xAE, 0xE0, 0xF2, 0x28, 0x04, 0x19, 0xDE, 0xFC, 0xAE,
    0xB3, 0xF7, 0xFD, 0xC8, 0x42, 0x47, 0x2F, 0xD5, 0xEC, 0x59, 0x64, 0xA8,
  )

  fun <T> withUnmaskedAppShieldPassword(block: (String) -> T): T {
    val chars = CharArray(MASKED_APP_SHIELD_KEY.size)
    for (i in MASKED_APP_SHIELD_KEY.indices) {
      val mask = ((i * 37 + 0x5D) xor (0xB7 - i * 13)) and 0xFF
      chars[i] = ((MASKED_APP_SHIELD_KEY[i] xor mask) and 0xFF).toChar()
    }
    val pwd = String(chars)
    return try {
      block(pwd)
    } finally {
      chars.fill('\u0000')
    }
  }

  fun computeMaskedShieldKeyB64(appMasterKey32: ByteArray): String {
    if (appMasterKey32.size != 32) return ""
    return withUnmaskedAppShieldPassword { pwd ->
      val pwdBytes = pwd.toByteArray(Charsets.UTF_8)
      val stream = hmacSha256(
        key = appMasterKey32,
        label = "A9X_RW_SHIELD_PASS".toByteArray(Charsets.US_ASCII),
        data = ByteArray(0),
      )
      val masked = ByteArray(pwdBytes.size)
      for (i in pwdBytes.indices) {
        masked[i] = ((pwdBytes[i].toInt() and 0xFF) xor (stream[i % stream.size].toInt() and 0xFF)).toByte()
      }
      pwdBytes.fill(0)
      stream.fill(0)
      Base64.getEncoder().encodeToString(masked)
    }
  }

  // --- App-Exclusive Silent 3s Stdin .py Shield (Zero Identifying Hints) ---
  private const val A9XRW_SENTINEL = 0xA97E
  private val A9XRW_DATA_REGEX = Regex(
    """_([0-9a-f]{4})_S1\s*=\s*["']([0-9a-fA-F]{32})["'][\s\S]*?_\1_S2\s*=\s*["']([0-9a-fA-F]{32})["'][\s\S]*?_\1_IV\s*=\s*["']([0-9a-fA-F]{24})["'][\s\S]*?_\1_HT\s*=\s*["']([0-9a-fA-F]{24})["'][\s\S]*?_\1_IT\s*=\s*(\d+)[\s\S]*?_\1_BIN\s*=\s*["']([A-Za-z0-9+/=]+)["']""",
  )
  private val STEALTH_STDIN_WAIT_REGEX = Regex(
    """_sl\.select\(\s*\[_sy\.stdin\]\s*,\s*\[\s*\]\s*,\s*\[\s*\]\s*,\s*3\.0\s*\)""",
  )

  fun isRailwayA9xScript(text: String): Boolean {
    return A9XRW_DATA_REGEX.containsMatchIn(text) && STEALTH_STDIN_WAIT_REGEX.containsMatchIn(text)
  }

  fun extractRailwayA9xExpiryMs(text: String): Long? {
    return when (val res = tryUnlockRailwayA9xScript(text, nowEpochMs = 1L)) {
      is A9xUnlockResult.Success -> res.expiresAtMs
      is A9xUnlockResult.Expired -> res.expiresAtMs
      A9xUnlockResult.Invalid -> null
    }
  }

  fun encryptToRailwayA9xScript(
    sourceText: String,
    originalFileName: String,
    passwordOverride: String = "",
    validityDays: Int = DEFAULT_A9X_VALIDITY_DAYS,
    nowEpochMs: Long = System.currentTimeMillis(),
    iterations: Int = PBKDF2_ITERATIONS,
  ): String {
    require(sourceText.isNotEmpty()) { "Python script cannot be empty." }
    require(iterations in 1_000..1_000_000) { "Invalid PBKDF2 iteration count." }
    val cleanName = originalFileName.trim().take(120).ifBlank { "main.py" }
    val nameBytes = cleanName.toByteArray(Charsets.UTF_8)
    val rawBytes = sourceText.toByteArray(Charsets.UTF_8)
    val safeDays = validityDays.coerceIn(1, 3650)
    val createdMs = nowEpochMs.coerceAtLeast(1L)
    val expiresMs = createdMs + safeDays.toLong() * MS_PER_DAY

    val envelope = ByteBuffer.allocate(24 + nameBytes.size + rawBytes.size)
    envelope.putShort(A9XRW_SENTINEL.toShort())
    envelope.putLong(createdMs)
    envelope.putLong(expiresMs)
    envelope.putInt(safeDays)
    envelope.putShort(nameBytes.size.toShort())
    envelope.put(nameBytes)
    envelope.put(rawBytes)
    val compressed = compressZlibLevel9(envelope.array())

    val salt1 = ByteArray(SALT_SIZE)
    val salt2 = ByteArray(SALT_SIZE)
    val iv = ByteArray(GCM_IV_LEN)
    val tagSeed = ByteArray(2)
    random.nextBytes(salt1)
    random.nextBytes(salt2)
    random.nextBytes(iv)
    random.nextBytes(tagSeed)
    val px = "_%02x%02x".format(tagSeed[0], tagSeed[1])

    val resolveSecretAndEncrypt: (String) -> String = { pwd ->
      require(pwd.length >= 4) { "Password must be at least 4 characters." }
      val kPwd = deriveKey(pwd, salt1, iterations)
      val aesKey = hmacSha256(kPwd, "K_A2|".toByteArray(Charsets.US_ASCII), salt2)
      val whNonce = ByteArray(iv.size + salt1.size)
      System.arraycopy(iv, 0, whNonce, 0, iv.size)
      System.arraycopy(salt1, 0, whNonce, iv.size, salt1.size)
      val whKey = hmacSha256(kPwd, "K_W2|".toByteArray(Charsets.US_ASCII), whNonce)
      val hdrNonce = ByteArray(salt1.size + salt2.size)
      System.arraycopy(salt1, 0, hdrNonce, 0, salt1.size)
      System.arraycopy(salt2, 0, hdrNonce, salt1.size, salt2.size)
      val hdrTag = hmacSha256(kPwd, "K_H2|".toByteArray(Charsets.US_ASCII), hdrNonce)
        .copyOfRange(0, 12)
        .joinToString("") { "%02x".format(it) }

      val aadSuffix = "K_ENV2".toByteArray(Charsets.US_ASCII)
      val aad = ByteArray(salt1.size + salt2.size + aadSuffix.size)
      System.arraycopy(salt1, 0, aad, 0, salt1.size)
      System.arraycopy(salt2, 0, aad, salt1.size, salt2.size)
      System.arraycopy(aadSuffix, 0, aad, salt1.size + salt2.size, aadSuffix.size)

      try {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.updateAAD(aad)
        val gcmOut = cipher.doFinal(compressed)
        val wStream = keystream(whKey, gcmOut.size)
        val whitened = ByteArray(gcmOut.size)
        for (i in gcmOut.indices) {
          val x = (gcmOut[i].toInt() and 0xFF) xor (wStream[i].toInt() and 0xFF)
          val rot = ((x shl 3) or (x ushr 5)) and 0xFF
          val tweak = (i * 53 + (iv[i % GCM_IV_LEN].toInt() and 0xFF) * 7 + (salt1[i % SALT_SIZE].toInt() and 0xFF) + (salt2[i % SALT_SIZE].toInt() and 0xFF)) and 0xFF
          whitened[i] = ((rot + tweak) and 0xFF).toByte()
        }
        wStream.fill(0)

        val s1Hex = salt1.joinToString("") { "%02x".format(it) }
        val s2Hex = salt2.joinToString("") { "%02x".format(it) }
        val ivHex = iv.joinToString("") { "%02x".format(it) }
        val binB64 = Base64.getEncoder().encodeToString(whitened)

        buildString(binB64.length + 2200) {
          append("# -*- coding: utf-8 -*-\n")
          append("import base64 as _b, hashlib as _h, hmac as _m, os as _o, select as _sl, struct as _st, sys as _sy, time as _t, zlib as _z\n")
          append("${px}_S1='").append(s1Hex).append("'\n")
          append("${px}_S2='").append(s2Hex).append("'\n")
          append("${px}_IV='").append(ivHex).append("'\n")
          append("${px}_HT='").append(hdrTag).append("'\n")
          append("${px}_IT=").append(iterations).append('\n')
          append("${px}_BIN='").append(binB64).append("'\n\n")
          append("def ${px}_wipe():\n")
          append("    try:\n")
          append("        _p = _o.path.abspath(__file__)\n")
          append("        _sz = max(64, _o.path.getsize(_p))\n")
          append("        with open(_p, 'r+b') as _f:\n")
          append("            _f.seek(0); _f.write(_o.urandom(_sz)); _f.flush()\n")
          append("            _f.seek(0); _f.write(b'\\x00' * _sz); _f.flush()\n")
          append("        _o.unlink(_p)\n")
          append("    except Exception:\n")
          append("        pass\n\n")
          append("def ${px}_ks(_k, _n):\n")
          append("    _o1, _c = [], 0\n")
          append("    while len(_o1) * 32 < _n:\n")
          append("        _o1.append(_m.new(_k, _c.to_bytes(8, 'big'), _h.sha256).digest())\n")
          append("        _c += 1\n")
          append("    return b''.join(_o1)[:_n]\n\n")
          append("def ${px}_open(_pw, _now):\n")
          append("    from Crypto.Cipher import AES as _A\n")
          append("    _s1, _s2, _iv = bytes.fromhex(${px}_S1), bytes.fromhex(${px}_S2), bytes.fromhex(${px}_IV)\n")
          append("    _kp = _h.pbkdf2_hmac('sha256', _pw.encode('utf-8'), _s1, ${px}_IT, dklen=32)\n")
          append("    _ht = _m.new(_kp, b'K_H2|' + _s1 + _s2, _h.sha256).digest()[:12].hex()\n")
          append("    if not _m.compare_digest(_ht, ${px}_HT):\n")
          append("        raise ValueError(1)\n")
          append("    _ak = _m.new(_kp, b'K_A2|' + _s2, _h.sha256).digest()\n")
          append("    _wk = _m.new(_kp, b'K_W2|' + _iv + _s1, _h.sha256).digest()\n")
          append("    _wh = _b.b64decode(${px}_BIN)\n")
          append("    _ws = ${px}_ks(_wk, len(_wh))\n")
          append("    _g = bytearray(len(_wh))\n")
          append("    for _i, _bv in enumerate(_wh):\n")
          append("        _tw = (_i * 53 + _iv[_i % 12] * 7 + _s1[_i % 16] + _s2[_i % 16]) & 0xFF\n")
          append("        _rt = (_bv - _tw) & 0xFF\n")
          append("        _x = ((_rt >> 3) | ((_rt << 5) & 0xFF)) & 0xFF\n")
          append("        _g[_i] = _x ^ _ws[_i]\n")
          append("    _cp = _A.new(_ak, _A.MODE_GCM, nonce=_iv)\n")
          append("    _cp.update(_s1 + _s2 + b'K_ENV2')\n")
          append("    _env = _z.decompress(_cp.decrypt_and_verify(bytes(_g[:-16]), bytes(_g[-16:])))\n")
          append("    _sg, _cr, _ex, _dy, _nl = _st.unpack('>HqqIH', _env[:24])\n")
          append("    if _sg != 0xA97E or (_ex > 0 and _now >= _ex):\n")
          append("        raise ValueError(1)\n")
          append("    return _env[24 + _nl:].decode('utf-8')\n\n")
          append("def ${px}_boot():\n")
          append("    _cd = None\n")
          append("    try:\n")
          append("        _rd, _, _ = _sl.select([_sy.stdin], [], [], 3.0)\n")
          append("        if not _rd:\n")
          append("            ${px}_wipe(); _sy.exit(1)\n")
          append("        _pw = _sy.stdin.readline().rstrip('\\r\\n')\n")
          append("        if not _pw:\n")
          append("            ${px}_wipe(); _sy.exit(1)\n")
          append("        _src = ${px}_open(_pw, int(_t.time() * 1000))\n")
          append("        del _pw\n")
          append("        if not _src:\n")
          append("            ${px}_wipe(); _sy.exit(1)\n")
          append("        _cd = compile(_src, __file__, 'exec'); del _src\n")
          append("    except SystemExit:\n")
          append("        raise\n")
          append("    except Exception:\n")
          append("        ${px}_wipe(); _sy.exit(1)\n")
          append("    exec(_cd, {'__name__': '__main__', '__file__': __file__})\n\n")
          append("if __name__ == '__main__':\n")
          append("    ${px}_boot()\n")
        }
      } finally {
        kPwd.fill(0)
        aesKey.fill(0)
        whKey.fill(0)
      }
    }

    return if (passwordOverride.isNotEmpty()) {
      resolveSecretAndEncrypt(passwordOverride)
    } else {
      withUnmaskedAppShieldPassword(resolveSecretAndEncrypt)
    }
  }

  fun tryUnlockRailwayA9xScript(
    scriptText: String,
    passwordOverride: String = "",
    nowEpochMs: Long = System.currentTimeMillis(),
  ): A9xUnlockResult {
    if (!isRailwayA9xScript(scriptText)) return A9xUnlockResult.Invalid
    val m = A9XRW_DATA_REGEX.find(scriptText) ?: return A9xUnlockResult.Invalid
    val s1Hex = m.groupValues[2]
    val s2Hex = m.groupValues[3]
    val ivHex = m.groupValues[4]
    val iterations = (m.groupValues[6].toIntOrNull() ?: PBKDF2_ITERATIONS).coerceIn(1_000, 1_000_000)
    val b64 = m.groupValues[7]

    fun hexToBytes(hex: String): ByteArray =
      ByteArray(hex.length / 2) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }

    val salt1 = hexToBytes(s1Hex)
    val salt2 = hexToBytes(s2Hex)
    val iv = hexToBytes(ivHex)
    val whitened = try {
      Base64.getDecoder().decode(b64)
    } catch (_: Throwable) {
      return A9xUnlockResult.Invalid
    }

    fun attemptUnlock(pwd: String): A9xUnlockResult {
      if (pwd.length < 4) return A9xUnlockResult.Invalid
      val kPwd = deriveKey(pwd, salt1, iterations)
      val aesKey = hmacSha256(kPwd, "K_A2|".toByteArray(Charsets.US_ASCII), salt2)
      val whNonce = ByteArray(iv.size + salt1.size)
      System.arraycopy(iv, 0, whNonce, 0, iv.size)
      System.arraycopy(salt1, 0, whNonce, iv.size, salt1.size)
      val whKey = hmacSha256(kPwd, "K_W2|".toByteArray(Charsets.US_ASCII), whNonce)
      val wStream = keystream(whKey, whitened.size)
      return try {
        val gcmOut = ByteArray(whitened.size)
        for (i in whitened.indices) {
          val bv = whitened[i].toInt() and 0xFF
          val tw = (i * 53 + (iv[i % GCM_IV_LEN].toInt() and 0xFF) * 7 + (salt1[i % SALT_SIZE].toInt() and 0xFF) + (salt2[i % SALT_SIZE].toInt() and 0xFF)) and 0xFF
          val rt = (bv - tw) and 0xFF
          val x = ((rt ushr 3) or (rt shl 5)) and 0xFF
          gcmOut[i] = (x xor (wStream[i].toInt() and 0xFF)).toByte()
        }
        val aadSuffix = "K_ENV2".toByteArray(Charsets.US_ASCII)
        val aad = ByteArray(salt1.size + salt2.size + aadSuffix.size)
        System.arraycopy(salt1, 0, aad, 0, salt1.size)
        System.arraycopy(salt2, 0, aad, salt1.size, salt2.size)
        System.arraycopy(aadSuffix, 0, aad, salt1.size + salt2.size, aadSuffix.size)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.updateAAD(aad)
        val envelope = decompressZlib(cipher.doFinal(gcmOut))
        if (envelope.size < 24) return A9xUnlockResult.Invalid
        val buf = ByteBuffer.wrap(envelope)
        val sentinel = buf.short.toInt() and 0xFFFF
        if (sentinel != A9XRW_SENTINEL) return A9xUnlockResult.Invalid
        val createdMs = buf.long
        val expiresMs = buf.long
        val vDays = buf.int
        val nameLen = buf.short.toInt() and 0xFFFF
        if (expiresMs > 0L && nowEpochMs >= expiresMs) {
          return A9xUnlockResult.Expired(expiresAtMs = expiresMs, validityDays = vDays)
        }
        if (nameLen > 240 || buf.remaining() < nameLen) return A9xUnlockResult.Invalid
        val nameBytes = ByteArray(nameLen)
        buf.get(nameBytes)
        val origName = String(nameBytes, Charsets.UTF_8)
        val raw = ByteArray(buf.remaining())
        buf.get(raw)
        A9xUnlockResult.Success(
          data = ArLockDecrypted(
            originalFileName = origName.ifBlank { "unlocked.py" },
            rawBytes = raw,
          ),
          createdAtMs = createdMs,
          expiresAtMs = expiresMs,
          validityDays = vDays,
        )
      } catch (_: Throwable) {
        A9xUnlockResult.Invalid
      } finally {
        kPwd.fill(0)
        aesKey.fill(0)
        whKey.fill(0)
        wStream.fill(0)
      }
    }

    return if (passwordOverride.isNotEmpty()) {
      attemptUnlock(passwordOverride)
    } else {
      withUnmaskedAppShieldPassword { attemptUnlock(it) }
    }
  }
}

package com.example.network

import android.content.Context
import android.util.Base64
import com.example.python.RuntimeVault
import java.net.URI
import java.security.MessageDigest
import java.util.concurrent.TimeUnit
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.ConnectionSpec
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject

data class RailwayAccountInfo(
  val ok: Boolean,
  val userId: String = "",
  val email: String = "",
  val name: String = "",
  val projectId: String = "",
  val projectName: String = "",
  val serviceId: String = "",
  val environmentId: String = "",
  val runnerUrl: String = "",
  val tokenType: String = "ACCOUNT",
  val newlyProvisioned: Boolean = false,
  val errorMessage: String = "",
)

data class RailwaySetupStatus(
  val ok: Boolean,
  val ready: Boolean = false,
  val phase: String = "CONNECTING",
  val progress: Float = 0f,
  val message: String = "",
  val installedPackages: List<String> = emptyList(),
  val errorMessage: String = "",
)

data class RailwayRemoteStartResult(
  val ok: Boolean,
  val sessionId: String = "",
  val errorMessage: String = "",
  val authError: Boolean = false,
  val expiredError: Boolean = false,
  val languageTamper: Boolean = false,
  val updateLink: String? = null,
)

data class RailwayLogsPage(
  val ok: Boolean,
  val running: Boolean = false,
  val exitCode: Int? = null,
  val nextOffset: Int = 0,
  val lines: List<String> = emptyList(),
  val waitingInput: Boolean = false,
  val waitingPrompt: String = "",
  val errorMessage: String = "",
  val transientError: Boolean = false,
  val sessionMissing: Boolean = false,
)

data class RailwayUpgradeOutcome(
  val ready: Boolean,
  val upgraded: Boolean = false,
  val region: String = "",
  val errorMessage: String = "",
  val resolvedRunnerUrl: String = "",
  val resolvedProjectId: String = "",
  val resolvedServiceId: String = "",
  val accountEmail: String = "",
  val accountName: String = "",
  val userId: String = "",
)

data class RailwayStopOutcome(
  val ok: Boolean,
  val stopped: Boolean = false,
  val cleaned: Boolean = false,
)

data class RailwayDeleteAccountsOutcome(
  val ok: Boolean,
  val deletedCount: Int = 0,
  val deletedFiles: List<String> = emptyList(),
  val errorMessage: String = "",
)

object RailwayApiClient {

  private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()

  private const val DEFAULT_CLOUD_PYTHON_IMAGE = "ghcr.io/two-workspaces/linux:930f607"
  private const val LINUX_TEMPLATE_CODE = "linux"
  private const val LINUX_IMAGE_PREFIX = "two-workspaces/linux"
  private const val DEFAULT_PROJECT_NAME = "linux-server"
  private const val LEGACY_PROJECT_NAME = "linux-cloud-server"
  private const val DEFAULT_SERVICE_NAME = "linux"
  private const val LEGACY_SERVICE_NAME = "linux-runner"

  @Volatile
  private var cachedGraphQlUrl: String = ""

  @Volatile
  internal var robolectricGraphQlUrlOverride: String? = null

  @Volatile
  internal var robolectricHealthProbeOverride: ((String) -> Boolean)? = null

  fun getLoginUrl(context: Context): String = RuntimeVault.resolveRailwayLoginUrl(context)

  fun getTokensUrl(context: Context): String = RuntimeVault.resolveRailwayTokensUrl(context)

  private fun resolveGraphQlUrl(context: Context? = null): String {
    if (com.example.security.NativeShieldBridge.isRobolectricHost()) {
      robolectricGraphQlUrlOverride?.trim()?.takeIf { it.isNotBlank() }?.let { return it }
    }
    cachedGraphQlUrl.takeIf { it.isNotBlank() }?.let { return it }
    val resolved = context?.let { RuntimeVault.resolveRailwayGraphQlUrl(it) }.orEmpty().trim()
    if (resolved.isNotBlank()) {
      cachedGraphQlUrl = resolved
    }
    return resolved
  }

  val DEFAULT_CLOUD_PACKAGES: List<String> = listOf(
    "requests",
    "urllib3",
    "certifi",
    "charset-normalizer",
    "idna",
    "pycryptodome",
    "PySocks",
    "websocket-client",
    "colorama",
    "rich",
    "beautifulsoup4",
    "httpx",
    "aiohttp",
    "telethon",
    "pyrogram",
    "tgcrypto",
    "cryptography",
    "protobuf",
    "pyyaml",
    "python-dotenv",
    "dnspython",
    "cloudscraper",
    "pyjwt",
    "user-agent",
    "fake-useragent",
  )

  private fun buildClient(
    connectSec: Long = 12L,
    readSec: Long = 22L,
    writeSec: Long = 15L,
    callSec: Long = 30L,
  ): OkHttpClient {
    return OkHttpClient.Builder()
      .connectionSpecs(listOf(ConnectionSpec.MODERN_TLS))
      .connectTimeout(connectSec, TimeUnit.SECONDS)
      .readTimeout(readSec, TimeUnit.SECONDS)
      .writeTimeout(writeSec, TimeUnit.SECONDS)
      .callTimeout(callSec, TimeUnit.SECONDS)
      .build()
  }

  private val apiClient: OkHttpClient by lazy { buildClient() }
  private val robolectricTestClient: OkHttpClient by lazy {
    OkHttpClient.Builder()
      .connectionSpecs(listOf(ConnectionSpec.MODERN_TLS, ConnectionSpec.CLEARTEXT))
      .connectTimeout(6, TimeUnit.SECONDS)
      .readTimeout(10, TimeUnit.SECONDS)
      .build()
  }
  private val pollClient: OkHttpClient by lazy { buildClient(connectSec = 10L, readSec = 15L, writeSec = 10L, callSec = 20L) }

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

  fun normalizeRunnerBaseUrl(rawUrl: String): String {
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
      val path = uri.path?.trim()?.trimEnd('/').orEmpty()
      val portSuffix = if (uri.port != -1 && uri.port != 443) ":${uri.port}" else ""
      "https://$host$portSuffix$path"
    } catch (_: Throwable) {
      ""
    }
  }

  fun isTokenFormatPlausible(rawToken: String): Boolean {
    val token = rawToken.trim()
    if (token.length < 16 || token.length > 512) return false
    if (token.any { it.isWhitespace() || it.code < 33 || it.code > 126 }) return false
    return true
  }

  private fun postGraphQl(
    token: String,
    query: String,
    variables: JSONObject? = null,
    useProjectHeader: Boolean = false,
    context: Context? = null,
  ): JSONObject {
    val graphQlUrl = resolveGraphQlUrl(context)
    if (graphQlUrl.isBlank()) {
      throw IllegalStateException("Railway endpoint shield verification failed.")
    }
    val bodyObj = JSONObject().apply {
      put("query", query)
      if (variables != null) {
        put("variables", variables)
      }
    }
    val reqBuilder = Request.Builder()
      .url(graphQlUrl)
      .post(bodyObj.toString().toRequestBody(JSON_MEDIA_TYPE))
      .header("Content-Type", "application/json")
      .header("Accept", "application/json")
    if (useProjectHeader) {
      reqBuilder.header("Project-Access-Token", token)
    } else {
      reqBuilder.header("Authorization", "Bearer $token")
    }
    val client = if (com.example.security.NativeShieldBridge.isRobolectricHost() &&
      !robolectricGraphQlUrlOverride.isNullOrBlank()
    ) {
      robolectricTestClient
    } else {
      apiClient
    }
    client.newCall(reqBuilder.build()).execute().use { resp ->
      val bodyStr = resp.body?.string().orEmpty()
      if (!resp.isSuccessful && bodyStr.isBlank()) {
        throw IllegalStateException("Railway HTTP ${resp.code}")
      }
      return try {
        JSONObject(bodyStr)
      } catch (_: Throwable) {
        throw IllegalStateException("Invalid response from Railway (${resp.code})")
      }
    }
  }

  private fun parseGraphQlError(resp: JSONObject): String {
    val errors = resp.optJSONArray("errors") ?: return ""
    if (errors.length() == 0) return ""
    val first = errors.optJSONObject(0) ?: return "Railway API rejected the request."
    return first.optString("message", "Railway API error.")
  }

  private enum class ProbeHealthState {
    LIVE,
    WAKING,
    UNAVAILABLE,
  }

  private data class HealthProbeDetails(
    val state: ProbeHealthState,
    val rev: Int = 0,
    val ready: Boolean = false,
    val region: String = "",
    val distro: String = "",
    val image: String = "",
  )

  private fun isRobolectricMockActive(): Boolean {
    return com.example.security.NativeShieldBridge.isRobolectricHost() &&
      robolectricHealthProbeOverride != null
  }

  private fun isExpectedLinuxTemplateImage(image: String): Boolean {
    val clean = image.trim().lowercase()
    if (clean.isEmpty()) return false
    return clean.contains(LINUX_IMAGE_PREFIX) || clean == DEFAULT_CLOUD_PYTHON_IMAGE.lowercase()
  }

  private fun isHealthyUbuntuRunner(probe: HealthProbeDetails): Boolean {
    val distroOk = probe.distro.contains("ubuntu", ignoreCase = true) ||
      probe.distro.contains("debian", ignoreCase = true)
    val imageOk = if (probe.image.isNotBlank()) {
      isExpectedLinuxTemplateImage(probe.image)
    } else {
      isRobolectricMockActive() || probe.rev >= RailwayServerGenerator.SERVER_REV
    }
    return probe.state == ProbeHealthState.LIVE &&
      probe.rev >= RailwayServerGenerator.SERVER_REV &&
      distroOk &&
      imageOk
  }

  private fun probeHealthDetailsSync(baseUrl: String, railwayToken: String): HealthProbeDetails {
    val cleanBase = normalizeRunnerBaseUrl(baseUrl)
    if (cleanBase.isEmpty()) return HealthProbeDetails(ProbeHealthState.UNAVAILABLE)
    if (com.example.security.NativeShieldBridge.isRobolectricHost()) {
      robolectricHealthProbeOverride?.let { fn ->
        return if (fn(cleanBase)) {
          HealthProbeDetails(
            state = ProbeHealthState.LIVE,
            rev = RailwayServerGenerator.SERVER_REV,
            ready = true,
            region = NetworkRouteSettings.DEFAULT_RAILWAY_REGION,
            distro = "Ubuntu 24.04.1 LTS",
            image = DEFAULT_CLOUD_PYTHON_IMAGE,
          )
        } else {
          HealthProbeDetails(ProbeHealthState.UNAVAILABLE)
        }
      }
    }
    return try {
      val req = Request.Builder()
        .url("$cleanBase/health")
        .get()
        .header("Accept", "application/json")
        .header("Authorization", "Bearer $railwayToken")
        .build()
      pollClient.newCall(req).execute().use { resp ->
        if (resp.isSuccessful) {
          val body = resp.body?.string().orEmpty()
          val obj = runCatching { JSONObject(body) }.getOrNull()
          return if (obj?.optBoolean("ok", false) == true) {
            HealthProbeDetails(
              state = ProbeHealthState.LIVE,
              rev = obj.optInt("rev", 0),
              ready = obj.optBoolean("ready", false),
              region = obj.optString("region", ""),
              distro = obj.optString("distro", ""),
              image = obj.optString("image", ""),
            )
          } else {
            HealthProbeDetails(ProbeHealthState.UNAVAILABLE)
          }
        }
        if (resp.code == 502 || resp.code == 503 || resp.code == 504) {
          HealthProbeDetails(ProbeHealthState.WAKING)
        } else {
          HealthProbeDetails(ProbeHealthState.UNAVAILABLE)
        }
      }
    } catch (_: java.net.SocketTimeoutException) {
      HealthProbeDetails(ProbeHealthState.WAKING)
    } catch (_: Throwable) {
      HealthProbeDetails(ProbeHealthState.UNAVAILABLE)
    }
  }

  private fun probeHealthStateSync(baseUrl: String, railwayToken: String): ProbeHealthState {
    return probeHealthDetailsSync(baseUrl, railwayToken).state
  }

  private fun probeHealthSync(baseUrl: String, railwayToken: String): Boolean {
    return probeHealthStateSync(baseUrl, railwayToken) == ProbeHealthState.LIVE
  }

  private data class DiscoveredDomainCandidate(
    val projectId: String,
    val envId: String,
    val serviceId: String,
    val runnerUrl: String,
    val isPreferredLinuxName: Boolean,
  )

  private fun discoverExistingRunnerDomainSync(
    token: String,
    projectsEdges: JSONArray?,
    useProjectHeader: Boolean,
    context: Context? = null,
  ): Triple<String, String, String>? {
    if (projectsEdges == null) return null
    val preferredLinuxDomains = mutableListOf<DiscoveredDomainCandidate>()
    val legacyLinuxDomains = mutableListOf<DiscoveredDomainCandidate>()
    val candidateDomains = mutableListOf<DiscoveredDomainCandidate>()
    for (pIdx in 0 until projectsEdges.length()) {
      val pNode = projectsEdges.optJSONObject(pIdx)?.optJSONObject("node") ?: continue
      val projectId = pNode.optString("id", "")
      val projName = pNode.optString("name", "").lowercase()
      val envEdges = pNode.optJSONObject("environments")?.optJSONArray("edges")
      val svcEdges = pNode.optJSONObject("services")?.optJSONArray("edges")
      if (envEdges == null || svcEdges == null) continue
      for (eIdx in 0 until envEdges.length()) {
        val envId = envEdges.optJSONObject(eIdx)?.optJSONObject("node")?.optString("id", "").orEmpty()
        if (envId.isBlank()) continue
        for (sIdx in 0 until svcEdges.length()) {
          val svcNode = svcEdges.optJSONObject(sIdx)?.optJSONObject("node") ?: continue
          val svcId = svcNode.optString("id", "")
          val svcName = svcNode.optString("name", "").lowercase()
          val isPreferredLinux = svcName == DEFAULT_SERVICE_NAME
          val isLegacyLinux = svcName == LEGACY_SERVICE_NAME ||
            svcName.startsWith("linux-runner") ||
            svcName.startsWith("linux-") ||
            projName == DEFAULT_PROJECT_NAME ||
            projName == LEGACY_PROJECT_NAME
          val instEdges = svcNode.optJSONObject("serviceInstances")?.optJSONArray("edges") ?: continue
          for (iIdx in 0 until instEdges.length()) {
            val instNode = instEdges.optJSONObject(iIdx)?.optJSONObject("node") ?: continue
            val instEnvId = instNode.optString("environmentId", envId)
            if (instEnvId != envId) continue
            val svcDomains = instNode.optJSONObject("domains")?.optJSONArray("serviceDomains") ?: continue
            for (dIdx in 0 until svcDomains.length()) {
              val domain = svcDomains.optJSONObject(dIdx)?.optString("domain", "").orEmpty().trim()
              if (domain.isBlank()) continue
              val normUrl = normalizeRunnerBaseUrl(domain)
              if (normUrl.isNotEmpty()) {
                val entry = DiscoveredDomainCandidate(
                  projectId = projectId,
                  envId = envId,
                  serviceId = svcId,
                  runnerUrl = normUrl,
                  isPreferredLinuxName = isPreferredLinux,
                )
                when {
                  isPreferredLinux -> preferredLinuxDomains.add(entry)
                  isLegacyLinux -> legacyLinuxDomains.add(entry)
                  else -> candidateDomains.add(entry)
                }
              }
            }
          }
        }
      }
    }

    fun isVerifiedLinuxCandidate(c: DiscoveredDomainCandidate, probe: HealthProbeDetails): Boolean {
      if (!isHealthyUbuntuRunner(probe)) return false
      if (isRobolectricMockActive()) return true
      if (probe.image.isNotBlank()) return isExpectedLinuxTemplateImage(probe.image)
      // If health lacks image env var (manual deploy or rev match), accept only canonical "linux" service
      // provided its Railway serviceInstance source image is not bare ubuntu:24.04.
      if (!c.isPreferredLinuxName) return false
      val srcImg = fetchServiceSourceImage(token, c.serviceId, c.envId, context)
      return srcImg.isBlank() || isExpectedLinuxTemplateImage(srcImg)
    }

    val wakingFallback = mutableListOf<DiscoveredDomainCandidate>()
    for (entry in preferredLinuxDomains + legacyLinuxDomains) {
      val probe = probeHealthDetailsSync(entry.runnerUrl, token)
      when (probe.state) {
        ProbeHealthState.LIVE -> if (isVerifiedLinuxCandidate(entry, probe)) {
          return Triple(entry.projectId, entry.serviceId, entry.runnerUrl)
        }
        ProbeHealthState.WAKING -> if (entry.isPreferredLinuxName) wakingFallback.add(entry)
        ProbeHealthState.UNAVAILABLE -> Unit
      }
    }
    if (wakingFallback.isNotEmpty()) {
      val first = wakingFallback.first()
      return Triple(first.projectId, first.serviceId, first.runnerUrl)
    }
    for (entry in candidateDomains) {
      val probe = probeHealthDetailsSync(entry.runnerUrl, token)
      if (isVerifiedLinuxCandidate(entry, probe)) {
        return Triple(entry.projectId, entry.serviceId, entry.runnerUrl)
      }
    }
    return null
  }

  private data class ExistingRunnerCandidate(
    val projectId: String,
    val envId: String,
    val serviceId: String,
    val existingDomain: String,
    val serviceName: String = "",
    val existingTargetPort: Int = 0,
  )

  private data class ProvisionOutcome(
    val projectId: String = "",
    val serviceId: String = "",
    val runnerUrl: String = "",
    val errorMessage: String = "",
    val reusedExisting: Boolean = false,
  )

  private fun pickPrimaryEnvId(envEdges: JSONArray?): String {
    if (envEdges == null || envEdges.length() == 0) return ""
    var fallback = ""
    for (i in 0 until envEdges.length()) {
      val node = envEdges.optJSONObject(i)?.optJSONObject("node") ?: continue
      val id = node.optString("id", "").trim()
      val name = node.optString("name", "").trim().lowercase()
      if (id.isNotBlank()) {
        if (fallback.isBlank()) fallback = id
        if (name == "production") return id
      }
    }
    return fallback
  }

  private fun findExistingGloryService(
    projectsEdges: JSONArray?,
    includeLegacyFallback: Boolean = false,
  ): ExistingRunnerCandidate? {
    if (projectsEdges == null) return null
    val candidates = mutableListOf<Pair<Int, ExistingRunnerCandidate>>()
    for (pIdx in 0 until projectsEdges.length()) {
      val pNode = projectsEdges.optJSONObject(pIdx)?.optJSONObject("node") ?: continue
      val projectId = pNode.optString("id", "")
      val projName = pNode.optString("name", "").lowercase()
      val envId = pickPrimaryEnvId(pNode.optJSONObject("environments")?.optJSONArray("edges"))
      if (projectId.isBlank() || envId.isBlank()) continue
      val svcEdges = pNode.optJSONObject("services")?.optJSONArray("edges") ?: continue
      for (sIdx in 0 until svcEdges.length()) {
        val svcNode = svcEdges.optJSONObject(sIdx)?.optJSONObject("node") ?: continue
        val svcId = svcNode.optString("id", "")
        val svcName = svcNode.optString("name", "").lowercase()
        val matchTier = when {
          svcName == DEFAULT_SERVICE_NAME -> 0
          includeLegacyFallback && (
            svcName == LEGACY_SERVICE_NAME ||
              svcName.startsWith("linux-runner") ||
              svcName.startsWith("linux-") ||
              projName == DEFAULT_PROJECT_NAME ||
              projName == LEGACY_PROJECT_NAME
            ) -> 1
          else -> -1
        }
        if (matchTier < 0 || svcId.isBlank()) continue
        var foundDomain = ""
        var foundTargetPort = 0
        val instEdges = svcNode.optJSONObject("serviceInstances")?.optJSONArray("edges")
        if (instEdges != null) {
          for (iIdx in 0 until instEdges.length()) {
            val instNode = instEdges.optJSONObject(iIdx)?.optJSONObject("node") ?: continue
            val instEnvId = instNode.optString("environmentId", envId)
            if (instEnvId != envId) continue
            val svcDomains = instNode.optJSONObject("domains")?.optJSONArray("serviceDomains") ?: continue
            for (dIdx in 0 until svcDomains.length()) {
              val domObj = svcDomains.optJSONObject(dIdx) ?: continue
              val domain = domObj.optString("domain", "").trim()
              val norm = normalizeRunnerBaseUrl(domain)
              if (norm.isNotEmpty()) {
                foundDomain = norm
                foundTargetPort = domObj.optInt("targetPort", 0)
                break
              }
            }
            if (foundDomain.isNotEmpty()) break
          }
        }
        val candidate = ExistingRunnerCandidate(
          projectId = projectId,
          envId = envId,
          serviceId = svcId,
          existingDomain = foundDomain,
          serviceName = svcName,
          existingTargetPort = foundTargetPort,
        )
        val domainPenalty = if (foundDomain.isNotEmpty()) 0 else 10
        candidates.add((matchTier * 2 + domainPenalty) to candidate)
      }
    }
    return candidates.minByOrNull { it.first }?.second
  }

  private data class LinuxTemplateSpec(
    val templateId: String = "",
    val serializedConfig: JSONObject? = null,
    val image: String = DEFAULT_CLOUD_PYTHON_IMAGE,
    val volumeMountPath: String = "/data",
  )

  private fun parseSerializedTemplateConfig(rawVal: Any?): JSONObject? {
    return when (rawVal) {
      is JSONObject -> rawVal
      is String -> rawVal.trim().takeIf { it.startsWith("{") }?.let { runCatching { JSONObject(it) }.getOrNull() }
      else -> null
    }
  }

  private fun extractTemplateImageAndMount(cfg: JSONObject?): Pair<String, String> {
    if (cfg == null) return DEFAULT_CLOUD_PYTHON_IMAGE to "/data"
    var foundImage = ""
    var foundMount = ""

    fun inspectServiceObj(svcObj: JSONObject?) {
      if (svcObj == null) return
      if (foundImage.isBlank()) {
        val img = svcObj.optJSONObject("source")?.optString("image", "").orEmpty().trim()
        if (img.isNotBlank()) foundImage = img
      }
      if (foundMount.isBlank()) {
        val mountsObj = svcObj.optJSONObject("volumeMounts")
        if (mountsObj != null) {
          val keys = mountsObj.keys()
          while (keys.hasNext()) {
            val mk = keys.next()
            val mp = mountsObj.optJSONObject(mk)?.optString("mountPath", "").orEmpty().trim()
            if (mp.isNotBlank()) {
              foundMount = mp
              break
            }
          }
        }
        val mountsArr = svcObj.optJSONArray("volumeMounts")
        if (foundMount.isBlank() && mountsArr != null) {
          for (i in 0 until mountsArr.length()) {
            val mp = mountsArr.optJSONObject(i)?.optString("mountPath", "").orEmpty().trim()
            if (mp.isNotBlank()) {
              foundMount = mp
              break
            }
          }
        }
      }
    }

    val servicesObj = cfg.optJSONObject("services")
    if (servicesObj != null) {
      val keys = servicesObj.keys()
      while (keys.hasNext()) {
        inspectServiceObj(servicesObj.optJSONObject(keys.next()))
      }
    }
    val servicesArr = cfg.optJSONArray("services")
    if (servicesArr != null) {
      for (i in 0 until servicesArr.length()) {
        inspectServiceObj(servicesArr.optJSONObject(i))
      }
    }
    return (foundImage.ifBlank { DEFAULT_CLOUD_PYTHON_IMAGE }) to (foundMount.ifBlank { "/data" })
  }

  private fun fetchLinuxTemplateSpec(
    token: String,
    context: Context?,
  ): LinuxTemplateSpec {
    return runCatching {
      val resp = postGraphQl(
        token = token,
        query = """
          query GetLinuxTemplate(${'$'}code: String!) {
            template(code: ${'$'}code) {
              id
              name
              serializedConfig
            }
          }
        """.trimIndent(),
        variables = JSONObject().apply { put("code", LINUX_TEMPLATE_CODE) },
        context = context,
      )
      val tplNode = resp.optJSONObject("data")?.optJSONObject("template") ?: return@runCatching LinuxTemplateSpec()
      val tid = tplNode.optString("id", "").trim()
      val cfg = parseSerializedTemplateConfig(tplNode.opt("serializedConfig"))
      val (img, mountPath) = extractTemplateImageAndMount(cfg)
      LinuxTemplateSpec(
        templateId = tid,
        serializedConfig = cfg,
        image = img,
        volumeMountPath = mountPath,
      )
    }.getOrDefault(LinuxTemplateSpec())
  }

  private fun fetchServiceSourceImage(
    token: String,
    serviceId: String,
    envId: String,
    context: Context?,
  ): String {
    if (serviceId.isBlank() || envId.isBlank()) return ""
    return runCatching {
      val resp = postGraphQl(
        token = token,
        query = """
          query ServiceInstanceSource(${'$'}serviceId: String!, ${'$'}environmentId: String!) {
            serviceInstance(serviceId: ${'$'}serviceId, environmentId: ${'$'}environmentId) {
              id
              source {
                image
                repo
              }
            }
          }
        """.trimIndent(),
        variables = JSONObject().apply {
          put("serviceId", serviceId)
          put("environmentId", envId)
        },
        context = context,
      )
      resp.optJSONObject("data")
        ?.optJSONObject("serviceInstance")
        ?.optJSONObject("source")
        ?.optString("image", "")
        ?.trim()
        .orEmpty()
    }.getOrDefault("")
  }

  private fun collectProjectServiceIds(
    projectsEdges: JSONArray?,
    projectId: String,
  ): Set<String> {
    if (projectsEdges == null || projectId.isBlank()) return emptySet()
    val ids = linkedSetOf<String>()
    for (pIdx in 0 until projectsEdges.length()) {
      val pNode = projectsEdges.optJSONObject(pIdx)?.optJSONObject("node") ?: continue
      if (pNode.optString("id", "") != projectId) continue
      val svcEdges = pNode.optJSONObject("services")?.optJSONArray("edges") ?: continue
      for (sIdx in 0 until svcEdges.length()) {
        val sid = svcEdges.optJSONObject(sIdx)?.optJSONObject("node")?.optString("id", "").orEmpty().trim()
        if (sid.isNotBlank()) ids.add(sid)
      }
    }
    return ids
  }

  private fun fetchProjectLinuxServiceCandidate(
    token: String,
    projectId: String,
    envId: String,
    priorServiceIds: Set<String>,
    context: Context?,
  ): Triple<String, String, Int>? {
    val resp = runCatching {
      postGraphQl(
        token = token,
        query = """
          query SingleProject(${'$'}id: String!) {
            project(id: ${'$'}id) {
              id
              environments { edges { node { id name } } }
              services {
                edges {
                  node {
                    id
                    name
                    serviceInstances {
                      edges {
                        node {
                          environmentId
                          domains { serviceDomains { domain targetPort } }
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        """.trimIndent(),
        variables = JSONObject().apply { put("id", projectId) },
        context = context,
      )
    }.getOrNull() ?: return null

    val svcEdges = resp.optJSONObject("data")
      ?.optJSONObject("project")
      ?.optJSONObject("services")
      ?.optJSONArray("edges") ?: return null

    var newNamedLinux: Triple<String, String, Int>? = null
    var newAny: Triple<String, String, Int>? = null
    var namedLinux: Triple<String, String, Int>? = null
    for (sIdx in 0 until svcEdges.length()) {
      val svcNode = svcEdges.optJSONObject(sIdx)?.optJSONObject("node") ?: continue
      val sid = svcNode.optString("id", "").trim()
      if (sid.isBlank()) continue
      val sName = svcNode.optString("name", "").trim().lowercase()
      var foundDomain = ""
      var foundTargetPort = 0
      val instEdges = svcNode.optJSONObject("serviceInstances")?.optJSONArray("edges")
      if (instEdges != null) {
        for (iIdx in 0 until instEdges.length()) {
          val instNode = instEdges.optJSONObject(iIdx)?.optJSONObject("node") ?: continue
          if (instNode.optString("environmentId", envId) != envId) continue
          val doms = instNode.optJSONObject("domains")?.optJSONArray("serviceDomains") ?: continue
          for (dIdx in 0 until doms.length()) {
            val domObj = doms.optJSONObject(dIdx) ?: continue
            val norm = normalizeRunnerBaseUrl(domObj.optString("domain", ""))
            if (norm.isNotEmpty()) {
              foundDomain = norm
              foundTargetPort = domObj.optInt("targetPort", 0)
              break
            }
          }
          if (foundDomain.isNotEmpty()) break
        }
      }
      val isNew = sid !in priorServiceIds
      if (isNew && sName == DEFAULT_SERVICE_NAME) {
        newNamedLinux = Triple(sid, foundDomain, foundTargetPort)
        break
      }
      if (isNew && newAny == null) {
        newAny = Triple(sid, foundDomain, foundTargetPort)
      }
      if (sName == DEFAULT_SERVICE_NAME && namedLinux == null) {
        namedLinux = Triple(sid, foundDomain, foundTargetPort)
      }
    }
    return newNamedLinux ?: newAny ?: namedLinux
  }

  private fun deployLinuxTemplateIntoProject(
    token: String,
    spec: LinuxTemplateSpec,
    projectId: String,
    envId: String,
    priorServiceIds: Set<String>,
    context: Context?,
  ): Triple<String, String, Int>? {
    if (spec.templateId.isBlank() || spec.serializedConfig == null) return null
    val deployQuery = """
      mutation DeployLinuxTemplate(${'$'}input: TemplateDeployV2Input!) {
        templateDeployV2(input: ${'$'}input) {
          projectId
          workflowId
        }
      }
    """.trimIndent()
    val vars = JSONObject().apply {
      put(
        "input",
        JSONObject().apply {
          put("templateId", spec.templateId)
          put("serializedConfig", spec.serializedConfig)
          put("projectId", projectId)
          put("environmentId", envId)
        },
      )
    }
    val deployResp = runCatching {
      postGraphQl(token = token, query = deployQuery, variables = vars, context = context)
    }.getOrNull() ?: return null
    if (parseGraphQlError(deployResp).isNotBlank()) return null
    val dataNode = deployResp.optJSONObject("data")?.optJSONObject("templateDeployV2") ?: return null
    val targetProjId = dataNode.optString("projectId", "").ifBlank { projectId }
    val deadline = System.currentTimeMillis() + 10_000L
    repeat(8) { attempt ->
      val found = fetchProjectLinuxServiceCandidate(
        token = token,
        projectId = targetProjId,
        envId = envId,
        priorServiceIds = priorServiceIds,
        context = context,
      )
      if (found != null) return found
      if (attempt < 7 && System.currentTimeMillis() < deadline) {
        runCatching { Thread.sleep(1_250L) }
      }
    }
    return null
  }

  private fun createProjectWithFallback(
    token: String,
    workspaceId: String,
    context: Context?,
  ): Triple<String, String, String> {
    val query = """
      mutation CreateProject(${'$'}input: ProjectCreateInput!) {
        projectCreate(input: ${'$'}input) {
          id
          environments { edges { node { id name } } }
        }
      }
    """.trimIndent()

    val attempts = buildList {
      if (workspaceId.isNotBlank()) {
        add(JSONObject().apply {
          put("input", JSONObject().apply {
            put("name", DEFAULT_PROJECT_NAME)
            put("workspaceId", workspaceId)
          })
        })
      }
      add(JSONObject().apply {
        put("input", JSONObject().apply {
          put("name", DEFAULT_PROJECT_NAME)
        })
      })
    }

    var lastErr = ""
    for (vars in attempts) {
      val resp = postGraphQl(token = token, query = query, variables = vars, context = context)
      val proj = resp.optJSONObject("data")?.optJSONObject("projectCreate")
      if (proj != null && proj.optString("id", "").isNotBlank()) {
        val pid = proj.optString("id", "")
        val eid = pickPrimaryEnvId(proj.optJSONObject("environments")?.optJSONArray("edges"))
        if (pid.isNotBlank() && eid.isNotBlank()) {
          return Triple(pid, eid, "")
        }
      }
      val err = parseGraphQlError(resp)
      if (err.isNotBlank()) lastErr = err
    }
    return Triple("", "", lastErr)
  }

  private fun provisionRunnerServiceSync(
    token: String,
    workspaceId: String,
    projectsEdges: JSONArray?,
    runnerImage: String,
    runnerRepo: String,
    context: Context? = null,
  ): ProvisionOutcome {
    var existingRunner = findExistingGloryService(projectsEdges, includeLegacyFallback = false)
    var projectId = existingRunner?.projectId.orEmpty()
    var envId = existingRunner?.envId.orEmpty()
    var serviceId = existingRunner?.serviceId.orEmpty()
    var existingDomain = existingRunner?.existingDomain.orEmpty()
    var existingTargetPort = existingRunner?.existingTargetPort ?: 0
    var existingSourceImage = if (serviceId.isNotBlank() && envId.isNotBlank()) {
      fetchServiceSourceImage(token, serviceId, envId, context)
    } else {
      ""
    }
    var lastError = ""

    if (projectId.isNotBlank() && serviceId.isNotBlank() && existingDomain.isNotBlank()) {
      var probe = probeHealthDetailsSync(existingDomain, token)
      if (probe.state == ProbeHealthState.WAKING) {
        val wakeWaitEnd = System.currentTimeMillis() + 20_000L
        while (probe.state == ProbeHealthState.WAKING && System.currentTimeMillis() < wakeWaitEnd) {
          runCatching { Thread.sleep(2_000L) }
          probe = probeHealthDetailsSync(existingDomain, token)
        }
      }
      val imageMatchesLinux = existingSourceImage.isBlank() || isExpectedLinuxTemplateImage(existingSourceImage)
      if (isHealthyUbuntuRunner(probe) && imageMatchesLinux) {
        return ProvisionOutcome(
          projectId = projectId,
          serviceId = serviceId,
          runnerUrl = existingDomain,
          reusedExisting = true,
        )
      }
    }

    if (projectId.isBlank() || envId.isBlank()) {
      // Look first for an existing dedicated linux-server / linux-cloud-server project
      if (projectsEdges != null) {
        for (pIdx in 0 until projectsEdges.length()) {
          val pNode = projectsEdges.optJSONObject(pIdx)?.optJSONObject("node") ?: continue
          val pName = pNode.optString("name", "")
          if (pName.equals(DEFAULT_PROJECT_NAME, ignoreCase = true) ||
            pName.equals(LEGACY_PROJECT_NAME, ignoreCase = true)
          ) {
            val pid = pNode.optString("id", "")
            val eid = pickPrimaryEnvId(pNode.optJSONObject("environments")?.optJSONArray("edges"))
            if (pid.isNotBlank() && eid.isNotBlank()) {
              projectId = pid
              envId = eid
              break
            }
          }
        }
      }
    }

    if (projectId.isBlank() || envId.isBlank()) {
      val (createdPid, createdEid, createErr) = createProjectWithFallback(token, workspaceId, context)
      if (createdPid.isNotBlank() && createdEid.isNotBlank()) {
        projectId = createdPid
        envId = createdEid
      } else {
        if (createErr.isNotBlank()) lastError = createErr
        // Fallback: reuse first existing Railway project if account is at free project limit
        if (projectsEdges != null && projectsEdges.length() > 0) {
          val firstProj = projectsEdges.optJSONObject(0)?.optJSONObject("node")
          val pid = firstProj?.optString("id", "").orEmpty()
          val eid = pickPrimaryEnvId(firstProj?.optJSONObject("environments")?.optJSONArray("edges"))
          if (pid.isNotBlank() && eid.isNotBlank()) {
            projectId = pid
            envId = eid
          }
        }
      }
    }

    if (projectId.isBlank() || envId.isBlank()) {
      return ProvisionOutcome(
        errorMessage = lastError.ifBlank { "Could not create or access a Railway project for your cloud runner." },
      )
    }

    val enforcedImageOverride = runnerImage.trim().takeIf { isExpectedLinuxTemplateImage(it) }.orEmpty()
    val useZeroConfigInlineBootstrap = true
    val templateSpec = fetchLinuxTemplateSpec(token, context)
    val rawDesiredLinuxImage = enforcedImageOverride.ifBlank {
      templateSpec.image.takeIf { isExpectedLinuxTemplateImage(it) } ?: DEFAULT_CLOUD_PYTHON_IMAGE
    }
    val desiredLinuxImage = if (rawDesiredLinuxImage.startsWith(LINUX_IMAGE_PREFIX, ignoreCase = true)) {
      "ghcr.io/$rawDesiredLinuxImage"
    } else {
      rawDesiredLinuxImage
    }
    val desiredMountPath = templateSpec.volumeMountPath.ifBlank { "/data" }
    val createdNewService = serviceId.isBlank()
    var deployedViaTemplate = false

    if (createdNewService) {
      if (useZeroConfigInlineBootstrap) {
        val priorServiceIds = collectProjectServiceIds(projectsEdges, projectId)
        val tplResult = deployLinuxTemplateIntoProject(
          token = token,
          spec = templateSpec,
          projectId = projectId,
          envId = envId,
          priorServiceIds = priorServiceIds,
          context = context,
        )
        if (tplResult != null && tplResult.first.isNotBlank()) {
          serviceId = tplResult.first
          if (existingDomain.isBlank() && tplResult.second.isNotBlank()) {
            existingDomain = tplResult.second
          }
          if (existingTargetPort <= 0 && tplResult.third > 0) {
            existingTargetPort = tplResult.third
          }
          deployedViaTemplate = true
        }
      }

      if (serviceId.isBlank()) {
        val sourceJson = JSONObject().apply {
          if (desiredLinuxImage.isNotBlank()) put("image", desiredLinuxImage)
          else put("repo", runnerRepo.trim())
        }
        val createSvcVars = JSONObject().apply {
          put(
            "input",
            JSONObject().apply {
              put("projectId", projectId)
              put("name", DEFAULT_SERVICE_NAME)
              put("source", sourceJson)
            },
          )
        }
        val createSvcResp = postGraphQl(
          token = token,
          query = """
            mutation CreateService(${'$'}input: ServiceCreateInput!) {
              serviceCreate(input: ${'$'}input) { id name }
            }
          """.trimIndent(),
          variables = createSvcVars,
          context = context,
        )
        serviceId = createSvcResp.optJSONObject("data")?.optJSONObject("serviceCreate")?.optString("id", "").orEmpty()
        if (serviceId.isBlank()) {
          val svcErr = parseGraphQlError(createSvcResp)
          val legacyFallback = findExistingGloryService(projectsEdges, includeLegacyFallback = true)
          if (legacyFallback != null && legacyFallback.serviceId.isNotBlank()) {
            projectId = legacyFallback.projectId
            envId = legacyFallback.envId
            serviceId = legacyFallback.serviceId
            existingDomain = legacyFallback.existingDomain
            existingTargetPort = legacyFallback.existingTargetPort
            existingSourceImage = "upgrade_required"
          } else {
            return ProvisionOutcome(
              errorMessage = svcErr.ifBlank { "Railway Linux service creation failed." },
            )
          }
        }
      }

      if (!deployedViaTemplate) {
        // Attach persistent volume matching the Linux template (/data by default)
        runCatching {
          postGraphQl(
            token = token,
            query = """
              mutation CreatePersistentLinuxVolume(${'$'}input: VolumeCreateInput!) {
                volumeCreate(input: ${'$'}input) { id }
              }
            """.trimIndent(),
            variables = JSONObject().apply {
              put(
                "input",
                JSONObject().apply {
                  put("projectId", projectId)
                  put("environmentId", envId)
                  put("serviceId", serviceId)
                  put("mountPath", desiredMountPath)
                },
              )
            },
            context = context,
          )
        }
      }
    }

    if (useZeroConfigInlineBootstrap) {
      val effectiveLinuxImage = desiredLinuxImage.ifBlank { DEFAULT_CLOUD_PYTHON_IMAGE }
      val bootB64 = RailwayServerGenerator.generateCompressedBootstrapB64()
      val effectivePort = when {
        existingTargetPort > 0 -> existingTargetPort.toString()
        existingDomain.isNotBlank() || deployedViaTemplate -> "7681"
        else -> "8080"
      }
      val varVars = JSONObject().apply {
        put(
          "input",
          JSONObject().apply {
            put("projectId", projectId)
            put("environmentId", envId)
            put("serviceId", serviceId)
            put(
              "variables",
              JSONObject().apply {
                put("PORT", effectivePort)
                put("APP_PORT", "8080")
                put("RAILWAY_HEALTHCHECK_TIMEOUT_SEC", "600")
                put("PYTHONUNBUFFERED", "1")
                put("PIP_NO_CACHE_DIR", "1")
                put("TZ", "Asia/Dhaka")
                put("ARIYAN_SERVER_IMAGE", effectiveLinuxImage)
                put("ARIYAN_BOOT_PY", bootB64)
              },
            )
          },
        )
      }
      val varResp = postGraphQl(
        token = token,
        query = """
          mutation UpsertVars(${'$'}input: VariableCollectionUpsertInput!) {
            variableCollectionUpsert(input: ${'$'}input)
          }
        """.trimIndent(),
        variables = varVars,
        context = context,
      )
      val varErr = parseGraphQlError(varResp)
      if (varErr.isNotBlank()) {
        return ProvisionOutcome(errorMessage = "Railway environment configuration failed: $varErr")
      }

      val startCmd = "/bin/sh -c 'export DEBIAN_FRONTEND=noninteractive; if [ -d /data ] && [ -w /data ]; then mkdir -p /data/srv /data/root 2>/dev/null || true; RUN_DIR=/data/runner; mkdir -p \"${'$'}RUN_DIR/workspace\"; if [ -d /srv ] && [ ! -e /srv/runner ]; then ln -s \"${'$'}RUN_DIR\" /srv/runner 2>/dev/null || true; fi; else RUN_DIR=/srv/runner; if ! mkdir -p \"${'$'}RUN_DIR\" 2>/dev/null || [ ! -w \"${'$'}RUN_DIR\" ]; then RUN_DIR=/tmp/runner; mkdir -p \"${'$'}RUN_DIR\"; fi; fi; mkdir -p \"${'$'}RUN_DIR/workspace\"; if ! command -v python3 >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1 || ! command -v gzip >/dev/null 2>&1 || [ ! -f /etc/ssl/certs/ca-certificates.crt ]; then apt-get update -qq && apt-get install -y -qq --no-install-recommends python3 ca-certificates curl gzip >/dev/null; fi; if [ ! -x /usr/local/bin/uv ] && ! command -v uv >/dev/null 2>&1; then (curl -LsSf --connect-timeout 8 --max-time 25 https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin UV_NO_MODIFY_PATH=1 sh >/dev/null 2>&1) || true; fi; if ! python3 -c \"import flask,gunicorn,Crypto\" >/dev/null 2>&1; then (/usr/local/bin/uv pip install --system --break-system-packages -q flask gunicorn pycryptodome 2>/dev/null || uv pip install --system --break-system-packages -q flask gunicorn pycryptodome 2>/dev/null || (apt-get update -qq && apt-get install -y -qq --no-install-recommends python3-pip >/dev/null && (python3 -m pip install --no-cache-dir --prefer-binary -q --break-system-packages flask gunicorn pycryptodome || python3 -m pip install --no-cache-dir --prefer-binary -q flask gunicorn pycryptodome))); fi; echo \"${'$'}ARIYAN_BOOT_PY\" | base64 -d | gzip -d > \"${'$'}RUN_DIR/s.py\" || exit 1; BIND_ARGS=${'$'}(python3 \"${'$'}RUN_DIR/s.py\" --bind-args 2>/dev/null || echo \"-b 0.0.0.0:8080 -b 0.0.0.0:7681\"); ARIYAN_WORKSPACE_DIR=\"${'$'}RUN_DIR/workspace\" exec python3 -m gunicorn ${'$'}BIND_ARGS --workers 1 --threads 64 --keep-alive 5 --timeout 0 --chdir \"${'$'}RUN_DIR\" s:app'"
      val updateQuery = """
        mutation UpdateServiceInstance(${'$'}serviceId: String!, ${'$'}environmentId: String!, ${'$'}input: ServiceInstanceUpdateInput!) {
          serviceInstanceUpdate(serviceId: ${'$'}serviceId, environmentId: ${'$'}environmentId, input: ${'$'}input)
        }
      """.trimIndent()
      val existingAlreadyLinuxImage = isExpectedLinuxTemplateImage(existingSourceImage)
      val preserveExistingLinuxTemplate = enforcedImageOverride.isBlank() &&
        (deployedViaTemplate || (!createdNewService && existingAlreadyLinuxImage))
      val allowRegionOverride = createdNewService
      fun buildUpdatePayload(
        includeSource: Boolean,
        includeHealthcheck: Boolean,
        includeRegion: Boolean,
      ): JSONObject = JSONObject().apply {
        put("serviceId", serviceId)
        put("environmentId", envId)
        put(
          "input",
          JSONObject().apply {
            if (includeSource) {
              put("source", JSONObject().apply { put("image", effectiveLinuxImage) })
            }
            put("startCommand", startCmd)
            if (includeHealthcheck) {
              put("healthcheckPath", "/health")
              put("healthcheckTimeout", 300)
            }
            if (includeRegion) {
              put("region", NetworkRouteSettings.DEFAULT_RAILWAY_REGION)
            }
          },
        )
      }
      val noSourceAttempts = buildList {
        if (allowRegionOverride) {
          add(buildUpdatePayload(includeSource = false, includeHealthcheck = true, includeRegion = true))
        }
        add(buildUpdatePayload(includeSource = false, includeHealthcheck = true, includeRegion = false))
        add(buildUpdatePayload(includeSource = false, includeHealthcheck = false, includeRegion = false))
      }
      val withSourceAttempts = buildList {
        if (allowRegionOverride) {
          add(buildUpdatePayload(includeSource = true, includeHealthcheck = true, includeRegion = true))
        }
        add(buildUpdatePayload(includeSource = true, includeHealthcheck = true, includeRegion = false))
        add(buildUpdatePayload(includeSource = true, includeHealthcheck = false, includeRegion = false))
      }
      val instAttempts = if (preserveExistingLinuxTemplate) {
        noSourceAttempts + withSourceAttempts
      } else {
        withSourceAttempts + noSourceAttempts
      }
      var instErr = ""
      for (vars in instAttempts) {
        val resp = postGraphQl(
          token = token,
          query = updateQuery,
          variables = vars,
          context = context,
        )
        instErr = parseGraphQlError(resp)
        if (instErr.isBlank()) break
      }
      if (instErr.isNotBlank()) {
        return ProvisionOutcome(errorMessage = "Railway start command setup failed: $instErr")
      }
    }

    var normalizedUrl = existingDomain
    if (normalizedUrl.isBlank()) {
      val domainQuery = """
        mutation CreateDomain(${'$'}input: ServiceDomainCreateInput!) {
          serviceDomainCreate(input: ${'$'}input) { id domain }
        }
      """.trimIndent()
      val domainAttempts = listOf(
        JSONObject().apply {
          put("input", JSONObject().apply {
            put("environmentId", envId)
            put("serviceId", serviceId)
            put("targetPort", 8080)
          })
        },
        JSONObject().apply {
          put("input", JSONObject().apply {
            put("environmentId", envId)
            put("serviceId", serviceId)
          })
        },
      )
      for (dVars in domainAttempts) {
        val domainResp = postGraphQl(token = token, query = domainQuery, variables = dVars, context = context)
        val domain = domainResp.optJSONObject("data")?.optJSONObject("serviceDomainCreate")?.optString("domain", "").orEmpty()
        normalizedUrl = normalizeRunnerBaseUrl(domain)
        if (normalizedUrl.isNotEmpty()) break
        val dErr = parseGraphQlError(domainResp)
        if (dErr.isNotBlank()) lastError = dErr
      }
    }

    if (normalizedUrl.isEmpty()) {
      return ProvisionOutcome(
        errorMessage = lastError.ifBlank { "Railway service domain creation failed." },
      )
    }

    // Trigger deployment to ensure latest variables & startCommand are running on container
    runCatching {
      val deployVars = JSONObject().apply {
        put("serviceId", serviceId)
        put("environmentId", envId)
      }
      val deployResp = postGraphQl(
        token = token,
        query = """
          mutation DeployService(${'$'}serviceId: String!, ${'$'}environmentId: String!) {
            serviceInstanceDeploy(serviceId: ${'$'}serviceId, environmentId: ${'$'}environmentId)
          }
        """.trimIndent(),
        variables = deployVars,
        context = context,
      )
      if (parseGraphQlError(deployResp).isNotBlank()) {
        postGraphQl(
          token = token,
          query = """
            mutation RedeployService(${'$'}serviceId: String!, ${'$'}environmentId: String!) {
              serviceInstanceRedeploy(serviceId: ${'$'}serviceId, environmentId: ${'$'}environmentId)
            }
          """.trimIndent(),
          variables = deployVars,
          context = context,
        )
      }
    }

    return ProvisionOutcome(
      projectId = projectId,
      serviceId = serviceId,
      runnerUrl = normalizedUrl,
    )
  }

  private fun parseProjectsArrayQuery(
    token: String,
    workspaceId: String,
    context: Context?,
  ): JSONArray? {
    val q = if (workspaceId.isNotBlank()) {
      """
        query WorkspaceProjects(${'$'}workspaceId: String!) {
          projects(first: 15, workspaceId: ${'$'}workspaceId) {
            edges {
              node {
                id
                name
                environments { edges { node { id name } } }
                services {
                  edges {
                    node {
                      id
                      name
                      serviceInstances {
                        edges {
                          node {
                            environmentId
                            domains { serviceDomains { domain targetPort } }
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      """.trimIndent()
    } else {
      """
        query TokenProjects {
          projects(first: 15) {
            edges {
              node {
                id
                name
                environments { edges { node { id name } } }
                services {
                  edges {
                    node {
                      id
                      name
                      serviceInstances {
                        edges {
                          node {
                            environmentId
                            domains { serviceDomains { domain targetPort } }
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      """.trimIndent()
    }
    val vars = if (workspaceId.isNotBlank()) JSONObject().apply { put("workspaceId", workspaceId) } else null
    return runCatching {
      postGraphQl(token = token, query = q, variables = vars, context = context)
        .optJSONObject("data")
        ?.optJSONObject("projects")
        ?.optJSONArray("edges")
    }.getOrNull()
  }

  private fun mergeProjectEdges(vararg arrays: JSONArray?): JSONArray {
    val merged = JSONArray()
    val seenIds = HashSet<String>()
    for (arr in arrays) {
      if (arr == null) continue
      for (i in 0 until arr.length()) {
        val edge = arr.optJSONObject(i) ?: continue
        val pid = edge.optJSONObject("node")?.optString("id", "").orEmpty().trim()
        if (pid.isNotEmpty() && !seenIds.add(pid)) continue
        merged.put(edge)
      }
    }
    return merged
  }

  private fun collectAllProjectEdges(
    token: String,
    initialEdges: JSONArray?,
    workspaceIds: List<String>,
    context: Context?,
  ): JSONArray {
    val parts = mutableListOf<JSONArray?>()
    parts.add(initialEdges)
    for (wsId in workspaceIds.distinct()) {
      if (wsId.isNotBlank()) {
        parts.add(parseProjectsArrayQuery(token, wsId, context))
      }
    }
    if (workspaceIds.isEmpty() || findExistingGloryService(mergeProjectEdges(*parts.toTypedArray())) == null) {
      parts.add(parseProjectsArrayQuery(token, "", context))
    }
    return mergeProjectEdges(*parts.toTypedArray())
  }

  suspend fun verifyTokenAndResolveRunner(
    context: Context,
    rawToken: String,
    configuredRunnerUrl: String = "",
    configuredRunnerImage: String = "",
    configuredRunnerRepo: String = "",
    manualRunnerOverride: String = "",
  ): RailwayAccountInfo = withContext(Dispatchers.IO) {
    val token = rawToken.trim()
    if (!isTokenFormatPlausible(token)) {
      return@withContext RailwayAccountInfo(
        ok = false,
        errorMessage = "Please enter a valid Railway API token (min 16 characters, no spaces).",
      )
    }

    val queryWithWorkspaces = """
      query VerifyRailwayAccount {
        me {
          id
          email
          name
          workspaces {
            id
            name
          }
          projects(first: 15) {
            edges {
              node {
                id
                name
                environments {
                  edges {
                    node { id name }
                  }
                }
                services {
                  edges {
                    node {
                      id
                      name
                      serviceInstances {
                        edges {
                          node {
                            environmentId
                            domains {
                              serviceDomains { domain targetPort }
                            }
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    """.trimIndent()

    var accountEmail = ""
    var accountName = ""
    var userId = ""
    var firstWorkspaceId = ""
    var tokenType = "ACCOUNT"
    var projectsEdges: JSONArray? = null

    try {
      val meResp = postGraphQl(token, queryWithWorkspaces, useProjectHeader = false, context = context)
      val meNode = meResp.optJSONObject("data")?.optJSONObject("me")
      if (meNode != null && meNode.optString("id", "").isNotBlank()) {
        userId = meNode.optString("id", "")
        accountEmail = meNode.optString("email", "")
        accountName = meNode.optString("name", "")
        val directEdges = meNode.optJSONObject("projects")?.optJSONArray("edges")
        val wsArr = meNode.optJSONArray("workspaces")
        val wsIds = buildList {
          if (wsArr != null) {
            for (i in 0 until wsArr.length()) {
              wsArr.optJSONObject(i)?.optString("id", "")?.trim()?.takeIf { it.isNotBlank() }?.let(::add)
            }
          }
        }
        firstWorkspaceId = wsIds.firstOrNull().orEmpty()
        projectsEdges = collectAllProjectEdges(token, directEdges, wsIds, context)
      } else {
        // Fallback 1: Workspace-scoped / OAuth API token (`externalWorkspaces` / `apiTokenContext` / root `projects`)
        val wsIds = linkedSetOf<String>()
        var resolvedWsName = ""

        runCatching {
          val extResp = postGraphQl(
            token = token,
            query = "query VerifyExternalWs { externalWorkspaces { id name } }",
            useProjectHeader = false,
            context = context,
          )
          val extArr = extResp.optJSONObject("data")?.optJSONArray("externalWorkspaces")
          if (extArr != null) {
            for (i in 0 until extArr.length()) {
              val node = extArr.optJSONObject(i) ?: continue
              val id = node.optString("id", "").trim()
              val name = node.optString("name", "").trim()
              if (id.isNotBlank()) wsIds.add(id)
              if (resolvedWsName.isBlank() && name.isNotBlank()) resolvedWsName = name
            }
          }
        }

        if (wsIds.isEmpty()) {
          runCatching {
            val ctxResp = postGraphQl(
              token = token,
              query = "query VerifyWorkspaceCtx { apiTokenContext { workspaces { id name } } }",
              useProjectHeader = false,
              context = context,
            )
            val ctxWsArr = ctxResp.optJSONObject("data")?.optJSONObject("apiTokenContext")?.optJSONArray("workspaces")
            if (ctxWsArr != null) {
              for (i in 0 until ctxWsArr.length()) {
                val node = ctxWsArr.optJSONObject(i) ?: continue
                val id = node.optString("id", "").trim()
                val name = node.optString("name", "").trim()
                if (id.isNotBlank()) wsIds.add(id)
                if (resolvedWsName.isBlank() && name.isNotBlank()) resolvedWsName = name
              }
            }
          }
        }

        val rootProjectsResp = runCatching {
          postGraphQl(
            token = token,
            query = """
              query VerifyTokenProjects {
                projects(first: 15) {
                  edges {
                    node {
                      id
                      name
                      environments { edges { node { id name } } }
                      services {
                        edges {
                          node {
                            id
                            name
                            serviceInstances {
                              edges {
                                node {
                                  environmentId
                                  domains { serviceDomains { domain targetPort } }
                                }
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                }
              }
            """.trimIndent(),
            useProjectHeader = false,
            context = context,
          )
        }.getOrNull()
        val rootProjectsObj = rootProjectsResp?.optJSONObject("data")?.optJSONObject("projects")
        val rootProjectsErr = if (rootProjectsResp != null) parseGraphQlError(rootProjectsResp) else ""
        val rootProjectsAuthorized = rootProjectsObj != null && rootProjectsErr.isBlank()

        if (wsIds.isNotEmpty() || rootProjectsAuthorized) {
          tokenType = "WORKSPACE"
          firstWorkspaceId = wsIds.firstOrNull().orEmpty()
          accountName = resolvedWsName.ifBlank { "Railway Workspace" }
          userId = firstWorkspaceId.ifBlank { "rw_workspace" }
          val rootEdges = rootProjectsObj?.optJSONArray("edges")
          projectsEdges = collectAllProjectEdges(token, rootEdges, wsIds.toList(), context)
        } else {
          // Fallback 2: Project token (`Project-Access-Token` header)
          val projResp = postGraphQl(
            token = token,
            query = """
              query VerifyProjectToken {
                projectToken {
                  projectId
                  environmentId
                }
              }
            """.trimIndent(),
            useProjectHeader = true,
            context = context,
          )
          val pt = projResp.optJSONObject("data")?.optJSONObject("projectToken")
          if (pt != null && pt.optString("projectId", "").isNotBlank()) {
            val ptProjId = pt.optString("projectId", "")
            tokenType = "PROJECT"
            userId = ptProjId
            accountName = "Railway Project"
            accountEmail = pt.optString("environmentId", "")
            val singleProjResp = runCatching {
              postGraphQl(
                token = token,
                query = """
                  query SingleProject(${'$'}id: String!) {
                    project(id: ${'$'}id) {
                      id
                      name
                      environments { edges { node { id name } } }
                      services {
                        edges {
                          node {
                            id
                            name
                            serviceInstances {
                              edges {
                                node {
                                  environmentId
                                  domains { serviceDomains { domain targetPort } }
                                }
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                """.trimIndent(),
                variables = JSONObject().apply { put("id", ptProjId) },
                useProjectHeader = true,
                context = context,
              )
            }.getOrNull()
            val pNode = singleProjResp?.optJSONObject("data")?.optJSONObject("project")
            if (pNode != null) {
              projectsEdges = JSONArray().apply {
                put(JSONObject().apply { put("node", pNode) })
              }
            }
          } else {
            val rawErr = listOf(
              parseGraphQlError(meResp),
              rootProjectsErr,
              parseGraphQlError(projResp),
            ).firstOrNull { it.isNotBlank() }.orEmpty()
            val errMsg = when {
              rawErr.contains("Not Authorized", ignoreCase = true) ->
                "Railway rejected this token. Tap 'Create API' -> 'Account Created' -> create an Account or Workspace Token and copy the secret."
              rawErr.isNotBlank() -> rawErr
              else -> "Invalid or expired Railway API token."
            }
            return@withContext RailwayAccountInfo(ok = false, errorMessage = errMsg)
          }
        }
      }
    } catch (t: Throwable) {
      return@withContext RailwayAccountInfo(
        ok = false,
        errorMessage = "Railway API check failed: ${t.localizedMessage ?: "Network error"}",
      )
    }

    // 1. User-supplied manual runner override (optional)
    val manualNorm = normalizeRunnerBaseUrl(manualRunnerOverride)
    if (manualNorm.isNotEmpty()) {
      return@withContext RailwayAccountInfo(
        ok = true,
        userId = userId,
        email = accountEmail,
        name = accountName,
        runnerUrl = manualNorm,
        tokenType = tokenType,
        newlyProvisioned = false,
      )
    }

    // 2. Auto-discovered live Linux template service (`two-workspaces/linux`) inside user's Railway account
    val discovered = discoverExistingRunnerDomainSync(
      token = token,
      projectsEdges = projectsEdges,
      useProjectHeader = false,
      context = context,
    )
    if (discovered != null) {
      val probe = probeHealthDetailsSync(discovered.third, token)
      val upToDateUbuntu = isHealthyUbuntuRunner(probe)
      val allowImmediateUse = if (tokenType == "ACCOUNT" || tokenType == "WORKSPACE") {
        upToDateUbuntu
      } else {
        probe.state == ProbeHealthState.LIVE && probe.rev >= RailwayServerGenerator.SERVER_REV
      }
      if (allowImmediateUse) {
        return@withContext RailwayAccountInfo(
          ok = true,
          userId = userId,
          email = accountEmail,
          name = accountName,
          projectId = discovered.first,
          serviceId = discovered.second,
          runnerUrl = discovered.third,
          tokenType = tokenType,
          newlyProvisioned = false,
        )
      }
    }

    // 3. Auto-provision cloud runner service (or reuse existing project/service without creating duplicates!)
    var provisionErr = ""
    if (tokenType == "ACCOUNT" || tokenType == "WORKSPACE") {
      val outcome = runCatching {
        provisionRunnerServiceSync(
          token = token,
          workspaceId = firstWorkspaceId,
          projectsEdges = projectsEdges,
          runnerImage = configuredRunnerImage,
          runnerRepo = configuredRunnerRepo,
          context = context,
        )
      }.getOrElse { ex ->
        ProvisionOutcome(errorMessage = ex.localizedMessage ?: "Provisioning request failed")
      }
      if (outcome.runnerUrl.isNotEmpty()) {
        return@withContext RailwayAccountInfo(
          ok = true,
          userId = userId,
          email = accountEmail,
          name = accountName,
          projectId = outcome.projectId,
          serviceId = outcome.serviceId,
          runnerUrl = outcome.runnerUrl,
          tokenType = tokenType,
          newlyProvisioned = !outcome.reusedExisting,
        )
      }
      provisionErr = outcome.errorMessage
    }

    // 4. Shared Admin configured Railway Runner URL (fallback if provisioning unavailable)
    val adminNorm = normalizeRunnerBaseUrl(configuredRunnerUrl)
    if (adminNorm.isNotEmpty()) {
      return@withContext RailwayAccountInfo(
        ok = true,
        userId = userId,
        email = accountEmail,
        name = accountName,
        projectId = "",
        serviceId = "",
        runnerUrl = adminNorm,
        tokenType = tokenType,
        newlyProvisioned = false,
      )
    }

    val who = accountEmail.ifBlank { accountName }.ifBlank { userId }
    val detail = provisionErr.ifBlank {
      "Ensure your Railway account is verified on railway.com or paste a .up.railway.app URL."
    }
    return@withContext RailwayAccountInfo(
      ok = false,
      userId = userId,
      email = accountEmail,
      name = accountName,
      errorMessage = "Railway token verified ($who), auto-setup failed: $detail",
    )
  }

  suspend fun checkRunnerHealth(runnerUrl: String, railwayToken: String): Boolean =
    withContext(Dispatchers.IO) {
      probeHealthSync(runnerUrl, railwayToken)
    }

  suspend fun probeRunnerRegion(runnerUrl: String, railwayToken: String): String =
    withContext(Dispatchers.IO) {
      probeHealthDetailsSync(runnerUrl, railwayToken).region
    }

  suspend fun relocateRunnerToAsia(
    context: Context,
    railwayToken: String,
    projectId: String,
    serviceId: String,
    runnerUrl: String,
    targetRegion: String = NetworkRouteSettings.DEFAULT_RAILWAY_REGION,
  ): RailwayUpgradeOutcome = withContext(Dispatchers.IO) {
    val cleanToken = railwayToken.trim()
    val cleanBase = normalizeRunnerBaseUrl(runnerUrl)
    if (!isTokenFormatPlausible(cleanToken)) {
      return@withContext RailwayUpgradeOutcome(ready = false, errorMessage = "Missing Railway API token.")
    }
    var resolvedProjId = projectId.trim()
    var resolvedSvcId = serviceId.trim()
    var resolvedEnvId = ""

    runCatching {
      val edges = collectAllProjectEdges(cleanToken, null, emptyList(), context)
      if (resolvedProjId.isBlank() || resolvedSvcId.isBlank()) {
        val candidate = findExistingGloryService(edges, includeLegacyFallback = true)
        if (candidate != null) {
          resolvedProjId = candidate.projectId
          resolvedSvcId = candidate.serviceId
          resolvedEnvId = candidate.envId
        }
      } else {
        for (i in 0 until edges.length()) {
          val pNode = edges.optJSONObject(i)?.optJSONObject("node") ?: continue
          if (pNode.optString("id", "") == resolvedProjId) {
            resolvedEnvId = pickPrimaryEnvId(pNode.optJSONObject("environments")?.optJSONArray("edges"))
            break
          }
        }
      }
    }

    if (resolvedProjId.isBlank() || resolvedSvcId.isBlank() || resolvedEnvId.isBlank()) {
      return@withContext RailwayUpgradeOutcome(
        ready = false,
        errorMessage = "Could not locate your Railway service environment to relocate.",
      )
    }

    runCatching {
      val varVars = JSONObject().apply {
        put(
          "input",
          JSONObject().apply {
            put("projectId", resolvedProjId)
            put("environmentId", resolvedEnvId)
            put("serviceId", resolvedSvcId)
            put("variables", JSONObject().apply { put("TZ", "Asia/Dhaka") })
          },
        )
      }
      postGraphQl(
        token = cleanToken,
        query = """
          mutation UpsertTzVar(${'$'}input: VariableCollectionUpsertInput!) {
            variableCollectionUpsert(input: ${'$'}input)
          }
        """.trimIndent(),
        variables = varVars,
        context = context,
      )
    }

    val updateQuery = """
      mutation RelocateServiceInstance(${'$'}serviceId: String!, ${'$'}environmentId: String!, ${'$'}input: ServiceInstanceUpdateInput!) {
        serviceInstanceUpdate(serviceId: ${'$'}serviceId, environmentId: ${'$'}environmentId, input: ${'$'}input)
      }
    """.trimIndent()
    val instVars = JSONObject().apply {
      put("serviceId", resolvedSvcId)
      put("environmentId", resolvedEnvId)
      put("input", JSONObject().apply { put("region", targetRegion) })
    }
    val instResp = runCatching {
      postGraphQl(token = cleanToken, query = updateQuery, variables = instVars, context = context)
    }.getOrElse { ex ->
      return@withContext RailwayUpgradeOutcome(
        ready = false,
        errorMessage = ex.localizedMessage ?: "Region update request failed.",
      )
    }
    val instErr = parseGraphQlError(instResp)
    if (instErr.isNotBlank()) {
      return@withContext RailwayUpgradeOutcome(
        ready = false,
        errorMessage = "Railway plan rejected region move ($instErr). Use BD Device IP Tunnel instead!",
      )
    }

    runCatching {
      postGraphQl(
        token = cleanToken,
        query = """
          mutation DeployRelocated(${'$'}serviceId: String!, ${'$'}environmentId: String!) {
            serviceInstanceDeploy(serviceId: ${'$'}serviceId, environmentId: ${'$'}environmentId)
          }
        """.trimIndent(),
        variables = JSONObject().apply {
          put("serviceId", resolvedSvcId)
          put("environmentId", resolvedEnvId)
        },
        context = context,
      )
    }

    if (cleanBase.isEmpty()) {
      return@withContext RailwayUpgradeOutcome(ready = true, upgraded = true, region = targetRegion)
    }
    val deadline = System.currentTimeMillis() + 60_000L
    while (System.currentTimeMillis() < deadline) {
      val probe = probeHealthDetailsSync(cleanBase, cleanToken)
      if (probe.state == ProbeHealthState.LIVE && probe.region.startsWith("asia", ignoreCase = true)) {
        return@withContext RailwayUpgradeOutcome(ready = true, upgraded = true, region = probe.region)
      }
      try {
        Thread.sleep(2_500L)
      } catch (_: InterruptedException) {
        break
      }
    }
    val finalProbe = probeHealthDetailsSync(cleanBase, cleanToken)
    RailwayUpgradeOutcome(
      ready = finalProbe.state == ProbeHealthState.LIVE,
      upgraded = true,
      region = finalProbe.region.ifBlank { targetRegion },
      errorMessage = if (finalProbe.state == ProbeHealthState.LIVE) "" else "Redeploying to Asia (SG)… Wait ~20s before running.",
    )
  }

  suspend fun ensureRunnerUpToDateForSession(
    context: Context,
    runnerUrl: String,
    railwayToken: String,
    onProgress: ((String) -> Unit)? = null,
  ): RailwayUpgradeOutcome = withContext(Dispatchers.IO) {
    val cleanBase = normalizeRunnerBaseUrl(runnerUrl)
    if (cleanBase.isEmpty()) {
      return@withContext RailwayUpgradeOutcome(ready = false, errorMessage = "Server URL is missing or invalid.")
    }

    suspend fun ensureCloudModulesReady(baseUrl: String) {
      val initial = triggerRemoteModuleSetup(
        runnerUrl = baseUrl,
        railwayToken = railwayToken,
        packages = DEFAULT_CLOUD_PACKAGES,
      )
      if (!initial.ok || initial.ready) return
      onProgress?.invoke(initial.message.ifBlank { "Installing cloud Python modules…" })
      val setupDeadline = System.currentTimeMillis() + 75_000L
      var lastMsg = initial.message
      while (System.currentTimeMillis() < setupDeadline) {
        try {
          Thread.sleep(1_500L)
        } catch (_: InterruptedException) {
          break
        }
        val st = fetchRemoteSetupStatus(baseUrl, railwayToken)
        if (!st.ok) break
        if (st.message.isNotBlank() && st.message != lastMsg) {
          lastMsg = st.message
          onProgress?.invoke(st.message)
        }
        if (st.ready || st.phase == "READY") break
      }
    }

    var probe = probeHealthDetailsSync(cleanBase, railwayToken)
    if (probe.state == ProbeHealthState.UNAVAILABLE) {
      runCatching { Thread.sleep(1_500L) }
      probe = probeHealthDetailsSync(cleanBase, railwayToken)
    }
    if (probe.state == ProbeHealthState.WAKING) {
      onProgress?.invoke("Waking Linux cloud server…")
      val wakeDeadline = System.currentTimeMillis() + 35_000L
      while (probe.state == ProbeHealthState.WAKING && System.currentTimeMillis() < wakeDeadline) {
        try {
          Thread.sleep(2_000L)
        } catch (_: InterruptedException) {
          break
        }
        probe = probeHealthDetailsSync(cleanBase, railwayToken)
      }
    }
    if (isHealthyUbuntuRunner(probe)) {
      if (!probe.ready) {
        ensureCloudModulesReady(cleanBase)
      }
      return@withContext RailwayUpgradeOutcome(
        ready = true,
        upgraded = false,
        region = probe.region,
        resolvedRunnerUrl = cleanBase,
      )
    }

    // Legacy or outdated runner detected: provision/upgrade dedicated `linux` (`two-workspaces/linux:930f607`) service
    onProgress?.invoke("Deploying Linux server (${DEFAULT_CLOUD_PYTHON_IMAGE})…")
    val info = verifyTokenAndResolveRunner(context = context, rawToken = railwayToken)
    if (!info.ok) {
      return@withContext RailwayUpgradeOutcome(
        ready = false,
        errorMessage = "Linux runner update required (rev ${probe.rev} < ${RailwayServerGenerator.SERVER_REV}): ${info.errorMessage}",
      )
    }
    val targetUrl = normalizeRunnerBaseUrl(info.runnerUrl).ifBlank { cleanBase }
    if (!info.newlyProvisioned) {
      val recheck = probeHealthDetailsSync(targetUrl, railwayToken)
      if (isHealthyUbuntuRunner(recheck)) {
        if (!recheck.ready) {
          ensureCloudModulesReady(targetUrl)
        }
        return@withContext RailwayUpgradeOutcome(
          ready = true,
          upgraded = targetUrl != cleanBase,
          region = recheck.region,
          resolvedRunnerUrl = targetUrl,
          resolvedProjectId = info.projectId,
          resolvedServiceId = info.serviceId,
          accountEmail = info.email,
          accountName = info.name,
          userId = info.userId,
        )
      }
    }
    val deadline = System.currentTimeMillis() + 150_000L
    while (System.currentTimeMillis() < deadline) {
      val latest = probeHealthDetailsSync(targetUrl, railwayToken)
      if (isHealthyUbuntuRunner(latest)) {
        if (!latest.ready) {
          ensureCloudModulesReady(targetUrl)
        }
        return@withContext RailwayUpgradeOutcome(
          ready = true,
          upgraded = true,
          region = latest.region,
          resolvedRunnerUrl = targetUrl,
          resolvedProjectId = info.projectId,
          resolvedServiceId = info.serviceId,
          accountEmail = info.email,
          accountName = info.name,
          userId = info.userId,
        )
      }
      try {
        Thread.sleep(2_500L)
      } catch (_: InterruptedException) {
        break
      }
    }
    val finalProbe = probeHealthDetailsSync(targetUrl, railwayToken)
    if (isHealthyUbuntuRunner(finalProbe)) {
      if (!finalProbe.ready) {
        ensureCloudModulesReady(targetUrl)
      }
      RailwayUpgradeOutcome(
        ready = true,
        upgraded = true,
        region = finalProbe.region,
        resolvedRunnerUrl = targetUrl,
        resolvedProjectId = info.projectId,
        resolvedServiceId = info.serviceId,
        accountEmail = info.email,
        accountName = info.name,
        userId = info.userId,
      )
    } else {
      RailwayUpgradeOutcome(
        ready = false,
        errorMessage = "Linux server (${DEFAULT_CLOUD_PYTHON_IMAGE}) is still booting (rev ${finalProbe.rev}). Wait 15s and tap START again.",
      )
    }
  }

  suspend fun triggerRemoteModuleSetup(
    runnerUrl: String,
    railwayToken: String,
    packages: List<String> = DEFAULT_CLOUD_PACKAGES,
  ): RailwaySetupStatus = withContext(Dispatchers.IO) {
    val cleanBase = normalizeRunnerBaseUrl(runnerUrl)
    if (cleanBase.isEmpty()) {
      return@withContext RailwaySetupStatus(ok = false, errorMessage = "Invalid Railway runner URL.")
    }
    return@withContext try {
      val payload = JSONObject().apply {
        put("packages", JSONArray(packages))
        put("app", "ARIYAN_GLORY_PRO")
      }.toString()
      val req = Request.Builder()
        .url("$cleanBase/setup")
        .post(payload.toRequestBody(JSON_MEDIA_TYPE))
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .header("Authorization", "Bearer $railwayToken")
        .build()
      apiClient.newCall(req).execute().use { resp ->
        val raw = resp.body?.string().orEmpty()
        if (!resp.isSuccessful) {
          return@withContext RailwaySetupStatus(
            ok = false,
            errorMessage = "Cloud setup trigger failed (HTTP ${resp.code})",
          )
        }
        val obj = JSONObject(raw)
        val pkgsArr = obj.optJSONArray("installedPackages")
        val pkgList = buildList {
          if (pkgsArr != null) {
            for (i in 0 until pkgsArr.length()) {
              pkgsArr.optString(i).takeIf { it.isNotBlank() }?.let(::add)
            }
          }
        }
        RailwaySetupStatus(
          ok = obj.optBoolean("ok", true),
          ready = obj.optBoolean("ready", false),
          phase = obj.optString("phase", "INSTALLING"),
          progress = obj.optDouble("progress", 0.2).toFloat().coerceIn(0f, 1f),
          message = obj.optString("message", "Installing Python cloud runtime modules…"),
          installedPackages = pkgList,
        )
      }
    } catch (t: Throwable) {
      RailwaySetupStatus(
        ok = false,
        errorMessage = "Cannot reach Railway runner: ${t.localizedMessage ?: "Network error"}",
      )
    }
  }

  suspend fun fetchRemoteSetupStatus(
    runnerUrl: String,
    railwayToken: String,
  ): RailwaySetupStatus = withContext(Dispatchers.IO) {
    val cleanBase = normalizeRunnerBaseUrl(runnerUrl)
    if (cleanBase.isEmpty()) {
      return@withContext RailwaySetupStatus(ok = false, errorMessage = "Invalid Railway runner URL.")
    }
    return@withContext try {
      val req = Request.Builder()
        .url("$cleanBase/setup/status")
        .get()
        .header("Accept", "application/json")
        .header("Authorization", "Bearer $railwayToken")
        .build()
      pollClient.newCall(req).execute().use { resp ->
        val raw = resp.body?.string().orEmpty()
        if (!resp.isSuccessful) {
          return@withContext RailwaySetupStatus(
            ok = false,
            errorMessage = "Setup status HTTP ${resp.code}",
          )
        }
        val obj = JSONObject(raw)
        val pkgsArr = obj.optJSONArray("installedPackages")
        val pkgList = buildList {
          if (pkgsArr != null) {
            for (i in 0 until pkgsArr.length()) {
              pkgsArr.optString(i).takeIf { it.isNotBlank() }?.let(::add)
            }
          }
        }
        RailwaySetupStatus(
          ok = obj.optBoolean("ok", true),
          ready = obj.optBoolean("ready", false),
          phase = obj.optString("phase", "INSTALLING"),
          progress = obj.optDouble("progress", 0.0).toFloat().coerceIn(0f, 1f),
          message = obj.optString("message", "Configuring cloud Python environment…"),
          installedPackages = pkgList,
          errorMessage = obj.optString("error", ""),
        )
      }
    } catch (t: Throwable) {
      RailwaySetupStatus(
        ok = false,
        errorMessage = t.localizedMessage ?: "Polling timeout",
      )
    }
  }

  suspend fun startRemoteSession(
    runnerUrl: String,
    railwayToken: String,
    sessionId: String,
    payloadBytes: ByteArray,
    secret: String,
    appKeyBytes: ByteArray?,
    nowEpochMs: Long,
    payloadFileName: String = "bundle.a9x",
    accountLines: List<String> = emptyList(),
    shieldKeyB64: String = "",
    extraArgs: List<String> = emptyList(),
    routeMode: NetworkRouteMode = NetworkRouteMode.DIRECT_ASIA,
    proxyUrl: String = "",
  ): RailwayRemoteStartResult = withContext(Dispatchers.IO) {
    val cleanBase = normalizeRunnerBaseUrl(runnerUrl)
    if (cleanBase.isEmpty()) {
      return@withContext RailwayRemoteStartResult(
        ok = false,
        errorMessage = "Server URL is missing or invalid.",
      )
    }
    val payloadB64 = Base64.encodeToString(payloadBytes, Base64.NO_WRAP)
    val appKeyB64 = if (appKeyBytes != null && appKeyBytes.isNotEmpty()) {
      Base64.encodeToString(appKeyBytes, Base64.NO_WRAP)
    } else {
      ""
    }
    val sessionIntegrityTag = if (appKeyBytes != null && appKeyBytes.size == 32) {
      val payloadSha = MessageDigest.getInstance("SHA-256").digest(payloadBytes)
        .joinToString("") { "%02x".format(it) }
      val canonical = "$sessionId|$nowEpochMs|$payloadSha|${routeMode.wireValue}".toByteArray(Charsets.UTF_8)
      Mac.getInstance("HmacSHA256").run {
        init(SecretKeySpec(appKeyBytes, "HmacSHA256"))
        doFinal(canonical).joinToString("") { "%02x".format(it) }
      }
    } else {
      ""
    }
    return@withContext try {
      val body = JSONObject().apply {
        put("sessionId", sessionId)
        put("payloadB64", payloadB64)
        put("payloadFileName", payloadFileName)
        put("secret", secret)
        if (shieldKeyB64.isNotBlank()) {
          put("shieldKeyB64", shieldKeyB64)
        }
        put("appKeyB64", appKeyB64)
        put("nowEpochMs", nowEpochMs)
        put("routeMode", routeMode.wireValue)
        if (routeMode == NetworkRouteMode.CUSTOM_PROXY && proxyUrl.isNotBlank()) {
          put("proxyUrl", proxyUrl)
        }
        if (sessionIntegrityTag.isNotBlank()) {
          put("sessionIntegrityTag", sessionIntegrityTag)
        }
        if (accountLines.isNotEmpty()) {
          put("accountLines", JSONArray(accountLines))
        }
        if (extraArgs.isNotEmpty()) {
          put("args", JSONArray(extraArgs))
        }
      }.toString()
      val req = Request.Builder()
        .url("$cleanBase/session/start")
        .post(body.toRequestBody(JSON_MEDIA_TYPE))
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .header("Authorization", "Bearer $railwayToken")
        .build()
      apiClient.newCall(req).execute().use { resp ->
        val raw = resp.body?.string().orEmpty()
        val obj = runCatching { JSONObject(raw) }.getOrNull() ?: JSONObject()
        val status = obj.optString("status", "")
        if (!resp.isSuccessful || !obj.optBoolean("ok", false)) {
          return@withContext RailwayRemoteStartResult(
            ok = false,
            sessionId = obj.optString("sessionId", sessionId),
            errorMessage = obj.optString("message", "Cloud execution failed (HTTP ${resp.code})."),
            authError = status == "AUTH_ERROR",
            expiredError = status == "EXPIRED" || status == "SESSION_FAILED",
            languageTamper = status == "LANGUAGE_TAMPER",
            updateLink = obj.optString("updateLink", "").takeIf { it.isNotBlank() },
          )
        }
        RailwayRemoteStartResult(
          ok = true,
          sessionId = obj.optString("sessionId", sessionId),
        )
      }
    } catch (t: Throwable) {
      RailwayRemoteStartResult(
        ok = false,
        errorMessage = "Cannot reach Railway cloud server: ${t.localizedMessage ?: "Network error"}",
      )
    }
  }

  suspend fun pollRemoteLogs(
    runnerUrl: String,
    railwayToken: String,
    sessionId: String,
    afterOffset: Int,
  ): RailwayLogsPage = withContext(Dispatchers.IO) {
    val cleanBase = normalizeRunnerBaseUrl(runnerUrl)
    if (cleanBase.isEmpty()) {
      return@withContext RailwayLogsPage(ok = false, errorMessage = "Missing Railway runner URL.")
    }
    return@withContext try {
      val req = Request.Builder()
        .url("$cleanBase/session/logs?sessionId=$sessionId&after=$afterOffset")
        .get()
        .header("Accept", "application/json")
        .header("Authorization", "Bearer $railwayToken")
        .build()
      pollClient.newCall(req).execute().use { resp ->
        if (!resp.isSuccessful) {
          val isTransient = resp.code in listOf(408, 429, 500, 502, 503, 504)
          return@withContext RailwayLogsPage(
            ok = false,
            errorMessage = "Log poll HTTP ${resp.code}",
            transientError = isTransient,
          )
        }
        val obj = JSONObject(resp.body?.string().orEmpty())
        val isOk = obj.optBoolean("ok", true)
        if (!isOk) {
          return@withContext RailwayLogsPage(
            ok = false,
            running = false,
            sessionMissing = true,
            transientError = false,
            errorMessage = "Remote session ended",
          )
        }
        val arr = obj.optJSONArray("lines")
        val lines = buildList {
          if (arr != null) {
            for (i in 0 until arr.length()) {
              add(arr.optString(i, ""))
            }
          }
        }
        val hasExit = obj.has("exitCode") && !obj.isNull("exitCode")
        RailwayLogsPage(
          ok = true,
          running = obj.optBoolean("running", false),
          exitCode = if (hasExit) obj.optInt("exitCode") else null,
          nextOffset = obj.optInt("nextOffset", afterOffset + lines.size),
          lines = lines,
          waitingInput = obj.optBoolean("waitingInput", false),
          waitingPrompt = obj.optString("waitingPrompt", ""),
        )
      }
    } catch (t: Throwable) {
      RailwayLogsPage(
        ok = false,
        transientError = true,
        errorMessage = t.localizedMessage ?: "Log stream error",
      )
    }
  }

  suspend fun sendRemoteStdin(
    runnerUrl: String,
    railwayToken: String,
    sessionId: String,
    command: String,
  ): Boolean = withContext(Dispatchers.IO) {
    val cleanBase = normalizeRunnerBaseUrl(runnerUrl)
    if (cleanBase.isEmpty()) return@withContext false
    return@withContext try {
      val payload = JSONObject().apply {
        put("sessionId", sessionId)
        put("input", command)
      }.toString()
      val req = Request.Builder()
        .url("$cleanBase/session/stdin")
        .post(payload.toRequestBody(JSON_MEDIA_TYPE))
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .header("Authorization", "Bearer $railwayToken")
        .build()
      pollClient.newCall(req).execute().use { it.isSuccessful }
    } catch (_: Throwable) {
      false
    }
  }

  suspend fun stopRemoteSession(
    runnerUrl: String,
    railwayToken: String,
    sessionId: String,
  ): Boolean = stopRemoteSessionWithOutcome(runnerUrl, railwayToken, sessionId).ok

  suspend fun stopRemoteSessionWithOutcome(
    runnerUrl: String,
    railwayToken: String,
    sessionId: String,
  ): RailwayStopOutcome = withContext(Dispatchers.IO) {
    val cleanBase = normalizeRunnerBaseUrl(runnerUrl)
    if (cleanBase.isEmpty()) return@withContext RailwayStopOutcome(ok = false)
    return@withContext try {
      val payload = JSONObject().apply {
        put("sessionId", sessionId)
      }.toString()
      val req = Request.Builder()
        .url("$cleanBase/session/stop")
        .post(payload.toRequestBody(JSON_MEDIA_TYPE))
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .header("Authorization", "Bearer $railwayToken")
        .build()
      pollClient.newCall(req).execute().use { resp ->
        if (!resp.isSuccessful) {
          return@withContext RailwayStopOutcome(ok = false)
        }
        val body = resp.body?.string().orEmpty()
        val obj = runCatching { JSONObject(body) }.getOrNull()
        RailwayStopOutcome(
          ok = obj?.optBoolean("ok", true) ?: true,
          stopped = obj?.optBoolean("stopped", true) ?: true,
          cleaned = obj?.optBoolean("cleaned", true) ?: true,
        )
      }
    } catch (_: Throwable) {
      RailwayStopOutcome(ok = false)
    }
  }

  suspend fun deleteRemoteAccountsOutcome(
    runnerUrl: String,
    railwayToken: String,
    sessionId: String = "",
  ): RailwayDeleteAccountsOutcome = withContext(Dispatchers.IO) {
    val cleanBase = normalizeRunnerBaseUrl(runnerUrl)
    if (cleanBase.isEmpty()) {
      return@withContext RailwayDeleteAccountsOutcome(
        ok = false,
        errorMessage = "Server URL is missing or invalid.",
      )
    }
    return@withContext try {
      val payload = JSONObject().apply {
        put("sessionId", sessionId)
      }.toString()
      val req = Request.Builder()
        .url("$cleanBase/session/delete-accounts")
        .post(payload.toRequestBody(JSON_MEDIA_TYPE))
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .header("Authorization", "Bearer $railwayToken")
        .build()
      pollClient.newCall(req).execute().use { resp ->
        val raw = resp.body?.string().orEmpty()
        if (!resp.isSuccessful) {
          return@withContext RailwayDeleteAccountsOutcome(
            ok = false,
            errorMessage = "HTTP ${resp.code}",
          )
        }
        val obj = runCatching { JSONObject(raw) }.getOrNull() ?: JSONObject()
        val arr = obj.optJSONArray("deleted")
        val deletedList = buildList {
          if (arr != null) {
            for (i in 0 until arr.length()) {
              arr.optString(i, "").takeIf { it.isNotBlank() }?.let(::add)
            }
          }
        }
        val count = obj.optInt("count", deletedList.size)
        RailwayDeleteAccountsOutcome(
          ok = obj.optBoolean("ok", true),
          deletedCount = count,
          deletedFiles = deletedList,
          errorMessage = obj.optString("error", ""),
        )
      }
    } catch (t: Throwable) {
      RailwayDeleteAccountsOutcome(
        ok = false,
        errorMessage = t.localizedMessage ?: "Network error",
      )
    }
  }

  suspend fun deleteRemoteAccounts(
    runnerUrl: String,
    railwayToken: String,
    sessionId: String = "",
  ): Boolean = deleteRemoteAccountsOutcome(runnerUrl, railwayToken, sessionId).ok
}

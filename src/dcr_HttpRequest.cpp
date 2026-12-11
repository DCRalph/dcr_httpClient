#include "dcr_HttpRequest.h"

#include "dcr_HttpConnectionPool.h"

#include <dcr_taskManager/FreeRtosRaii.h>
#include <dcr_taskManager/MutexRegistry.h>
#include <dcr_Logger.h>
#include <dcr_NetLink.h>
#include <esp_heap_caps.h>
#include <Esp.h>
#include <lwip/sockets.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <utility>

#undef LOG_TAG
#define LOG_TAG "HTTP"

// ═══════════════════════════════════════════════════════════════════
//  RAII helpers
// ═══════════════════════════════════════════════════════════════════

namespace
{
  using CompletionSignal = FreeRtosRaii::BinarySemaphore;

  bool isLwipSocket(int fd)
  {
    if (fd < 0)
      return false;
    int sockType = 0;
    socklen_t len = sizeof(sockType);
    return lwip_getsockopt(fd, SOL_SOCKET, SO_TYPE, &sockType, &len) == 0;
  }

} // anonymous namespace

// ═══════════════════════════════════════════════════════════════════
//  Constants
// ═══════════════════════════════════════════════════════════════════

namespace
{
  constexpr uint32_t LOW_INTERNAL_HEAP_THRESHOLD = 16u * 1024u;
  constexpr uint32_t LOW_INTERNAL_HEAP_RECOVERY_COOLDOWN_MS = 10ul * 60ul * 1000ul;
  constexpr uint32_t HTTP_FAILURE_DEDUPE_WINDOW_MS = 60ul * 1000ul;
  constexpr size_t HTTP_FAILURE_DEDUPE_HISTORY = 16;

  constexpr TickType_t MUTEX_WAIT_SHORT = pdMS_TO_TICKS(500);
  constexpr TickType_t MUTEX_WAIT_DEFAULT = pdMS_TO_TICKS(1000);
  constexpr TickType_t MUTEX_WAIT_REQUEST = pdMS_TO_TICKS(15000);

} // anonymous namespace

// ═══════════════════════════════════════════════════════════════════
//  Module state
// ═══════════════════════════════════════════════════════════════════

namespace HTTP
{
  static std::vector<String> s_persistentHeaders;
  static uint32_t s_lastLowInternalHeapRecoveryMs = 0;
  static String s_userAgent = "esp32-httpclient";
  static FailureLogger s_failureLogger;

  static FreeRtosRaii::Mutex &httpRequestMutex()
  {
    static FreeRtosRaii::Mutex m{FreeRtosRaii::DeferredCreate};
    return m;
  }
  static FreeRtosRaii::Mutex &httpHeadersMutex()
  {
    static FreeRtosRaii::Mutex m{FreeRtosRaii::DeferredCreate};
    return m;
  }
  static FreeRtosRaii::Mutex &httpHeapRecoveryMutex()
  {
    static FreeRtosRaii::Mutex m{FreeRtosRaii::DeferredCreate};
    return m;
  }
  static FreeRtosRaii::Mutex &httpFailureDedupMutex()
  {
    static FreeRtosRaii::Mutex m{FreeRtosRaii::DeferredCreate};
    return m;
  }

  static String s_serverEndpoint;
  static DeviceIdentityProvider s_deviceIdentityProvider;
  static ServerTimeSink s_serverTimeSink;
  static RequestObserver s_requestObserver;

  FreeRtosRaii::Mutex &requestMutex() { return httpRequestMutex(); }
  void setUserAgent(const String &userAgent) { s_userAgent = userAgent; }
  String userAgent() { return s_userAgent; }
  void setFailureLogger(FailureLogger logger) { s_failureLogger = std::move(logger); }
  void setServerEndpoint(const String &baseUrl) { s_serverEndpoint = baseUrl; }
  void setDeviceIdentityProvider(DeviceIdentityProvider provider) { s_deviceIdentityProvider = std::move(provider); }
  void setServerTimeSink(ServerTimeSink sink) { s_serverTimeSink = std::move(sink); }
  void setRequestObserver(RequestObserver observer) { s_requestObserver = std::move(observer); }
} // namespace HTTP

// ═══════════════════════════════════════════════════════════════════
//  Header helpers
// ═══════════════════════════════════════════════════════════════════

namespace
{
  void parseHeaderLines(const String &raw, std::vector<String> &dest)
  {
    if (raw.length() == 0)
      return;

    int start = 0;
    while (true)
    {
      const int end = raw.indexOf('\n', start);
      String line = (end >= 0) ? raw.substring(start, end)
                               : raw.substring(start);
      line.trim();
      if (line.length() > 0 && line.indexOf(':') >= 0)
        dest.push_back(std::move(line));
      if (end < 0)
        break;
      start = end + 1;
    }
  }

  int findHeaderByKey(const std::vector<String> &headers, const String &key)
  {
    for (size_t i = 0; i < headers.size(); ++i)
    {
      const int sep = headers[i].indexOf(':');
      if (sep < 0)
        continue;

      String existing = headers[i].substring(0, sep);
      existing.trim();
      if (existing.equalsIgnoreCase(key))
        return static_cast<int>(i);
    }
    return -1;
  }

  void upsertHeader(std::vector<String> &headers,
                    const String &key, const String &value)
  {
    String line = key + ": " + value;
    const int idx = findHeaderByKey(headers, key);
    if (idx >= 0)
      headers[idx] = std::move(line);
    else
      headers.push_back(std::move(line));
  }

  void applyDeviceIdentityHeaders(std::vector<String> &headers)
  {
    if (HTTP::s_deviceIdentityProvider)
      HTTP::s_deviceIdentityProvider(headers);
  }

  void applyHeadersToClient(HTTPClient &client,
                            const std::vector<String> &headers)
  {
    for (const auto &h : headers)
    {
      const int sep = h.indexOf(':');
      if (sep < 0)
        continue;
      String key = h.substring(0, sep);
      String val = h.substring(sep + 1);
      key.trim();
      val.trim();
      client.addHeader(key, val);
    }
  }

  String joinHeaders(const std::vector<String> &headers)
  {
    String result;
    for (const auto &h : headers)
    {
      result += h;
      result += '\n';
    }
    return result;
  }

  /// Build a merged header set: persistent + additional + device identity.
  std::vector<String> buildMergedHeaders(const String &additionalHeaders)
  {
    std::vector<String> merged;

    if (auto lock = FreeRtosRaii::tryLock(HTTP::httpHeadersMutex(), MUTEX_WAIT_SHORT))
      merged = HTTP::s_persistentHeaders;
    else
      debugW("buildMergedHeaders: headers mutex busy; request omits persistent headers");

    parseHeaderLines(additionalHeaders, merged);
    applyDeviceIdentityHeaders(merged);
    return merged;
  }

} // anonymous namespace

// ═══════════════════════════════════════════════════════════════════
//  Failure log deduplication
// ═══════════════════════════════════════════════════════════════════

namespace
{

  struct FailureDedupEntry
  {
    String signature;
    uint32_t lastLoggedMs = 0;
  };

  std::vector<FailureDedupEntry> s_recentFailures;

  String classifyFailureCategory(int statusCode, const String &error)
  {
    String lowered = error;
    lowered.toLowerCase();

    if (lowered.indexOf("failed to acquire") >= 0 ||
        lowered.indexOf("no network connection") >= 0 ||
        lowered.indexOf("queue full") >= 0)
      return "local";

    if (statusCode <= 0)
    {
      if (lowered.indexOf("dns") >= 0 || lowered.indexOf("hostbyname") >= 0)
        return "dns";
      if (lowered.indexOf("timeout") >= 0 || lowered.indexOf("timed out") >= 0)
        return "timeout";
      return "transport";
    }

    if (statusCode >= 500)
      return "server";
    if (statusCode >= 400)
      return "client";

    return "other";
  }

  String extractEndpointPath(const String &url)
  {
    const String base = HTTP::s_serverEndpoint;
    if (url.startsWith(base))
      return url.substring(base.length());

    const int scheme = url.indexOf("://");
    const int slash = url.indexOf('/', scheme >= 0 ? scheme + 3 : 0);
    return (slash >= 0) ? url.substring(slash + 1) : url;
  }

  String buildFailureSignature(const char *method, const String &url,
                               int statusCode, const String &error)
  {
    return String(method) + "|" +
           extractEndpointPath(url) + "|" +
           classifyFailureCategory(statusCode, error);
  }

  /// Returns true if this failure should be logged (not a duplicate).
  bool shouldLogFailure(const String &signature, uint32_t nowMs)
  {
    auto lock = FreeRtosRaii::tryLock(HTTP::httpFailureDedupMutex(), MUTEX_WAIT_SHORT);
    if (!lock)
      return true; // If we cannot acquire the lock, err on the side of logging.

    for (auto &entry : s_recentFailures)
    {
      if (entry.signature != signature)
        continue;

      const uint32_t elapsed = nowMs - entry.lastLoggedMs;
      if (elapsed < HTTP_FAILURE_DEDUPE_WINDOW_MS)
      {
        return false;
      }

      entry.lastLoggedMs = nowMs;
      return true;
    }

    // New signature: record it.
    if (s_recentFailures.size() >= HTTP_FAILURE_DEDUPE_HISTORY)
      s_recentFailures.erase(s_recentFailures.begin());

    s_recentFailures.push_back({signature, nowMs});
    return true;
  }

} // anonymous namespace

// ═══════════════════════════════════════════════════════════════════
//  Diagnostics and logging
// ═══════════════════════════════════════════════════════════════════

namespace
{

  struct WiFiRequestTrace
  {
    const char *failureStage = "not-started";
    unsigned long beginMs = 0;
    unsigned long requestMs = 0;
    bool reused = false;
    bool retried = false;
    // Set when the request failed inside connect(); see captureConnectFailure().
    bool connectFailed = false;
    int tlsError = 0;
    String tlsMessage;
  };

  /// Records the TLS client's error after HTTPClient failed to connect. Call
  /// before the client is torn down; lastError() survives stop() but not
  /// deletion.
  void captureConnectFailure(WiFiClientSecure &client, WiFiRequestTrace &trace)
  {
    trace.connectFailed = true;
    char buf[80] = {};
    trace.tlsError = client.lastError(buf, sizeof(buf));
    trace.tlsMessage = buf;
  }

  // HTTPClient calls every connect() failure -1 "connection refused". A TLS
  // code of -1 means the TCP connect or the handshake timed out.
  String transportErrorText(int code, const WiFiRequestTrace &trace)
  {
    String text = "HTTP error code: " + String(code) + " (";
    if (code != HTTPC_ERROR_CONNECTION_REFUSED)
      text += HTTPClient::errorToString(code);
    else if (trace.tlsError < -1)
      text += "TLS handshake failed: " + trace.tlsMessage;
    else
      text += "connect failed or timed out";
    return text + ")";
  }

  struct HeapSnapshot
  {
    uint32_t freeHeap;
    uint32_t maxAllocHeap;
    uint32_t internalLargestBlock;
    wl_status_t wifiStatus;
    int rssi;
  };

  HeapSnapshot captureHeapSnapshot()
  {
    const wl_status_t status = WiFi.status();
    return {
        .freeHeap = ESP.getFreeHeap(),
        .maxAllocHeap = ESP.getMaxAllocHeap(),
        .internalLargestBlock = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL),
        .wifiStatus = status,
        .rssi = (status == WL_CONNECTED) ? WiFi.RSSI() : 0,
    };
  }

  void scheduleLowHeapRecovery(uint32_t internalLargestBlock)
  {
    if (internalLargestBlock >= LOW_INTERNAL_HEAP_THRESHOLD)
      return;

    // Guard with a dedicated mutex so multiple tasks don't race on the
    // cooldown timestamp.
    auto lock = FreeRtosRaii::tryLock(HTTP::httpHeapRecoveryMutex(), MUTEX_WAIT_SHORT);
    if (!lock)
      return;

    const uint32_t nowMs = millis();
    if (HTTP::s_lastLowInternalHeapRecoveryMs != 0)
    {
      const uint32_t elapsed = nowMs - HTTP::s_lastLowInternalHeapRecoveryMs;
      if (elapsed < LOW_INTERNAL_HEAP_RECOVERY_COOLDOWN_MS)
        return;
    }

    HTTP::s_lastLowInternalHeapRecoveryMs = nowMs;

    debugW("Internal heap largest block low (%u B); freeing pool TLS context",
           internalLargestBlock);

    // WiFi stays up: a reconnect frees little and drops every other client.
    // Pool access needs httpRequestMutex(); if it is busy, the next failed
    // request tears the connection down on its own.
    if (auto requestLock = FreeRtosRaii::tryLock(HTTP::httpRequestMutex(),
                                                 MUTEX_WAIT_DEFAULT))
      HTTP::connectionPool.invalidate();
    else
      debugW("Skipping pool invalidate during recovery; request mutex busy");
  }

  void logRequestError(const char *method, const String &url,
                       unsigned long ms, int code, const String &err,
                       const String &reqBody, const String &resBody,
                       const WiFiRequestTrace *trace = nullptr)
  {
    const auto snap = captureHeapSnapshot();

    debugE("%s %s failed after %lums | Code: %d | %s",
           method, url.c_str(), ms, code, err.c_str());

    if (trace)
      debugE("WiFi stages | begin: %lums | request: %lums",
             trace->beginMs, trace->requestMs);

    debugE("Diagnostics | Free heap: %u | Largest block: %u | "
           "Internal largest: %u | WiFi: %d | RSSI: %d",
           snap.freeHeap, snap.maxAllocHeap, snap.internalLargestBlock,
           static_cast<int>(snap.wifiStatus), snap.rssi);

    scheduleLowHeapRecovery(snap.internalLargestBlock);

    if (reqBody.length() > 0)
      debugE("Request body (%d B): %s", reqBody.length(), reqBody.c_str());
    if (resBody.length() > 0)
      debugE("Response body (%d B): %s", resBody.length(), resBody.c_str());
    else
      debugE("Response body: <empty>");
  }

  void logRequestSuccess(const char *method, const String &url,
                         unsigned long ms, int code)
  {
    debugD("%s %s completed in %lums | Code: %d",
           method, url.c_str(), ms, code);
  }

  void logRequestVerbose(const char *method,
                         const std::vector<String> &reqHeaders,
                         const String &reqBody,
                         const String &resHeaders,
                         const String &resBody)
  {
    if (!reqHeaders.empty())
    {
      debugV("Request headers:");
      for (const auto &h : reqHeaders)
        debugV("  %s", h.c_str());
    }
    if (reqBody.length() > 0)
      debugV("Request body (%d B):\n%s", reqBody.length(), reqBody.c_str());
    if (resHeaders.length() > 0)
      debugV("Response headers:\n%s", resHeaders.c_str());
    if (resBody.length() > 0)
      debugV("Response body (%d B):\n%s", resBody.length(), resBody.c_str());
  }

  constexpr uint32_t CONNECT_PROBE_TIMEOUT_MS = 3000;

  /// Host and port of an http(s) URL; port defaults by scheme.
  void parseHostPort(const String &url, String &host, uint16_t &port)
  {
    const bool https = url.startsWith("https://");
    const int start = url.indexOf("://") + 3;
    int end = url.indexOf('/', start);
    if (end < 0)
      end = url.length();
    host = url.substring(start, end);
    port = https ? 443 : 80;
    const int colon = host.indexOf(':');
    if (colon >= 0)
    {
      port = static_cast<uint16_t>(host.substring(colon + 1).toInt());
      host = host.substring(0, colon);
    }
  }

  const char *classifyTcpErrno(int err)
  {
    switch (err)
    {
    case 0:
      return "tcp-ok";
    case ECONNREFUSED:
    case ECONNRESET:
      return "tcp-refused";
    case EHOSTUNREACH:
    case ENETUNREACH:
      return "tcp-unreachable";
    case ETIMEDOUT:
      return "tcp-timeout";
    default:
      return "tcp-error";
    }
  }

  /// Resolves the host and opens (then closes) a plain TCP connection to it,
  /// to say which step a failed connect() broke at. Runs without the request
  /// mutex and uses its own lwip socket; takes up to DNS time plus
  /// CONNECT_PROBE_TIMEOUT_MS.
  void probeConnect(const String &url, HTTP::ConnectDiagnosis &diag)
  {
    String host;
    uint16_t port = 0;
    parseHostPort(url, host, port);

    IPAddress ip;
    const uint32_t t0 = millis();
    const bool resolved = WiFi.hostByName(host.c_str(), ip) == 1;
    diag.dnsMs = millis() - t0;
    if (!resolved)
    {
      diag.probe = "dns-failed";
      return;
    }
    diag.ip = ip.toString();

    const int fd = lwip_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0)
    {
      diag.tcpErrno = errno;
      diag.probe = "tcp-error";
      return;
    }
    lwip_fcntl(fd, F_SETFL, lwip_fcntl(fd, F_GETFL, 0) | O_NONBLOCK);

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = static_cast<uint32_t>(ip);

    const uint32_t t1 = millis();
    int err = 0;
    if (lwip_connect(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0)
    {
      err = errno;
      if (err == EINPROGRESS)
      {
        fd_set wset;
        FD_ZERO(&wset);
        FD_SET(fd, &wset);
        timeval tv{};
        tv.tv_sec = CONNECT_PROBE_TIMEOUT_MS / 1000;
        tv.tv_usec = (CONNECT_PROBE_TIMEOUT_MS % 1000) * 1000;
        const int ready = lwip_select(fd + 1, nullptr, &wset, nullptr, &tv);
        if (ready == 0)
          err = ETIMEDOUT;
        else if (ready < 0)
          err = errno;
        else
        {
          socklen_t len = sizeof(err);
          if (lwip_getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0)
            err = errno;
        }
      }
    }
    diag.tcpMs = millis() - t1;
    diag.tcpErrno = err;
    diag.probe = classifyTcpErrno(err);
    lwip_close(fd);
  }

  /// Hands a failure to the application's FailureLogger, deduplicated. When
  /// the request failed inside connect(), probes DNS and TCP first, so the
  /// probe runs at most as often as failures are logged.
  void queueFailureLog(const char *method, const String &url, int timeoutMs,
                       const HTTP::HttpResponse &response, uint32_t durationMs,
                       const char *stage, bool pooled,
                       const WiFiRequestTrace &trace, bool logErrors)
  {
    if (!logErrors)
      return;
    if (!HTTP::s_failureLogger)
      return;

    const String sig = buildFailureSignature(method, url, response.statusCode,
                                             response.error);
    if (!shouldLogFailure(sig, millis()))
      return;

    HTTP::ConnectDiagnosis diag;
    if (trace.connectFailed)
    {
      diag.ran = true;
      diag.tlsError = trace.tlsError;
      diag.tlsMessage = trace.tlsMessage;
      probeConnect(url, diag);
    }

    const HTTP::FailureInfo info{
        .statusCode = response.statusCode,
        .method = method,
        .url = url,
        .error = response.error,
        .response = response.payload,
        .timeoutMs = timeoutMs,
        .durationMs = durationMs,
        .stage = stage,
        .pooled = pooled,
        .reused = trace.reused,
        .retried = trace.retried,
        .connect = diag,
    };
    HTTP::s_failureLogger(info, LoggerInternal::GetLatestLogs());
  }

  // WiFi.status() stays WL_CONNECTED after an AUTH_EXPIRE deauth; NetLink
  // tracks GOT_IP / STA_DISCONNECTED and is the only reliable link signal.
  bool isWiFiAvailable()
  {
    return netLink.isConnected();
  }

  // RFC 7231 IMF-fixdate, e.g. "Tue, 09 Sep 2026 23:12:07 GMT". UTC by definition.
  bool parseHttpDate(const String &value, uint32_t &epoch)
  {
    char mon[4] = {0};
    int day = 0, year = 0, hour = 0, min = 0, sec = 0;
    if (sscanf(value.c_str(), "%*3s, %d %3s %d %d:%d:%d",
               &day, mon, &year, &hour, &min, &sec) != 6)
      return false;

    static const char *const kMonths = "JanFebMarAprMayJunJulAugSepOctNovDec";
    const char *p = strstr(kMonths, mon);
    if (!p || (p - kMonths) % 3 != 0 || year < 2024)
      return false;
    const int month = static_cast<int>(p - kMonths) / 3 + 1;

    // Days from civil (Hinnant), proleptic Gregorian.
    const int y = year - (month <= 2 ? 1 : 0);
    const int era = y / 400;
    const int yoe = y - era * 400;
    const int doy = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1;
    const int doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    const int64_t days = static_cast<int64_t>(era) * 146097 + doe - 719468;
    epoch = static_cast<uint32_t>(days * 86400 + hour * 3600 + min * 60 + sec);
    return true;
  }

  // Failures worth one retry on a fresh socket. Connect and send failures never
  // reached the server, so any method is safe; a silent read timeout may have,
  // so only GET/HEAD. lwIP's 3 s initial RTO makes one lost SYN cost a budget.
  bool retriableOnFreshConnection(const char *method, int code)
  {
    switch (code)
    {
    case HTTPC_ERROR_CONNECTION_REFUSED:
    case HTTPC_ERROR_SEND_HEADER_FAILED:
    case HTTPC_ERROR_SEND_PAYLOAD_FAILED:
      return true;
    case HTTPC_ERROR_CONNECTION_LOST:
    case HTTPC_ERROR_READ_TIMEOUT:
      return strcmp(method, "GET") == 0 || strcmp(method, "HEAD") == 0;
    default:
      return false;
    }
  }

} // anonymous namespace

// ═══════════════════════════════════════════════════════════════════
//  WiFi transport
// ═══════════════════════════════════════════════════════════════════

namespace
{
  String extractResponseHeaders(HTTPClient &client)
  {
    String out;
    for (int i = 0; i < client.headers(); ++i)
    {
      out += client.headerName(i);
      out += ": ";
      out += client.header(i);
      out += '\n';
    }
    return out;
  }

  /// Returns true if this URL targets the primary API and can use the
  /// connection pool. Other hosts (e.g. OTA, stress test endpoints)
  /// fall back to one-shot connections.
  bool isPoolableUrl(const String &url)
  {
    return !HTTP::s_serverEndpoint.isEmpty() && url.startsWith(HTTP::s_serverEndpoint);
  }

  /// One attempt over the persistent connection pool.
  /// The caller must hold HTTP::httpRequestMutex().
  HTTP::HttpResponse executePooledAttempt(
      const char *method,
      const String &url,
      std::function<int(HTTPClient *)> requestFn,
      int timeoutMs,
      const String &requestBody,
      const std::vector<String> &headers,
      WiFiRequestTrace &trace)
  {
    HTTP::HttpResponse response;
    bool invalidated = false;

    WiFiClientSecure *client = HTTP::connectionPool.acquireClient();
    HTTPClient *http = HTTP::connectionPool.acquireHttp();
    if (!client || !http)
    {
      response.error = "Connection pool allocation failed";
      return response;
    }

    static const char *kCollectHeaders[] = {"Date"};
    http->collectHeaders(kCollectHeaders, 1);

    http->setTimeout(timeoutMs > 65535 ? (uint16_t)65535 : (uint16_t)timeoutMs);
    // setTimeout bounds reads only. Without these the caller's budget does not
    // cover DNS, connect or handshake, so a 10 s request can block for 30 s+.
    // The pool caches the client, so the handshake timeout is set per request
    // rather than once at allocation.
    http->setConnectTimeout(timeoutMs);
    client->setHandshakeTimeout(timeoutMs > 0 ? (uint32_t)((timeoutMs + 999) / 1000) : 30);

    trace.failureStage = "http-begin";
    const unsigned long t0 = millis();
    const bool begun = http->begin(*client, url);
    trace.beginMs = millis() - t0;

    if (!begun)
    {
      response.error = "HTTP begin() failed";
      HTTP::connectionPool.invalidate();
      invalidated = true;
      return response;
    }

    applyHeadersToClient(*http, headers);

    trace.failureStage = "http-request";
    const unsigned long t1 = millis();
    response.statusCode = requestFn(http);
    trace.requestMs = millis() - t1;

    if (response.statusCode > 0)
    {
      response.payload = http->getString();
      response.success = (response.statusCode >= 200 && response.statusCode < 300);

      if (!response.success)
      {
        trace.failureStage = "http-status";
        response.error = HTTP::formatHttpError(response.statusCode,
                                               response.payload);
      }
      else
      {
        trace.failureStage = "completed";
      }

      if (HTTP::s_serverTimeSink)
      {
        uint32_t epoch = 0;
        if (parseHttpDate(http->header("Date"), epoch))
          HTTP::s_serverTimeSink(epoch);
      }
    }
    else
    {
      if (response.statusCode == HTTPC_ERROR_CONNECTION_REFUSED)
        captureConnectFailure(*client, trace);
      response.error = transportErrorText(response.statusCode, trace);
      // Negative status means transport failure; tear down so next
      // request gets a fresh TLS handshake.
      HTTP::connectionPool.invalidate();
      invalidated = true;
    }

    const String resHeaders = (response.statusCode > 0 && !invalidated)
                                  ? extractResponseHeaders(*http)
                                  : String();
    logRequestVerbose(method, headers, requestBody, resHeaders,
                      response.payload);
    debugV("Pooled request %s %s | begin: %lums | request: %lums",
           method, url.c_str(), trace.beginMs, trace.requestMs);

    if (response.success && !invalidated && !client->connected())
    {
      const int contentLen = http->getSize(); // -1 when close-delimited/unknown
      const bool truncated =
          (contentLen >= 0 && response.payload.length() < (size_t)contentLen);
      HTTP::connectionPool.invalidate();
      invalidated = true;
      if (truncated)
      {
        trace.failureStage = "http-closed";
        response.success = false;
        response.error = "HTTP connection closed mid-read (truncated body)";
      }
    }

    if (response.success && !invalidated)
      HTTP::connectionPool.markUsed();

    if (!invalidated)
      http->end();

    return response;
  }

  /// Pooled request with one retry on a fresh socket. A reused keep-alive
  /// connection can be dead without the client knowing (NAT mapping expired,
  /// peer FIN without close_notify); a fresh one can lose its SYN or handshake.
  HTTP::HttpResponse executePooledRequest(
      const char *method,
      const String &url,
      std::function<int(HTTPClient *)> requestFn,
      int timeoutMs,
      const String &requestBody,
      const std::vector<String> &headers,
      WiFiRequestTrace &trace)
  {
    HTTP::HttpResponse response;
    for (int attempt = 0; attempt < 2; ++attempt)
    {
      const bool reused = HTTP::connectionPool.isConnected();
      trace.reused = reused;
      trace.retried = attempt > 0;
      response = executePooledAttempt(method, url, requestFn, timeoutMs,
                                      requestBody, headers, trace);
      const bool connectFailed = response.statusCode == HTTPC_ERROR_CONNECTION_REFUSED;
      if (response.statusCode > 0 || !(reused || connectFailed) ||
          !retriableOnFreshConnection(method, response.statusCode))
        break;
      debugW("%s %s failed on a %s connection (%d); retrying on a fresh one",
             method, url.c_str(), reused ? "reused" : "new", response.statusCode);
    }
    return response;
  }

  /// Execute a one-shot HTTP request (non-pooled). Used for URLs that
  /// are not the primary API server.
  HTTP::HttpResponse executeOneShotRequest(
      const char *method,
      const String &url,
      std::function<int(HTTPClient *)> requestFn,
      int timeoutMs,
      const String &requestBody,
      const std::vector<String> &headers,
      WiFiRequestTrace &trace)
  {
    HTTP::HttpResponse response;
    // Clients must outlive http: ~HTTPClient calls _client->stop(), and on a
    // destroyed Arduino 3+ NetworkClient that double-frees its shared_ptrs.
    WiFiClientSecure httpsClient;
    WiFiClient tcpClient;
    HTTPClient http;

    http.setUserAgent(HTTP::userAgent());
    http.setTimeout(timeoutMs > 65535 ? (uint16_t)65535 : (uint16_t)timeoutMs);
    http.setConnectTimeout(timeoutMs);

    const bool https = HTTP::isHttpsUrl(url);

    // TODO(security): Replace setInsecure() with setCACert() using the server's
    // root CA to enable proper TLS verification. Left insecure for now because no
    // CA bundle is provisioned; enabling with a wrong/empty cert bricks all
    // connectivity.
    if (https)
    {
      httpsClient.setInsecure();
      const uint32_t handshakeSecs =
          timeoutMs > 0 ? (uint32_t)((timeoutMs + 999) / 1000) : 30;
      httpsClient.setHandshakeTimeout(handshakeSecs);
    }

    trace.failureStage = "http-begin";
    const unsigned long t0 = millis();
    const bool begun = https ? http.begin(httpsClient, url)
                             : http.begin(tcpClient, url);
    trace.beginMs = millis() - t0;

    if (!begun)
    {
      response.error = "HTTP begin() failed";
      return response;
    }

    applyHeadersToClient(http, headers);

    trace.failureStage = "http-request";
    const unsigned long t1 = millis();
    response.statusCode = requestFn(&http);
    trace.requestMs = millis() - t1;

    if (response.statusCode > 0)
    {
      response.payload = http.getString();
      response.success = (response.statusCode >= 200 && response.statusCode < 300);

      if (!response.success)
      {
        trace.failureStage = "http-status";
        response.error = HTTP::formatHttpError(response.statusCode,
                                               response.payload);
      }
      else
      {
        trace.failureStage = "completed";
      }
    }
    else
    {
      if (response.statusCode == HTTPC_ERROR_CONNECTION_REFUSED)
      {
        if (https)
          captureConnectFailure(httpsClient, trace);
        else
          trace.connectFailed = true; // plain TCP: the probe alone explains it
      }
      response.error = transportErrorText(response.statusCode, trace);
    }

    const String resHeaders = (response.statusCode > 0)
                                  ? extractResponseHeaders(http)
                                  : String();
    logRequestVerbose(method, headers, requestBody, resHeaders,
                      response.payload);
    debugV("WiFi stages for %s %s | begin: %lums | request: %lums",
           method, url.c_str(), trace.beginMs, trace.requestMs);

    if (https)
    {
      const int fd = httpsClient.fd();
      (void)httpsClient.socket(); // intentional side-effect: assign -1
      http.end();
      if (fd >= 0 && isLwipSocket(fd))
        lwip_close(fd);
    }
    else
    {
      http.end();
    }
    return response;
  }

} // anonymous namespace


// ═══════════════════════════════════════════════════════════════════
//  Core request orchestrator
// ═══════════════════════════════════════════════════════════════════

namespace HTTP
{
  namespace
  {

    HttpResponse orchestrateRequest(
        const char *method,
        const String &url,
        std::function<int(HTTPClient *)> wifiFn,
        int timeoutMs,
        const String &requestBody,
        bool logErrors,
        const String &additionalHeaders)
    {
      HttpResponse response;
      const unsigned long startMs = millis();
      const auto allHeaders = buildMergedHeaders(additionalHeaders);
      WiFiRequestTrace trace;
      const bool pooled = isPoolableUrl(url);

      const auto notifyObserver = [&](const char *stage)
      {
        if (!HTTP::s_requestObserver)
          return;
        RequestEvent ev{};
        ev.method = method;
        ev.url = url.c_str();
        ev.statusCode = response.statusCode;
        ev.durationMs = millis() - startMs;
        ev.beginMs = trace.beginMs;
        ev.requestMs = trace.requestMs;
        ev.stage = stage;
        ev.pooled = pooled;
        ev.reused = trace.reused;
        ev.retried = trace.retried;
        ev.payloadBytes = response.payload.length();
        HTTP::s_requestObserver(ev);
      };

      if (!isWiFiAvailable())
      {
        response.error = "No network connection";
        const unsigned long dur = millis() - startMs;
        if (logErrors)
          logRequestError(method, url, dur, -1, response.error,
                          requestBody, "");
        queueFailureLog(method, url, timeoutMs, response, dur, "no-network",
                        pooled, trace, logErrors);
        notifyObserver("no-network");
        return response;
      }

      // The request mutex is held only for the duration of the actual
      // request. Diagnostic logging and failure-queue work below run
      // without it, so a slow log path can't stall the next request and
      // so scheduleLowHeapRecovery (which itself takes the request mutex
      // to invalidate the pool) doesn't recurse into a held lock.
      {
        auto lock = FreeRtosRaii::tryLock(HTTP::httpRequestMutex(), MUTEX_WAIT_REQUEST);
        if (!lock)
        {
          response.error = "Failed to acquire HTTP request mutex";
          const unsigned long dur = millis() - startMs;
          if (logErrors)
            logRequestError(method, url, dur, -1, response.error,
                            requestBody, "");
          queueFailureLog(method, url, timeoutMs, response, dur, "mutex",
                          pooled, trace, logErrors);
          notifyObserver("mutex");
          return response;
        }

        if (pooled)
        {
          response = executePooledRequest(method, url, wifiFn, timeoutMs,
                                        requestBody, allHeaders, trace);
        }
        else
        {
          response = executeOneShotRequest(method, url, wifiFn, timeoutMs,
                                           requestBody, allHeaders, trace);
        }
      }
      // HTTP::httpRequestMutex() released here as `lock` goes out of scope.

      const unsigned long dur = millis() - startMs;
      const bool isError = !response.success;

      if (isError)
      {
        if (logErrors)
          logRequestError(method, url, dur, response.statusCode,
                          response.error, requestBody, response.payload,
                          &trace);
        queueFailureLog(method, url, timeoutMs, response, dur,
                        trace.failureStage, pooled, trace, logErrors);
      }
      else
      {
        logRequestSuccess(method, url, dur, response.statusCode);
      }

      notifyObserver(trace.failureStage);
      return response;
    }

  } // anonymous namespace

  // ═══════════════════════════════════════════════════════════════
  //  Public API
  // ═══════════════════════════════════════════════════════════════

  void init()
  {
    HTTP::httpRequestMutex().ensureCreated();
    HTTP::httpHeadersMutex().ensureCreated();
    HTTP::httpHeapRecoveryMutex().ensureCreated();
    HTTP::httpFailureDedupMutex().ensureCreated();

    RtosUtils::registerMutex(HTTP::httpRequestMutex(), "http.request");
    RtosUtils::registerMutex(HTTP::httpHeadersMutex(), "http.headers");
    RtosUtils::registerMutex(HTTP::httpHeapRecoveryMutex(), "http.heapRecovery");
    RtosUtils::registerMutex(HTTP::httpFailureDedupMutex(), "http.failureDedup");

    if (auto lock = FreeRtosRaii::tryLock(HTTP::httpHeadersMutex()))
      s_persistentHeaders.clear();

    if (auto lock = FreeRtosRaii::tryLock(HTTP::httpFailureDedupMutex()))
    {
      s_recentFailures.clear();
      s_recentFailures.reserve(HTTP_FAILURE_DEDUPE_HISTORY);
    }
  }

  bool isHttpsUrl(const String &url) { return url.startsWith("https://"); }

  String formatHttpError(int statusCode, const String &response)
  {
    String err = "HTTP Error " + String(statusCode);
    if (response.length() > 0)
    {
      err += ": ";
      err += response;
    }
    return err;
  }

  // ── Persistent header management ───────────────────────────

  void addCustomHeaders(const String &headers)
  {
    if (auto lock = FreeRtosRaii::tryLock(HTTP::httpHeadersMutex()))
      parseHeaderLines(headers, s_persistentHeaders);
  }

  String getCustomHeaders()
  {
    String out;
    if (auto lock = FreeRtosRaii::tryLock(HTTP::httpHeadersMutex()))
    {
      for (const auto &h : s_persistentHeaders)
      {
        out += h;
        out += '\n';
      }
    }
    return out;
  }

  int getHeadersCount()
  {
    if (auto lock = FreeRtosRaii::tryLock(HTTP::httpHeadersMutex()))
      return static_cast<int>(s_persistentHeaders.size());
    return 0;
  }

  void clearCustomHeaders()
  {
    if (auto lock = FreeRtosRaii::tryLock(HTTP::httpHeadersMutex()))
      s_persistentHeaders.clear();
  }

  void appendDeviceIdentityHeaders(String &headers)
  {
    std::vector<String> parsed;
    parseHeaderLines(headers, parsed);
    applyDeviceIdentityHeaders(parsed);
    headers = joinHeaders(parsed);
    if (headers.endsWith("\n"))
      headers.remove(headers.length() - 1);
  }

  void addDeviceIdentityHeaders(HTTPClient &client)
  {
    if (!HTTP::s_deviceIdentityProvider)
      return;
    std::vector<String> headers;
    HTTP::s_deviceIdentityProvider(headers);
    applyHeadersToClient(client, headers);
  }

  HttpResponse get(const String &url, const String &headers,
                   int timeoutMs, bool logErrors)
  {
    return orchestrateRequest(
        "GET", url,
        [](HTTPClient *c)
        { return c ? c->GET() : -1; },
        timeoutMs, "", logErrors, headers);
  }

  HttpResponse post(const String &url, const String &payload,
                    const String &contentType, const String &headers,
                    int timeoutMs, bool logErrors)
  {
    String allH = "Content-Type: " + contentType;
    if (headers.length() > 0)
    {
      allH += '\n';
      allH += headers;
    }

    String payloadCopy = payload;
    return orchestrateRequest(
        "POST", url,
        [body = std::move(payloadCopy)](HTTPClient *c)
        {
          return c ? c->POST((uint8_t *)body.c_str(), body.length()) : -1;
        },
        timeoutMs, payload, logErrors, allH);
  }

  HttpResponse postBinary(const String &url, const uint8_t *data,
                          size_t length, const String &contentType,
                          const String &headers, int timeoutMs,
                          bool logErrors)
  {
    String allH = "Content-Type: " + contentType;
    if (headers.length() > 0)
    {
      allH += '\n';
      allH += headers;
    }

    const String bodyDesc = "[Binary data: " + String(length) + " bytes]";

    return orchestrateRequest(
        "POST", url,
        [data, length](HTTPClient *c)
        {
          return c ? c->POST(const_cast<uint8_t *>(data), length) : -1;
        },
        timeoutMs, bodyDesc, logErrors, allH);
  }

  HttpResponse put(const String &url, const String &payload,
                   const String &contentType, const String &headers,
                   int timeoutMs, bool logErrors)
  {
    String allH = "Content-Type: " + contentType;
    if (headers.length() > 0)
    {
      allH += '\n';
      allH += headers;
    }

    String payloadCopy = payload;
    return orchestrateRequest(
        "PUT", url,
        [body = std::move(payloadCopy)](HTTPClient *c)
        {
          return c ? c->PUT((uint8_t *)body.c_str(), body.length()) : -1;
        },
        timeoutMs, payload, logErrors, allH);
  }

  HttpResponse del(const String &url, const String &headers,
                   int timeoutMs, bool logErrors)
  {
    return orchestrateRequest(
        "DELETE", url,
        [](HTTPClient *c)
        {
          return c ? c->sendRequest("DELETE") : -1;
        },
        timeoutMs, "", logErrors, headers);
  }

  HttpResponse performHttpRequest(
      const char *method, const String &url,
      std::function<int(HTTPClient *)> requestFn, int timeoutMs,
      const String &requestBody, bool logErrors,
      const String &additionalHeaders)
  {
    return orchestrateRequest(method, url, std::move(requestFn), timeoutMs,
                              requestBody, logErrors, additionalHeaders);
  }

  // ── URL encoding ───────────────────────────────────────────

  String urlEncode(const String &s)
  {
    static constexpr auto isUnreserved = [](char c) -> bool
    {
      return (c >= '0' && c <= '9') ||
             (c >= 'a' && c <= 'z') ||
             (c >= 'A' && c <= 'Z') ||
             c == '-' || c == '_' || c == '.' ||
             c == '!' || c == '~' || c == '*' ||
             c == '\'' || c == '(' || c == ')';
    };

    String out;
    out.reserve(s.length() * 2);

    for (size_t i = 0; i < s.length(); ++i)
    {
      const char c = s.charAt(i);
      if (isUnreserved(c))
      {
        out += c;
      }
      else
      {
        const auto hi = static_cast<uint8_t>(c) >> 4;
        const auto lo = static_cast<uint8_t>(c) & 0x0Fu;
        out += '%';
        out += static_cast<char>(hi <= 9 ? '0' + hi : 'a' + hi - 10);
        out += static_cast<char>(lo <= 9 ? '0' + lo : 'a' + lo - 10);
      }
    }
    return out;
  }

} // namespace HTTP

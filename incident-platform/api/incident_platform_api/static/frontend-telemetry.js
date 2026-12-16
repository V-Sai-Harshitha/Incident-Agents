(function (root, factory) {
  'use strict';
  var sdk = factory(root);
  if (typeof module === 'object' && module.exports) module.exports = sdk;
  else root.FrontendTelemetry = sdk;
}(typeof window !== 'undefined' ? window : globalThis, function (root) {
  'use strict';

  var defaults = {
    endpoint: '/api/telemetry/frontend',
    application: null,
    environment: null,
    release: null,
    enabled: true,
    sampleRate: 1,
    captureErrors: true,
    captureFetch: true,
    capturePerformance: true,
    includeQueryString: false,
    navigationThresholdMs: 3000,
    lcpThresholdMs: 2500,
    clsThreshold: 0.1,
    maxPayloadBytes: 64000,
    key: null,
    headers: {},
    tags: {},
    beforeSend: null
  };
  var config = assign({}, defaults);
  var initialized = false;
  var listeners = [];
  var observers = [];
  var originalFetch = typeof root.fetch === 'function' ? root.fetch.bind(root) : null;
  var patchedFetch = null;
  var sessionId = randomId();
  var pageViewId = randomId();

  function assign(target) {
    for (var i = 1; i < arguments.length; i += 1) {
      var source = arguments[i] || {};
      Object.keys(source).forEach(function (key) { target[key] = source[key]; });
    }
    return target;
  }

  function randomId() {
    if (root.crypto && typeof root.crypto.randomUUID === 'function') return root.crypto.randomUUID();
    return Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 12);
  }

  function sanitize(value, seen) {
    if (value === null || value === undefined || typeof value !== 'object') return value;
    var visited = seen || [];
    if (visited.indexOf(value) >= 0) return '[REDACTED_CIRCULAR]';
    visited.push(value);
    if (Array.isArray(value)) {
      var items = value.map(function (item) { return sanitize(item, visited); });
      visited.pop();
      return items;
    }
    var result = {};
    Object.keys(value).forEach(function (key) {
      if (/password|passcode|authorization|cookie|token|secret|credential|api[_-]?key/i.test(key)) result[key] = '[REDACTED]';
      else result[key] = sanitize(value[key], visited);
    });
    visited.pop();
    return result;
  }

  function inferredApplication() {
    if (!root.document) return 'browser-application';
    var meta = root.document.querySelector('meta[name="application-name"]');
    return (meta && meta.content) || root.document.title || root.location.hostname || 'browser-application';
  }

  function cleanUrl(input) {
    try {
      var url = new URL(String(input), root.location && root.location.href);
      return config.includeQueryString ? url.href : url.origin + url.pathname;
    } catch (_) {
      return String(input || '').split('?')[0];
    }
  }

  function firstStackFrame(stack) {
    var lines = String(stack || '').split('\n');
    for (var index = 0; index < lines.length; index += 1) {
      var chrome = lines[index].match(/^\s*at\s+(?:(.*?)\s+\()?(.+?):(\d+):(\d+)\)?\s*$/);
      var safari = lines[index].match(/^\s*(.*?)@(.+?):(\d+):(\d+)\s*$/);
      var match = chrome || safari;
      if (match) return {
        function: match[1] || null,
        file: cleanUrl(match[2]),
        line: Number(match[3]),
        column: Number(match[4])
      };
    }
    return {};
  }

  function errorData(error) {
    if (!error) return { exception_name: 'Error', message: 'Unknown error' };
    if (typeof error === 'string') return { exception_name: 'Error', message: error };
    var stack = error.stack || null;
    var details = assign({
      exception_name: error.name || (error.constructor && error.constructor.name) || 'Error',
      message: error.message || String(error),
      stack: stack
    }, firstStackFrame(stack));
    if (error.incident_file) details.file = error.incident_file;
    if (error.incident_line) details.line = error.incident_line;
    if (error.incident_function) details.function = error.incident_function;
    if (error.incident_code) details.code = error.incident_code;
    return details;
  }

  function baseEvent(type, data) {
    var navigation = root.performance && root.performance.getEntriesByType && root.performance.getEntriesByType('navigation')[0];
    var attributes = data || {};
    return assign({
      event_id: randomId(),
      source: 'frontend',
      event_type: type,
      timestamp: new Date().toISOString(),
      application: config.application || inferredApplication(),
      environment: config.environment || 'unknown',
      release: config.release,
      session_id: sessionId,
      page: root.location ? cleanUrl(root.location.href) : null,
      url: attributes.url || (root.location ? cleanUrl(root.location.href) : null),
      user_context: attributes.user_context || {},
      request_context: attributes.request_context || {},
      severity: attributes.severity || (type.indexOf('performance') === 0 || type === 'web_vital' ? 'MEDIUM' : 'HIGH'),
      message: attributes.message || type,
      metadata: {
        session_id: sessionId,
        page_view_id: pageViewId,
        page: root.location ? cleanUrl(root.location.href) : null,
        referrer: root.document && root.document.referrer ? cleanUrl(root.document.referrer) : null,
        user_agent: root.navigator && root.navigator.userAgent,
        browser_language: root.navigator && root.navigator.language,
        operating_system: root.navigator && root.navigator.platform,
        device_memory_gb: root.navigator && root.navigator.deviceMemory,
        hardware_concurrency: root.navigator && root.navigator.hardwareConcurrency,
        connection: root.navigator && root.navigator.connection ? root.navigator.connection.effectiveType : null,
        navigation_type: navigation && navigation.type,
        tags: assign({}, config.tags)
      }
    }, attributes);
  }

  function trimPayload(event) {
    var json;
    try { json = JSON.stringify(event); } catch (_) { return null; }
    if (json.length <= config.maxPayloadBytes) return json;
    event.stack = null;
    event.component_stack = null;
    event.message = String(event.message || 'Payload exceeded configured limit').slice(0, 4000);
    event.metadata = assign({}, event.metadata, {
      truncated: true,
      original_size: json.length
    });
    return JSON.stringify(event);
  }

  function isTelemetryRequest(url) {
    try { return cleanUrl(url) === cleanUrl(config.endpoint); } catch (_) { return false; }
  }

  function send(type, data) {
    if (!config.enabled || Math.random() > Math.max(0, Math.min(1, config.sampleRate))) return Promise.resolve(false);
    var event = baseEvent(type, data);
    if (typeof config.beforeSend === 'function') {
      try { event = config.beforeSend(event); } catch (_) { return Promise.resolve(false); }
      if (!event) return Promise.resolve(false);
    }
    event = sanitize(event);
    var body = trimPayload(event);
    if (!body || !originalFetch) return Promise.resolve(false);
    return originalFetch(config.endpoint, {
      method: 'POST',
      headers: assign({ 'Content-Type': 'application/json' }, config.key ? { 'X-Incident-Telemetry-Key': config.key } : {}, config.headers),
      body: body,
      keepalive: true,
      credentials: 'same-origin'
    }).then(function (response) { return response.ok; }).catch(function () { return false; });
  }

  function addListener(target, name, handler, options) {
    target.addEventListener(name, handler, options);
    listeners.push(function () { target.removeEventListener(name, handler, options); });
  }

  function installErrors() {
    if (!config.captureErrors || !root.addEventListener) return;
    addListener(root, 'error', function (event) {
      if (event.target && event.target !== root) {
        send('resource_error', {
          element: event.target.tagName && event.target.tagName.toLowerCase(),
          url: cleanUrl(event.target.currentSrc || event.target.src || event.target.href),
          message: 'Resource failed to load'
        });
        return;
      }
      var details = errorData(event.error);
      send('javascript_error', assign(details, {
        message: event.message || (event.error && event.error.message) || 'Uncaught error',
        file: details.file || cleanUrl(event.filename),
        line: details.line || event.lineno || null,
        column: details.column || event.colno || null
      }));
    }, true);
    addListener(root, 'unhandledrejection', function (event) {
      send('unhandled_promise_rejection', assign(errorData(event.reason), {
        reason_type: event.reason === null ? 'null' : typeof event.reason
      }));
    });
  }

  function requestInfo(input, options) {
    var request = typeof Request !== 'undefined' && input instanceof Request ? input : null;
    var headers = options && options.headers;
    var requestContext = {};
    ['x-request-id', 'x-trace-id', 'x-correlation-id'].forEach(function (header) {
      var value = null;
      if (headers && typeof headers.get === 'function') value = headers.get(header);
      else if (headers && typeof headers === 'object') value = headers[header] || headers[header.toLowerCase()] || headers[header.toUpperCase()];
      if (value) requestContext[header.slice(2, -3).replace(/-/g, '_') + '_id'] = value;
    });
    return {
      url: cleanUrl(request ? request.url : input),
      method: String((options && options.method) || (request && request.method) || 'GET').toUpperCase(),
      request_context: requestContext
    };
  }

  function responseContext(response) {
    var context = {};
    if (!response || !response.headers || typeof response.headers.get !== 'function') return context;
    ['x-request-id', 'x-trace-id', 'x-correlation-id'].forEach(function (header) {
      var value = response.headers.get(header);
      if (value) context[header.slice(2, -3).replace(/-/g, '_') + '_id'] = value;
    });
    return context;
  }

  function installFetch() {
    if (!config.captureFetch || !originalFetch || root.fetch === patchedFetch) return;
    patchedFetch = function (input, options) {
      var request = requestInfo(input, options);
      if (isTelemetryRequest(request.url)) return originalFetch(input, options);
      var started = root.performance && root.performance.now ? root.performance.now() : Date.now();
      return originalFetch(input, options).then(function (response) {
        var duration = Math.round(((root.performance && root.performance.now ? root.performance.now() : Date.now()) - started) * 100) / 100;
        if (!response.ok) send('api_failure', assign({}, request, { status: response.status, status_text: response.statusText, duration_ms: duration, request_context: responseContext(response), message: 'API request failed: ' + request.method + ' ' + request.url + ' returned ' + response.status }));
        return response;
      }).catch(function (error) {
        var duration = Math.round(((root.performance && root.performance.now ? root.performance.now() : Date.now()) - started) * 100) / 100;
        send('fetch_error', assign({}, request, errorData(error), { duration_ms: duration, message: 'Network request failed: ' + request.method + ' ' + request.url + '. ' + (error.message || String(error)) }));
        throw error;
      });
    };
    root.fetch = patchedFetch;
  }

  function observe(type, callback, buffered) {
    if (typeof root.PerformanceObserver !== 'function') return;
    try {
      var observer = new root.PerformanceObserver(function (list) { list.getEntries().forEach(callback); });
      observer.observe({ type: type, buffered: buffered !== false });
      observers.push(observer);
    } catch (_) {}
  }

  function installPerformance() {
    if (!config.capturePerformance || !root.performance) return;
    addListener(root, 'load', function () {
      setTimeout(function () {
        var nav = root.performance.getEntriesByType && root.performance.getEntriesByType('navigation')[0];
        if (nav && nav.duration > config.navigationThresholdMs) send('performance_navigation', {
          message: 'Navigation duration exceeded threshold: ' + Math.round(nav.duration) + ' ms',
          duration_ms: nav.duration,
          dns_ms: nav.domainLookupEnd - nav.domainLookupStart,
          connect_ms: nav.connectEnd - nav.connectStart,
          request_ms: nav.responseStart - nav.requestStart,
          response_ms: nav.responseEnd - nav.responseStart,
          dom_interactive_ms: nav.domInteractive,
          dom_content_loaded_ms: nav.domContentLoadedEventEnd,
          load_ms: nav.loadEventEnd,
          transfer_size: nav.transferSize
        });
      }, 0);
    }, { once: true });
    observe('largest-contentful-paint', function (entry) { if (entry.startTime > config.lcpThresholdMs) send('web_vital', { name: 'LCP', value: entry.startTime, duration_ms: entry.startTime, unit: 'ms', message: 'LCP exceeded threshold: ' + Math.round(entry.startTime) + ' ms' }); });
    var cumulativeLayoutShift = 0;
    observe('layout-shift', function (entry) {
      if (!entry.hadRecentInput) cumulativeLayoutShift += entry.value;
    });
    observe('longtask', function (entry) { send('performance_long_task', { duration_ms: entry.duration, start_ms: entry.startTime, name: entry.name, message: 'Long task blocked the browser for ' + Math.round(entry.duration) + ' ms' }); });
    if (root.document) addListener(root.document, 'visibilitychange', function () {
      if (root.document.visibilityState === 'hidden' && cumulativeLayoutShift > config.clsThreshold) send('web_vital', { name: 'CLS', value: cumulativeLayoutShift, unit: 'score', message: 'CLS exceeded threshold: ' + cumulativeLayoutShift.toFixed(3) });
    });
  }

  function init(options) {
    if (initialized) return configure(options);
    configure(options);
    initialized = true;
    installErrors();
    installFetch();
    installPerformance();
    return api;
  }

  function configure(options) {
    config = assign({}, config, options || {});
    config.application = config.application || inferredApplication();
    return api;
  }

  function captureException(error, context) {
    return send('captured_exception', assign(errorData(error), context || {}));
  }

  function captureEvent(name, data) {
    return send('custom_event', { name: String(name), attributes: data || {} });
  }

  function measure(name, startOrDuration, attributes) {
    var duration = typeof startOrDuration === 'number' ? startOrDuration : 0;
    if (startOrDuration && typeof startOrDuration === 'object' && startOrDuration.start !== undefined) {
      duration = (root.performance && root.performance.now ? root.performance.now() : Date.now()) - startOrDuration.start;
      attributes = assign({}, startOrDuration.attributes, attributes);
    }
    return send('performance_measurement', { name: String(name), duration_ms: duration, attributes: attributes || {} });
  }

  function startMeasure(attributes) {
    return { start: root.performance && root.performance.now ? root.performance.now() : Date.now(), attributes: attributes || {} };
  }

  function createReactErrorBoundary(React, fallback) {
    if (!React || !React.Component || typeof React.createElement !== 'function') throw new Error('A React instance must be passed to createReactErrorBoundary');
    class TelemetryErrorBoundary extends React.Component {
      constructor(props) { super(props); this.state = { error: null }; }
      static getDerivedStateFromError(error) { return { error: error }; }
      componentDidCatch(error, info) {
        captureException(error, { source: 'react_error_boundary', component_stack: info && info.componentStack });
        if (typeof this.props.onError === 'function') this.props.onError(error, info);
      }
      render() {
        if (!this.state.error) return this.props.children;
        var selectedFallback = this.props.fallback !== undefined ? this.props.fallback : fallback;
        if (typeof selectedFallback === 'function') return selectedFallback(this.state.error);
        return selectedFallback || null;
      }
    }
    return TelemetryErrorBoundary;
  }

  function destroy() {
    listeners.splice(0).forEach(function (remove) { remove(); });
    observers.splice(0).forEach(function (observer) { observer.disconnect(); });
    if (patchedFetch && root.fetch === patchedFetch) root.fetch = originalFetch;
    patchedFetch = null;
    initialized = false;
  }

  var api = {
    init: init,
    configure: configure,
    captureException: captureException,
    captureEvent: captureEvent,
    measure: measure,
    startMeasure: startMeasure,
    createReactErrorBoundary: createReactErrorBoundary,
    destroy: destroy,
    getConfig: function () { return assign({}, config); }
  };
  return api;
}));

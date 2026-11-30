'use strict';

// Passive metadata for Security Lite. The HTTP server keeps handling its own requests.
const { subscribe } = require('node:diagnostics_channel');
const { createSocket } = require('node:dgram');
const { isIP } = require('node:net');
const { performance } = require('node:perf_hooks');

const active = new WeakMap();
const maxPathLength = 256;
const maxPendingPackets = 64;
const maxPacketBytes = 1400;
let sender;
let pendingPackets = 0;

function pathname(target) {
  if (target === '*') return '*';
  if (typeof target !== 'string') return '/';

  const suffix = target.search(/[?#]/);
  let path = suffix < 0 ? target : target.slice(0, suffix);
  if (/^(?:https?:)?[/\\]{2}/i.test(path)) {
    try {
      path = new URL(path, 'http://127.0.0.1').pathname;
    } catch {
      return '/';
    }
  }
  if (!path.startsWith('/')) return '/';
  return path.slice(0, maxPathLength).toWellFormed().replace(/[\x00-\x1F\x7F-\x9F]/g, '') || '/';
}

function contentLength(value) {
  if (typeof value === 'string' && value.length <= 32) {
    const digits = value.trim();
    value = /^[0-9]+$/.test(digits) ? Number(digits) : null;
  }
  return Number.isSafeInteger(value) && value >= 0 ? value : null;
}

function responseLength(response) {
  if (!response.headersSent) return null;
  const explicit = response.getHeader('content-length');
  if (explicit !== undefined) return contentLength(explicit);

  // Node may emit Content-Length from writeHead() or end() without retaining it in getHeader().
  const header = response._header;
  if (typeof header !== 'string' || header.length > 32768) return null;
  return contentLength(/\r\ncontent-length:[ \t]*([0-9]+)[ \t]*\r\n/i.exec(header)?.[1]);
}

function send(record) {
  if (pendingPackets >= maxPendingPackets) return;
  const packet = Buffer.from(JSON.stringify(record), 'utf8');
  if (packet.length > maxPacketBytes) return;

  if (!sender) {
    sender = createSocket('udp4');
    sender.on('error', () => {});
    sender.unref();
    sender.bind(0, '127.0.0.1');
  }

  pendingPackets += 1;
  try {
    sender.send(packet, 47031, '127.0.0.1', () => { pendingPackets -= 1; });
  } catch {
    pendingPackets -= 1;
  }
}

function finish(response, finished) {
  try {
    const sample = active.get(response);
    if (!sample) return;
    active.delete(response);
    const status = finished || response.writableFinished ? response.statusCode : null;
    send({
      time: sample.time,
      client: sample.client,
      method: sample.method,
      path: sample.path,
      status: Number.isInteger(status) && status >= 100 && status <= 999 ? status : null,
      request_bytes: sample.requestBytes,
      response_bytes: responseLength(response),
      duration_ms: Math.max(0, Math.round(performance.now() - sample.startedAt)),
    });
  } catch {
    // An unavailable telemetry receiver must not affect the HTTP response.
  }
}

subscribe('http.server.request.start', (message) => {
  try {
    const { request, response, socket } = message;
    if (socket.localPort !== 3000 ||
        (socket.localAddress !== '127.0.0.1' && socket.localAddress !== '::ffff:127.0.0.1')) {
      return;
    }
    const client = socket.remoteAddress;
    if (!client || client.length > 64 || !isIP(client) || typeof request.method !== 'string') return;

    active.set(response, {
      time: new Date().toISOString(),
      startedAt: performance.now(),
      client,
      method: request.method.slice(0, 32),
      path: pathname(request.url),
      requestBytes: contentLength(request.headers['content-length']),
    });
    response.once('close', () => finish(response, false));
  } catch {
    // Diagnostics subscribers must let normal request handling continue.
  }
});

subscribe('http.server.response.finish', (message) => finish(message?.response, true));

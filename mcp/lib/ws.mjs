/**
 * Zero-dependency RFC 6455 WebSocket client for real-time Who notifications.
 *
 * Sends plain text `"ping"` every 25s (answered with `"pong"`) to keep NAT
 * pinholes alive, with a pong watchdog timeout, strict RFC 6455 frame
 * validation, and 1 MiB frame/message caps.
 */

import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import http from "node:http";
import https from "node:https";

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const DEFAULT_MAX_PAYLOAD_BYTES = 1024 * 1024; // 1 MiB
const DEFAULT_MAX_HTTP_REJECTION_BYTES = 4096; // 4 KiB
const VALID_OPCODES = new Set([0x0, 0x1, 0x2, 0x8, 0x9, 0xa]);
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });

/** Truncates UTF-8 string to <= maxBytes without splitting multi-byte codepoints (RFC 6455 §5.5.1). */
function truncateUtf8Bytes(str, maxBytes) {
  const buf = Buffer.from(String(str ?? ""), "utf8");
  if (buf.length <= maxBytes) return buf;
  let end = maxBytes;
  // Walk back past any UTF-8 continuation bytes (10xxxxxx)
  while (end > 0 && (buf[end] & 0xc0) === 0x80) end -= 1;
  return buf.subarray(0, end);
}

/**
 * RFC 6455 §7.4.1 / IANA valid Close frame status codes permitted on the wire.
 * Strictly forbids <1000, 1004, 1005, 1006, 1015, 1016-2999, and >=5000.
 */
function isValidWireCloseCode(code) {
  if (!Number.isInteger(code)) return false;
  if (code >= 3000 && code <= 4999) return true;
  return (code >= 1000 && code <= 1003) || (code >= 1007 && code <= 1014);
}

function hasHeaderToken(rawHeader, token) {
  return String(rawHeader || "")
    .split(",")
    .some((part) => part.trim().toLowerCase() === token);
}

function endSocketWithFallbackDestroy(socket, delayMs = 250) {
  if (!socket || socket.destroyed) return;
  try {
    socket.end();
  } catch {
    socket.destroy();
    return;
  }
  const t = setTimeout(() => {
    if (!socket.destroyed) socket.destroy();
  }, delayMs);
  t.unref?.();
}

export class DoorbellWebSocket extends EventEmitter {
  constructor(urlStr, options = {}) {
    super();
    this.urlStr = urlStr;
    this.headers = options.headers || {};
    this.pingIntervalMs = options.pingIntervalMs ?? 25_000;
    this.pongTimeoutMs = options.pongTimeoutMs ?? 15_000;
    this.connectTimeoutMs = options.connectTimeoutMs ?? 15_000;
    this.maxPayloadBytes = options.maxPayloadBytes ?? DEFAULT_MAX_PAYLOAD_BYTES;
    this.maxHttpRejectionBytes = options.maxHttpRejectionBytes ?? DEFAULT_MAX_HTTP_REJECTION_BYTES;
    this.socket = null;
    this.req = null;
    this.closed = false;
    this.open = false;
    this._buffer = Buffer.alloc(0);
    this._fragOpcode = 0;
    this._fragChunks = [];
    this._fragBytes = 0;
    this._pingTimer = null;
    this._pongTimer = null;
    this._connect();
  }

  _connect() {
    const parsed = new URL(this.urlStr);
    const isTls = parsed.protocol === "wss:" || parsed.protocol === "https:";
    const mod = isTls ? https : http;
    const wsKey = crypto.randomBytes(16).toString("base64");
    const hostname = parsed.hostname.replace(/^\[|\]$/g, "");

    const req = mod.request({
      protocol: isTls ? "https:" : "http:",
      hostname,
      port: parsed.port || (isTls ? 443 : 80),
      path: `${parsed.pathname}${parsed.search}`,
      method: "GET",
      headers: {
        ...this.headers,
        Connection: "Upgrade",
        Upgrade: "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": wsKey,
      },
      timeout: this.connectTimeoutMs,
    });
    this.req = req;

    req.on("upgrade", (res, socket, head) => {
      if (this.closed) {
        socket.destroy();
        return;
      }
      const upgradeHdr = String(res.headers.upgrade || "").trim().toLowerCase();
      const expected = crypto
        .createHash("sha1")
        .update(wsKey + WS_GUID)
        .digest("base64");
      const unsolicitedExt = Boolean(res.headers["sec-websocket-extensions"] && String(res.headers["sec-websocket-extensions"]).trim());
      const unsolicitedProto = Boolean(res.headers["sec-websocket-protocol"] && String(res.headers["sec-websocket-protocol"]).trim());
      if (
        upgradeHdr !== "websocket" ||
        !hasHeaderToken(res.headers.connection, "upgrade") ||
        res.headers["sec-websocket-accept"] !== expected ||
        unsolicitedExt ||
        unsolicitedProto
      ) {
        socket.destroy();
        this._fail(new Error("Invalid WebSocket upgrade handshake headers"));
        return;
      }
      this.socket = socket;
      this.open = true;
      socket.setNoDelay(true);
      socket.on("data", (chunk) => this._onData(chunk));
      socket.on("error", (err) => this._fail(err));
      socket.on("close", () => this._onClose(1006, "socket_closed"));
      this._startKeepalive();
      this.emit("open");
      if (head && head.length > 0) this._onData(head);
    });

    req.on("response", (res) => {
      const chunks = [];
      let total = 0;
      let settled = false;
      const finish = () => {
        if (settled) return;
        settled = true;
        const body = Buffer.concat(chunks).toString("utf8").slice(0, 240);
        const err = new Error(`WebSocket upgrade rejected (${res.statusCode}): ${body}`);
        err.statusCode = res.statusCode;
        this._fail(err);
      };
      res.on("data", (c) => {
        if (settled) return;
        const remaining = this.maxHttpRejectionBytes - total;
        if (remaining <= 0) {
          res.destroy();
          finish();
          return;
        }
        const slice = c.length > remaining ? c.subarray(0, remaining) : c;
        chunks.push(Buffer.from(slice));
        total += slice.length;
        if (total >= this.maxHttpRejectionBytes) {
          res.destroy();
          finish();
        }
      });
      res.on("end", finish);
      res.on("error", finish);
    });

    req.on("timeout", () => {
      req.destroy(new Error("WebSocket connect timeout"));
    });

    req.on("error", (err) => this._fail(err));
    req.end();
  }

  _startKeepalive() {
    this._stopKeepalive();
    if (this.pingIntervalMs <= 0) return;
    this._pingTimer = setInterval(() => {
      if (!this.open || this.closed) return;
      // Lightweight text "ping" keepalive (answered with "pong")
      this.sendText("ping");
      this._armPongWatchdog();
    }, this.pingIntervalMs);
    this._pingTimer.unref?.();
  }

  _armPongWatchdog() {
    if (this.pongTimeoutMs <= 0 || this._pongTimer) return;
    this._pongTimer = setTimeout(() => {
      this._pongTimer = null;
      if (!this.open || this.closed) return;
      if (this.socket && !this.socket.destroyed) this.socket.destroy();
      this._fail(new Error("WebSocket pong watchdog timeout"));
    }, this.pongTimeoutMs);
    this._pongTimer.unref?.();
  }

  _clearPongWatchdog() {
    if (this._pongTimer) {
      clearTimeout(this._pongTimer);
      this._pongTimer = null;
    }
  }

  _stopKeepalive() {
    if (this._pingTimer) {
      clearInterval(this._pingTimer);
      this._pingTimer = null;
    }
    this._clearPongWatchdog();
  }

  _sendFrame(opcode, payloadBuf) {
    if (!this.socket || this.socket.destroyed) return;
    const len = payloadBuf.length;
    const mask = crypto.randomBytes(4);
    let header;
    if (len < 126) {
      header = Buffer.alloc(2);
      header[0] = 0x80 | (opcode & 0x0f);
      header[1] = 0x80 | len;
    } else if (len < 65536) {
      header = Buffer.alloc(4);
      header[0] = 0x80 | (opcode & 0x0f);
      header[1] = 0x80 | 126;
      header.writeUInt16BE(len, 2);
    } else {
      header = Buffer.alloc(10);
      header[0] = 0x80 | (opcode & 0x0f);
      header[1] = 0x80 | 127;
      header.writeBigUInt64BE(BigInt(len), 2);
    }
    const masked = Buffer.alloc(len);
    for (let i = 0; i < len; i += 1) masked[i] = payloadBuf[i] ^ mask[i & 3];
    this.socket.write(Buffer.concat([header, mask, masked]));
  }

  sendText(text) {
    if (!this.open || this.closed) return;
    this._sendFrame(0x1, Buffer.from(String(text), "utf8"));
  }

  send(text) {
    this.sendText(text);
  }

  close(code = 1000, reason = "normal") {
    if (this.closed) return;
    this.closed = true;
    this.open = false;
    this._stopKeepalive();
    this._resetBuffers();
    if (this.socket && !this.socket.destroyed) {
      try {
        const wireCode = isValidWireCloseCode(code) ? code : 1000;
        const reasonBuf = truncateUtf8Bytes(reason, 123);
        const payload = Buffer.alloc(2 + reasonBuf.length);
        payload.writeUInt16BE(wireCode, 0);
        reasonBuf.copy(payload, 2);
        this._sendFrame(0x8, payload);
      } catch {
        // ignore
      }
      endSocketWithFallbackDestroy(this.socket);
    } else if (this.req) {
      this.req.destroy();
    }
  }

  _resetBuffers() {
    this._buffer = Buffer.alloc(0);
    this._fragOpcode = 0;
    this._fragChunks = [];
    this._fragBytes = 0;
  }

  _protocolError(closeCode, message) {
    const wireCode = isValidWireCloseCode(closeCode) ? closeCode : 1002;
    const sock = this.socket;
    if (sock && !sock.destroyed) {
      try {
        const reasonBuf = truncateUtf8Bytes(message, 123);
        const payload = Buffer.alloc(2 + reasonBuf.length);
        payload.writeUInt16BE(wireCode, 0);
        reasonBuf.copy(payload, 2);
        this._sendFrame(0x8, payload);
      } catch {
        // ignore
      }
      endSocketWithFallbackDestroy(sock);
    }
    const err = new Error(message);
    err.wsCloseCode = wireCode;
    this._fail(err, { gracefulEnd: true });
  }

  _onData(chunk) {
    if (this.closed) return;
    this._clearPongWatchdog();
    this._buffer = this._buffer.length === 0 ? Buffer.from(chunk) : Buffer.concat([this._buffer, chunk]);

    while (!this.closed && this._buffer.length >= 2) {
      const b0 = this._buffer[0];
      const b1 = this._buffer[1];
      const fin = (b0 & 0x80) !== 0;
      const rsv = b0 & 0x70;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;

      if (rsv !== 0) {
        this._protocolError(1002, "WebSocket protocol error: non-zero RSV bits");
        return;
      }
      if (!VALID_OPCODES.has(opcode)) {
        this._protocolError(1002, `WebSocket protocol error: unknown opcode 0x${opcode.toString(16)}`);
        return;
      }
      if (masked) {
        this._protocolError(1002, "WebSocket protocol error: server-to-client frame must not be masked");
        return;
      }

      const isControl = opcode >= 0x8;
      let len = b1 & 0x7f;
      let offset = 2;

      if (isControl && !fin) {
        this._protocolError(1002, "WebSocket protocol error: fragmented control frame");
        return;
      }
      if (isControl && len > 125) {
        this._protocolError(1002, "WebSocket protocol error: control frame payload exceeds 125 bytes");
        return;
      }

      if (len === 126) {
        if (this._buffer.length < 4) return;
        len = this._buffer.readUInt16BE(2);
        offset = 4;
      } else if (len === 127) {
        if (this._buffer.length < 10) return;
        const bigLen = this._buffer.readBigUInt64BE(2);
        if ((bigLen >> 63n) !== 0n || bigLen > BigInt(this.maxPayloadBytes)) {
          this._protocolError(1009, `WebSocket frame payload exceeds ${this.maxPayloadBytes} byte cap`);
          return;
        }
        len = Number(bigLen);
        offset = 10;
      }

      if (len > this.maxPayloadBytes) {
        this._protocolError(1009, `WebSocket frame payload (${len}) exceeds ${this.maxPayloadBytes} byte cap`);
        return;
      }

      const total = offset + len;
      if (this._buffer.length < total) return;

      // Copy payload out and free drained buffer slab cleanly so large slabs don't leak
      const payload = Buffer.from(this._buffer.subarray(offset, total));
      if (total === this._buffer.length) {
        this._buffer = Buffer.alloc(0);
      } else {
        this._buffer = Buffer.from(this._buffer.subarray(total));
      }

      if (opcode === 0x9) {
        this._sendFrame(0xa, payload);
        continue;
      }
      if (opcode === 0xa) {
        this.emit("pong");
        continue;
      }
      if (opcode === 0x8) {
        if (payload.length === 1) {
          this._protocolError(1002, "WebSocket protocol error: invalid 1-byte close frame");
          return;
        }
        if (payload.length === 0) {
          // RFC 6455 §7.4.1: empty Close frame -> report 1005 (No Status Rcvd) and echo empty Close frame (never write 1005 on wire!)
          if (this.socket && !this.socket.destroyed) {
            try {
              this._sendFrame(0x8, Buffer.alloc(0));
            } catch {
              // ignore
            }
          }
          this._onClose(1005, "", { gracefulEnd: true });
          return;
        }
        const code = payload.readUInt16BE(0);
        if (!isValidWireCloseCode(code)) {
          this._protocolError(1002, `WebSocket protocol error: invalid close status code ${code}`);
          return;
        }
        let reason = "";
        if (payload.length > 2) {
          try {
            reason = UTF8_DECODER.decode(payload.subarray(2));
          } catch {
            this._protocolError(1007, "WebSocket protocol error: invalid UTF-8 in close reason");
            return;
          }
        }
        // RFC 6455 §5.5.1: echo validated Close code before closing transport when peer initiated close
        if (this.socket && !this.socket.destroyed) {
          try {
            const echoBuf = Buffer.alloc(2);
            echoBuf.writeUInt16BE(code, 0);
            this._sendFrame(0x8, echoBuf);
          } catch {
            // ignore
          }
        }
        this._onClose(code, reason, { gracefulEnd: true });
        return;
      }

      if (opcode === 0x0) {
        if (this._fragOpcode === 0) {
          this._protocolError(1002, "WebSocket protocol error: unexpected continuation frame");
          return;
        }
        if (this._fragBytes + payload.length > this.maxPayloadBytes) {
          this._protocolError(1009, `WebSocket fragmented message exceeds ${this.maxPayloadBytes} byte cap`);
          return;
        }
        this._fragChunks.push(payload);
        this._fragBytes += payload.length;
      } else {
        if (this._fragOpcode !== 0) {
          this._protocolError(1002, "WebSocket protocol error: new data frame before previous fragmented message finished");
          return;
        }
        this._fragOpcode = opcode;
        this._fragChunks = [payload];
        this._fragBytes = payload.length;
      }

      if (fin) {
        const full = this._fragChunks.length === 1 ? this._fragChunks[0] : Buffer.concat(this._fragChunks);
        const op = this._fragOpcode;
        this._fragChunks = [];
        this._fragOpcode = 0;
        this._fragBytes = 0;
        if (op === 0x1) {
          let text;
          try {
            text = UTF8_DECODER.decode(full);
          } catch {
            this._protocolError(1007, "WebSocket protocol error: invalid UTF-8 in text frame");
            return;
          }
          if (text === "pong") {
            this.emit("pong");
          } else {
            this.emit("message", text);
          }
        } else if (op === 0x2) {
          this.emit("message", full);
        }
      }
    }
  }

  _fail(err, { gracefulEnd = false } = {}) {
    if (this.closed) return;
    this.closed = true;
    this.open = false;
    this._stopKeepalive();
    this._resetBuffers();
    if (this.socket && !this.socket.destroyed) {
      if (gracefulEnd) endSocketWithFallbackDestroy(this.socket);
      else this.socket.destroy();
    }
    this.emit("error", err);
    this.emit("close", { code: err?.wsCloseCode || 1006, reason: err.message });
  }

  _onClose(code, reason, { gracefulEnd = false } = {}) {
    if (this.closed && !this.open) return;
    this.closed = true;
    this.open = false;
    this._stopKeepalive();
    this._resetBuffers();
    if (this.socket && !this.socket.destroyed) {
      if (gracefulEnd) endSocketWithFallbackDestroy(this.socket);
      else this.socket.destroy();
    }
    this.emit("close", { code, reason });
  }
}

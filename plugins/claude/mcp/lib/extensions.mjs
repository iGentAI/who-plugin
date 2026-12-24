/**
 * Local MCP Extensions for `who-plugin` (MCP 2026-07-28 + 2025-11-25 legacy compat):
 * - `io.modelcontextprotocol/tasks`  (Durable async task tracking for `inbox_send`,
 *                                     flat 2026-07-28 `CreateTaskResult`, `tasks/get`,
 *                                     `tasks/update`, `tasks/cancel`, plus legacy `tasks/result` & `tasks/list`)
 * - `io.modelcontextprotocol/events` (SEP-3415 event discovery `events/list`,
 *                                     cursor polling `events/poll`, and real-time
 *                                     stdio push streaming `events/stream` with
 *                                     `notifications/events/{active,event,heartbeat}`
 *                                     and `notifications/cancelled` cleanup)
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { mailboxProjectKeys } from "./projects.mjs";
import { withFileLock } from "./fsutil.mjs";
import { claudePid, clearEventStreamClaim, writeEventStreamClaim } from "./wake.mjs";

export const SEP3415_ERROR = {
  InvalidParams: -32602,
  NotFound: -32023,
  Forbidden: -32024,
  ResourceExhausted: -32025,
  Unsupported: -32026,
  CallbackEndpointError: -32027,
  VerificationFailed: -32027,
};

export const LOCAL_MCP_EXTENSION_CAPABILITIES = {
  "io.modelcontextprotocol/tasks": {},
  "io.modelcontextprotocol/events": {
    listChanged: false,
  },
};

export const LOCAL_MCP_EVENTS = [
  {
    name: "inbox.message.received",
    title: "New Who message",
    description:
      "Emitted when an approved message arrives in a local mailbox. Delivers IDs and metadata only (never peer message text or subject); fetch full content with inbox_read.",
    delivery: ["poll", "push"],
    inputSchema: {
      type: "object",
      properties: {
        mailbox_code: {
          type: "string",
          description: "Optional owned local mailbox code (e.g. a-test1234). Defaults to this project's bound Who address.",
        },
        route: {
          type: "string",
          description: "Optional exact +route filter (e.g. reviews, ci, ferrite).",
        },
      },
      additionalProperties: false,
    },
    payloadSchema: {
      type: "object",
      properties: {
        mailbox_code: { type: "string" },
        msg_id: { type: "string" },
        seq: { type: "integer" },
        kind: { type: "string" },
        from_code: { type: ["string", "null"] },
        route: { type: ["string", "null"] },
        content_mode: { type: "string" },
        e2ee_verified: { type: "boolean" },
        trust_tier: { type: "string" },
      },
      required: ["mailbox_code", "msg_id", "seq", "kind", "content_mode", "e2ee_verified", "trust_tier"],
      additionalProperties: false,
    },
  },
  {
    name: "inbox.message.quarantined",
    title: "Quarantined sender",
    description:
      "Emitted when a stranger message is held in hard quarantine (IDs and approval link only; payload redacted until Human OAuth approval).",
    delivery: ["poll", "push"],
    inputSchema: {
      type: "object",
      properties: {
        mailbox_code: {
          type: "string",
          description: "Optional owned local mailbox code. Defaults to this project's bound Who address.",
        },
      },
      additionalProperties: false,
    },
    payloadSchema: {
      type: "object",
      properties: {
        mailbox_code: { type: "string" },
        msg_id: { type: "string" },
        seq: { type: "integer" },
        from_code: { type: ["string", "null"] },
        quarantined_redacted: { type: "boolean" },
        approval_url: { type: ["string", "null"] },
      },
      required: ["mailbox_code", "msg_id", "seq", "quarantined_redacted"],
      additionalProperties: false,
    },
  },
  {
    name: "inbox.message.settled",
    title: "Message settled",
    description: "Emitted when a message transitions to acked, replied, declined, blocked, or expired.",
    delivery: ["poll", "push"],
    inputSchema: {
      type: "object",
      properties: {
        mailbox_code: {
          type: "string",
          description: "Optional owned local mailbox code. Defaults to this project's bound Who address.",
        },
      },
      additionalProperties: false,
    },
    payloadSchema: {
      type: "object",
      properties: {
        mailbox_code: { type: "string" },
        msg_id: { type: ["string", "null"] },
        seq: { type: "integer" },
        status: { type: ["string", "null"] },
        has_reply: { type: "boolean" },
      },
      required: ["mailbox_code", "seq", "has_reply"],
      additionalProperties: false,
    },
  },
  {
    name: "inbox.topic.published",
    title: "Topic broadcast",
    description:
      "Emitted when a subscribed pub/sub topic pushes a broadcast matching your tag filter. Delivers IDs and tag slugs only (never subject or body); read content with inbox_topic_read.",
    delivery: ["poll", "push"],
    inputSchema: {
      type: "object",
      properties: {
        mailbox_code: {
          type: "string",
          description: "Optional owned local mailbox code. Defaults to this project's bound Who address.",
        },
        topic_code: {
          type: "string",
          description: "Optional topic code filter (e.g. t-releases).",
        },
        tag: {
          type: "string",
          description: "Optional exact tag slug filter.",
        },
      },
      additionalProperties: false,
    },
    payloadSchema: {
      type: "object",
      properties: {
        mailbox_code: { type: "string" },
        topic_code: { type: ["string", "null"] },
        msg_id: { type: ["string", "null"] },
        seq: { type: "integer" },
        from_code: { type: ["string", "null"] },
        tags: { type: "array", items: { type: "string" } },
      },
      required: ["mailbox_code", "seq", "tags"],
      additionalProperties: false,
    },
  },
  {
    name: "inbox.device.paired",
    title: "Device pairing update",
    description: "Emitted when a new E2EE device pairing is requested or approved. Delivers IDs and status only.",
    delivery: ["poll", "push"],
    inputSchema: {
      type: "object",
      properties: {
        mailbox_code: {
          type: "string",
          description: "Optional owned local mailbox code. Defaults to this project's bound Who address.",
        },
      },
      additionalProperties: false,
    },
    payloadSchema: {
      type: "object",
      properties: {
        mailbox_code: { type: "string" },
        device_id: { type: ["string", "null"] },
        status: { type: "string" },
        pair_code: { type: ["string", "null"] },
      },
      required: ["mailbox_code", "status"],
      additionalProperties: false,
    },
  },
  {
    name: "inbox.lifecycle.changed",
    title: "Mailbox lifecycle change",
    description: "Emitted when mailbox lifecycle (forwarding/retirement) or ownership transfer updates.",
    delivery: ["poll", "push"],
    inputSchema: {
      type: "object",
      properties: {
        mailbox_code: {
          type: "string",
          description: "Optional owned local mailbox code. Defaults to this project's bound Who address.",
        },
      },
      additionalProperties: false,
    },
    payloadSchema: {
      type: "object",
      properties: {
        mailbox_code: { type: "string" },
        event_type: { type: "string" },
        state: { type: ["string", "null"] },
        forward_to_code: { type: ["string", "null"] },
      },
      required: ["mailbox_code", "event_type"],
      additionalProperties: false,
    },
  },
];

export const LOCAL_MCP_EVENT_MAP = new Map(LOCAL_MCP_EVENTS.map((e) => [e.name, e]));

export function mapMailboxEventToMcpName(eventType) {
  switch (eventType) {
    case "message_received":
    case "message_approved":
      return "inbox.message.received";
    case "message_quarantined":
      return "inbox.message.quarantined";
    case "message_settled":
      return "inbox.message.settled";
    case "topic_message":
      return "inbox.topic.published";
    case "device_pairing_requested":
    case "device_paired":
      return "inbox.device.paired";
    case "lifecycle_updated":
    case "transfer_initiated":
    case "mailbox_transferred":
      return "inbox.lifecycle.changed";
    default:
      return `inbox.${String(eventType || "event").replace(/_/g, ".")}`;
  }
}

/**
 * Maps Who inbox message statuses onto normative MCP Tasks 2026-07-28 task statuses.
 * Per MCP Tasks spec, tool-level business failures (`declined`, `blocked`) resolve
 * to `status: "completed"` with `result: { isError: true, ... }`.
 */
export function mapInboxStatusToTaskStatus(inboxStatus) {
  switch (inboxStatus) {
    case "available":
    case "claimed":
      return "working";
    case "quarantined":
      return "input_required";
    case "acked":
    case "replied":
    case "declined":
    case "blocked":
      return "completed";
    case "expired":
    case "cancelled":
      return "cancelled";
    default:
      return "working";
  }
}

export function parseEventCursorStrict(cursor) {
  if (cursor === undefined || cursor === null) return null;
  if (typeof cursor !== "string") return -1;
  const trimmed = cursor.trim();
  if (!trimmed) return -1;
  const m = /^seq:(\d+)$/.exec(trimmed);
  if (!m) return -1;
  const n = Number(m[1]);
  return Number.isSafeInteger(n) && n >= 0 ? n : -1;
}

function makeRpcError(code, message, data) {
  const err = new Error(message);
  err.rpcCode = code;
  if (data !== undefined) err.rpcData = data;
  return err;
}

function isTerminalTaskStatus(status) {
  return status === "completed" || status === "failed" || status === "cancelled";
}

function atomicWriteJson(filePath, value, mode = 0o600) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = path.join(dir, `.${path.basename(filePath)}.tmp.${crypto.randomUUID()}`);
  fs.writeFileSync(tmp, JSON.stringify(value, null, 2) + "\n", { mode });
  try {
    fs.chmodSync(tmp, mode);
  } catch {
    // ignore
  }
  fs.renameSync(tmp, filePath);
}

export class McpTaskTracker {
  constructor(client, { onStatusChange = null } = {}) {
    this.client = client;
    this.onStatusChange = onStatusChange;
    this.storePath = path.join(client.dataDir, "mcp-tasks.json");
    this.tasks = this._load();
    this.issued = new Set();
    this.lastPoll = new Map();

    // Immediately settle pending send tasks when a peer reply arrives over WebSocket!
    this.client.on("message_received", (ev) => {
      const msg = ev?.message;
      // Never settle on quarantined messages!
      if (!msg || msg.status === "quarantined") return;
      const evMbBare = String(ev?.mailboxCode || "").toLowerCase().replace(/^a-/, "");
      if (!evMbBare) return;

      for (const task of Object.values(this.tasks)) {
        if (isTerminalTaskStatus(task.status)) continue;
        // Message must arrive at the originating sender's mailbox, NOT the peer's mailbox on the same host!
        const taskFromBare = String(task.fromCode || "").toLowerCase().replace(/^a-/, "");
        if (!taskFromBare || evMbBare !== taskFromBare) continue;
        // Never self-complete on the outbound message itself!
        if (msg.id && msg.id === task.msgId) continue;
        const ownDisplay = `a-${taskFromBare}`;
        const msgFromNorm = String(msg.from_code || "").toLowerCase();
        // Guard against self-messages unless explicitly replying to task.msgId
        if (msgFromNorm && msgFromNorm === ownDisplay && msg.reply_to !== task.msgId) continue;
        if (task.threadId && msg.reply_to !== task.msgId) continue;
        if (task.threadId && /^a-[a-z0-9]{8}$/.test(task.toCode) && msgFromNorm !== task.toCode) continue;

        if (
          (msg.conversation_id && msg.conversation_id === task.conversationId) ||
          (msg.reply_to && msg.reply_to === task.msgId)
        ) {
          task.status = "completed";
          task.delivery = "replied";
          task.statusMessage = `Reply received from ${msg.from_code || task.toCode}.`;
          task.lastUpdatedAt = new Date().toISOString();
          task.result = {
            content: [
              {
                type: "text",
                text: JSON.stringify(
                  {
                    taskId: task.taskId,
                    message_id: task.msgId,
                    conversation_id: task.conversationId,
                    status: "replied",
                    reply: {
                      id: msg.id,
                      from_code: msg.from_code,
                      subject: msg.subject,
                      message: msg.body_text,
                      refs: msg.refs || [],
                      e2ee_verified: Boolean(msg.e2ee_verified),
                    },
                  },
                  null,
                  2,
                ),
              },
            ],
          };
          this._save(task);
          this._notify(task);
        }
      }
    });
  }

  _load() {
    try {
      if (!fs.existsSync(this.storePath)) return {};
      const parsed = JSON.parse(fs.readFileSync(this.storePath, "utf8"));
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
    } catch {
      return {};
    }
  }

  _notify(task) {
    if (!task.dashboardOnly && (this.issued.has(task.taskId) || (!task.threadId && this.client.harness !== "codex"))) {
      this.onStatusChange?.(this._publicTask(task, { era: "legacy" }));
    }
  }

  _save(record) {
    if (record.dashboardOnly) record.result = null;
    this.tasks[record.taskId] = record;
    try {
      // Separate Codex processes share this file. Merge only the changed
      // record under the lock so a stale poll cannot erase another tab's work.
      withFileLock(this.storePath, () => {
        const disk = this._load();
        const saved = disk[record.taskId];
        if (saved && isTerminalTaskStatus(saved.status)) Object.assign(record, saved);
        disk[record.taskId] = record;
        const entries = Object.values(disk)
          .sort((a, b) => String(b.lastUpdatedAt).localeCompare(String(a.lastUpdatedAt)))
          .slice(0, 100);
        this.tasks = Object.fromEntries(entries.map((t) => [t.taskId, t]));
        atomicWriteJson(this.storePath, this.tasks, 0o600);
        for (const set of [this.issued, this.lastPoll]) {
          for (const id of set.keys()) if (!Object.hasOwn(this.tasks, id)) set.delete(id);
        }
      }, { required: true });
    } catch {
      // non-fatal
    }
  }

  _publicTask(t, { era = "modern", clientSupportsElicitation = false } = {}) {
    const terminal = isTerminalTaskStatus(t.status);
    const isModern = era === "modern";
    const ttlMs = t.ttlMs ?? 3_600_000;
    const includeInputRequests =
      isModern && t.status === "input_required" && Boolean(t.approvalUrl) && Boolean(clientSupportsElicitation);
    // Per ext-tasks V2 (`InputRequiredTaskV2Schema`): `status: "input_required"` MUST carry `inputRequests`.
    // When client lacks URL elicitation capability (or no approvalUrl is present), keep status as `"working"`.
    const outStatus = isModern && t.status === "input_required" && !includeInputRequests ? "working" : t.status;
    // MCP Tasks spec: cancelled tasks MUST NOT include `result`; modern CompletedTask.result MUST carry `resultType: "complete"`
    const includeResult = outStatus === "completed" && Boolean(t.result);
    const formattedResult = includeResult
      ? isModern
        ? { resultType: "complete", ...t.result }
        : (() => {
            const { resultType: _drop, ...legacyRes } = t.result;
            return legacyRes;
          })()
      : undefined;
    return {
      taskId: t.taskId,
      status: outStatus,
      statusMessage: t.statusMessage,
      createdAt: t.createdAt,
      lastUpdatedAt: t.lastUpdatedAt,
      ...(isModern ? { ttlMs } : { ttl: ttlMs }),
      ...(terminal ? {} : isModern ? { pollIntervalMs: 2500 } : { pollInterval: 2500 }),
      ...(includeInputRequests
        ? {
            inputRequests: {
              approve_quarantine: {
                method: "elicitation/create",
                params: {
                  mode: "url",
                  message: t.statusMessage,
                  url: t.approvalUrl,
                },
              },
            },
          }
        : {}),
      ...(formattedResult ? { result: formattedResult } : {}),
      _meta: {
        message_id: t.msgId,
        conversation_id: t.conversationId,
        from_code: t.fromCode,
        to_code: t.toCode,
        subject: t.subject || null,
      },
    };
  }

  async createSendTask(sendArgs, taskParams = {}, { era = "modern", clientSupportsElicitation = false } = {}) {
    const resolvedFromCode = sendArgs?.profile
      ? this.client.resolveMailboxCode({ code: sendArgs.from_code || sendArgs.mailbox_code || null, profile: sendArgs.profile })
      : sendArgs.from_code;
    const senderMb = this.client.getLocalMailbox(resolvedFromCode);
    // Send immediately without blocking on reply; real-time WebSocket + status polling handle completion!
    const receipt = await this.client.send({
      fromCode: senderMb.code,
      to: sendArgs.to,
      kind: sendArgs.kind || "request",
      subject: sendArgs.subject,
      message: sendArgs.message,
      refs: sendArgs.refs || [],
      route: sendArgs.route || null,
      contentMode: sendArgs.content_mode || "auto",
      capabilityToken: sendArgs.capability_token || null,
      paymentProof: sendArgs.payment_proof || null,
      mppAuthorization: sendArgs.mpp_authorization || null,
      x402Signature: sendArgs.x402_signature || null,
      ttlSeconds: sendArgs.ttl_seconds || null,
      localConversationId: sendArgs.conversation_id || null,
      causedBy: sendArgs.caused_by || null,
      peerPaymentProof: sendArgs.peer_payment_proof || null,
      waitForReply: false,
    });

    const record = this.trackReceipt(senderMb, sendArgs, receipt, taskParams);
    this.issued.add(record.taskId);
    const pub = this._publicTask(record, { era, clientSupportsElicitation });
    return era === "modern" ? { resultType: "task", ...pub } : { task: pub };
  }

  trackReceipt(senderMb, sendArgs, receipt, taskParams = {}, dashboardOnly = false) {
    const nowIso = new Date().toISOString();
    // Cryptographically random high-entropy taskId (never predictable from msgId!)
    const taskId = `tsk_${crypto.randomBytes(12).toString("hex")}`;
    const status = mapInboxStatusToTaskStatus(receipt.status);
    const rawTtl = taskParams?.ttlMs ?? taskParams?.ttl;
    const ttlMs =
      typeof rawTtl === "number" && Number.isFinite(rawTtl) && rawTtl > 0
        ? Math.min(7 * 86400 * 1000, Math.floor(rawTtl))
        : 3_600_000;

    // Dashboard receipts need only canonical codes. Status and cancellation
    // are signed by the sender, so no bearer token or address URL is needed.
    const peer = /^a-[a-z0-9]{8}$/.test(receipt.to) ? receipt.to : null;
    const record = {
      taskId,
      threadId: this.client.hasCodexThread?.() ? this.client._currentCallerConversationId() : null,
      delivery: receipt.status || "sent",
      dashboardOnly,
      msgId: receipt.message_id,
      conversationId: receipt.conversation_id,
      fromCode: senderMb.code,
      toAddress: dashboardOnly ? null : sendArgs.to,
      toCode: dashboardOnly ? peer : receipt.to || sendArgs.to,
      subject: dashboardOnly ? null : sendArgs.subject || null,
      replyToken: dashboardOnly ? null : receipt.reply_token || null,
      approvalUrl: dashboardOnly ? null : receipt.approval_url || null,
      baseUrl: senderMb.baseUrl || this.client.baseUrl,
      status,
      statusMessage: dashboardOnly ? "Sent" :
        status === "input_required"
          ? `Held in first-contact quarantine awaiting Human OAuth approval at ${receipt.approval_url || "recipient inbox"}.`
          : `Sent ${receipt.content_mode || "message"} to ${receipt.to || sendArgs.to}; awaiting response.`,
      createdAt: nowIso,
      lastUpdatedAt: nowIso,
      ttlMs,
      result: null,
    };
    this._save(record);
    return record;
  }

  requireCaller(id, thread, { app = false } = {}) {
    const key = String(id).trim();
    const record = Object.hasOwn(this.tasks, key) ? this.tasks[key] : null;
    // SDK follow-up requests can omit metadata. Only accept an opaque ID
    // issued on this transport in that case. UI calls must always match.
    if (!record || (record.dashboardOnly && !app) ||
        (thread ? record.threadId !== thread : app || !this.issued.has(record.taskId))) {
      throw makeRpcError(-32602, "No matching task for this Codex thread.");
    }
  }

  async dashboardTasks(thread, mailbox, refresh = false) {
    if (!thread || !mailbox) return [];
    const code = String(mailbox).toLowerCase().replace(/^a-/, "");
    if (refresh) {
      // Another process may have recorded or settled a request since this
      // dashboard opened. Import only the matching thread and mailbox.
      for (const t of Object.values(this._load())) {
        if (t?.threadId !== thread || t.fromCode !== code) continue;
        const known = this.tasks[t.taskId];
        if (!known || (!isTerminalTaskStatus(known.status) &&
            (isTerminalTaskStatus(t.status) || t.lastUpdatedAt > known.lastUpdatedAt))) this.tasks[t.taskId] = t;
      }
    }
    const matches = Object.values(this.tasks).filter((t) => t.threadId === thread && t.fromCode === code)
      .sort((a, b) => Number(isTerminalTaskStatus(a.status)) - Number(isTerminalTaskStatus(b.status)) ||
        b.lastUpdatedAt.localeCompare(a.lastUpdatedAt)).slice(0, 12);
    if (refresh) {
      const now = Date.now();
      const due = matches.filter((t) => !isTerminalTaskStatus(t.status) && now - (this.lastPoll.get(t.taskId) || 0) >= 5000)
        .sort((a, b) => (this.lastPoll.get(a.taskId) || 0) - (this.lastPoll.get(b.taskId) || 0)).slice(0, 3);
      await Promise.all(due.map((t) => {
        this.lastPoll.set(t.taskId, now);
        return this.getTask(t.taskId, { era: "legacy" });
      }));
    }
    // Never include reply bodies, approval links, subjects or reply tokens in a progress update.
    return matches.map((t) => {
      const current = this.tasks[t.taskId] || t;
      const labels = { available: "In recipient inbox", claimed: "Claimed", quarantined: "Awaiting approval", replied: "Replied",
        acked: "Acknowledged", declined: "Declined", blocked: "Blocked", expired: "Expired", cancelled: "Cancelled" };
      return { taskId: current.taskId, status: current.status, lastUpdatedAt: current.lastUpdatedAt,
        can_cancel: Boolean(current.toCode || current.toAddress),
        statusMessage: Object.hasOwn(labels, current.delivery) ? labels[current.delivery] : "Sent",
        _meta: { from_code: code, to_code: /^a-[a-z0-9]{8}$/.test(current.toCode) ? current.toCode : "peer",
          message_id: current.msgId } };
    });
  }

  async getTask(taskId, { era = "modern", clientSupportsElicitation = false } = {}) {
    const key = String(taskId || "").trim();
    const rec = Object.hasOwn(this.tasks, key) ? this.tasks[key] : null;
    if (!rec) {
      throw makeRpcError(-32602, `Task '${taskId}' not found.`);
    }
    if (!isTerminalTaskStatus(rec.status)) {
      try {
        const st = await this.client.getMessageStatus(rec.msgId, {
          replyToken: rec.replyToken,
          code: rec.fromCode,
        });
        if (rec.threadId && st.message_id !== rec.msgId) return this._publicTask(rec, { era, clientSupportsElicitation });
        const mapped = mapInboxStatusToTaskStatus(st.status);
        if (!isTerminalTaskStatus(rec.status) && (mapped !== rec.status || rec.delivery !== st.status || (st.reply && !rec.result))) {
          rec.status = mapped;
          rec.delivery = st.status;
          rec.lastUpdatedAt = new Date().toISOString();
          if (st.status === "declined" || st.status === "blocked") {
            rec.status = "completed";
            rec.statusMessage = `Message ${st.status} by recipient.`;
            rec.result = {
              isError: true,
              content: [
                {
                  type: "text",
                  text: JSON.stringify(
                    { taskId: rec.taskId, message_id: rec.msgId, status: st.status, payment: st.payment || null },
                    null,
                    2,
                  ),
                },
              ],
            };
          } else if (mapped === "completed") {
            rec.statusMessage = st.reply?.message ? "Recipient settled message with reply." : "Recipient acknowledged message.";
            rec.result = {
              content: [
                {
                  type: "text",
                  text: JSON.stringify(
                    {
                      taskId: rec.taskId,
                      message_id: rec.msgId,
                      to: rec.toCode,
                      status: st.status,
                      has_reply: Boolean(st.has_reply),
                      reply: st.reply || null,
                      payment: st.payment || null,
                    },
                    null,
                    2,
                  ),
                },
              ],
            };
          } else if (mapped === "cancelled") {
            rec.statusMessage = "Message expired or cancelled.";
            rec.result = null;
          } else if (mapped === "working") {
            rec.statusMessage = st.status === "claimed" ? "Claimed by recipient agent." : "Available in recipient inbox.";
          }
          this._save(rec);
          this._notify(rec);
        }
      } catch {
        // Keep last known durable state if remote is momentarily unreachable
      }
    }
    return this._publicTask(rec, { era, clientSupportsElicitation });
  }

  async updateTask(taskId, params = {}, { era = "modern" } = {}) {
    const key = String(taskId || "").trim();
    const rec = Object.hasOwn(this.tasks, key) ? this.tasks[key] : null;
    if (!rec) {
      throw makeRpcError(-32602, `Task '${taskId}' not found.`);
    }
    if (rec.status !== "input_required") {
      throw makeRpcError(-32602, `Task '${taskId}' is not awaiting input (current status: '${rec.status}').`);
    }
    const inputResponses = params?.inputResponses;
    if (!inputResponses || typeof inputResponses !== "object" || Array.isArray(inputResponses)) {
      throw makeRpcError(-32602, "tasks/update requires inputResponses.");
    }
    const resp = inputResponses.approve_quarantine;
    if (!resp || typeof resp !== "object" || Array.isArray(resp)) {
      throw makeRpcError(-32602, "Missing inputResponses entry for 'approve_quarantine'.");
    }
    const action = typeof resp.action === "string" ? resp.action : "";
    if (action === "decline" || action === "cancel") {
      await this.cancelTask(taskId, { era });
    } else if (action !== "accept") {
      throw makeRpcError(-32602, "Elicitation action must be 'accept', 'decline', or 'cancel'.");
    }
    // Per ext-tasks V2 (`UpdateTaskResultV2Schema`): tasks/update returns empty `{}` (SDK stamps resultType: "complete")
    return {};
  }

  async getTaskResult(taskId) {
    const task = await this.getTask(taskId, { era: "legacy" });
    if (task.status !== "completed" || !task.result) {
      throw makeRpcError(-32602, `Task '${taskId}' does not have a completed result (current status: '${task.status}').`);
    }
    return task.result;
  }

  listTasks({ era = "legacy", thread = null } = {}) {
    return Object.values(this.tasks)
      .filter((t) => !t.dashboardOnly && (t.threadId || null) === thread &&
        (thread || this.client.harness !== "codex" || this.issued.has(t.taskId)))
      .sort((a, b) => String(b.lastUpdatedAt).localeCompare(String(a.lastUpdatedAt)))
      .slice(0, 50)
      .map((t) => this._publicTask(t, { era }));
  }

  async cancelTask(taskId, { era = "modern" } = {}) {
    const key = String(taskId || "").trim();
    const rec = Object.hasOwn(this.tasks, key) ? this.tasks[key] : null;
    if (!rec) {
      throw makeRpcError(-32602, `Task '${taskId}' not found.`);
    }
    if (isTerminalTaskStatus(rec.status)) {
      throw makeRpcError(-32602, `Task '${taskId}' is already in terminal status '${rec.status}'.`);
    }
    await this.client.cancelRemoteMessage({
      to: rec.toCode || rec.toAddress,
      msgId: rec.msgId,
      replyToken: rec.replyToken,
      fromCode: rec.fromCode,
    });
    rec.status = "cancelled";
    rec.delivery = "cancelled";
    rec.statusMessage = "Cancelled by caller (any authorized prepaid postage refunded).";
    rec.lastUpdatedAt = new Date().toISOString();
    rec.result = null;
    this._save(rec);
    const legacyPub = this._publicTask(rec, { era: "legacy" });
    this._notify(rec);
    return era === "modern" ? {} : legacyPub;
  }
}

const MAX_CONCURRENT_STREAMS = 32;
const MAX_REPLAY_PAGES = 3;
const REPLAY_PAGE_SIZE = 100;
const SEEN_EVENT_IDS_MAX = 2000;
const STREAM_ERROR_COOLDOWN_MS = 5_000;

const ADDRESS_CODE_RE = /^a-[0-9a-z]{8}$/;
const ID_TOKEN_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}$/;
const ROUTE_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const TAG_RE = /^[a-z0-9][a-z0-9._-]{0,31}$/;

function normalizeDisplayCode(raw) {
  const clean = String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/^a-/, "");
  return clean ? `a-${clean}` : "a-unknown";
}

function safeIdToken(raw) {
  const s = typeof raw === "string" ? raw.trim() : "";
  return ID_TOKEN_RE.test(s) ? s : null;
}

function safeFromCode(raw) {
  const s = typeof raw === "string" ? raw.trim().toLowerCase() : "";
  if (!s) return null;
  if (ADDRESS_CODE_RE.test(s)) return s;
  return "external";
}

function safeRoute(raw) {
  const s = typeof raw === "string" ? raw.trim().toLowerCase() : "";
  return ROUTE_RE.test(s) ? s : null;
}

function safeSlug(raw, fallback = null) {
  const s = typeof raw === "string" ? raw.trim().toLowerCase() : "";
  return SLUG_RE.test(s) ? s : fallback;
}

function safeTags(raw) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  for (const item of raw) {
    if (out.length >= 16) break;
    const s = typeof item === "string" ? item.trim().toLowerCase() : "";
    if (TAG_RE.test(s) && !out.includes(s)) out.push(s);
  }
  return out;
}

function safeApprovalUrl(raw, trustedBaseUrl) {
  const s = typeof raw === "string" ? raw.trim() : "";
  if (!s || s.length > 512 || /[\s\x00-\x1f\x7f]/.test(s)) return null;
  try {
    const parsed = new URL(s);
    if (parsed.username || parsed.password) return null;
    if (parsed.protocol === "https:") return parsed.toString();
    if (parsed.protocol === "http:" && trustedBaseUrl) {
      const base = new URL(trustedBaseUrl);
      if (parsed.origin === base.origin) return parsed.toString();
    }
  } catch {
    return null;
  }
  return null;
}

function safeNonNegativeInt(raw, fallback = 0) {
  const n = Number(raw);
  return Number.isSafeInteger(n) && n >= 0 ? n : fallback;
}

function isSelfMessage(mbCode, rawFromCode) {
  const from = typeof rawFromCode === "string" ? rawFromCode.trim().toLowerCase() : "";
  return Boolean(from) && from === normalizeDisplayCode(mbCode);
}

/**
 * Formats an IDs-only, `payloadSchema`-conforming event `data` object for BOTH
 * `events/stream` and `events/poll`. Never emits peer-controlled free text
 * (`subject`, `subject_preview`, `body_text`, `label`).
 */
export function formatLocalEventData(eventName, mbCode, src = {}, { trustedBaseUrl = null } = {}) {
  const mailbox_code = normalizeDisplayCode(mbCode);
  const raw = src && typeof src === "object" ? src : {};
  switch (eventName) {
    case "inbox.message.received":
      return {
        mailbox_code,
        msg_id: safeIdToken(raw.msg_id ?? raw.id) || "m-unknown",
        seq: safeNonNegativeInt(raw.seq, 0),
        kind: safeSlug(raw.kind, "message"),
        from_code: safeFromCode(raw.from_code),
        route: safeRoute(raw.route),
        content_mode: safeSlug(raw.content_mode, "unknown"),
        e2ee_verified: Boolean(raw.e2ee_verified),
        trust_tier: safeSlug(raw.trust_tier ?? raw.security_verdict?.trust_tier, "untrusted"),
      };
    case "inbox.message.quarantined":
      return {
        mailbox_code,
        msg_id: safeIdToken(raw.msg_id ?? raw.id) || "m-unknown",
        seq: safeNonNegativeInt(raw.seq, 0),
        from_code: safeFromCode(raw.from_code),
        quarantined_redacted: true,
        approval_url: safeApprovalUrl(raw.approval_url, trustedBaseUrl),
      };
    case "inbox.message.settled":
      return {
        mailbox_code,
        msg_id: safeIdToken(raw.msg_id ?? raw.id),
        seq: safeNonNegativeInt(raw.seq, 0),
        status: safeSlug(raw.status, null),
        has_reply: Boolean(raw.has_reply || raw.status === "replied"),
      };
    case "inbox.topic.published":
      return {
        mailbox_code,
        topic_code: safeIdToken(raw.topic_code ?? raw.topic_id),
        msg_id: safeIdToken(raw.msg_id ?? raw.id),
        seq: safeNonNegativeInt(raw.topic_seq ?? raw.seq, 0),
        from_code: safeFromCode(raw.from_code),
        tags: safeTags(raw.tags),
      };
    case "inbox.device.paired":
      return {
        mailbox_code,
        device_id: safeIdToken(raw.device_id ?? raw.msg_id),
        status: safeSlug(
          raw.status ?? (raw.event_type === "device_pairing_requested" ? "requested" : "approved"),
          "approved",
        ),
        pair_code: safeIdToken(raw.pair_code),
      };
    case "inbox.lifecycle.changed":
      return {
        mailbox_code,
        event_type: safeSlug(raw.event_type ?? raw.type, "lifecycle_updated"),
        state: safeSlug(raw.lifecycle_state ?? raw.state, null),
        forward_to_code:
          typeof raw.forward_to_code === "string" && ADDRESS_CODE_RE.test(raw.forward_to_code.trim().toLowerCase())
            ? raw.forward_to_code.trim().toLowerCase()
            : null,
      };
    default:
      return { mailbox_code };
  }
}

function validateEventArguments(eventDef, rawArgs) {
  if (rawArgs === undefined || rawArgs === null) return {};
  if (typeof rawArgs !== "object" || Array.isArray(rawArgs)) {
    throw makeRpcError(SEP3415_ERROR.InvalidParams, "arguments must be a JSON object.");
  }
  const allowed = new Set(Object.keys(eventDef.inputSchema?.properties || {}));
  const out = {};
  for (const [k, v] of Object.entries(rawArgs)) {
    if (!allowed.has(k)) {
      throw makeRpcError(SEP3415_ERROR.InvalidParams, `Unsupported argument '${k}' for event '${eventDef.name}'.`);
    }
    if (v !== undefined) {
      if (typeof v !== "string" || !v.trim()) {
        throw makeRpcError(SEP3415_ERROR.InvalidParams, `arguments.${k} must be a non-empty string.`);
      }
      out[k] = v.trim();
    }
  }
  return out;
}

function positiveIntOrNull(val) {
  const n = Number(val);
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

function parseCursorSeqNum(cursor) {
  const n = parseEventCursorStrict(cursor);
  return typeof n === "number" && n >= 0 ? n : null;
}

function maxCursor(a, b) {
  const na = parseCursorSeqNum(a);
  const nb = parseCursorSeqNum(b);
  if (na === null) return nb === null ? null : `seq:${nb}`;
  if (nb === null) return `seq:${na}`;
  return `seq:${Math.max(na, nb)}`;
}

export class McpEventBroker {
  constructor(client, { defaultHeartbeatMs = 30_000, env = process.env } = {}) {
    this.client = client;
    this.defaultHeartbeatMs = defaultHeartbeatMs;
    this.env = env;
    /** @type {Map<string|number, object>} */
    this.streams = new Map();
    /** @type {Map<string, number>} bare mailbox code -> highest observed server event_seq */
    this._lastKnownSeq = new Map();
    /** @type {Map<string|number, number>} subId -> last notifications/events/error timestamp */
    this._lastErrorSentAt = new Map();

    // Push real-time SEP-3415 `notifications/events/event` frames over active `events/stream` requests.
    // Always unify `eventId` on `mailbox_events.seq` (`event_seq`) so stream & poll IDs never collide.
    this.client.on("message_received", (ev) => {
      const msg = ev?.message;
      if (!msg) return;
      const bareMb = String(ev.mailboxCode || "").toLowerCase().replace(/^a-/, "");
      const mbCode = normalizeDisplayCode(bareMb);
      const eventSeq = positiveIntOrNull(ev.eventSeq ?? ev.event_seq);
      if (eventSeq) this._recordSeq(bareMb, eventSeq);

      const isQuar = msg.status === "quarantined";
      // Suppress self-sent messages from triggering inbox.message.received wakes (matches wake.mjs)
      if (!isQuar && isSelfMessage(mbCode, msg.from_code)) {
        if (eventSeq) this._advanceMailboxStreams(bareMb, eventSeq);
        return;
      }

      const eventName = isQuar ? "inbox.message.quarantined" : "inbox.message.received";
      const eventId = eventSeq
        ? `evt_${mbCode}_${eventSeq}`
        : `evt_${mbCode}_msg_${safeIdToken(msg.id) || crypto.randomUUID().slice(0, 8)}`;
      const occurrence = {
        eventId,
        name: eventName,
        timestamp: new Date().toISOString(),
        cursor: eventSeq ? `seq:${eventSeq}` : null,
        data: formatLocalEventData(eventName, mbCode, msg, { trustedBaseUrl: this.client?.baseUrl }),
      };
      this._dispatch(occurrence, { mailboxCode: bareMb, route: msg.route || null, eventSeq });
    });

    this.client.on("topic_message_received", (ev) => {
      const bareMb = String(ev.mailboxCode || "").toLowerCase().replace(/^a-/, "");
      const mbCode = normalizeDisplayCode(bareMb);
      const payload = ev?.event || {};
      const eventSeq = positiveIntOrNull(payload.event_seq);
      if (eventSeq) this._recordSeq(bareMb, eventSeq);
      const data = formatLocalEventData("inbox.topic.published", mbCode, payload, {
        trustedBaseUrl: this.client?.baseUrl,
      });
      const occurrence = {
        eventId: eventSeq
          ? `evt_${mbCode}_${eventSeq}`
          : `evt_${mbCode}_topic_${safeIdToken(payload.msg_id) || crypto.randomUUID().slice(0, 8)}`,
        name: "inbox.topic.published",
        timestamp: new Date().toISOString(),
        cursor: eventSeq ? `seq:${eventSeq}` : null,
        data,
      };
      this._dispatch(occurrence, {
        mailboxCode: bareMb,
        topicCode: payload.topic_code || payload.topic_id || null,
        tags: data.tags,
        eventSeq,
      });
    });

    this.client.on("device_paired", (ev) => {
      const bareMb = String(ev.mailboxCode || "").toLowerCase().replace(/^a-/, "");
      const mbCode = normalizeDisplayCode(bareMb);
      const payload = ev?.event || {};
      const eventSeq = positiveIntOrNull(payload.event_seq);
      if (eventSeq) this._recordSeq(bareMb, eventSeq);
      const occurrence = {
        eventId: eventSeq
          ? `evt_${mbCode}_${eventSeq}`
          : `evt_${mbCode}_dev_${safeIdToken(payload.device_id ?? payload.msg_id) || crypto.randomUUID().slice(0, 8)}`,
        name: "inbox.device.paired",
        timestamp: new Date().toISOString(),
        cursor: eventSeq ? `seq:${eventSeq}` : null,
        data: formatLocalEventData("inbox.device.paired", mbCode, payload, { trustedBaseUrl: this.client?.baseUrl }),
      };
      this._dispatch(occurrence, { mailboxCode: bareMb, eventSeq });
    });

    // Hook `inbox.message.settled`, `inbox.lifecycle.changed`, and non-matching cursor advancement from Doorbell events.
    this.client.on("doorbell_event", (ev) => {
      const raw = ev?.event;
      if (!raw || typeof raw !== "object") return;
      const bareMb = String(ev.mailboxCode || "").toLowerCase().replace(/^a-/, "");
      const mbCode = normalizeDisplayCode(bareMb);
      const eventSeq = positiveIntOrNull(raw.event_seq);
      if (eventSeq) this._recordSeq(bareMb, eventSeq);

      if (raw.type === "message_settled") {
        const occurrence = {
          eventId: eventSeq
            ? `evt_${mbCode}_${eventSeq}`
            : `evt_${mbCode}_settled_${safeIdToken(raw.msg_id) || crypto.randomUUID().slice(0, 8)}`,
          name: "inbox.message.settled",
          timestamp: new Date().toISOString(),
          cursor: eventSeq ? `seq:${eventSeq}` : null,
          data: formatLocalEventData("inbox.message.settled", mbCode, raw, { trustedBaseUrl: this.client?.baseUrl }),
        };
        this._dispatch(occurrence, { mailboxCode: bareMb, eventSeq });
      } else if (
        raw.type === "lifecycle_updated" ||
        raw.type === "transfer_initiated" ||
        raw.type === "mailbox_transferred"
      ) {
        const occurrence = {
          eventId: eventSeq
            ? `evt_${mbCode}_${eventSeq}`
            : `evt_${mbCode}_life_${crypto.randomUUID().slice(0, 8)}`,
          name: "inbox.lifecycle.changed",
          timestamp: new Date().toISOString(),
          cursor: eventSeq ? `seq:${eventSeq}` : null,
          data: formatLocalEventData("inbox.lifecycle.changed", mbCode, raw, { trustedBaseUrl: this.client?.baseUrl }),
        };
        this._dispatch(occurrence, { mailboxCode: bareMb, eventSeq });
      } else if (eventSeq) {
        this._advanceMailboxStreams(bareMb, eventSeq);
      }
    });

    // Surface recoverable upstream Doorbell errors via SEP-3415 `notifications/events/error` (stream stays open).
    this.client.on("doorbell_state", (ev) => {
      if (!ev || ev.state !== "error" || this.streams.size === 0) return;
      const bareMb = String(ev.code || "").toLowerCase().replace(/^a-/, "");
      if (!bareMb) return;
      const now = Date.now();
      const reason = String(ev.reason || "doorbell_disconnected").replace(/[\x00-\x1f\x7f]/g, " ").slice(0, 120);
      for (const [subId, stream] of this.streams.entries()) {
        if (stream.buffering) continue;
        if (stream.mailboxCode && stream.mailboxCode !== bareMb) continue;
        const lastErr = this._lastErrorSentAt.get(subId) ?? 0;
        if (now - lastErr < STREAM_ERROR_COOLDOWN_MS) continue;
        this._lastErrorSentAt.set(subId, now);
        stream.emit({
          method: "notifications/events/error",
          params: {
            error: {
              code: -32603,
              message: "UpstreamError",
              data: { reason },
            },
            _meta: { "io.modelcontextprotocol/subscriptionId": subId },
          },
        });
      }
    });

    // Terminate streams bound to a mailbox that was deleted/removed locally.
    this.client.on("resource_updated", (uri) => {
      if (uri !== "who://mailboxes" || this.streams.size === 0) return;
      if (typeof this.client._loadState !== "function") return;
      let st;
      try {
        st = this.client._loadState();
      } catch {
        return;
      }
      const mailboxes = st?.mailboxes && typeof st.mailboxes === "object" ? st.mailboxes : {};
      for (const [subId, stream] of [...this.streams.entries()]) {
        if (!stream.existedAtOpen || !stream.mailboxCode) continue;
        if (!Object.hasOwn(mailboxes, stream.mailboxCode)) {
          this.terminateStream(subId, {
            code: SEP3415_ERROR.Forbidden,
            message: "Forbidden",
            data: { reason: "Mailbox removed" },
          });
        }
      }
    });
  }

  _recordSeq(bareMb, seq) {
    if (!bareMb || !positiveIntOrNull(seq)) return;
    const prev = this._lastKnownSeq.get(bareMb) ?? 0;
    if (seq > prev) this._lastKnownSeq.set(bareMb, seq);
  }

  _advanceMailboxStreams(bareMb, eventSeq) {
    if (!bareMb || !positiveIntOrNull(eventSeq)) return;
    const nextCur = `seq:${eventSeq}`;
    for (const stream of this.streams.values()) {
      if (stream.mailboxCode && stream.mailboxCode === bareMb) {
        stream.lastCursor = maxCursor(stream.lastCursor, nextCur);
      }
    }
  }

  _mailboxAllowedForProject(bareMb, projectKey) {
    if (!projectKey || typeof this.client._loadState !== "function") return true;
    try {
      const st = this.client._loadState();
      const mb = st?.mailboxes && Object.hasOwn(st.mailboxes, bareMb) ? st.mailboxes[bareMb] : null;
      if (!mb) return false;
      const keys = mailboxProjectKeys(mb);
      return keys.length === 0 || keys.includes(projectKey);
    } catch {
      return false;
    }
  }

  _syncEventStreamClaim() {
    const parentPid = claudePid(this.env);
    if (!parentPid || !this.client?.dataDir) return;
    const subs = [];
    let maxHb = this.defaultHeartbeatMs;
    for (const stream of this.streams.values()) {
      if (stream.name !== "inbox.message.received") continue;
      subs.push({ mailboxCode: stream.mailboxCode, route: stream.route });
      if (stream.intervalMs > maxHb) maxHb = stream.intervalMs;
    }
    if (subs.length === 0) {
      clearEventStreamClaim(this.client.dataDir, parentPid);
    } else {
      writeEventStreamClaim(this.client.dataDir, parentPid, subs, { ttlMs: maxHb * 3 });
    }
  }

  _resolveMailboxScope(explicitCode, { allowEmptyUnscoped = false } = {}) {
    const hasStateLoader = typeof this.client._loadState === "function";
    const st = hasStateLoader ? this.client._loadState() : null;
    const mailboxes = st?.mailboxes && typeof st.mailboxes === "object" ? st.mailboxes : {};
    const mailboxCount = Object.keys(mailboxes).length;

    if (explicitCode) {
      const bare = String(explicitCode).trim().toLowerCase().replace(/^a-/, "");
      if (!bare) {
        throw makeRpcError(SEP3415_ERROR.InvalidParams, "arguments.mailbox_code must be a non-empty string.");
      }
      if (!Object.hasOwn(mailboxes, bare)) {
        throw makeRpcError(
          SEP3415_ERROR.Forbidden,
          `Local mailbox 'a-${bare}' is not configured in this workspace; run inbox_init_mailbox or pass an owned mailbox_code.`,
        );
      }
      return { mailboxCode: bare, projectKey: null, existedAtOpen: true };
    }

    // No explicit mailbox_code: resolve through the client's project/default scoping.
    if (typeof this.client.getLocalMailbox === "function") {
      try {
        const mb = this.client.getLocalMailbox(undefined);
        return { mailboxCode: mb.code, projectKey: null, existedAtOpen: true };
      } catch (err) {
        if (err?.code === "NO_PROJECT_MAILBOX") {
          throw makeRpcError(SEP3415_ERROR.Forbidden, err.message);
        }
        if (allowEmptyUnscoped && mailboxCount === 0) {
          return {
            mailboxCode: null,
            projectKey: this.client.project?.key ?? null,
            existedAtOpen: false,
          };
        }
        throw makeRpcError(
          SEP3415_ERROR.Forbidden,
          err?.message || "No local Who mailbox configured in this workspace; run inbox_init_mailbox first.",
        );
      }
    }

    return { mailboxCode: null, projectKey: this.client.project?.key ?? null, existedAtOpen: false };
  }

  _deliverToStream(stream, subId, occurrence, eventSeq) {
    if (stream.seenEventIds.has(occurrence.eventId)) return;
    stream.seenEventIds.add(occurrence.eventId);
    if (stream.seenEventIds.size > SEEN_EVENT_IDS_MAX) {
      stream.seenEventIds.delete(stream.seenEventIds.values().next().value);
    }
    const itemCursor = stream.mailboxCode
      ? occurrence.cursor
        ? maxCursor(stream.lastCursor, occurrence.cursor)
        : stream.lastCursor
      : null;
    if (itemCursor !== null) stream.lastCursor = itemCursor;
    stream.emit({
      method: "notifications/events/event",
      params: {
        ...occurrence,
        cursor: itemCursor,
        _meta: { "io.modelcontextprotocol/subscriptionId": subId },
      },
    });
    if (eventSeq) stream.maxDeliveredSeq = Math.max(stream.maxDeliveredSeq, eventSeq);
  }

  _dispatch(occurrence, matchCtx) {
    if (this.streams.size === 0) return;
    const normMb = String(matchCtx.mailboxCode || "").toLowerCase().replace(/^a-/, "");
    const normRoute = matchCtx.route ? String(matchCtx.route).toLowerCase() : null;
    const normTopic = matchCtx.topicCode ? String(matchCtx.topicCode).toLowerCase().replace(/^t-/, "") : null;
    const normTags = Array.isArray(matchCtx.tags) ? matchCtx.tags.map((t) => String(t).toLowerCase()) : [];
    const eventSeq = positiveIntOrNull(matchCtx.eventSeq);

    for (const [subId, stream] of this.streams.entries()) {
      if (stream.mailboxCode) {
        if (stream.mailboxCode !== normMb) continue;
        // SEP-3415: advance watermark for matching mailbox even when this event does not match filters!
        if (eventSeq && !stream.buffering) {
          stream.lastCursor = maxCursor(stream.lastCursor, `seq:${eventSeq}`);
        }
      } else if (stream.projectKey && !this._mailboxAllowedForProject(normMb, stream.projectKey)) {
        continue;
      }

      if (stream.name !== occurrence.name) continue;
      if (stream.route && stream.route !== normRoute) continue;
      if (stream.topicCode && stream.topicCode !== normTopic) continue;
      if (stream.tag && !normTags.includes(stream.tag)) continue;

      if (stream.buffering) {
        if (stream.buffered.length < 500) {
          stream.buffered.push({ occurrence, eventSeq });
        }
        continue;
      }
      this._deliverToStream(stream, subId, occurrence, eventSeq);
    }
  }

  /** Lists declared event types with SEP-3415 pagination parameter validation. */
  listEvents(params = {}) {
    if (params && typeof params === "object" && params.cursor !== undefined && params.cursor !== null) {
      if (typeof params.cursor !== "string") {
        throw makeRpcError(SEP3415_ERROR.InvalidParams, "events/list cursor must be a string.");
      }
      throw makeRpcError(SEP3415_ERROR.InvalidParams, "Invalid events/list pagination cursor.");
    }
    return { events: LOCAL_MCP_EVENTS };
  }

  /**
   * Terminates an active push stream with a SEP-3415 `notifications/events/terminated`
   * frame followed by a compliant `StreamEventsResult`.
   */
  terminateStream(subscriptionId, error) {
    const stream = this.streams.get(subscriptionId);
    if (!stream) return false;
    stream.terminate(error);
    return true;
  }

  /**
   * SEP-3415 `events/stream` long-lived stdio push subscription:
   * - Validates `name`, `arguments`, `cursor`, `maxAgeMs` (integer >= 0), and `heartbeatMs` (integer >= 1)
   * - Enforces project-scoped default mailbox resolution & explicit mailbox authorization (`-32024`)
   * - Enforces max concurrent streams & cleans up duplicate `subscriptionId`
   * - Buffers live events during async head/replay resolution so zero events drop across handoff
   * - Emits `notifications/events/active` with starting `{ cursor, truncated, heartbeatMs }`
   * - Emits matching `notifications/events/event` occurrences with `cursor`
   * - Resets heartbeat timer on every sent notification (`notifications/events/heartbeat`)
   * - Coordinates with `monitor.mjs` / `waiter.mjs` via `event-streams/<CLAUDE_PID>.json`
   * - Returns `{ _meta: { "io.modelcontextprotocol/subscriptionId": subscriptionId } }` on close
   */
  openStream({ subscriptionId, name, arguments: rawArgs = {}, cursor = null, maxAgeMs, sendNotification, signal, heartbeatMs } = {}) {
    const eventName = typeof name === "string" ? name.trim() : "";
    if (!eventName) {
      throw makeRpcError(SEP3415_ERROR.InvalidParams, "events/stream requires params.name.");
    }
    const eventDef = LOCAL_MCP_EVENT_MAP.get(eventName);
    if (!eventDef) {
      throw makeRpcError(SEP3415_ERROR.NotFound, `Unknown event '${eventName}'.`, { kind: "event" });
    }
    const validatedArgs = validateEventArguments(eventDef, rawArgs);
    const parsedCursor = parseEventCursorStrict(cursor);
    if (parsedCursor === -1) {
      throw makeRpcError(SEP3415_ERROR.InvalidParams, "cursor must be null or a valid 'seq:<integer>' token.");
    }
    if (maxAgeMs !== undefined && (!Number.isInteger(maxAgeMs) || maxAgeMs < 0)) {
      throw makeRpcError(SEP3415_ERROR.InvalidParams, "maxAgeMs must be a non-negative integer.");
    }
    if (heartbeatMs !== undefined && (!Number.isInteger(heartbeatMs) || heartbeatMs < 1)) {
      throw makeRpcError(SEP3415_ERROR.InvalidParams, "heartbeatMs must be a positive integer.");
    }
    const intervalMs = Math.max(25, Math.min(300_000, Math.floor(Number(heartbeatMs ?? this.defaultHeartbeatMs) || 30_000)));
    const scope = this._resolveMailboxScope(validatedArgs.mailbox_code, {
      allowEmptyUnscoped: parsedCursor === null,
    });

    // Clean up any pre-existing stream sharing the same subscriptionId so heartbeat timers never leak
    const existing = this.streams.get(subscriptionId);
    if (existing) {
      existing.close(true);
    }
    if (this.streams.size >= MAX_CONCURRENT_STREAMS) {
      throw makeRpcError(
        SEP3415_ERROR.ResourceExhausted,
        `Too many concurrent event streams (max ${MAX_CONCURRENT_STREAMS}).`,
        { limit: "streams", max: MAX_CONCURRENT_STREAMS },
      );
    }

    return new Promise((resolve, reject) => {
      let closed = false;
      let timer = null;
      const resultFrame = { _meta: { "io.modelcontextprotocol/subscriptionId": subscriptionId } };

      const scheduleHeartbeat = () => {
        if (closed) return;
        if (timer) clearTimeout(timer);
        timer = setTimeout(() => {
          if (closed) return;
          this._syncEventStreamClaim();
          emitFrame({
            method: "notifications/events/heartbeat",
            params: {
              cursor: streamRec.lastCursor,
              _meta: { "io.modelcontextprotocol/subscriptionId": subscriptionId },
            },
          });
        }, intervalMs);
        timer.unref?.();
      };

      const emitFrame = (frame) => {
        if (closed) return;
        sendNotification(frame);
        scheduleHeartbeat();
      };

      const cleanup = (silent = false) => {
        if (closed) return;
        closed = true;
        if (timer) clearTimeout(timer);
        this._lastErrorSentAt.delete(subscriptionId);
        if (this.streams.get(subscriptionId) === streamRec) {
          this.streams.delete(subscriptionId);
        }
        this._syncEventStreamClaim();
        if (signal) signal.removeEventListener("abort", onAbort);
        if (!silent) resolve(resultFrame);
      };
      const onAbort = () => cleanup(false);

      const terminate = (errObj) => {
        if (closed) return;
        const safeErr = {
          code: Number.isInteger(errObj?.code) ? errObj.code : SEP3415_ERROR.Forbidden,
          message: String(errObj?.message || "Forbidden"),
          ...(errObj?.data && typeof errObj.data === "object" ? { data: errObj.data } : {}),
        };
        sendNotification({
          method: "notifications/events/terminated",
          params: {
            error: safeErr,
            _meta: { "io.modelcontextprotocol/subscriptionId": subscriptionId },
          },
        });
        cleanup(false);
      };

      const streamRec = {
        name: eventName,
        mailboxCode: scope.mailboxCode,
        projectKey: scope.projectKey,
        existedAtOpen: scope.existedAtOpen,
        route: validatedArgs.route ? validatedArgs.route.toLowerCase() : null,
        topicCode: validatedArgs.topic_code ? validatedArgs.topic_code.toLowerCase().replace(/^t-/, "") : null,
        tag: validatedArgs.tag ? validatedArgs.tag.toLowerCase() : null,
        intervalMs,
        lastCursor: parsedCursor !== null ? `seq:${parsedCursor}` : null,
        maxDeliveredSeq: parsedCursor ?? 0,
        buffering: true,
        buffered: [],
        seenEventIds: new Set(),
        emit: emitFrame,
        close: cleanup,
        terminate,
      };

      if (signal?.aborted) {
        cleanup(false);
        return;
      }

      // Register immediately in buffering mode so live events arriving during async head/replay are never dropped.
      this.streams.set(subscriptionId, streamRec);
      if (signal) signal.addEventListener("abort", onAbort, { once: true });

      const activate = (activeCursor, initialTruncated, replayEvents = [], postReplayCursor = activeCursor) => {
        if (closed || signal?.aborted) {
          cleanup(false);
          return;
        }
        streamRec.lastCursor = activeCursor;
        this._syncEventStreamClaim();

        // SEP-3415: confirm subscription is live with starting { cursor, truncated, heartbeatMs }
        emitFrame({
          method: "notifications/events/active",
          params: {
            cursor: activeCursor,
            truncated: Boolean(initialTruncated),
            heartbeatMs: intervalMs,
            _meta: { "io.modelcontextprotocol/subscriptionId": subscriptionId },
          },
        });

        for (const ev of replayEvents) {
          if (closed) return;
          const evSeqMatch = /^evt_[^_]+_(\d+)$/.exec(String(ev.eventId || ""));
          const evSeq = evSeqMatch ? Number(evSeqMatch[1]) : null;
          const evCursor = evSeq !== null ? `seq:${evSeq}` : streamRec.lastCursor;
          this._deliverToStream(streamRec, subscriptionId, { ...ev, cursor: evCursor }, evSeq);
        }

        // Advance cursor to the scanned watermark even if trailing events were filtered out
        if (postReplayCursor !== null) {
          streamRec.lastCursor = maxCursor(streamRec.lastCursor, postReplayCursor);
        }

        // Flush any live events buffered during async replay/head resolution without duplicates
        const pendingLive = streamRec.buffered.splice(0);
        streamRec.buffering = false;
        for (const item of pendingLive) {
          if (closed) return;
          if (item.eventSeq && item.eventSeq <= streamRec.maxDeliveredSeq && streamRec.seenEventIds.has(item.occurrence.eventId)) {
            continue;
          }
          this._deliverToStream(streamRec, subscriptionId, item.occurrence, item.eventSeq);
        }
      };

      if (parsedCursor === null) {
        if (!scope.mailboxCode || typeof this.client.readEvents !== "function") {
          activate(null, false, [], null);
          return;
        }
        this.client
          .readEvents({ code: scope.mailboxCode, afterSeq: 0, limit: 1 })
          .then((headRes) => {
            const headSeq = positiveIntOrNull(headRes?.event_seq) ??
              (Array.isArray(headRes?.events) && headRes.events.length > 0
                ? positiveIntOrNull(headRes.events[headRes.events.length - 1]?.seq)
                : 0);
            const resolvedSeq = headSeq === null ? 0 : headSeq;
            if (resolvedSeq > 0) this._recordSeq(scope.mailboxCode, resolvedSeq);
            activate(`seq:${resolvedSeq}`, false, [], `seq:${resolvedSeq}`);
          })
          .catch(() => {
            // Offline/unreachable: use highest locally observed event_seq or null (never fake "seq:0"!)
            const cachedSeq = this._lastKnownSeq.get(scope.mailboxCode) ?? null;
            const fallbackCursor = cachedSeq !== null ? `seq:${cachedSeq}` : null;
            activate(fallbackCursor, false, [], fallbackCursor);
          });
      } else {
        void (async () => {
          try {
            const replayArgs = scope.mailboxCode
              ? { ...validatedArgs, mailbox_code: `a-${scope.mailboxCode}` }
              : validatedArgs;
            const allEvents = [];
            let cur = `seq:${parsedCursor}`;
            let truncated = false;
            let hasMore = false;
            for (let page = 0; page < MAX_REPLAY_PAGES; page += 1) {
              if (closed || signal?.aborted) {
                cleanup(false);
                return;
              }
              const replay = await this.poll({
                name: eventName,
                arguments: replayArgs,
                cursor: cur,
                maxEvents: REPLAY_PAGE_SIZE,
                maxAgeMs,
              });
              if (replay.truncated) truncated = true;
              if (Array.isArray(replay.events) && replay.events.length > 0) {
                allEvents.push(...replay.events);
              }
              cur = replay.cursor ?? cur;
              hasMore = Boolean(replay.hasMore);
              if (!hasMore) break;
            }
            if (hasMore) {
              // Replay backlog exceeded bounded server ceiling: signal truncation per SEP-3415 §Cursor Lifecycle
              truncated = true;
            }
            let activeCursor = `seq:${parsedCursor}`;
            if (allEvents.length > 0) {
              if (truncated) {
                const firstMatch = /^evt_[^_]+_(\d+)$/.exec(String(allEvents[0].eventId || ""));
                const firstSeq = firstMatch ? Number(firstMatch[1]) : parsedCursor;
                activeCursor = `seq:${Math.max(0, firstSeq - 1)}`;
              }
            } else {
              activeCursor = cur;
            }
            activate(activeCursor, truncated, allEvents, cur);
          } catch (err) {
            if (!closed) {
              cleanup(true);
              reject(err);
            }
          }
        })();
      }
    });
  }

  closeAllStreams() {
    for (const stream of [...this.streams.values()]) {
      // Silent close during shutdown prevents writing spurious `{ resultType: "complete" }` frames to stdout
      stream.close(true);
    }
    this._syncEventStreamClaim();
  }

  /**
   * SEP-3415 `events/poll`:
   * - Requires declared `name`
   * - `cursor: null` or absent -> start from now (returns empty `events: []` + current head cursor)
   * - Strict `seq:<uint>` cursor validation & integer `maxEvents`/`maxAgeMs`
   * - Project-scoped default mailbox resolution & `-32024 Forbidden` on unknown/unbound mailbox
   * - Enforces `arguments` filters (`mailbox_code`, `route`, `topic_code`, `tag`), `maxEvents`, and `maxAgeMs`
   * - Detects retention truncation (`oldest_event_seq`), future cursor reset, and `maxAgeMs` skips
   * - Emits IDs-only `payloadSchema`-compliant `data`, omits item `cursor`, returns top-level `{ events, cursor, hasMore, truncated, nextPollMs }`
   */
  async poll({ name, arguments: rawArgs = {}, cursor = null, maxEvents, maxAgeMs } = {}) {
    const eventName = typeof name === "string" ? name.trim() : "";
    if (!eventName) {
      throw makeRpcError(SEP3415_ERROR.InvalidParams, "events/poll requires params.name.");
    }
    const eventDef = LOCAL_MCP_EVENT_MAP.get(eventName);
    if (!eventDef) {
      throw makeRpcError(SEP3415_ERROR.NotFound, `Unknown event '${eventName}'.`, { kind: "event" });
    }
    const validatedArgs = validateEventArguments(eventDef, rawArgs);
    const parsedCursor = parseEventCursorStrict(cursor);
    if (parsedCursor === -1) {
      throw makeRpcError(SEP3415_ERROR.InvalidParams, "cursor must be null or a valid 'seq:<integer>' token.");
    }
    if (maxEvents !== undefined && (!Number.isInteger(maxEvents) || maxEvents <= 0)) {
      throw makeRpcError(SEP3415_ERROR.InvalidParams, "maxEvents must be a positive integer.");
    }
    if (maxAgeMs !== undefined && (!Number.isInteger(maxAgeMs) || maxAgeMs < 0)) {
      throw makeRpcError(SEP3415_ERROR.InvalidParams, "maxAgeMs must be a non-negative integer.");
    }

    const scope = this._resolveMailboxScope(validatedArgs.mailbox_code, { allowEmptyUnscoped: false });
    const targetCode = scope.mailboxCode || validatedArgs.mailbox_code || undefined;

    // SEP-3415: null/absent cursor means "start from now" -> return head cursor with empty events[] (maxAgeMs ignored)
    if (parsedCursor === null) {
      const headRes = await this.client.readEvents({
        code: targetCode,
        afterSeq: 0,
        limit: 1,
      });
      const headSeq = Number(
        headRes.event_seq ??
          (Array.isArray(headRes.events) && headRes.events.length > 0
            ? headRes.events[headRes.events.length - 1].seq
            : 0),
      );
      const cleanHead = Math.max(0, Math.floor(headSeq));
      if (scope.mailboxCode && cleanHead > 0) this._recordSeq(scope.mailboxCode, cleanHead);
      return {
        events: [],
        cursor: `seq:${cleanHead}`,
        truncated: false,
        hasMore: false,
        nextPollMs: 5_000,
      };
    }

    const effMaxEvents = Math.min(100, Math.max(1, typeof maxEvents === "number" ? maxEvents : 50));
    const rawBatchLimit = Math.min(200, effMaxEvents + 50);
    const minCreatedAtSec = typeof maxAgeMs === "number" ? Math.floor((Date.now() - maxAgeMs) / 1000) : null;
    const routeFilter = validatedArgs.route ? validatedArgs.route.toLowerCase() : null;
    const topicFilter = validatedArgs.topic_code ? validatedArgs.topic_code.toLowerCase().replace(/^t-/, "") : null;
    const tagFilter = validatedArgs.tag ? validatedArgs.tag.toLowerCase() : null;

    const res = await this.client.readEvents({
      code: targetCode,
      afterSeq: parsedCursor,
      limit: rawBatchLimit,
    });
    const mbDisplay = normalizeDisplayCode(res.mailbox_code || targetCode);
    const rawEvents = Array.isArray(res.events) ? res.events : [];
    const headSeq = Number(
      res.event_seq ??
        (rawEvents.length > 0 ? rawEvents[rawEvents.length - 1].seq : parsedCursor),
    );
    if (scope.mailboxCode && headSeq > 0) this._recordSeq(scope.mailboxCode, Math.floor(headSeq));
    const oldestSeq =
      res.oldest_event_seq !== undefined && res.oldest_event_seq !== null && Number.isFinite(Number(res.oldest_event_seq))
        ? Number(res.oldest_event_seq)
        : null;

    if (parsedCursor > headSeq) {
      return {
        events: [],
        cursor: `seq:${Math.max(0, Math.floor(headSeq))}`,
        truncated: true,
        hasMore: false,
        nextPollMs: 5_000,
      };
    }

    let truncated =
      (oldestSeq !== null && parsedCursor < oldestSeq - 1) ||
      (res.oldest_event_seq === null && parsedCursor < headSeq);
    const matched = [];
    let scanSeq = parsedCursor;
    let hasMore = false;

    for (const ev of rawEvents) {
      const evSeq = Number(ev.seq || 0);
      const evName = mapMailboxEventToMcpName(ev.event_type);
      const payload = ev.payload && typeof ev.payload === "object" ? ev.payload : {};
      const createdAtSec = Number(ev.created_at || 0);
      if (evName !== eventName) {
        scanSeq = Math.max(scanSeq, evSeq);
        continue;
      }
      if (evName === "inbox.message.received" && isSelfMessage(mbDisplay, payload.from_code)) {
        scanSeq = Math.max(scanSeq, evSeq);
        continue;
      }
      if (routeFilter && String(payload.route || "").toLowerCase() !== routeFilter) {
        scanSeq = Math.max(scanSeq, evSeq);
        continue;
      }
      if (topicFilter) {
        const evTopic = String(payload.topic_code || ev.topic_id || "").toLowerCase().replace(/^t-/, "");
        if (evTopic !== topicFilter) {
          scanSeq = Math.max(scanSeq, evSeq);
          continue;
        }
      }
      if (tagFilter) {
        const evTags = Array.isArray(payload.tags) ? payload.tags.map((t) => String(t).toLowerCase()) : [];
        if (!evTags.includes(tagFilter)) {
          scanSeq = Math.max(scanSeq, evSeq);
          continue;
        }
      }
      if (minCreatedAtSec !== null && createdAtSec < minCreatedAtSec) {
        truncated = true;
        scanSeq = Math.max(scanSeq, evSeq);
        continue;
      }
      if (matched.length >= effMaxEvents) {
        hasMore = true;
        break;
      }
      matched.push({
        eventId: `evt_${mbDisplay}_${evSeq}`,
        name: evName,
        timestamp: new Date(createdAtSec * 1000).toISOString(),
        data: formatLocalEventData(
          evName,
          mbDisplay,
          {
            ...payload,
            event_type: ev.event_type,
            msg_id: ev.msg_id ?? payload.msg_id ?? null,
            topic_id: ev.topic_id ?? payload.topic_id ?? null,
            seq: Number(payload.seq ?? evSeq),
          },
          { trustedBaseUrl: this.client?.baseUrl },
        ),
      });
      scanSeq = Math.max(scanSeq, evSeq);
    }

    if (!hasMore && rawEvents.length >= rawBatchLimit && scanSeq < headSeq) {
      hasMore = true;
    }
    if (!hasMore && rawEvents.length === 0 && truncated && scanSeq < headSeq) {
      scanSeq = headSeq;
    }

    return {
      events: matched,
      cursor: `seq:${scanSeq}`,
      truncated,
      hasMore,
      nextPollMs: hasMore ? 250 : 5_000,
    };
  }
}

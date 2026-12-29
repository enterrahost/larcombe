# POPIA consent lifecycle — late replies

**Date:** 2026-12-29
**Status:** Decision note, not legal advice

## Rule: never-mail is about sending, not about listening

The first consent request may be sent **once** per sending legal entity, recipient company and channel. If there is no reply, or the reply is a negative/automatic response, SellBird must not **send anything** — not a reminder, not a follow-up, not a second campaign, not a Christmas greeting.

But SellBird must still **receive and record any later inbound message**. A recipient who didn't reply for three weeks or six months may write later and ask for information. That inbound message is a consent event.

**States for a recipient (per sending legal entity + company):**

| Event | State | What SellBird may send |
|---|---|---|
| No request yet | `eligible` | One consent request (if no suppression) |
| **Any mail sent** | `never_mail` | **Nothing automatic, ever** — the sent mail itself creates the block; wait for a positive reply |
| Positive reply to that mail | `consented` | Follow-up allowed, within the consent scope |
| Reply: positive ("yes, tell me more") | `consented` | Follow-up within scope, plus ordinary sequences the consent covers |
| Reply: negative or opt-out | `declined` | Nothing; permanent never-mail |
| No reply (any length of time) | stays `never_mail` | Nothing automatic; can only move to `consented` if they later reply positively |
| Reply: out-of-office / auto-response | `auto_replied` | Nothing automatic; treat as no reply for sending; **keep listening** and allow a later genuine positive reply to change state |
| Later unsolicited inbound: "send me information" | `consented` | Follow-up allowed, with the new reply recorded as evidence |

### The key implementation consequence

`never-mail` must block **automatic and human-triggered outbound from SellBird**, but must not block **inbound reading** or an explicit operator-initiated update. A late positive reply is not a "second request" — it is the recipient starting the conversation.

- The handler keeps polling the inbox for the address even when the send record is `never-mail`.
- If a human (or operator) later wants to send a specific reply, the UI must offer **"Send one-off reply to their inbound message"**, record the fact that the recipient initiated this contact, and attach their latest reply as evidence.
- That explicit one-off reply must bypass the one-shot request block (but never a hard opt-out, legal hold, or "stop emailing me" phrase).
- The *sender company's* record must show: `request_sent_at`, `inbound_reply_at`, `consent_scope`, `evidence_message_id`.
- The transition `never_mail → consented` is permanent history, not a deletion of the original one-shot. A later no/stop moves to `declined` and is permanent.

### What counts as a late positive reply

- Contains a clear request for more information, a question, or "yes please / send it".
- Is not an opt-out, "not interested", automatic reply, or unknown-address noise.
- Is a reply from the same recipient email (or a mapped address) to the sender's original message or a new message to the sender's mailbox.
- The original consent request's one-shot is already used; this is not permission to send another request, it is the recipient initiating a conversation.

### No silence timer needed

Sending **any** mail in POPIA mode immediately sets `never_mail`; there is no deadline to wait for. The state never auto-advances to `consented`. The handler keeps listening; only a genuine positive reply advances it.

### OOO / auto-reply nuance

An out-of-office suggests the mailbox is active but the person may not have seen the message. It is still **not consent** and the record stays `never_mail`; no automatic send. A later positive reply can still move `never_mail → consented`.

### Summary

- **No automatic mail after a non-positive or absent reply — ever** (except nothing at all for a hard opt-out).
- **A late inbound positive reply updates the state and allows a human-approved response**; it never triggers a second unsolicited request.
- The permanent record is the sender's audit trail, not a wall that prevents the recipient from re-engaging.

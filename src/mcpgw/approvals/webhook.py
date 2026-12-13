"""Async Slack-compatible webhook notifier with retries and secret redaction."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import httpx

from mcpgw.approvals.models import ApprovalRecord

logger = logging.getLogger("mcpgw.approvals.webhook")


def build_approval_webhook_payload(record: ApprovalRecord) -> dict[str, Any]:
    """Build a Slack-compatible webhook payload without unredacted sensitive arguments."""
    preview = record.args_preview or "{}"
    summary = (
        f"[mcpgw] Approval required ({record.id}): "
        f"identity={record.identity} tool={record.server}__{record.tool} "
        f"rule={record.rule_id or '-'}"
    )
    return {
        "text": summary,
        "blocks": [
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"*{summary}*\n"
                        f"• *Run ID:* `{record.run_id or 'none'}`\n"
                        f"• *Args Hash:* `{record.args_hash[:16]}`\n"
                        f"• *Args Preview (redacted):* `{preview}`\n"
                        f"• *Expires At:* `{record.expires_at}`\n"
                        f"• *Approve:* `mcpgw approvals approve {record.id} --scope call`"
                    ),
                },
            }
        ],
        "mcpgw_approval": {
            "id": record.id,
            "run_id": record.run_id,
            "identity": record.identity,
            "server": record.server,
            "tool": record.tool,
            "args_hash": record.args_hash,
            "args_preview": preview,
            "labels": list(record.labels),
            "rule_id": record.rule_id,
            "status": record.status,
            "expires_at": record.expires_at,
        },
    }


class WebhookNotifier:
    """Delivers Slack-compatible approval notifications with bounded exponential retries."""

    def __init__(
        self,
        url: str,
        *,
        timeout_s: float = 5.0,
        max_retries: int = 2,
        backoff_s: float = 0.05,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.url = url
        self.timeout_s = timeout_s
        self.max_retries = max(0, max_retries)
        self.backoff_s = backoff_s
        self._client = client

    async def notify(self, record: ApprovalRecord) -> bool:
        """Send an approval notification; return True on 2xx delivery, False after retries."""
        payload = build_approval_webhook_payload(record)
        owns_client = self._client is None
        client = (
            self._client
            if self._client is not None
            else httpx.AsyncClient(timeout=self.timeout_s, trust_env=False)
        )
        try:
            delay = self.backoff_s
            for attempt in range(self.max_retries + 1):
                try:
                    resp = await client.post(self.url, json=payload, timeout=self.timeout_s)
                    if 200 <= resp.status_code < 300:
                        return True
                    logger.warning(
                        "Approval webhook %s attempt %d returned status %d",
                        record.id,
                        attempt + 1,
                        resp.status_code,
                    )
                except Exception as exc:
                    logger.warning(
                        "Approval webhook %s attempt %d failed: %s",
                        record.id,
                        attempt + 1,
                        exc,
                    )
                if attempt < self.max_retries:
                    await asyncio.sleep(delay)
                    delay *= 2.0
            logger.error(
                "Approval webhook delivery failed permanently for %s after %d attempts",
                record.id,
                self.max_retries + 1,
            )
            return False
        finally:
            if owns_client:
                await client.aclose()

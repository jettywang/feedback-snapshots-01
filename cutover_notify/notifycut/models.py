"""Persistent event/outbox record.

A row is inserted in the *same* transaction as the business operation it
describes, on the authoritative alias for the current cutover phase. The row
itself is the durable outbox: the commit-bound ``on_commit`` hook gives the
fast notification path, while the independent consumer scans this table on
both aliases to recover any dispatch that never reached the queue.

A record whose savepoint is rolled back never becomes a row, and Django's
savepoint-aware ``on_commit`` filtering discards its hook as well.
"""
from django.db import models


class EventRecord(models.Model):
    event_id = models.UUIDField(primary_key=True)
    run_id = models.CharField(max_length=64)
    # Client-supplied idempotency / duplicate-submission credential. Unique per
    # database so retries of the same credential converge on one record.
    credential = models.CharField(max_length=160)
    # Alias/database that authoritatively holds this committed row ("old"/"new").
    alias = models.CharField(max_length=8)
    kind = models.CharField(max_length=48)
    phase = models.CharField(max_length=48, blank=True, default="")
    payload = models.TextField(blank=True, default="")
    # Wall-clock time.time() captured when the row is created (latency fallback).
    created_ts = models.FloatField()
    # pending -> sent once the consumer has durably recorded the notification.
    notify_state = models.CharField(max_length=16, default="pending")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        app_label = "notifycut"
        db_table = "nc_event"
        constraints = [
            models.UniqueConstraint(fields=["credential"], name="nc_event_cred_uniq"),
        ]
        indexes = [
            models.Index(fields=["run_id"], name="nc_event_run_idx"),
            models.Index(fields=["notify_state"], name="nc_event_state_idx"),
            models.Index(fields=["run_id", "alias"], name="nc_event_run_alias_idx"),
        ]

    def __str__(self):
        return f"EventRecord({self.credential}@{self.alias}/{self.kind})"

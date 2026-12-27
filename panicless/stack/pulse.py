"""Persist only the last bounded health result, with its exact runtime binding."""

import time
from typing import Literal

from pydantic import Field

from ..inputs import CONFIG_LIMIT, present, read_input, unique_json
from ..models import Record
from ..stream.signals import Count, Timestamp
from ..stream.survey import Mode
from .settings import Ingress, encode, fingerprint, save_file

FRESH = 120


class Reading(Record):
    ingress: Ingress
    gateway: bool
    application: bool
    control: bool
    events: bool
    storage: bool
    learning: Literal["off", "ready", "warming", "unknown"]
    mode: Mode | None = None
    rules: Count = 0
    requests: Count = 0
    pauses: Count = 0
    groups: Count = 0
    alerts: Count = 0
    open_alert: bool = False
    gaps: Count = 0
    invalid: Count = 0
    conflicts: Count = 0
    paused_exports: Count = 0
    paused_order_reads: Count = 0
    paused_checkouts: Count = 0
    minute: Count = 0
    rejected: Count = 0
    edge: Count = 0
    failed: Count = 0

    @property
    def healthy(self):
        return all((self.gateway, self.application, self.control, self.events, self.storage))


class Snapshot(Record):
    at: Timestamp
    fingerprint: str = Field(pattern=r"^[a-f0-9]{64}$")
    items: list[Reading] = Field(min_length=1, max_length=2)

    def fresh(self, now):
        return 0 <= now - self.at <= FRESH


def identity(site, active):
    return fingerprint([site.project, active.model_dump()])


def remember(site, active, rows):
    items = [
        Reading.model_validate({k: v for k, v in row.items() if k in Reading.model_fields})
        for row in rows
    ]
    record = Snapshot(at=int(time.time()), fingerprint=identity(site, active), items=items)
    save_file(site.data / "pulse.json", encode(record.model_dump()))


def read(site, active):
    path = site.data / "pulse.json"
    if not active or not present(path) or active.config != site.config:
        return None
    latest = Snapshot.model_validate(unique_json(read_input(path, CONFIG_LIMIT)))
    if latest.fingerprint != identity(site, active) or [
        item.ingress for item in latest.items
    ] != sorted(site.config.listeners):
        return None
    return latest

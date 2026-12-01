"""Validated boundaries between source material, retrieval and job evidence."""

import hashlib
import json
from datetime import datetime
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator, model_validator

Mode = Literal["legacy", "bm25", "dense", "hybrid", "hybrid_rerank"]
Role = Literal["analyst", "persistence", "c2", "correlation", "response", "single_agent"]
Kind = Literal[
    "attack_technique",
    "attack_mitigation",
    "forensic_artifact",
    "log_reference",
    "detection_rule",
    "investigation_playbook",
    "custom_reference",
]
Short = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=250)]
Review = Literal["source_extracted", "human_reviewed", "unreviewed", "quarantined"]


def digest(data):
    if not isinstance(data, bytes):
        data = json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(data).hexdigest()


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Provenance(Strict):
    source_id: Short
    source_url: str = Field(min_length=1, max_length=2000)
    source_revision: str = Field(pattern=r"^[a-f0-9]{40}([a-f0-9]{24})?$")
    source_path: Short
    locator: Short
    raw_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    retrieved_at: datetime
    license: Short

    @field_validator("source_url")
    @classmethod
    def source_link(cls, value):
        if value == "repo:app/services/recommendations.py":
            return value
        parsed = urlsplit(value)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("Invalid reference URL")
        return value

    @field_validator("retrieved_at")
    @classmethod
    def aware(cls, value):
        if value.utcoffset() is None:
            raise ValueError("Timezone required")
        return value

    @field_validator("license", "source_path", "locator")
    @classmethod
    def resolved(cls, value):
        if value.casefold() in {
            "unknown",
            "placeholder",
            "tbd",
            "actual-file-path",
            "yaml-document-name-or-heading",
        }:
            raise ValueError("unresolved_provenance")
        return value


class Record(Strict):
    schema_version: Literal[1] = 1
    native_id: Short
    knowledge_type: Kind
    title: Short
    body: str = Field(min_length=1, max_length=100000)
    platforms: list[str] = []
    tactics: list[str] = []
    technique_ids: list[str] = []
    log_sources: list[str] = []
    event_ids: list[int] = []
    rule_ids: list[str] = []
    structured: dict = {}
    limitations: list[str] = []
    provenance: Provenance
    review_status: Review = "source_extracted"
    active: bool = True

    @property
    def document_id(self):
        return self.provenance.source_id + ":" + self.native_id

    @property
    def version_id(self):
        value = self.model_dump(mode="json")
        # A new capture of identical content does not invalidate citations or vectors.
        value["provenance"].pop("retrieved_at")
        return digest(value)


class Link(Strict):
    from_id: Short
    to_id: Short
    relation_type: Short
    source_reference: Short
    mapping_status: Literal["source_explicit", "human_reviewed", "candidate"]
    rationale: str = ""


class Filters(Strict):
    source_ids: list[Short] = Field(default_factory=list, max_length=20)
    platforms: list[Short] = Field(default_factory=list, max_length=20)
    tactics: list[Short] = Field(default_factory=list, max_length=20)
    technique_ids: list[Short] = Field(default_factory=list, max_length=20)
    rule_ids: list[Short] = Field(default_factory=list, max_length=20)
    log_sources: list[Short] = Field(default_factory=list, max_length=20)
    event_ids: list[int] = Field(default_factory=list, max_length=20)
    knowledge_types: list[Kind] = Field(default_factory=list, max_length=7)

    @model_validator(mode="after")
    def scoped_event(self):
        if self.event_ids and self.log_sources != ["sysmon"]:
            raise ValueError("invalid_filter: event_ids require log_sources=['sysmon']")
        return self


class Search(Strict):
    query: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1000)]
    role: Role = "analyst"
    filters: Filters = Field(default_factory=Filters)
    top_k: int = Field(default=5, ge=1, le=20)
    mode: Mode | None = None

"""Independent versioned SQL namespace. Evidence migrations and tables keep their identities."""

from sqlalchemy import Column, ForeignKey, Integer, JSON, String, Table, Text, UniqueConstraint
from app.db.database import Base

metadata = Base.metadata
sources = Table("knowledge_sources", metadata, Column("id", String(100), primary_key=True))
documents = Table(
    "knowledge_documents",
    metadata,
    Column("id", String(350), primary_key=True),
    Column("source_id", ForeignKey(sources.c.id), nullable=False, index=True),
    Column("native_id", String(250), nullable=False),
    UniqueConstraint("source_id", "native_id"),
)
versions = Table(
    "knowledge_document_versions",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("document_id", ForeignKey(documents.c.id), nullable=False, index=True),
    Column("record", JSON, nullable=False),
)
chunks = Table(
    "knowledge_chunks",
    metadata,
    Column("id", String(36), primary_key=True),
    Column("version_id", ForeignKey(versions.c.id), nullable=False, index=True),
    Column("ordinal", Integer, nullable=False),
    Column("section", Text, nullable=False),
    Column("text", Text, nullable=False),
    Column("text_sha256", String(64), nullable=False),
    Column("token_count", Integer, nullable=False),
)
snapshots = Table(
    "knowledge_snapshots",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("status", String(16), nullable=False),
    Column("manifest", JSON, nullable=False),
    Column("signature", JSON),
    Column("counts", JSON, nullable=False),
    Column("collection", String(110)),
    Column("created_at", String(40), nullable=False),
)
members = Table(
    "knowledge_snapshot_members",
    metadata,
    Column("snapshot_id", ForeignKey(snapshots.c.id), primary_key=True),
    Column("chunk_id", ForeignKey(chunks.c.id), primary_key=True),
)
chunk_sets = Table(
    "knowledge_chunk_sets",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("version_id", ForeignKey(versions.c.id), nullable=False, index=True),
    Column("chunk_ids", JSON, nullable=False),
)
links = Table(
    "knowledge_links",
    metadata,
    Column("snapshot_id", ForeignKey(snapshots.c.id), primary_key=True),
    Column("id", String(64), primary_key=True),
    Column("data", JSON, nullable=False),
)
active = Table(
    "knowledge_active",
    metadata,
    Column("slot", Integer, primary_key=True),
    Column("snapshot_id", ForeignKey(snapshots.c.id), nullable=False),
)
builds = Table(
    "knowledge_builds",
    metadata,
    Column("id", String(32), primary_key=True),
    Column("started_at", String(40), nullable=False, index=True),
    Column("finished_at", String(40)),
    Column("status", String(16), nullable=False),
    Column("snapshot_id", String(64)),
    Column("collection", String(110)),
    Column("details", JSON),
)

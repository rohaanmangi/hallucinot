from typing import TYPE_CHECKING
from uuid import UUID, uuid4

from sqlalchemy import CheckConstraint, ForeignKey, Index, Integer, String, Text
from sqlalchemy.dialects.postgresql import UUID as PostgreSQLUUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

if TYPE_CHECKING:
    from app.db.models.scan import Scan


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        CheckConstraint(
            "category IN ('code_quality', 'security', 'prompt_injection', "
            "'agent_safety', 'evaluation_testing')",
            name="finding_category",
        ),
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="finding_severity",
        ),
        CheckConstraint("confidence IN ('high', 'medium', 'low')", name="finding_confidence"),
        CheckConstraint(
            "classification IN ('detected_pattern', 'potential_risk', "
            "'missing_check', 'manual_review')",
            name="finding_classification",
        ),
        Index("ix_findings_scan_category_severity", "scan_id", "category", "severity"),
        Index("ix_findings_scan_path", "scan_id", "file_path"),
    )

    id: Mapped[UUID] = mapped_column(PostgreSQLUUID(as_uuid=True), primary_key=True, default=uuid4)
    scan_id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    category: Mapped[str] = mapped_column(String(32), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(120), nullable=False)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence: Mapped[str] = mapped_column(String(16), nullable=False)
    classification: Mapped[str] = mapped_column(String(32), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    remediation: Mapped[str] = mapped_column(Text, nullable=False)
    file_path: Mapped[str | None] = mapped_column(String(1000))
    start_line: Mapped[int | None] = mapped_column(Integer)
    end_line: Mapped[int | None] = mapped_column(Integer)
    evidence: Mapped[str | None] = mapped_column(Text)
    source_tool: Mapped[str] = mapped_column(String(80), nullable=False)
    fingerprint: Mapped[str | None] = mapped_column(String(64))

    scan: Mapped["Scan"] = relationship(back_populates="findings")

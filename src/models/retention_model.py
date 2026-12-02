"""Per-feature data-retention policy (v9.38.x).

One row per data domain (SIEM, EDR, WAF, …). How long to keep that domain's data
and whether the purge enforces it. The domain catalogue and the tables each domain
covers live in retention/domains.py; this table only stores the admin's choices.
db/migrate.py adds the table/columns on startup.
"""
from sqlalchemy import Column, String, Integer, Boolean, DateTime, func

from db.base import Base


class RetentionPolicy(Base):
    __tablename__ = "retention_policies"

    domain = Column(String, primary_key=True)                 # matches a key in retention/domains.py
    retention_days = Column(Integer, nullable=False, default=90)
    enabled = Column(Boolean, nullable=False, default=True)    # True = purge enforces this policy
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())
    updated_by = Column(String)

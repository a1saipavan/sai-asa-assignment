from sqlalchemy import create_engine, text
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker

from config import DATABASE_URL

# SQLite needs its thread flag; other database drivers use their normal defaults.
_connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=_connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def search_scans_by_query(db, query: str, owner_id: int) -> list:
    """Search one owner's scans with bound parameters (no SQL interpolation)."""
    sql = text(
        "SELECT id, title, description, severity, status, cve_id, "
        "affected_component, owner_id, created_at FROM scan_results "
        "WHERE owner_id = :owner_id AND ("
        "title LIKE :pattern OR description LIKE :pattern OR cve_id LIKE :pattern)"
    )
    result = db.execute(sql, {"owner_id": owner_id, "pattern": f"%{query}%"})
    return [dict(row._mapping) for row in result]

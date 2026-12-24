"""Lapisan database NetGuard Monitor.

Menggunakan SQLAlchemy dengan SQLite. Menyimpan:
    - devices   : perangkat yang pernah terdeteksi di jaringan
    - alerts    : log peringatan keamanan (IDS) & jaringan
    - ping_logs : riwayat pengukuran latency/packet loss
"""

import json
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Dict, List, Optional

from sqlalchemy import (
    Column,
    DateTime,
    Float,
    Integer,
    String,
    Text,
    create_engine,
)
from sqlalchemy.orm import declarative_base, sessionmaker

from agent import config

Base = declarative_base()


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------
# Model tabel
# ---------------------------------------------------------------------
class Device(Base):
    """Perangkat yang terdeteksi di jaringan lokal."""

    __tablename__ = "devices"

    id = Column(Integer, primary_key=True, autoincrement=True)
    mac = Column(String(17), unique=True, nullable=False, index=True)
    ip = Column(String(45), nullable=False)
    hostname = Column(String(255), default="")
    vendor = Column(String(255), default="")
    status = Column(String(50), default="Perangkat Dikenal")
    alias = Column(String(255), default="")  # Nama kustom perangkat
    device_type = Column(String(20), default="")  # override manual: router|phone|pc|tv|other
    is_known = Column(Integer, default=1)         # 1 = perangkat tepercaya (Smart Identity)
    is_blocked = Column(Integer, default=0)        # 0/1 — diblokir via BlockerManager/router
    online_seconds = Column(Integer, default=0)    # akumulasi detik online hari ini
    online_date = Column(String(10), default="")   # tanggal WIB 'YYYY-MM-DD' saat akumulasi
    online_updated_at = Column(DateTime, nullable=True)  # penanda waktu akumulasi terakhir
    first_seen = Column(DateTime, default=_utcnow)
    last_seen = Column(DateTime, default=_utcnow, onupdate=_utcnow)

    def to_dict(self) -> Dict:
        return {
            "id": self.id,
            "mac": self.mac,
            "ip": self.ip,
            "hostname": self.hostname or "",
            "vendor": self.vendor or "",
            "status": self.status or "Perangkat Dikenal",
            "alias": self.alias or "",
            "device_type": self.device_type or "",
            "is_known": bool(self.is_known),
            "is_blocked": bool(self.is_blocked),
            "online_seconds": self.online_seconds or 0,
            "online_date": self.online_date or "",
            "online_updated_at": (
                self.online_updated_at.isoformat() if self.online_updated_at else ""
            ),
            "first_seen": self.first_seen.isoformat() if self.first_seen else "",
            "last_seen": self.last_seen.isoformat() if self.last_seen else "",
        }


class Alert(Base):
    """Log peringatan keamanan & kejadian jaringan."""

    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    kind = Column(String(50), nullable=False, index=True)  # ids / network / info
    severity = Column(String(20), default="info")          # info|warning|critical
    title = Column(String(255), nullable=False)
    description = Column(Text, default="")
    attacker_ip = Column(String(45), default="")
    attacker_mac = Column(String(17), default="")
    extra_json = Column(Text, default="{}")
    timestamp = Column(DateTime, default=_utcnow, index=True)

    def to_dict(self) -> Dict:
        try:
            extra = json.loads(self.extra_json or "{}")
        except (ValueError, TypeError):
            extra = {}
        return {
            "id": self.id,
            "kind": self.kind,
            "severity": self.severity,
            "title": self.title,
            "description": self.description or "",
            "attacker_ip": self.attacker_ip or "",
            "attacker_mac": self.attacker_mac or "",
            "extra": extra,
            "timestamp": self.timestamp.isoformat() if self.timestamp else "",
        }


class PingLog(Base):
    """Riwayat pengukuran ping per target."""

    __tablename__ = "ping_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    target_name = Column(String(50), nullable=False)
    target_ip = Column(String(45), nullable=False)
    latency_ms = Column(Float, nullable=True)
    packet_loss = Column(Float, default=0.0)
    reachable = Column(Integer, default=1)  # 0/1
    created_at = Column(DateTime, default=_utcnow, index=True)

    def to_dict(self) -> Dict:
        return {
            "id": self.id,
            "target_name": self.target_name,
            "target_ip": self.target_ip,
            "latency_ms": self.latency_ms,
            "packet_loss": self.packet_loss,
            "reachable": bool(self.reachable),
            "timestamp": self.created_at.isoformat() if self.created_at else "",
        }


class ConnectionEvent(Base):
    """Riwayat perangkat bergabung/terputus dari jaringan."""

    __tablename__ = "connection_events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    mac = Column(String(17), default="", index=True)
    ip = Column(String(45), default="")
    hostname = Column(String(255), default="")
    event_type = Column(String(10), default="join", index=True)  # join | leave
    created_at = Column(DateTime, default=_utcnow, index=True)

    def to_dict(self) -> Dict:
        return {
            "id": self.id,
            "mac": self.mac or "",
            "ip": self.ip or "",
            "hostname": self.hostname or "",
            "event_type": self.event_type or "join",
            "timestamp": (
                (self.created_at if self.created_at.tzinfo else
                 self.created_at.replace(tzinfo=timezone.utc)).isoformat()
                if self.created_at else ""
            ),
        }


class SpeedTestResult(Base):
    """Hasil pengukuran kecepatan internet."""

    __tablename__ = "speedtest_results"

    id = Column(Integer, primary_key=True, autoincrement=True)
    download_mbps = Column(Float, nullable=True)
    upload_mbps = Column(Float, nullable=True)
    ping_ms = Column(Float, nullable=True)
    server = Column(String(255), default="")
    ok = Column(Integer, default=0)
    error = Column(Text, default="")
    created_at = Column(DateTime, default=_utcnow)

    def to_dict(self) -> Dict:
        return {
            "id": self.id,
            "download_mbps": self.download_mbps,
            "upload_mbps": self.upload_mbps,
            "ping_ms": self.ping_ms,
            "server": self.server or "",
            "ok": bool(self.ok),
            "error": self.error or "",
            "timestamp": self.created_at.isoformat() if self.created_at else "",
        }


# ---------------------------------------------------------------------
# Engine & session
# ---------------------------------------------------------------------
engine = create_engine(
    config.DATABASE_URL,
    connect_args={"check_same_thread": False},
    echo=False,
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def init_db() -> None:
    """Buat semua tabel jika belum ada + migrasi ringan untuk kolom baru."""
    Base.metadata.create_all(bind=engine)
    _ensure_columns()
    _dedupe_devices()


def _dedupe_devices() -> None:
    """Migrasi startup: gabung baris duplikat yang berbagi MAC Address.

    Database lama (sebelum kolom mac UNIQUE ditegakkan) bisa menyimpan
    lebih dari satu baris untuk MAC yang sama — mis. hasil perpindahan
    lokasi/router. Aturan merge:
      - pertahankan baris dengan last_seen terbaru (IP terbaru)
      - is_known = 1 bila salah satu duplikat tepercaya
      - is_blocked = 1 bila salah satu duplikat diblokir
      - alias/hostname/device_type: pakai nilai non-kosong pertama yang
        ditemukan (prioritas baris yang dipertahankan)
    """
    try:
        with db_session() as session:
            rows = session.query(Device).all()
            groups: Dict[str, list] = {}
            for row in rows:
                key = (row.mac or "").strip().upper()
                if not key or key == "00:00:00:00:00:00":
                    continue
                groups.setdefault(key, []).append(row)

            merged_count = 0
            for _mac, dupes in groups.items():
                if len(dupes) < 2:
                    continue
                # Baris terbaru = last_seen terbesar (fallback id terbesar)
                dupes.sort(
                    key=lambda r: (
                        r.last_seen.timestamp() if r.last_seen else 0.0,
                        r.id or 0,
                    )
                )
                keep = dupes[-1]
                keep.is_known = max(int(r.is_known or 0) for r in dupes)
                keep.is_blocked = max(int(r.is_blocked or 0) for r in dupes)
                for field in ("alias", "hostname", "vendor", "device_type", "status"):
                    if not (getattr(keep, field) or "").strip():
                        for r in dupes:
                            val = (getattr(r, field) or "").strip()
                            if val:
                                setattr(keep, field, val)
                                break
                for r in dupes[:-1]:
                    session.delete(r)
                    merged_count += 1
            if merged_count:
                import logging

                logging.getLogger("netguard.db").info(
                    "Migrasi dedup perangkat: %d baris duplikat MAC digabung.",
                    merged_count,
                )
    except Exception as exc:  # noqa: BLE001 - migrasi tidak boleh mematikan app
        import logging

        logging.getLogger("netguard.db").warning("Dedup perangkat gagal: %s", exc)


def _ensure_columns() -> None:
    """Tambahkan kolom baru ke tabel lama (migrasi ALTER TABLE sederhana)."""
    migrations = {
        "devices": {
            "alias": "ALTER TABLE devices ADD COLUMN alias VARCHAR(255) DEFAULT ''",
            "device_type": "ALTER TABLE devices ADD COLUMN device_type VARCHAR(20) DEFAULT ''",
            "is_known": "ALTER TABLE devices ADD COLUMN is_known INTEGER DEFAULT 1",
            "is_blocked": "ALTER TABLE devices ADD COLUMN is_blocked INTEGER DEFAULT 0",
            "online_seconds": "ALTER TABLE devices ADD COLUMN online_seconds INTEGER DEFAULT 0",
            "online_date": "ALTER TABLE devices ADD COLUMN online_date VARCHAR(10) DEFAULT ''",
            "online_updated_at": "ALTER TABLE devices ADD COLUMN online_updated_at DATETIME",
        },
    }
    try:
        with engine.connect() as conn:
            for table, cols in migrations.items():
                existing = {
                    row[1]
                    for row in conn.exec_driver_sql(f"PRAGMA table_info({table})")
                }
                if not existing:
                    continue
                for col, ddl in cols.items():
                    if col not in existing:
                        conn.exec_driver_sql(ddl)
            conn.commit()
    except Exception as exc:  # noqa: BLE001 - migrasi tidak boleh mematikan app
        import logging

        logging.getLogger("netguard.db").warning("Migrasi DB gagal: %s", exc)


def get_db():
    """Dependency FastAPI: sediakan session database."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@contextmanager
def db_session():
    """Context manager sederhana untuk dipakai di luar request."""
    db = SessionLocal()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()

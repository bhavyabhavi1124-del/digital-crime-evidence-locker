"""Idempotent demonstration dataset seeder for an isolated judge-ready demo environment.

STRICT ISOLATION:
- Defaults to `instance/demo_locker.db` and `instance/demo_evidence_locker/`.
- Refuses to modify `instance/locker.db` or `instance/evidence_locker/`.
- Uses real application models, services, password hashing, private UUID file storage,
  SHA-256 digests, and hash-chained Chain-of-Custody transitions.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timedelta
from io import BytesIO
import os
from pathlib import Path
import secrets
import string
import struct
import sys
import zlib

from dotenv import load_dotenv
from flask_migrate import stamp, upgrade
from reportlab.lib.pagesizes import LETTER
from reportlab.pdfgen import canvas
from sqlalchemy import inspect, text
from werkzeug.datastructures import FileStorage


PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

DEFAULT_DEMO_DB = (PROJECT_ROOT / "instance" / "demo_locker.db").resolve()
DEFAULT_DEMO_STORAGE = (PROJECT_ROOT / "instance" / "demo_evidence_locker").resolve()
PROD_DEV_DB = (PROJECT_ROOT / "instance" / "locker.db").resolve()
PROD_DEV_STORAGE = (PROJECT_ROOT / "instance" / "evidence_locker").resolve()


@dataclass
class DemoSeedSummary:
    database_path: str
    storage_dir: str
    users_created: int
    users_existing: int
    cases_created: int
    cases_existing: int
    suspects_created: int
    suspects_existing: int
    evidence_created: int
    evidence_existing: int
    custody_events_created: int
    audit_logs_total: int
    custody_chains_verified: int
    evidence_files_verified: int
    issued_credentials: list[dict[str, str]]


def _generate_temp_password(prefix: str = "Demo") -> str:
    """Generate a policy-compliant temporary password using cryptographic randomness."""
    upper = secrets.choice(string.ascii_uppercase)
    lower = secrets.choice(string.ascii_lowercase)
    digit = secrets.choice(string.digits)
    symbol = secrets.choice("!@#$%^&*")
    tail_chars = string.ascii_letters + string.digits
    tail = "".join(secrets.choice(tail_chars) for _ in range(8))
    return f"{prefix}{upper}{lower}{digit}{symbol}{tail}"


def _build_synthetic_pdf_bytes(title: str, subtitle: str, lines: list[str]) -> bytes:
    """Generate a harmless real PDF file in memory using ReportLab."""
    buf = BytesIO()
    pdf = canvas.Canvas(buf, pagesize=LETTER)
    pdf.setTitle(f"[DEMO] {title}")
    pdf.setFont("Helvetica-Bold", 14)
    pdf.drawString(54, 742, f"[DEMONSTRATION RECORD] {title}")
    pdf.setFont("Helvetica", 10)
    pdf.drawString(54, 722, subtitle)
    pdf.line(54, 712, 558, 712)

    y = 690
    for line in lines:
        pdf.drawString(54, y, line[:95])
        y -= 18
        if y < 72:
            pdf.showPage()
            pdf.setFont("Helvetica", 10)
            y = 742

    pdf.save()
    return buf.getvalue()


def _build_synthetic_png_bytes(width: int = 120, height: int = 80, rgb: tuple[int, int, int] = (34, 84, 138)) -> bytes:
    """Generate a valid RGB PNG image without external image dependencies."""
    r, g, b = rgb
    raw_rows = bytearray()
    for y in range(height):
        raw_rows.append(0)  # Filter type None
        for x in range(width):
            if (x // 12 + y // 12) % 2 == 0:
                raw_rows.extend((r, g, b))
            else:
                raw_rows.extend((min(r + 45, 255), min(g + 45, 255), min(b + 45, 255)))

    def _chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw_rows), level=6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", idat)
        + _chunk(b"IEND", b"")
    )


def _assert_safe_demo_targets(db_uri: str, storage_dir: Path) -> None:
    """Block any attempt to seed or modify the primary development database/locker."""
    resolved_storage = storage_dir.resolve()
    if resolved_storage == PROD_DEV_STORAGE:
        raise RuntimeError(
            "Safety block: demo storage directory resolves to instance/evidence_locker. "
            "Use an isolated demo storage folder instead."
        )

    if db_uri.startswith("sqlite:///"):
        raw_path = db_uri[len("sqlite:///") :]
        resolved_db = Path(raw_path).resolve()
        if resolved_db == PROD_DEV_DB:
            raise RuntimeError(
                "Safety block: demo database resolves to instance/locker.db. "
                "Refusing to modify the primary development database."
            )


def seed_demo_environment(
    *,
    db_path: Path = DEFAULT_DEMO_DB,
    storage_dir: Path = DEFAULT_DEMO_STORAGE,
    rotate_passwords: bool = False,
    fixed_password: str | None = None,
    admin_password: str | None = None,
    staff_password: str | None = None,
    verify_evidence_files: bool = True,
    load_env: bool = True,
) -> DemoSeedSummary:
    """Initialize schema and idempotently seed demo users, cases, suspects, evidence, and custody."""
    if load_env:
        load_dotenv(PROJECT_ROOT / ".env", override=False)

    resolved_db = db_path.resolve()
    resolved_storage = storage_dir.resolve()
    db_uri = f"sqlite:///{resolved_db.as_posix()}"
    _assert_safe_demo_targets(db_uri, resolved_storage)

    resolved_db.parent.mkdir(parents=True, exist_ok=True)
    resolved_storage.mkdir(parents=True, exist_ok=True)

    secret = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    os.environ["DATABASE_URL"] = db_uri
    os.environ["EVIDENCE_STORAGE_DIR"] = str(resolved_storage)
    os.environ["SECRET_KEY"] = secret

    from app import create_app
    from app.extensions import db
    from app.models import utc_now
    from app.models.audit import AuditLog
    from app.models.case import (
        CASE_STATUS_CLOSED,
        CASE_STATUS_OPEN,
        CASE_STATUS_PENDING_REVIEW,
        CASE_STATUS_UNDER_INVESTIGATION,
        Case,
        Suspect,
    )
    from app.models.custody import ChainOfCustody
    from app.models.evidence import Evidence
    from app.models.user import (
        ROLE_ADMIN,
        ROLE_EVIDENCE_STAFF,
        ROLE_INVESTIGATOR,
        ROLE_POLICE_STAFF,
        User,
    )
    from app.services.audit_service import record_audit
    from app.services.auth_service import authenticate_user
    from app.services.case_service import change_case_status, create_case
    from app.services.custody_service import (
        receive_evidence,
        retrieve_evidence,
        return_evidence,
        store_evidence,
        transfer_evidence,
        verify_custody_chain,
        verify_evidence_integrity,
    )
    from app.security.validators import validate_password_strength
    from app.services.evidence_service import compute_file_sha256, register_evidence, resolve_safe_storage_path
    from app.services.suspect_service import create_suspect
    from app.services.user_service import create_user, reset_user_password

    app = create_app(
        "development",
        test_config={
            "SECRET_KEY": secret,
            "SQLALCHEMY_DATABASE_URI": db_uri,
            "EVIDENCE_STORAGE_DIR": str(resolved_storage),
            "SMTP_ENABLED": False,
        },
    )

    for custom_pw in (fixed_password, admin_password, staff_password):
        if custom_pw:
            pw_errs = validate_password_strength(custom_pw)
            if pw_errs:
                raise RuntimeError(
                    "Provided demo password does not meet password strength requirements."
                )

    issued_credentials: list[dict[str, str]] = []
    users_created = 0
    users_existing = 0
    cases_created = 0
    cases_existing = 0
    suspects_created = 0
    suspects_existing = 0
    evidence_created = 0
    evidence_existing = 0
    custody_before = 0
    custody_after = 0

    with app.app_context():
        migrations_dir = str(PROJECT_ROOT / "migrations")
        inspector = inspect(db.engine)
        if not inspector.has_table("alembic_version") and inspector.has_table("cases"):
            db.create_all()
            stamp(directory=migrations_dir, revision="head")
        else:
            upgrade(directory=migrations_dir)

        # Ensure SQLite PRAGMAs active
        db.session.execute(text("PRAGMA foreign_keys=ON;"))

        # ------------------------------------------------------------------
        # 1. Seed Demo Users across all 4 roles
        # ------------------------------------------------------------------
        admin_username = "demo_admin"
        admin_user = User.query.filter_by(username=admin_username).first()
        if admin_user is None:
            admin_pw = admin_password or fixed_password or _generate_temp_password("Adm")
            admin_user = User(
                username=admin_username,
                email="demo.admin@demo-locker.local",
                full_name="Bhavya",
                badge_or_staff_id="DEMO-ADM-001",
                role=ROLE_ADMIN,
                is_active=True,
            )
            admin_user.set_password(admin_pw)
            db.session.add(admin_user)
            db.session.flush()
            record_audit(
                action="DEMO_ADMIN_SEEDED",
                outcome="SUCCESS",
                user=admin_user,
                target_type="USER",
                target_id=str(admin_user.id),
                details="[DEMO] Bootstrapped isolated demonstration System Administrator.",
                commit=True,
            )
            users_created += 1
            issued_credentials.append(
                {
                    "username": admin_user.username,
                    "role": ROLE_ADMIN,
                    "password": admin_pw,
                    "status": "created",
                }
            )
        else:
            users_existing += 1
            admin_changed = False
            if admin_user.full_name != "Bhavya":
                admin_user.full_name = "Bhavya"
                admin_changed = True
            if rotate_passwords:
                new_pw = admin_password or fixed_password or _generate_temp_password("Adm")
                admin_user.set_password(new_pw)
                admin_changed = True
                issued_credentials.append(
                    {
                        "username": admin_user.username,
                        "role": ROLE_ADMIN,
                        "password": new_pw,
                        "status": "password_rotated",
                    }
                )
            if admin_changed:
                db.session.commit()

        staff_specs = [
            (
                "demo_police_1",
                "maya.lin@demo-locker.local",
                "Sgt. Maya Lin [DEMO Police]",
                "DEMO-POL-101",
                ROLE_POLICE_STAFF,
                "Pol",
            ),
            (
                "demo_police_2",
                "daniel.brooks@demo-locker.local",
                "Ofc. Daniel Brooks [DEMO Police]",
                "DEMO-POL-102",
                ROLE_POLICE_STAFF,
                "Pol",
            ),
            (
                "demo_evidence_1",
                "claire.vance@demo-locker.local",
                "Claire Vance [DEMO Evidence Room]",
                "DEMO-EVD-201",
                ROLE_EVIDENCE_STAFF,
                "Evd",
            ),
            (
                "demo_investigator_1",
                "marcus.cole@demo-locker.local",
                "Det. Marcus Cole [DEMO Investigator]",
                "DEMO-INV-301",
                ROLE_INVESTIGATOR,
                "Inv",
            ),
            (
                "demo_investigator_2",
                "priya.nair@demo-locker.local",
                "Det. Priya Nair [DEMO Investigator]",
                "DEMO-INV-302",
                ROLE_INVESTIGATOR,
                "Inv",
            ),
        ]

        users_by_name: dict[str, User] = {admin_username: admin_user}
        for uname, email, full_name, badge, role, pw_prefix in staff_specs:
            existing_u = User.query.filter_by(username=uname).first()
            if existing_u is None:
                pw = staff_password or fixed_password or _generate_temp_password(pw_prefix)
                res = create_user(
                    username=uname,
                    email=email,
                    full_name=full_name,
                    badge_or_staff_id=badge,
                    role=role,
                    password=pw,
                    is_active=True,
                    actor=admin_user,
                )
                if not res.success or res.user is None:
                    raise RuntimeError(f"Failed seeding demo user {uname}: {res.message}")
                users_by_name[uname] = res.user
                users_created += 1
                issued_credentials.append(
                    {
                        "username": uname,
                        "role": role,
                        "password": pw,
                        "status": "created",
                    }
                )
            else:
                users_by_name[uname] = existing_u
                users_existing += 1
                if rotate_passwords:
                    rot_pw = fixed_password or _generate_temp_password(pw_prefix)
                    res_rot = reset_user_password(
                        existing_u, new_password=rot_pw, actor=admin_user
                    )
                    if not res_rot.success:
                        raise RuntimeError(
                            f"Failed rotating password for {uname}: {res_rot.message}"
                        )
                    issued_credentials.append(
                        {
                            "username": uname,
                            "role": role,
                            "password": rot_pw,
                            "status": "password_rotated",
                        }
                    )

        police_1 = users_by_name["demo_police_1"]
        police_2 = users_by_name["demo_police_2"]
        ev_staff = users_by_name["demo_evidence_1"]
        inv_1 = users_by_name["demo_investigator_1"]
        inv_2 = users_by_name["demo_investigator_2"]

        custody_before = ChainOfCustody.query.count()

        # ------------------------------------------------------------------
        # 2. Seed 8 Fictional Crime Cases
        # ------------------------------------------------------------------
        now = utc_now()
        case_specs = [
            {
                "case_number": "CASE-DEMO-2026-001",
                "title": "[DEMO] Municipal Payroll Wire Diversion Fraud",
                "crime_type": "Digital Financial Fraud",
                "incident_date": now - timedelta(days=14, hours=3),
                "location": "120 Civic Plaza, Demo City",
                "police_station": "Central Cyber & Financial Unit",
                "priority": "CRITICAL",
                "status": CASE_STATUS_UNDER_INVESTIGATION,
                "assigned": inv_1,
                "creator": police_1,
                "description": (
                    "[DEMO] Synthetic case simulating unauthorized ACH/wire routing modifications "
                    "on fictional municipal payroll accounts using spoofed vendor invoices."
                ),
            },
            {
                "case_number": "CASE-DEMO-2026-002",
                "title": "[DEMO] Synthetic Identity & Credit Portal Takeover",
                "crime_type": "Online Identity Theft",
                "incident_date": now - timedelta(days=12, hours=5),
                "location": "440 Westgate Blvd, Demo City",
                "police_station": "West Precinct Cyber Desk",
                "priority": "HIGH",
                "status": CASE_STATUS_UNDER_INVESTIGATION,
                "assigned": inv_1,
                "creator": police_1,
                "description": (
                    "[DEMO] Synthetic investigation into credential stuffing and SIM-swap style "
                    "takeover of fictional consumer banking logins."
                ),
            },
            {
                "case_number": "CASE-DEMO-2026-003",
                "title": "[DEMO] Unauthorized Water Utility SCADA Gateway Access",
                "crime_type": "Unauthorized System Access",
                "incident_date": now - timedelta(days=10, hours=2),
                "location": "North Reservoir Facility, Demo City",
                "police_station": "Metro Infrastructure Crimes Unit",
                "priority": "CRITICAL",
                "status": CASE_STATUS_PENDING_REVIEW,
                "assigned": inv_2,
                "creator": police_2,
                "description": (
                    "[DEMO] Synthetic network intrusion log review after anomalous SSH/VPN sessions "
                    "appeared from unapproved off-hours endpoints."
                ),
            },
            {
                "case_number": "CASE-DEMO-2026-004",
                "title": "[DEMO] Forged Commercial Property Deed PDF Submission",
                "crime_type": "Digital Document Forgery",
                "incident_date": now - timedelta(days=9, hours=6),
                "location": "Records Annex Room 4B, Demo City",
                "police_station": "Central Cyber & Financial Unit",
                "priority": "HIGH",
                "status": CASE_STATUS_UNDER_INVESTIGATION,
                "assigned": inv_2,
                "creator": police_1,
                "description": (
                    "[DEMO] Synthetic forensic document examination involving altered PDF metadata, "
                    "forged notary seals, and mismatched embedded timestamps."
                ),
            },
            {
                "case_number": "CASE-DEMO-2026-005",
                "title": "[DEMO] Coordinated Anonymous Cyber Harassment Thread",
                "crime_type": "Cyber Harassment",
                "incident_date": now - timedelta(days=7, hours=4),
                "location": "Eastside Community Campus, Demo City",
                "police_station": "East District Station",
                "priority": "MEDIUM",
                "status": CASE_STATUS_UNDER_INVESTIGATION,
                "assigned": inv_1,
                "creator": police_2,
                "description": (
                    "[DEMO] Synthetic social-platform harassment complaint tracking coordinated "
                    "doxxing posts and threatening automated direct messages."
                ),
            },
            {
                "case_number": "CASE-DEMO-2026-006",
                "title": "[DEMO] Spoofed Executive BEC Phishing Dispatch",
                "crime_type": "Suspicious Email Investigation",
                "incident_date": now - timedelta(days=5, hours=1),
                "location": "75 Harbor Commerce Center, Demo City",
                "police_station": "Central Cyber & Financial Unit",
                "priority": "MEDIUM",
                "status": CASE_STATUS_OPEN,
                "assigned": None,
                "creator": police_1,
                "description": (
                    "[DEMO] Synthetic business-email-compromise phishing triage awaiting investigator "
                    "assignment; includes SMTP header traces and attachment hashes."
                ),
            },
            {
                "case_number": "CASE-DEMO-2026-007",
                "title": "[DEMO] Insider Cloud Archive Data Exfiltration Audit",
                "crime_type": "Data Exfiltration",
                "incident_date": now - timedelta(days=20, hours=8),
                "location": "890 Innovation Park, Demo City",
                "police_station": "Metro Infrastructure Crimes Unit",
                "priority": "HIGH",
                "status": CASE_STATUS_CLOSED,
                "assigned": inv_2,
                "creator": police_2,
                "description": (
                    "[DEMO] Synthetic closed investigation into bulk off-hours CSV exports and "
                    "unauthorized archive transfers from a fictional R&D tenant."
                ),
            },
            {
                "case_number": "CASE-DEMO-2026-008",
                "title": "[DEMO] Counterfeit Electronics Marketplace Escrow Scam",
                "crime_type": "Online Marketplace Fraud",
                "incident_date": now - timedelta(days=2, hours=7),
                "location": "South Transit Depot, Demo City",
                "police_station": "South Precinct Fraud Unit",
                "priority": "LOW",
                "status": CASE_STATUS_OPEN,
                "assigned": inv_1,
                "creator": police_1,
                "description": (
                    "[DEMO] Synthetic e-commerce escrow fraud involving falsified parcel tracking "
                    "receipts and cloned storefront screenshots."
                ),
            },
        ]

        cases_by_num: dict[str, Case] = {}
        for spec in case_specs:
            existing_c = Case.query.filter_by(case_number=spec["case_number"]).first()
            if existing_c is None:
                c_res = create_case(
                    case_number=spec["case_number"],
                    title=spec["title"],
                    description=spec["description"],
                    crime_type=spec["crime_type"],
                    incident_date=spec["incident_date"],
                    location=spec["location"],
                    police_station=spec["police_station"],
                    priority=spec["priority"],
                    assigned_investigator_id=(
                        spec["assigned"].id if spec["assigned"] is not None else None
                    ),
                    actor=spec["creator"],
                )
                if not c_res.success or c_res.case is None:
                    raise RuntimeError(
                        f"Failed creating case {spec['case_number']}: {c_res.message}"
                    )
                case_obj = c_res.case
                target_status = spec["status"]
                if target_status == CASE_STATUS_UNDER_INVESTIGATION:
                    change_case_status(
                        case=case_obj,
                        new_status=CASE_STATUS_UNDER_INVESTIGATION,
                        actor=spec["creator"],
                    )
                elif target_status == CASE_STATUS_PENDING_REVIEW:
                    change_case_status(
                        case=case_obj,
                        new_status=CASE_STATUS_UNDER_INVESTIGATION,
                        actor=spec["creator"],
                    )
                    change_case_status(
                        case=case_obj,
                        new_status=CASE_STATUS_PENDING_REVIEW,
                        actor=spec["creator"],
                    )
                elif target_status == CASE_STATUS_CLOSED:
                    change_case_status(
                        case=case_obj,
                        new_status=CASE_STATUS_UNDER_INVESTIGATION,
                        actor=spec["creator"],
                    )
                    change_case_status(
                        case=case_obj,
                        new_status=CASE_STATUS_CLOSED,
                        actor=spec["creator"],
                    )

                cases_by_num[spec["case_number"]] = case_obj
                cases_created += 1
            else:
                cases_by_num[spec["case_number"]] = existing_c
                cases_existing += 1

        # ------------------------------------------------------------------
        # 3. Seed 12 Fictional Suspects across the 8 cases
        # ------------------------------------------------------------------
        suspect_specs = [
            ("SUS-DEMO-001", "CASE-DEMO-2026-001", "Julian Vance [DEMO]", "JV_Wire", "DETAINED", "DEMO-REF-1001", "555-0101 (Demo)", "101 Fiction Row, Demo City", police_1),
            ("SUS-DEMO-002", "CASE-DEMO-2026-001", "Elena Rostova [DEMO]", "RelayZero", "PERSON_OF_INTEREST", "DEMO-REF-1002", "555-0102 (Demo)", "102 Fiction Row, Demo City", police_1),
            ("SUS-DEMO-003", "CASE-DEMO-2026-002", "Victor Sterling [DEMO]", "CardMint", "CHARGED", "DEMO-REF-1003", "555-0103 (Demo)", "204 Oakwood Synth Ln, Demo City", police_1),
            ("SUS-DEMO-004", "CASE-DEMO-2026-002", "Nadia Kovač [DEMO]", "SIMGhost", "AT_LARGE", "DEMO-REF-1004", "555-0104 (Demo)", "209 Oakwood Synth Ln, Demo City", police_1),
            ("SUS-DEMO-005", "CASE-DEMO-2026-003", "Devon Hale [DEMO]", "RootShell99", "PERSON_OF_INTEREST", "DEMO-REF-1005", "555-0105 (Demo)", "310 Pine Demo Ct, Demo City", police_2),
            ("SUS-DEMO-006", "CASE-DEMO-2026-003", "Tessa Moreau [DEMO]", "ProxyHop", "CLEARED", "DEMO-REF-1006", "555-0106 (Demo)", "312 Pine Demo Ct, Demo City", police_2),
            ("SUS-DEMO-007", "CASE-DEMO-2026-004", "Arthur Pendelton [DEMO]", "SealSmith", "DETAINED", "DEMO-REF-1007", "555-0107 (Demo)", "418 Harbor Demo Ave, Demo City", police_1),
            ("SUS-DEMO-008", "CASE-DEMO-2026-005", "Carter Blake [DEMO]", "EchoBot_X", "PERSON_OF_INTEREST", "DEMO-REF-1008", "555-0108 (Demo)", "520 Eastside Demo Rd, Demo City", police_2),
            ("SUS-DEMO-009", "CASE-DEMO-2026-006", "Unknown Sender Alias [DEMO]", "ExecSpoof", "AT_LARGE", "DEMO-REF-1009", None, None, police_1),
            ("SUS-DEMO-010", "CASE-DEMO-2026-007", "simon Chen [DEMO]".title(), "S3Dump", "CHARGED", "DEMO-REF-1010", "555-0110 (Demo)", "892 Innovation Demo Blvd, Demo City", police_2),
            ("SUS-DEMO-011", "CASE-DEMO-2026-007", "Hannah Ortiz [DEMO]", "BucketSync", "CLEARED", "DEMO-REF-1011", "555-0111 (Demo)", "894 Innovation Demo Blvd, Demo City", police_2),
            ("SUS-DEMO-012", "CASE-DEMO-2026-008", "Owen Gallagher [DEMO]", "EscrowKing", "PERSON_OF_INTEREST", "DEMO-REF-1012", "555-0112 (Demo)", "615 Market Demo St, Demo City", police_1),
        ]

        suspects_by_code: dict[str, Suspect] = {}
        for scode, cnum, fname, alias, status, nid, phone, addr, creator in suspect_specs:
            existing_s = Suspect.query.filter_by(suspect_code=scode).first()
            if existing_s is None:
                s_res = create_suspect(
                    suspect_code=scode,
                    case_id=cases_by_num[cnum].id,
                    full_name=fname,
                    alias=alias,
                    date_of_birth=None,
                    gender=None,
                    contact_info=phone,
                    address=addr,
                    national_id_or_ref=nid,
                    description=f"[DEMO] Fictional suspect profile linked to {cnum}.",
                    status=status,
                    notes="[DEMO] Non-sensitive prototype demonstration record.",
                    actor=creator,
                )
                if not s_res.success or s_res.suspect is None:
                    raise RuntimeError(f"Failed creating suspect {scode}: {s_res.message}")
                suspects_by_code[scode] = s_res.suspect
                suspects_created += 1
            else:
                suspects_by_code[scode] = existing_s
                suspects_existing += 1

        # ------------------------------------------------------------------
        # 4. Seed 20 Synthetic Evidence Items + Full Valid Custody Lifecycles
        # ------------------------------------------------------------------
        evidence_specs = [
            # (code, case, suspect_code, title, ev_type, ext, mime, creator, target_custody_plan, locker)
            ("EV-DEMO-001", "CASE-DEMO-2026-006", "SUS-DEMO-009", "[DEMO] Spoofed Executive Email Headers Log", "LOG_TEXT", "txt", "text/plain", police_1, "REGISTERED", None),
            ("EV-DEMO-002", "CASE-DEMO-2026-008", "SUS-DEMO-012", "[DEMO] Cloned Storefront Checkout Capture", "IMAGE", "png", "image/png", police_1, "REGISTERED", None),
            ("EV-DEMO-003", "CASE-DEMO-2026-008", "SUS-DEMO-012", "[DEMO] Fake Parcel Tracking Manifest CSV", "DATA_EXPORT", "csv", "text/csv", police_1, "REGISTERED", None),
            ("EV-DEMO-004", "CASE-DEMO-2026-005", "SUS-DEMO-008", "[DEMO] Automated Bot Thread Export", "LOG_TEXT", "txt", "text/plain", police_2, "RECEIVED", None),
            ("EV-DEMO-005", "CASE-DEMO-2026-004", "SUS-DEMO-007", "[DEMO] Suspected Forged Property Deed PDF", "DOCUMENT", "pdf", "application/pdf", police_1, "RECEIVED", None),
            ("EV-DEMO-006", "CASE-DEMO-2026-006", "SUS-DEMO-009", "[DEMO] Phishing Triage Incident Brief PDF", "DOCUMENT", "pdf", "application/pdf", police_1, "RECEIVED", None),
            ("EV-DEMO-007", "CASE-DEMO-2026-001", "SUS-DEMO-001", "[DEMO] Altered ACH Routing Batch CSV", "DATA_EXPORT", "csv", "text/csv", police_1, "STORED_VERIFIED", ("Vault A", "LOCKER-A01")),
            ("EV-DEMO-008", "CASE-DEMO-2026-001", "SUS-DEMO-002", "[DEMO] Wire Approval Audit Trail PDF", "DOCUMENT", "pdf", "application/pdf", police_1, "STORED_VERIFIED", ("Vault A", "LOCKER-A02")),
            ("EV-DEMO-009", "CASE-DEMO-2026-002", "SUS-DEMO-003", "[DEMO] Credential Stuffing IP Burst CSV", "DATA_EXPORT", "csv", "text/csv", police_1, "STORED_VERIFIED", ("Vault A", "LOCKER-A03")),
            ("EV-DEMO-010", "CASE-DEMO-2026-003", "SUS-DEMO-005", "[DEMO] SCADA VPN Auth Failure Log", "LOG_TEXT", "txt", "text/plain", police_2, "STORED_VERIFIED", ("Vault B", "LOCKER-B01")),
            ("EV-DEMO-011", "CASE-DEMO-2026-004", "SUS-DEMO-007", "[DEMO] Notary Seal Pixel Comparison PNG", "IMAGE", "png", "image/png", police_1, "STORED_VERIFIED", ("Vault B", "LOCKER-B02")),
            ("EV-DEMO-012", "CASE-DEMO-2026-001", "SUS-DEMO-001", "[DEMO] Spoofed Vendor Invoice PDF", "DOCUMENT", "pdf", "application/pdf", police_1, "RETRIEVED", ("Vault A", "LOCKER-A04")),
            ("EV-DEMO-013", "CASE-DEMO-2026-002", "SUS-DEMO-004", "[DEMO] Account Takeover Session Log", "LOG_TEXT", "txt", "text/plain", police_1, "RETRIEVED", ("Vault A", "LOCKER-A05")),
            ("EV-DEMO-014", "CASE-DEMO-2026-003", "SUS-DEMO-005", "[DEMO] Firewall Intrusion Alert Capture PNG", "IMAGE", "png", "image/png", police_2, "RETRIEVED", ("Vault B", "LOCKER-B03")),
            ("EV-DEMO-015", "CASE-DEMO-2026-002", "SUS-DEMO-003", "[DEMO] Mobile Port-Out Confirmation PNG", "IMAGE", "png", "image/png", police_1, "TRANSFERRED", ("Vault A", "LOCKER-A06")),
            ("EV-DEMO-016", "CASE-DEMO-2026-004", "SUS-DEMO-007", "[DEMO] PDF Creator Metadata Dump TXT", "LOG_TEXT", "txt", "text/plain", police_1, "TRANSFERRED", ("Vault B", "LOCKER-B04")),
            ("EV-DEMO-017", "CASE-DEMO-2026-005", "SUS-DEMO-008", "[DEMO] Harassment Post Capture PNG", "IMAGE", "png", "image/png", police_2, "TRANSFERRED", ("Vault B", "LOCKER-B05")),
            ("EV-DEMO-018", "CASE-DEMO-2026-007", "SUS-DEMO-010", "[DEMO] Cloud Bucket Egress Telemetry CSV", "DATA_EXPORT", "csv", "text/csv", police_2, "FULL_ROUNDTRIP_STORED", ("Vault C", "LOCKER-C01")),
            ("EV-DEMO-019", "CASE-DEMO-2026-007", "SUS-DEMO-010", "[DEMO] Exfiltration Incident Closure Report PDF", "DOCUMENT", "pdf", "application/pdf", police_2, "RETURNED", ("Vault C", "LOCKER-C02")),
            ("EV-DEMO-020", "CASE-DEMO-2026-007", "SUS-DEMO-011", "[DEMO] Access Key Revocation Log TXT", "LOG_TEXT", "txt", "text/plain", police_2, "RETURNED", ("Vault C", "LOCKER-C03")),
        ]

        palette = [(31, 78, 121), (109, 40, 74), (27, 94, 72), (96, 66, 30), (54, 65, 82)]

        for idx, (
            ecode,
            cnum,
            scode,
            etitle,
            etype,
            ext,
            mime,
            creator,
            plan,
            locker_info,
        ) in enumerate(evidence_specs, start=1):
            existing_e = Evidence.query.filter_by(evidence_code=ecode).first()
            if existing_e is None:
                case_obj = cases_by_num[cnum]
                sus_obj = suspects_by_code[scode]
                if ext == "pdf":
                    payload = _build_synthetic_pdf_bytes(
                        f"{ecode} - {etitle}",
                        f"Case: {cnum} | Suspect: {scode} | Synthetic Sample Only",
                        [
                            f"Document ID: {ecode}",
                            f"Case Number: {cnum}",
                            "Classification: SYNTHETIC DEMONSTRATION ARTIFACT",
                            "Summary: Harmless generated PDF report created solely for system presentation.",
                            f"Collected By: {creator.full_name}",
                        ],
                    )
                elif ext == "png":
                    payload = _build_synthetic_png_bytes(rgb=palette[idx % len(palette)])
                elif ext == "csv":
                    payload = (
                        "record_id,case_ref,event_label,synthetic_amount_or_count,classification\n"
                        f"1,{cnum},{ecode}_ROW_1,1250.00,DEMO_SYNTHETIC\n"
                        f"2,{cnum},{ecode}_ROW_2,480.50,DEMO_SYNTHETIC\n"
                    ).encode("utf-8")
                else:
                    payload = (
                        f"# [DEMO] Synthetic Log File: {ecode}\n"
                        f"# Case: {cnum} | Suspect: {scode}\n"
                        "2026-12-01T09:15:00Z INFO Synthetic forensic log entry alpha\n"
                        "2026-12-01T09:16:12Z WARN Synthetic anomaly marker beta\n"
                    ).encode("utf-8")

                fs = FileStorage(
                    stream=BytesIO(payload),
                    filename=f"{ecode.lower()}.{ext}",
                    content_type=mime,
                )
                ev_res = register_evidence(
                    evidence_code=ecode,
                    case_id=case_obj.id,
                    suspect_id=sus_obj.id,
                    evidence_type=etype,
                    evidence_title=etitle,
                    description=f"[DEMO] Synthetic {ext.upper()} digital evidence artifact for {cnum}.",
                    collected_by_name=creator.full_name,
                    collected_by_id=creator.id,
                    collection_datetime=case_obj.incident_date + timedelta(hours=2),
                    collection_location=case_obj.location,
                    collection_method="Forensic Logical Export [DEMO]",
                    file_storage=fs,
                    actor=creator,
                )
                if not ev_res.success or ev_res.evidence is None:
                    raise RuntimeError(f"Failed registering evidence {ecode}: {ev_res.message}")

                ev = ev_res.evidence
                evidence_created += 1

                # Drive valid Chain-of-Custody transitions per plan
                assigned_inv = (
                    db.session.get(User, case_obj.assigned_investigator_id)
                    if case_obj.assigned_investigator_id
                    else inv_1
                )

                if plan != "REGISTERED":
                    r1 = receive_evidence(
                        evidence=ev,
                        actor=ev_staff,
                        from_location=case_obj.police_station,
                        to_location="Evidence Room Vault Desk",
                        notes=f"[DEMO] Intake seal verified and logged for {ecode}.",
                    )
                    if not r1.success:
                        raise RuntimeError(r1.message)

                if plan in {"STORED_VERIFIED", "RETRIEVED", "TRANSFERRED", "RETURNED", "FULL_ROUNDTRIP_STORED"}:
                    loc, locker = locker_info  # type: ignore[misc]
                    r2 = store_evidence(
                        evidence=ev,
                        actor=ev_staff,
                        storage_location=loc,
                        locker_reference=locker,
                        notes=f"[DEMO] Placed in {loc} ({locker}).",
                    )
                    if not r2.success:
                        raise RuntimeError(r2.message)
                    v_res = verify_evidence_integrity(evidence=ev, actor=ev_staff)
                    if not v_res.success:
                        raise RuntimeError(v_res.message)

                if plan in {"RETRIEVED", "RETURNED", "FULL_ROUNDTRIP_STORED"}:
                    r3 = retrieve_evidence(
                        evidence=ev,
                        actor=assigned_inv,
                        recipient_id=assigned_inv.id,
                        to_location="Digital Forensics Examination Lab",
                        purpose=f"[DEMO] Forensic examination for {cnum}.",
                    )
                    if not r3.success:
                        raise RuntimeError(r3.message)

                if plan == "TRANSFERRED":
                    r_tr = transfer_evidence(
                        evidence=ev,
                        actor=ev_staff,
                        to_user_id=assigned_inv.id,
                        from_location=locker_info[0],  # type: ignore[index]
                        to_location="Investigation Case Review Desk",
                        notes=f"[DEMO] Transferred to assigned investigator {assigned_inv.username}.",
                    )
                    if not r_tr.success:
                        raise RuntimeError(r_tr.message)

                if plan in {"RETURNED", "FULL_ROUNDTRIP_STORED"}:
                    r4 = return_evidence(
                        evidence=ev,
                        actor=assigned_inv,
                        receiving_user_id=ev_staff.id,
                        to_location="Evidence Room Vault Desk",
                        notes=f"[DEMO] Analysis complete; returned unmodified to {ev_staff.username}.",
                    )
                    if not r4.success:
                        raise RuntimeError(r4.message)

                if plan == "FULL_ROUNDTRIP_STORED":
                    loc, locker = locker_info  # type: ignore[misc]
                    r5 = store_evidence(
                        evidence=ev,
                        actor=ev_staff,
                        storage_location=loc,
                        locker_reference=locker,
                        notes=f"[DEMO] Re-shelved in {loc} ({locker}) post-investigation.",
                    )
                    if not r5.success:
                        raise RuntimeError(r5.message)
                    v_res2 = verify_evidence_integrity(evidence=ev, actor=ev_staff)
                    if not v_res2.success:
                        raise RuntimeError(v_res2.message)
            else:
                evidence_existing += 1

        # ------------------------------------------------------------------
        # 5. Seed realistic LoginAttempt telemetry (only on fresh seed)
        # ------------------------------------------------------------------
        if users_created > 0:
            # Two intentional wrong-password attempts followed by a real successful auth
            # so LoginAttempt Viewer shows failed + successful attempts without locking out demo_police_2.
            authenticate_user(police_2.username, "WrongDemoPass!00")
            authenticate_user(police_2.username, "WrongDemoPass!01")
            if issued_credentials:
                pol2_entry = next(
                    (c for c in issued_credentials if c["username"] == police_2.username),
                    None,
                )
                if pol2_entry:
                    authenticate_user(police_2.username, pol2_entry["password"])

        custody_after = ChainOfCustody.query.count()
        audit_total = AuditLog.query.count()

        verified_chains = 0
        verified_files = 0
        for ev in Evidence.query.order_by(Evidence.id.asc()).all():
            chk = verify_custody_chain(ev.id)
            if not chk.valid:
                raise RuntimeError(
                    f"Custody chain verification failed on {ev.evidence_code}: {chk.message}"
                )
            verified_chains += 1
            if verify_evidence_files:
                fpath = resolve_safe_storage_path(resolved_storage, ev.storage_path)
                if not fpath.is_file():
                    raise RuntimeError(
                        f"Seeded evidence file missing for {ev.evidence_code}."
                    )
                actual_hash = compute_file_sha256(fpath)
                if actual_hash != ev.sha256_hash:
                    raise RuntimeError(
                        f"Seeded evidence SHA-256 mismatch for {ev.evidence_code}."
                    )
                verified_files += 1

        db.session.remove()
        db.engine.dispose()

    return DemoSeedSummary(
        database_path=str(resolved_db),
        storage_dir=str(resolved_storage),
        users_created=users_created,
        users_existing=users_existing,
        cases_created=cases_created,
        cases_existing=cases_existing,
        suspects_created=suspects_created,
        suspects_existing=suspects_existing,
        evidence_created=evidence_created,
        evidence_existing=evidence_existing,
        custody_events_created=max(0, custody_after - custody_before),
        audit_logs_total=audit_total,
        custody_chains_verified=verified_chains,
        evidence_files_verified=verified_files,
        issued_credentials=issued_credentials,
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Idempotently seed an isolated judge-ready demonstration SQLite DB & evidence locker."
    )
    parser.add_argument(
        "--db-path",
        type=Path,
        default=DEFAULT_DEMO_DB,
        help="Target isolated demo SQLite database path (default: instance/demo_locker.db)",
    )
    parser.add_argument(
        "--storage-dir",
        type=Path,
        default=DEFAULT_DEMO_STORAGE,
        help="Target isolated demo evidence folder (default: instance/demo_evidence_locker)",
    )
    parser.add_argument(
        "--rotate-passwords",
        action="store_true",
        help="Generate and assign fresh temporary demo passwords for existing demo accounts.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    summary = seed_demo_environment(
        db_path=args.db_path,
        storage_dir=args.storage_dir,
        rotate_passwords=args.rotate_passwords,
    )

    print("============================================================")
    print(" Isolated Demo Environment Ready (Original locker.db untouched)")
    print("============================================================")
    print(f" Demo Database : {summary.database_path}")
    print(f" Demo Storage  : {summary.storage_dir}")
    print(f" Users         : +{summary.users_created} created, {summary.users_existing} existing")
    print(f" Cases         : +{summary.cases_created} created, {summary.cases_existing} existing")
    print(f" Suspects      : +{summary.suspects_created} created, {summary.suspects_existing} existing")
    print(f" Evidence      : +{summary.evidence_created} created, {summary.evidence_existing} existing")
    print(f" Custody Rows  : +{summary.custody_events_created} created (verified chains: {summary.custody_chains_verified})")
    print(f" Audit Logs    : {summary.audit_logs_total} total entries")
    print("------------------------------------------------------------")
    if summary.issued_credentials:
        print(" Temporary Demo Credentials (save for local demonstration):")
        for cred in summary.issued_credentials:
            print(
                f"   {cred['role']:<15} | {cred['username']:<20} | {cred['password']} ({cred['status']})"
            )
    else:
        print(" All demo accounts already existed (passwords preserved).")
        print(" Tip: run with --rotate-passwords to generate & print fresh temporary demo passwords.")
    print("============================================================")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

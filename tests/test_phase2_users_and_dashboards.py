"""Phase 2 tests: User Management (TC-03, TC-11, TC-12) and Role-Based Dashboards."""

from app.extensions import db
from app.models.audit import AuditLog
from app.models.user import (
    ROLE_ADMIN,
    ROLE_EVIDENCE_STAFF,
    ROLE_INVESTIGATOR,
    ROLE_POLICE_STAFF,
    User,
)
from tests.conftest import extract_csrf_token, login_with_csrf


def test_tc03_admin_creates_user_and_new_user_can_login(app, client, role_users):
    """TC-03: System Administrator creates a new staff user with hashed password."""
    login_with_csrf(client, "sysadmin", "StrongPass!2026")

    create_page = client.get("/admin/users/create")
    assert create_page.status_code == 200
    token = extract_csrf_token(create_page.data)

    resp = client.post(
        "/admin/users/create",
        data={
            "csrf_token": token,
            "username": "officer_demo",
            "full_name": "Demo Officer",
            "email": "officer.demo@example.gov",
            "badge_or_staff_id": "POL-9001",
            "role": ROLE_POLICE_STAFF,
            "password": "OfficerPass#2026",
            "confirm_password": "OfficerPass#2026",
            "is_active": "y",
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert b"created successfully" in resp.data
    assert b"officer_demo" in resp.data

    with app.app_context():
        created = User.query.filter_by(username="officer_demo").first()
        assert created is not None
        assert created.role == ROLE_POLICE_STAFF
        assert created.is_active is True
        assert created.password_hash != "OfficerPass#2026"
        assert created.password_hash.startswith("scrypt:")
        assert created.created_by_id == role_users[ROLE_ADMIN].id
        assert (
            AuditLog.query.filter_by(
                action="USER_CREATED", target_id=str(created.id), outcome="SUCCESS"
            ).count()
            == 1
        )

    # New user can authenticate and reach Police dashboard
    new_client = app.test_client()
    login_resp = login_with_csrf(new_client, "officer_demo", "OfficerPass#2026")
    assert login_resp.status_code == 302
    assert login_resp.headers["Location"].endswith("/police/dashboard")


def test_tc12_user_creation_input_validation_and_uniqueness(app, client, role_users):
    """TC-12: Empty mandatory fields, weak password, and duplicates are rejected."""
    login_with_csrf(client, "sysadmin", "StrongPass!2026")

    create_page = client.get("/admin/users/create")
    token = extract_csrf_token(create_page.data)

    # Submit completely empty form
    empty_resp = client.post(
        "/admin/users/create",
        data={"csrf_token": token},
    )
    assert empty_resp.status_code == 200
    assert b"Username is required." in empty_resp.data
    assert b"Full name is required." in empty_resp.data
    assert b"Email address is required." in empty_resp.data
    assert b"Badge or Staff ID is required." in empty_resp.data

    # Weak password rejected
    token = extract_csrf_token(empty_resp.data)
    weak_resp = client.post(
        "/admin/users/create",
        data={
            "csrf_token": token,
            "username": "weak_user",
            "full_name": "Weak User",
            "email": "weak@example.gov",
            "badge_or_staff_id": "POL-9002",
            "role": ROLE_POLICE_STAFF,
            "password": "short",
            "confirm_password": "short",
            "is_active": "y",
        },
    )
    assert weak_resp.status_code == 200
    assert b"at least 10 characters" in weak_resp.data

    # Duplicate username/email/badge rejected
    token = extract_csrf_token(weak_resp.data)
    dup_resp = client.post(
        "/admin/users/create",
        data={
            "csrf_token": token,
            "username": "officer_pat",
            "full_name": "Duplicate Officer",
            "email": "officer_pat@example.gov",
            "badge_or_staff_id": "ID-OFFICER_PAT",
            "role": ROLE_POLICE_STAFF,
            "password": "ValidUser#2026",
            "confirm_password": "ValidUser#2026",
            "is_active": "y",
        },
    )
    assert dup_resp.status_code == 200
    assert b"already in use" in dup_resp.data

    with app.app_context():
        assert User.query.filter_by(username="weak_user").first() is None
        assert User.query.count() == 4


def test_tc11_non_admin_roles_denied_user_management_routes(app, role_users):
    """TC-11: Non-admin roles receive 403 across all user management endpoints."""
    admin_id = role_users[ROLE_ADMIN].id
    target_id = role_users[ROLE_INVESTIGATOR].id

    for role in (ROLE_POLICE_STAFF, ROLE_EVIDENCE_STAFF, ROLE_INVESTIGATOR):
        role_client = app.test_client()
        login_with_csrf(role_client, role_users[role].username, "StrongPass!2026")

        # Grab CSRF token from their own dashboard so POSTs test RBAC (not CSRF 400)
        dash_url = {
            ROLE_POLICE_STAFF: "/police/dashboard",
            ROLE_EVIDENCE_STAFF: "/evidence-room/dashboard",
            ROLE_INVESTIGATOR: "/investigation/dashboard",
        }[role]
        token = extract_csrf_token(role_client.get(dash_url).data)

        assert role_client.get("/admin/users").status_code == 403
        assert role_client.get("/admin/users/create").status_code == 403
        assert role_client.get(f"/admin/users/{target_id}/edit").status_code == 403
        assert role_client.get(f"/admin/users/{target_id}/reset-password").status_code == 403
        assert (
            role_client.post(
                f"/admin/users/{target_id}/toggle-active", data={"csrf_token": token}
            ).status_code
            == 403
        )
        assert (
            role_client.post(
                f"/admin/users/{target_id}/unlock", data={"csrf_token": token}
            ).status_code
            == 403
        )
        assert (
            role_client.post(
                f"/admin/users/{admin_id}/reset-password",
                data={
                    "csrf_token": token,
                    "new_password": "HackerPass#2026",
                    "confirm_password": "HackerPass#2026",
                },
            ).status_code
            == 403
        )


def test_admin_lists_filters_and_edits_user_without_self_demotion(app, client, role_users):
    login_with_csrf(client, "sysadmin", "StrongPass!2026")

    # Filter by role
    filtered = client.get(f"/admin/users?role={ROLE_EVIDENCE_STAFF}")
    assert filtered.status_code == 200
    assert b"custodian_ev" in filtered.data
    assert b"officer_pat" not in filtered.data

    # Filter by search term
    searched = client.get("/admin/users?q=detective")
    assert searched.status_code == 200
    assert b"detective_inv" in searched.data
    assert b"custodian_ev" not in searched.data

    # Edit another user (role + metadata)
    pat_id = role_users[ROLE_POLICE_STAFF].id
    edit_page = client.get(f"/admin/users/{pat_id}/edit")
    assert edit_page.status_code == 200
    token = extract_csrf_token(edit_page.data)

    edit_resp = client.post(
        f"/admin/users/{pat_id}/edit",
        data={
            "csrf_token": token,
            "full_name": "Pat Updated",
            "email": "pat.updated@example.gov",
            "badge_or_staff_id": "POL-UPDATED-1",
            "role": ROLE_INVESTIGATOR,
            "is_active": "y",
        },
        follow_redirects=True,
    )
    assert edit_resp.status_code == 200
    assert b"updated successfully" in edit_resp.data

    with app.app_context():
        updated = db.session.get(User, pat_id)
        assert updated.full_name == "Pat Updated"
        assert updated.role == ROLE_INVESTIGATOR
        assert AuditLog.query.filter_by(action="USER_UPDATED", target_id=str(pat_id)).count() == 1

    # Admin cannot remove own admin role
    admin_id = role_users[ROLE_ADMIN].id
    self_edit_page = client.get(f"/admin/users/{admin_id}/edit")
    self_token = extract_csrf_token(self_edit_page.data)
    demote_resp = client.post(
        f"/admin/users/{admin_id}/edit",
        data={
            "csrf_token": self_token,
            "full_name": "Sys Admin",
            "email": "sysadmin@example.gov",
            "badge_or_staff_id": "ID-SYSADMIN",
            "role": ROLE_POLICE_STAFF,
            "is_active": "y",
        },
    )
    assert demote_resp.status_code == 200
    assert b"cannot remove your own System Administrator role" in demote_resp.data


def test_admin_toggle_active_and_self_deactivation_blocked(app, client, role_users):
    login_with_csrf(client, "sysadmin", "StrongPass!2026")
    users_page = client.get("/admin/users")
    token = extract_csrf_token(users_page.data)

    # Self-deactivation blocked
    admin_id = role_users[ROLE_ADMIN].id
    self_resp = client.post(
        f"/admin/users/{admin_id}/toggle-active",
        data={"csrf_token": token},
        follow_redirects=True,
    )
    assert self_resp.status_code == 200
    assert b"cannot deactivate your own account" in self_resp.data

    # Deactivate investigator
    inv_id = role_users[ROLE_INVESTIGATOR].id
    token = extract_csrf_token(self_resp.data)
    deact_resp = client.post(
        f"/admin/users/{inv_id}/toggle-active",
        data={"csrf_token": token},
        follow_redirects=True,
    )
    assert deact_resp.status_code == 200
    assert b"has been deactivated" in deact_resp.data

    # Deactivated investigator cannot log in
    inv_client = app.test_client()
    blocked_login = login_with_csrf(inv_client, "detective_inv", "StrongPass!2026")
    assert b"deactivated" in blocked_login.data

    # Reactivate investigator
    token = extract_csrf_token(deact_resp.data)
    react_resp = client.post(
        f"/admin/users/{inv_id}/toggle-active",
        data={"csrf_token": token},
        follow_redirects=True,
    )
    assert react_resp.status_code == 200
    assert b"has been activated" in react_resp.data

    with app.app_context():
        assert AuditLog.query.filter_by(action="USER_DEACTIVATED", target_id=str(inv_id)).count() == 1
        assert AuditLog.query.filter_by(action="USER_ACTIVATED", target_id=str(inv_id)).count() == 1


def test_admin_unlocks_locked_account_and_resets_password(app, client, role_users):
    # Lock out custodian_ev with 3 wrong attempts
    ev_client = app.test_client()
    for _ in range(3):
        login_with_csrf(ev_client, "custodian_ev", "WrongPassword!1")

    ev_id = role_users[ROLE_EVIDENCE_STAFF].id
    with app.app_context():
        ev_user = db.session.get(User, ev_id)
        assert ev_user.is_locked() is True
        assert ev_user.failed_login_count == 3

    # Admin logs in, filters locked accounts, and unlocks custodian_ev
    login_with_csrf(client, "sysadmin", "StrongPass!2026")
    locked_view = client.get("/admin/users?status=locked")
    assert locked_view.status_code == 200
    assert b"custodian_ev" in locked_view.data

    token = extract_csrf_token(locked_view.data)
    unlock_resp = client.post(
        f"/admin/users/{ev_id}/unlock",
        data={"csrf_token": token},
        follow_redirects=True,
    )
    assert unlock_resp.status_code == 200
    assert b"unlocked" in unlock_resp.data

    with app.app_context():
        ev_user = db.session.get(User, ev_id)
        assert ev_user.is_locked() is False
        assert ev_user.failed_login_count == 0
        assert ev_user.lockout_alert_sent is False
        assert AuditLog.query.filter_by(action="USER_UNLOCKED", target_id=str(ev_id)).count() == 1

    # Admin resets custodian_ev password
    reset_page = client.get(f"/admin/users/{ev_id}/reset-password")
    assert reset_page.status_code == 200
    reset_token = extract_csrf_token(reset_page.data)
    reset_resp = client.post(
        f"/admin/users/{ev_id}/reset-password",
        data={
            "csrf_token": reset_token,
            "new_password": "ResetCustodian#2026",
            "confirm_password": "ResetCustodian#2026",
        },
        follow_redirects=True,
    )
    assert reset_resp.status_code == 200
    assert b"has been reset" in reset_resp.data

    # Old password fails, new password succeeds immediately
    assert login_with_csrf(ev_client, "custodian_ev", "StrongPass!2026").status_code == 200
    ok_resp = login_with_csrf(ev_client, "custodian_ev", "ResetCustodian#2026")
    assert ok_resp.status_code == 302
    assert ok_resp.headers["Location"].endswith("/evidence-room/dashboard")


def test_role_dashboards_render_real_summaries_and_csrf_on_admin_posts(
    app, client, role_users
):
    # Admin dashboard shows real user counts and User Management links
    login_with_csrf(client, "sysadmin", "StrongPass!2026")
    admin_dash = client.get("/admin/dashboard")
    assert admin_dash.status_code == 200
    assert b"System Administrator Dashboard" in admin_dash.data
    assert b"Accounts by Role" in admin_dash.data
    assert b"Manage Users" in admin_dash.data

    # CSRF enforced on admin POST endpoints
    pat_id = role_users[ROLE_POLICE_STAFF].id
    assert client.post(f"/admin/users/{pat_id}/toggle-active").status_code == 400
    assert client.post(f"/admin/users/{pat_id}/unlock").status_code == 400

    # Staff dashboards render role-specific content
    expected_snippets = {
        ROLE_POLICE_STAFF: (b"Police Station Staff Dashboard", b"Authorized Intake Responsibilities"),
        ROLE_EVIDENCE_STAFF: (b"Evidence Room Staff Dashboard", b"Vault Custodian Responsibilities"),
        ROLE_INVESTIGATOR: (b"Investigation Staff Dashboard", b"Investigative Responsibilities"),
    }
    for role, snippets in expected_snippets.items():
        c = app.test_client()
        login_with_csrf(c, role_users[role].username, "StrongPass!2026")
        dash_url = {
            ROLE_POLICE_STAFF: "/police/dashboard",
            ROLE_EVIDENCE_STAFF: "/evidence-room/dashboard",
            ROLE_INVESTIGATOR: "/investigation/dashboard",
        }[role]
        resp = c.get(dash_url)
        assert resp.status_code == 200
        for snippet in snippets:
            assert snippet in resp.data

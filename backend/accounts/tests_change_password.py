"""
POST /api/auth/change-password/ -- self-service password change for every role.

Covers: all roles, current-password verification, strength rules, mismatch handling, secure hashing,
"new password works on the very next login", tenant isolation (the account is always request.user),
session revocation, throttling, audit trail, and invalidation of previously issued reset links.
"""
from django.contrib.auth import get_user_model
from django.core.cache import cache
from rest_framework import status
from rest_framework.test import APITestCase

from tenancy.models import AuditLog, Company, Plan
from tenancy.services import make_invite_token

User = get_user_model()

URL = "/api/auth/change-password/"
OLD = "Old-Passw0rd!x"
NEW = "Brand-New-Pass9#"


def body(current=OLD, new=NEW, confirm=None):
    return {"current_password": current, "new_password": new, "new_password_confirm": new if confirm is None else confirm}


class ChangePasswordBase(APITestCase):
    def setUp(self):
        cache.clear()   # throttle scopes are cache-backed and shared across tests in a run
        self.plan = Plan.objects.create(name="Pro", daily_quota=1000, monthly_quota=20000, max_users=10)
        self.acme = Company.objects.create(name="Acme", plan=self.plan)
        self.beta = Company.objects.create(name="Beta", plan=self.plan)
        self.acme_admin = self.make("acme_admin", company=self.acme, role="company_admin")
        self.acme_user = self.make("acme_user", company=self.acme)
        self.beta_user = self.make("beta_user", company=self.beta)
        self.root = self.make("root", role="super_admin")
        self.solo = self.make("solo")          # legacy user with no company

    def make(self, username, **extra):
        return User.objects.create_user(username=username, email=f"{username}@example.com", password=OLD, **extra)

    def as_user(self, user):
        self.client.force_authenticate(user=user)

    def login(self, who, password):
        cache.clear()
        return self.client.post("/api/auth/login/", {"username": who, "password": password}, format="json")


class AccessAndRolesTests(ChangePasswordBase):
    def test_requires_authentication(self):
        self.assertEqual(self.client.post(URL, body(), format="json").status_code, status.HTTP_401_UNAUTHORIZED)

    def test_every_role_can_change_own_password_and_log_in_with_it_immediately(self):
        for user in (self.root, self.acme_admin, self.acme_user, self.solo, self.beta_user):
            with self.subTest(role=user.role, user=user.username):
                self.as_user(user)
                response = self.client.post(URL, body(), format="json")
                self.assertEqual(response.status_code, status.HTTP_200_OK, response.data)
                self.client.force_authenticate(user=None)
                # Works at once, by username AND by email ...
                self.assertEqual(self.login(user.username, NEW).status_code, 200)
                self.assertEqual(self.login(user.email, NEW).status_code, 200)
                # ... and the old password no longer does.
                self.assertEqual(self.login(user.username, OLD).status_code, 401)

    def test_password_is_hashed_not_stored_in_plain_text(self):
        self.as_user(self.acme_user)
        self.client.post(URL, body(), format="json")
        self.acme_user.refresh_from_db()
        self.assertNotIn(NEW, self.acme_user.password)
        self.assertTrue(self.acme_user.password.startswith(("pbkdf2_", "argon2", "bcrypt", "scrypt")))
        self.assertTrue(self.acme_user.check_password(NEW))

    def test_response_never_echoes_passwords(self):
        self.as_user(self.acme_user)
        response = self.client.post(URL, body(), format="json")
        flat = str(response.data)
        self.assertNotIn(NEW, flat)
        self.assertNotIn(OLD, flat)

    def test_profile_role_and_company_are_untouched(self):
        self.as_user(self.acme_admin)
        before = User.objects.values("role", "company_id", "email", "username", "is_active", "daily_quota").get(pk=self.acme_admin.pk)
        self.client.post(URL, body(), format="json")
        after = User.objects.values("role", "company_id", "email", "username", "is_active", "daily_quota").get(pk=self.acme_admin.pk)
        self.assertEqual(before, after)


class CurrentPasswordTests(ChangePasswordBase):
    def test_wrong_current_password_is_400_not_401_or_403(self):
        """401/403 would make the frontend's axios interceptor sign the user out for a typo."""
        self.as_user(self.acme_user)
        response = self.client.post(URL, body(current="Not-My-Passw0rd!"), format="json")
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn("current_password", response.data["detail"])
        self.acme_user.refresh_from_db()
        self.assertTrue(self.acme_user.check_password(OLD))

    def test_empty_or_missing_fields_are_rejected(self):
        self.as_user(self.acme_user)
        for payload in ({}, {"current_password": OLD}, body(current=""), body(new=""), {**body(), "new_password_confirm": ""}):
            with self.subTest(payload=list(payload)):
                self.assertEqual(self.client.post(URL, payload, format="json").status_code, 400)
        self.acme_user.refresh_from_db()
        self.assertTrue(self.acme_user.check_password(OLD))

    def test_current_password_is_checked_before_strength_rules_are_revealed(self):
        self.as_user(self.acme_user)
        response = self.client.post(URL, body(current="wrong", new="weak"), format="json")
        self.assertEqual(response.status_code, 400)
        self.assertIn("current_password", response.data["detail"])


class NewPasswordRulesTests(ChangePasswordBase):
    def post(self, **kw):
        self.as_user(self.acme_user)
        return self.client.post(URL, body(**kw), format="json")

    def assertRejected(self, response, field="new_password", containing=None):
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST, response.data)
        self.assertIn(field, response.data["detail"])
        if containing:
            self.assertTrue(any(containing in m for m in response.data["detail"][field]), response.data)
        self.acme_user.refresh_from_db()
        self.assertTrue(self.acme_user.check_password(OLD), "password must not change on a rejected request")

    def test_confirmation_must_match(self):
        self.assertRejected(self.post(confirm="Different-Pass9#"), field="new_password_confirm", containing="do not match")

    def test_must_differ_from_current(self):
        self.assertRejected(self.post(new=OLD), containing="different")

    def test_each_strength_rule(self):
        cases = {
            "Sh0rt!a": "at least 8",                       # too short
            "lowercase-only-9!": "uppercase",              # no uppercase
            "UPPERCASE-ONLY-9!": "lowercase",              # no lowercase
            "NoDigitsHere-Abc!": "number",                 # no digit
            "NoSpecialChars99Abc": "special character",    # no symbol
            "12345678901234": "entirely numeric",          # all digits (Django validator)
            "Password1!": "too common",                    # common-password list (Django validator)
            "A1!" + "a" * 130: "at most 128",              # absurdly long
        }
        for candidate, expected in cases.items():
            with self.subTest(candidate=candidate[:20]):
                self.assertRejected(self.post(new=candidate), containing=expected)

    def test_too_similar_to_username_or_email(self):
        self.assertRejected(self.post(new="Acme_user-1!A"), containing="too similar")

    def test_all_unmet_rules_are_reported_together(self):
        response = self.post(new="abc")
        self.assertGreaterEqual(len(response.data["detail"]["new_password"]), 4)

    def test_whitespace_is_significant_and_not_trimmed(self):
        # " " counts as a special character and must not be stripped away by the serializer.
        response = self.post(new="Spaced Out Pass 9")
        self.assertEqual(response.status_code, 200, response.data)
        self.acme_user.refresh_from_db()
        self.assertTrue(self.acme_user.check_password("Spaced Out Pass 9"))

    def test_unicode_passwords_are_supported(self):
        response = self.post(new="Pässwörd-Ünïcode9!")
        self.assertEqual(response.status_code, 200, response.data)


class TenantIsolationTests(ChangePasswordBase):
    def test_payload_cannot_target_another_user_or_company(self):
        self.as_user(self.acme_user)
        sneaky = {**body(), "user_id": self.beta_user.pk, "id": self.beta_user.pk, "username": "beta_user",
                  "email": self.beta_user.email, "company": self.beta.pk}
        self.assertEqual(self.client.post(URL, sneaky, format="json").status_code, 200)
        self.beta_user.refresh_from_db()
        self.acme_user.refresh_from_db()
        self.assertTrue(self.beta_user.check_password(OLD), "another tenant's password must never change")
        self.assertTrue(self.acme_user.check_password(NEW))
        self.assertEqual(self.acme_user.company_id, self.acme.pk)

    def test_company_admin_cannot_change_a_member_password_this_way(self):
        self.as_user(self.acme_admin)
        self.client.post(URL, {**body(), "user_id": self.acme_user.pk, "username": "acme_user"}, format="json")
        self.acme_user.refresh_from_db()
        self.assertTrue(self.acme_user.check_password(OLD))
        self.assertTrue(User.objects.get(pk=self.acme_admin.pk).check_password(NEW))

    def test_users_change_independently_across_companies(self):
        self.as_user(self.acme_user)
        self.client.post(URL, body(new="Acme-Only-Pass1!"), format="json")
        self.as_user(self.beta_user)
        self.assertEqual(self.client.post(URL, body(current="Acme-Only-Pass1!"), format="json").status_code, 400)
        self.assertEqual(self.client.post(URL, body(new="Beta-Only-Pass2@"), format="json").status_code, 200)
        self.assertTrue(User.objects.get(pk=self.acme_user.pk).check_password("Acme-Only-Pass1!"))
        self.assertTrue(User.objects.get(pk=self.beta_user.pk).check_password("Beta-Only-Pass2@"))

    def test_audit_entry_is_written_to_the_users_own_company_only_and_holds_no_secrets(self):
        self.as_user(self.acme_user)
        self.client.post(URL, body(), format="json")
        entries = AuditLog.objects.filter(action="user.password_changed")
        self.assertEqual(entries.count(), 1)
        entry = entries.get()
        self.assertEqual(entry.company_id, self.acme.pk)
        self.assertEqual(entry.actor_id, self.acme_user.pk)
        self.assertEqual(entry.target_id, str(self.acme_user.pk))
        self.assertFalse(AuditLog.objects.filter(company=self.beta).exists())
        self.assertNotIn(NEW, str(entry.detail) + entry.action)
        self.assertNotIn(OLD, str(entry.detail) + entry.action)

    def test_rejected_attempts_write_no_audit_entry(self):
        self.as_user(self.acme_user)
        self.client.post(URL, body(current="wrong"), format="json")
        self.assertFalse(AuditLog.objects.filter(action="user.password_changed").exists())

    def test_platform_admin_without_company_is_audited_without_a_company(self):
        self.as_user(self.root)
        self.assertEqual(self.client.post(URL, body(), format="json").status_code, 200)
        self.assertTrue(AuditLog.objects.filter(action="user.password_changed", company__isnull=True, actor=self.root).exists())


class SessionAndTokenTests(ChangePasswordBase):
    def test_other_sessions_are_signed_out_and_the_current_one_continues(self):
        # Two devices sign in with the old password.
        device_a = self.login("acme_user", OLD).data
        device_b = self.login("acme_user", OLD).data

        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {device_a['access']}")
        response = self.client.post(URL, body(), format="json")
        self.assertEqual(response.status_code, 200, response.data)
        self.client.credentials()

        # Every refresh token issued before the change is dead ...
        for old_refresh in (device_a["refresh"], device_b["refresh"]):
            self.assertEqual(self.client.post("/api/auth/refresh/", {"refresh": old_refresh}, format="json").status_code, 401)
        # ... while the pair returned by the change itself works (this session carries on, no re-login needed).
        self.assertEqual(self.client.post("/api/auth/refresh/", {"refresh": response.data["refresh"]}, format="json").status_code, 200)
        me = self.client.get("/api/auth/me/", HTTP_AUTHORIZATION=f"Bearer {response.data['access']}")
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.data["username"], "acme_user")

    def test_other_users_sessions_are_not_revoked(self):
        beta = self.login("beta_user", OLD).data
        self.as_user(self.acme_user)
        self.client.post(URL, body(), format="json")
        self.client.force_authenticate(user=None)
        self.assertEqual(self.client.post("/api/auth/refresh/", {"refresh": beta["refresh"]}, format="json").status_code, 200)

    def test_reset_or_invite_links_issued_before_the_change_stop_working(self):
        old_link_token = make_invite_token(self.acme_user)
        self.assertEqual(self.client.get("/api/auth/invite-info/", {"token": old_link_token}).status_code, 200)
        self.as_user(self.acme_user)
        self.client.post(URL, body(), format="json")
        self.client.force_authenticate(user=None)
        self.assertEqual(self.client.get("/api/auth/invite-info/", {"token": old_link_token}).status_code, 400)
        taken_over = self.client.post("/api/auth/accept-invite/", {"token": old_link_token, "password": "Hijack-Pass-77!"}, format="json")
        self.assertEqual(taken_over.status_code, 400)
        self.assertTrue(User.objects.get(pk=self.acme_user.pk).check_password(NEW))


class ThrottleTests(ChangePasswordBase):
    def test_repeated_attempts_are_rate_limited_per_user(self):
        self.as_user(self.acme_user)
        codes = [self.client.post(URL, body(current=f"wrong-{i}"), format="json").status_code for i in range(11)]
        self.assertEqual(codes[:10], [400] * 10)
        self.assertEqual(codes[10], status.HTTP_429_TOO_MANY_REQUESTS)
        # The limit is per user, so someone else is unaffected.
        self.as_user(self.beta_user)
        self.assertEqual(self.client.post(URL, body(), format="json").status_code, 200)

import unittest
from unittest.mock import patch

from werkzeug.security import check_password_hash, generate_password_hash

from src.app import app


class TestAuthenticationRoutes(unittest.TestCase):
    def setUp(self):
        self.original_testing = app.config["TESTING"]
        self.original_secret = app.config["SECRET_KEY"]
        app.config.update(TESTING=True, SECRET_KEY="test-secret")
        self.client = app.test_client()
        self.client.get("/dashboard")
        with self.client.session_transaction() as session:
            self.csrf_token = session["_csrf_token"]

    def tearDown(self):
        app.config.update(
            TESTING=self.original_testing,
            SECRET_KEY=self.original_secret
        )

    def test_signup_creates_hashed_account_and_starts_session(self):
        with patch("src.app.ensure_users_table"), patch(
            "src.app.create_user", return_value=42
        ) as create_user:
            response = self.client.post("/auth/sign-up", data={
                "csrf_token": self.csrf_token,
                "email": " Person@Example.com ",
                "password": "secure-password",
                "password_confirmation": "secure-password"
            })

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/dashboard/view")
        email, password_hash = create_user.call_args.args
        self.assertEqual(email, "person@example.com")
        self.assertTrue(check_password_hash(password_hash, "secure-password"))
        with self.client.session_transaction() as session:
            self.assertEqual(session["user_id"], 42)

    def test_signup_rejects_mismatched_passwords(self):
        with patch("src.app.create_user") as create_user:
            response = self.client.post("/auth/sign-up", data={
                "csrf_token": self.csrf_token,
                "email": "person@example.com",
                "password": "secure-password",
                "password_confirmation": "different-password"
            })

        self.assertEqual(response.status_code, 400)
        self.assertIn(b"Passwords do not match.", response.data)
        create_user.assert_not_called()

    def test_signin_accepts_a_valid_password_hash(self):
        user = {
            "id": 7,
            "email": "person@example.com",
            "password_hash": generate_password_hash("secure-password")
        }
        with patch("src.app.ensure_users_table"), patch(
            "src.app.get_user_by_email", return_value=user
        ):
            response = self.client.post("/auth/sign-in", data={
                "csrf_token": self.csrf_token,
                "email": "PERSON@example.com",
                "password": "secure-password"
            }, follow_redirects=True)

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Sign out", response.data)
        with self.client.session_transaction() as session:
            self.assertEqual(session["user_id"], 7)

    def test_signin_rejects_an_invalid_password(self):
        user = {
            "id": 7,
            "email": "person@example.com",
            "password_hash": generate_password_hash("correct-password")
        }
        with patch("src.app.ensure_users_table"), patch(
            "src.app.get_user_by_email", return_value=user
        ):
            response = self.client.post("/auth/sign-in", data={
                "csrf_token": self.csrf_token,
                "email": "person@example.com",
                "password": "incorrect-password"
            })

        self.assertEqual(response.status_code, 401)
        self.assertIn(b"Invalid email or password.", response.data)

    def test_dashboard_requires_login_and_post_requires_csrf(self):
        response = self.client.get("/dashboard/view")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/dashboard")
        response = self.client.get("/findings")
        self.assertEqual(response.status_code, 401)

        with self.client.session_transaction() as session:
            session["user_id"] = 7
        response = self.client.post("/clear-results")
        self.assertEqual(response.status_code, 400)

    def test_auth_post_requires_csrf(self):
        response = self.client.post("/auth/sign-in", data={
            "email": "person@example.com",
            "password": "secure-password"
        })

        self.assertEqual(response.status_code, 400)
        self.assertIn(b"session expired", response.data.lower())

    def test_logout_clears_session(self):
        with self.client.session_transaction() as session:
            session["user_id"] = 7

        response = self.client.post("/logout", data={
            "csrf_token": self.csrf_token
        })

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/dashboard")
        with self.client.session_transaction() as session:
            self.assertNotIn("user_id", session)


if __name__ == "__main__":
    unittest.main()

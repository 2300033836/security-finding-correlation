import unittest
from unittest.mock import patch

from src.app import app


class TestDuplicateReviewApi(unittest.TestCase):
    def setUp(self):
        self.original_config = {
            "TESTING": app.config["TESTING"],
            "SECRET_KEY": app.config["SECRET_KEY"],
        }
        app.config.update(TESTING=True, SECRET_KEY="review-test-secret")
        self.client = app.test_client()
        with self.client.session_transaction() as session:
            session["user_id"] = 17
            session["_csrf_token"] = "test-csrf-token"

    def tearDown(self):
        app.config.update(self.original_config)

    def test_saves_review_for_the_authenticated_user(self):
        payload = {
            "scan_run_id": 31,
            "finding1_id": "F001",
            "finding2_id": "F002",
            "review_status": "confirmed_duplicate",
        }
        with patch(
            "src.app.update_duplicate_review",
            return_value=True
        ) as update_review:
            response = self.client.post(
                "/duplicates/review",
                json=payload,
                headers={"X-CSRFToken": "test-csrf-token"}
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["review_status"], "confirmed_duplicate")
        update_review.assert_called_once_with(
            31,
            17,
            "F001",
            "F002",
            "confirmed_duplicate"
        )

    def test_rejects_invalid_review_status(self):
        with patch("src.app.update_duplicate_review") as update_review:
            response = self.client.post(
                "/duplicates/review",
                json={
                    "scan_run_id": 31,
                    "finding1_id": "F001",
                    "finding2_id": "F002",
                    "review_status": "ignore",
                },
                headers={"X-CSRFToken": "test-csrf-token"}
            )

        self.assertEqual(response.status_code, 400)
        update_review.assert_not_called()


if __name__ == "__main__":
    unittest.main()

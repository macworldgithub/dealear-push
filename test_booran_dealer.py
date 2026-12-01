import base64
import json
import unittest
from unittest.mock import MagicMock, Mock, patch

from booran_dealer import current_status, push_deal
from push_to_dms import DealerSocketAuth, DealerSocketClient


def response(data):
    return Mock(ok=True, json=Mock(return_value=data))


class DealerSocketBridgeTest(unittest.TestCase):
    def test_existing_dealersocket_seed_format_can_generate_a_code(self):
        auth = DealerSocketAuth("fixture-user", "fixture-password", "JBSWY3DPEHPK3PXP")
        with patch("push_to_dms.time.sleep"):
            self.assertRegex(auth._generate_fresh_totp(), r"^\d{6}$")

    def test_username_form_is_used_on_the_landing_route(self):
        def fixture_token(claims):
            payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
            return f"fixture.{payload}.fixture"

        token = fixture_token({"iss": "https://my.dealersocket.com"})
        outer = fixture_token({"idp_access_token": token})
        page = Mock(url="https://bb.dealersocket.com/#/landingPage")
        username = Mock(count=Mock(return_value=1))
        username.first.input_value.return_value = ""
        submit = Mock(count=Mock(return_value=1))
        submit.first.click.side_effect = lambda: setattr(page, "url", f"https://bb.dealersocket.com/#access_token={outer}")
        hidden = Mock(count=Mock(return_value=0))

        def locator(selector):
            if selector == "body":
                return Mock(inner_text=Mock(return_value="Sign in"))
            if "input[name='username' i]" in selector:
                return username
            if selector.startswith("button:has-text("):
                return submit
            return hidden

        page.locator.side_effect = locator
        playwright = MagicMock()
        playwright.__enter__.return_value.chromium.launch.return_value.new_context.return_value.new_page.return_value = page
        auth = DealerSocketAuth("fixture-user", "fixture-password")
        with patch("push_to_dms.sync_playwright", return_value=playwright), patch("push_to_dms.time.sleep"):
            self.assertEqual(auth._authenticate_via_playwright(), token)
        username.first.fill.assert_called_once_with("fixture-user")
        submit.first.click.assert_called_once()

    def client(self):
        auth = Mock(get_token=Mock(return_value="fixture-auth-token"))
        client = DealerSocketClient(auth)
        client.session = Mock()
        return client

    def test_posts_once_after_preflight_and_uses_primary_dms(self):
        client = self.client()
        client.session.post.side_effect = [
            response([{"Key": "PushtoDMS", "View": True, "Edit": True}]),
            response({"messageType": "success", "dmsNumber": "FIXTURE-99"}),
        ]
        client.session.get.side_effect = [
            response({"AddressId": 4, "ProductId": 9, "VehiclesOfInterest": [{"StockNumber": "TEST-1"}]}),
            response(9), response("both"),
        ]
        self.assertEqual(push_deal(client, 700, 11, 22), {"status": "posted", "dmsNumber": "FIXTURE-99"})
        calls = client.session.mock_calls
        self.assertEqual([call[0] for call in calls], ["post", "get", "get", "get", "post"])
        self.assertTrue(calls[0].args[0].endswith("/api/permissions"))
        self.assertTrue(calls[-1].args[0].endswith("/salesOpportunitiesDms"))
        self.assertEqual(calls[-1].kwargs["json"], {
            "DealershipId": 700, "EntityId": 22, "EventId": 11, "AddressId": 4,
            "QuoteId": "9", "PushType": "dms",
        })
        self.assertFalse(calls[-1].kwargs["allow_redirects"])

    def test_denied_permission_and_missing_stock_never_post(self):
        client = self.client()
        client.session.post.return_value = response([{"Key": "PushtoDMS", "View": True, "Edit": False}])
        self.assertEqual(push_deal(client, 700, 11, None)["status"], "rejected")
        client.session.get.assert_not_called()
        self.assertEqual(client.session.post.call_count, 1)

        client.session.reset_mock()
        client.session.post.return_value = response([{"Key": "PushtoDMS", "View": True, "Edit": True}])
        client.session.get.side_effect = [
            response({"AddressId": 4, "ProductId": 9, "VehiclesOfInterest": []}), response(9), response("dms"),
        ]
        self.assertEqual(push_deal(client, 700, 11, 22)["status"], "rejected")
        self.assertEqual(client.session.post.call_count, 1)

    def test_status_checks_existing_deal_without_writing(self):
        client = self.client()
        client.session.post.return_value = response([{"Key": "PushtoDMS", "View": True}])
        client.session.get.return_value = response({"DmsNumber": "FIXTURE-99"})
        self.assertEqual(current_status(client, 700, 11, 22), {"status": "posted", "dmsNumber": "FIXTURE-99"})
        self.assertEqual(client.session.post.call_count, 1)
        self.assertTrue(client.session.post.call_args.args[0].endswith("/api/permissions"))


if __name__ == "__main__":
    unittest.main()

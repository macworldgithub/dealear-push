import unittest
from unittest.mock import Mock

from booran_dealer import current_status, push_deal
from push_to_dms import DealerSocketClient


def response(data):
    return Mock(ok=True, json=Mock(return_value=data))


class DealerSocketBridgeTest(unittest.TestCase):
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

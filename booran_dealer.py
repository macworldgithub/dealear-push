"""Server-side bridge for Sales Floor. Only the explicit push action writes a deal."""

import argparse
import json
import os
import re
from pathlib import Path

from push_to_dms import (
    DMS_ERROR_MESSAGES, DealerSocketAuth, DealerSocketClient, decode_jwt_claims, load_dotenv_file,
)


def reference(value):
    value = str(value or "").strip()
    return value if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._/-]{0,63}", value) else None


def rejected(message):
    return {"status": "rejected", "message": message}


def current_status(client, site, event, entity):
    permission = client.get_push_permission(site)
    if not permission or not permission.get("View"):
        return {"status": "unconfirmed", "message": "DealerSocket has not confirmed the deal. Check the opportunity in DealerSocket."}
    entity = entity or client.resolve_entity_id_from_desklog(site, event)
    if entity:
        opportunity = client.get_opportunity(site, entity, event)
        number = reference(opportunity.get("DmsNumber"))
        if number:
            return {"status": "posted", "dmsNumber": number}
    return {"status": "unconfirmed", "message": "DealerSocket has not returned a DMS number yet. Check again before taking any further action."}


def push_deal(client, site, event, entity):
    try:
        prepared = client.prepare_push(site, event, entity)
    except Exception:
        return rejected("DealerSocket could not verify the opportunity. No deal was sent. Please try again.")
    summary = prepared["opportunity_summary"] or {}
    if summary.get("DmsNumber"):
        number = reference(summary["DmsNumber"])
        if number:
            return {"status": "posted", "dmsNumber": number}
        return {"status": "unconfirmed", "message": "DealerSocket shows a deal already exists. Open the opportunity to check its DMS number."}
    if not prepared["ready"]:
        return rejected(" ".join(prepared["errors"]))

    payload = prepared["payload"]
    try:
        result = client.push_to_dms(
            dealership_id=site,
            entity_id=payload["EntityId"],
            event_id=event,
            quote_id=payload["QuoteId"],
            address_id=payload["AddressId"],
            push_type="dms" if payload["PushType"] == "both" else payload["PushType"],
            dry_run=False,
        )
        code = result.get("raw", {}).get("message")
        number = reference(result.get("dmsNumber"))
        if str(result.get("messageType")).lower() == "success" and number:
            return {"status": "posted", "dmsNumber": number}
        if code == "DEAL_IS_QUEUED":
            return {"status": "queued", "message": "DealerSocket queued the deal. Check its status for the DMS number."}
        if code in {"SAVE_YOUR_VEHICLE_QUOTE", "NO_STOCK_NUMBER", "NO_EMPLOYEE_NUMBER",
                    "SYSTEM_NOT_CONFIGURED", "DEAL_IN_SOLD_STATUS", "NO_QUOTE_AVAILABLE"}:
            return rejected(DMS_ERROR_MESSAGES[code])
    except Exception:
        pass
    return {"status": "unconfirmed", "message": "DealerSocket did not confirm the result. Check the status before taking any further action."}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("refresh", "health", "push", "check"))
    parser.add_argument("--env", required=True)
    parser.add_argument("--cache", required=True)
    parser.add_argument("--site", type=int)
    parser.add_argument("--event", type=int)
    parser.add_argument("--entity", type=int)
    args = parser.parse_args()
    try:
        if not Path(args.env).is_file():
            raise RuntimeError("Missing DealerSocket configuration")
        load_dotenv_file(args.env)
        auth = DealerSocketAuth(
            os.environ.get("DS_USERNAME", ""), os.environ.get("DS_PASSWORD", ""),
            os.environ.get("DS_TOTP_SECRET"), args.cache, allow_login=args.action == "refresh",
        )
        token = auth.get_token(force_refresh=args.action == "refresh")
        claims = decode_jwt_claims(token)
        if args.action in {"refresh", "health"}:
            print(json.dumps({"status": "ready", "expiresAt": int(claims["exp"])}))
            return 0

        if not args.site or not args.event or args.site < 1 or args.event < 1 or (args.entity is not None and args.entity < 1):
            raise ValueError("Invalid DealerSocket reference")
        sites = claims.get("crm_dealership")
        sites = sites if isinstance(sites, list) else [sites]
        if str(args.site) not in {str(site) for site in sites}:
            result = rejected("The configured DealerSocket account does not have access to this dealership.")
        else:
            client = DealerSocketClient(auth, os.environ.get("DS_RELEASE_POOL", "AU"), timeout=7)
            result = push_deal(client, args.site, args.event, args.entity) if args.action == "push" else current_status(
                client, args.site, args.event, args.entity,
            )
        print(json.dumps(result))
        return 0
    except Exception:
        if args.action == "push":
            print(json.dumps(rejected("DealerSocket authentication is unavailable. No deal was sent. Please try again.")))
            return 0
        if args.action == "check":
            print(json.dumps({"status": "unconfirmed", "message": "DealerSocket could not confirm the deal status. Please try again."}))
            return 0
        print(json.dumps({"status": "unavailable"}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

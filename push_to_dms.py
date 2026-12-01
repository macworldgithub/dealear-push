"""DealerSocket SSO authentication, read-only parameter resolution, and Push-to-DMS client.

Provides:
- `DealerSocketAuth`: Headless Playwright SSO login (username + password + TOTP 2FA)
  returning a cached ~2-hour Bearer JWT (`https://my.dealersocket.com`).
- `DealerSocketClient`: Read-only parameter lookup (`salesOpportunities`, `quoteId`,
  `pushtype`, `permissions`, `deskLogResults`), pre-push validation, and `push_to_dms`
  (`POST /SalesOpportunities/salesOpportunitiesDms`), guarded by `dry_run=True` by default.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import tempfile
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pyotp
import requests
from playwright.sync_api import sync_playwright

API_BASE_URL = "https://api.dealersocket.com"
BB_ENTRY_URL = "https://bb.dealersocket.com/"
EXPECTED_JWT_ISSUER = "https://my.dealersocket.com"
SOLD_STATUS_KEY = 225

DMS_ERROR_MESSAGES = {
    "ERROR_WHILE_POSTING_TO_DMS": "There was an error posting to the DMS.",
    "SAVE_YOUR_VEHICLE_QUOTE": "You must save your vehicle quote before posting.",
    "NO_STOCK_NUMBER": "Cannot process Post to DMS without Stock Number.",
    "NO_EMPLOYEE_NUMBER": "Cannot process Post to DMS without DMS Employee Number.",
    "SYSTEM_NOT_CONFIGURED": "Your system is not configured to Post to the DMS.",
    "DEAL_IS_QUEUED": "The deal is queued to be posted to the DMS.",
    "DEAL_IN_SOLD_STATUS": "Attempting to push a deal in Sold status is not permitted.",
    "NO_QUOTE_AVAILABLE": "No quote exists for this Sales Event.",
}


def load_dotenv_file(env_path: str | Path = ".env") -> None:
    """Load key=value pairs from a local .env file without overriding existing env vars."""
    path = Path(env_path)
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def decode_jwt_claims(token: str) -> dict[str, Any]:
    """Decode the payload segment of a JWT without signature verification."""
    parts = token.split(".")
    if len(parts) < 2:
        raise ValueError("Invalid JWT format")
    payload = parts[1] + "=" * (-len(parts[1]) % 4)
    raw = base64.urlsafe_b64decode(payload.encode("ascii")).decode("utf-8", "ignore")
    return json.loads(raw)


def parse_deal_id(deal_id: str) -> tuple[int, int]:
    """Parse a GoodShowroom `deal_id` like 'DEALERSOCKET-10876-163673' into (dealership_id, event_id)."""
    match = re.fullmatch(r"DEALERSOCKET-(\d+)-(\d+)", deal_id.strip(), re.IGNORECASE)
    if not match:
        raise ValueError(
            f"Unsupported deal_id format {deal_id!r}; expected 'DEALERSOCKET-<dealershipId>-<eventId>'."
        )
    return int(match.group(1)), int(match.group(2))


def parse_goodshowroom_lead(lead: dict[str, Any]) -> dict[str, int | None]:
    """Extract DealerSocket IDs (`dealership_id`, `event_id`, `entity_id`) from a GoodShowroom lead dict."""
    deal_id = str(lead.get("deal_id") or "").strip()
    dealership_id: int | None = None
    event_id: int | None = None
    entity_id: int | None = None

    if deal_id:
        dealership_id, event_id = parse_deal_id(deal_id)

    for ref in lead.get("source_refs") or []:
        if str(ref.get("source") or "").lower() != "dealersocket":
            continue
        if dealership_id is None and ref.get("site_id"):
            dealership_id = int(ref["site_id"])
        if event_id is None and ref.get("deal_id"):
            _, event_id = parse_deal_id(str(ref["deal_id"]))
        if ref.get("contact_id"):
            entity_id = int(ref["contact_id"])
        break

    return {
        "dealership_id": dealership_id,
        "event_id": event_id,
        "entity_id": entity_id,
    }


class DealerSocketAuth:
    """Manages headless SSO authentication (username + password + TOTP 2FA) and JWT caching."""

    def __init__(
        self,
        username: str,
        password: str,
        totp_secret: str | None = None,
        token_cache_path: str | Path | None = None,
        min_ttl_seconds: int = 300,
        allow_login: bool = True,
    ) -> None:
        if not username or not password:
            raise ValueError("DS_USERNAME and DS_PASSWORD are required.")
        self.username = username
        self.password = password
        self.totp_secret = totp_secret.strip() if totp_secret else None
        self.token_cache_path = Path(token_cache_path) if token_cache_path else None
        self.min_ttl_seconds = min_ttl_seconds
        self.allow_login = allow_login
        self._cached_token: str | None = None

    def _is_token_valid(self, token: str | None) -> bool:
        if not token:
            return False
        try:
            claims = decode_jwt_claims(token)
        except Exception:
            return False
        if claims.get("iss") != EXPECTED_JWT_ISSUER:
            return False
        return int(claims.get("exp", 0)) - int(time.time()) > self.min_ttl_seconds

    def _read_cache_file(self) -> str | None:
        if not self.token_cache_path or not self.token_cache_path.is_file():
            return None
        try:
            data = json.loads(self.token_cache_path.read_text(encoding="utf-8"))
            token = data.get("access_token")
            return token if self._is_token_valid(token) else None
        except Exception:
            return None

    def _write_cache_file(self, token: str) -> None:
        if not self.token_cache_path:
            return
        claims = decode_jwt_claims(token)
        payload = {
            "access_token": token,
            "iss": claims.get("iss"),
            "crm_username": claims.get("crm_username"),
            "crm_dealership": claims.get("crm_dealership"),
            "exp": claims.get("exp"),
        }
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=self.token_cache_path.parent, delete=False) as cache:
            temporary = Path(cache.name)
            json.dump(payload, cache)
        try:
            temporary.replace(self.token_cache_path)
        finally:
            temporary.unlink(missing_ok=True)

    def get_token(self, force_refresh: bool = False) -> str:
        """Return a valid Bearer JWT, refreshing via headless SSO if missing or near expiry."""
        if not force_refresh:
            if self._is_token_valid(self._cached_token):
                return self._cached_token  # type: ignore[return-value]
            file_token = self._read_cache_file()
            if file_token:
                self._cached_token = file_token
                return file_token

        if not self.allow_login:
            raise RuntimeError("DealerSocket has no usable cached token.")
        token = self._authenticate_via_playwright()
        if not self._is_token_valid(token):
            raise RuntimeError("DealerSocket did not issue a usable token.")
        self._cached_token = token
        self._write_cache_file(token)
        return token

    def _generate_fresh_totp(self) -> str:
        if not self.totp_secret:
            raise RuntimeError("2FA prompt encountered, but DS_TOTP_SECRET is not configured.")
        # Avoid submitting a code right as the 30s TOTP window expires.
        remaining = 30 - (int(time.time()) % 30)
        if remaining < 6:
            time.sleep(remaining + 1)
        return pyotp.TOTP(self.totp_secret).now()

    @staticmethod
    def _extract_token_from_fragment(url: str) -> str | None:
        location = urllib.parse.urlsplit(url)
        if location.scheme != "https" or location.hostname != "bb.dealersocket.com":
            return None
        qs = urllib.parse.parse_qs(location.fragment)
        if "access_token" not in qs:
            return None
        try:
            outer = decode_jwt_claims(qs["access_token"][0])
            idp_token = outer.get("idp_access_token")
            if idp_token and decode_jwt_claims(idp_token).get("iss") == EXPECTED_JWT_ISSUER:
                return str(idp_token)
        except Exception:
            return None
        return None

    def _authenticate_via_playwright(self) -> str:
        captured_token: str | None = None
        otp_submitted = False
        password_submitted = False

        with sync_playwright() as p:
            try:
                browser = p.chromium.launch(headless=True)
            except Exception:
                browser = p.chromium.launch(headless=True, channel="chrome")

            ctx = browser.new_context(
                user_agent=(
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
                )
            )
            page = ctx.new_page()

            def on_request(req: Any) -> None:
                nonlocal captured_token
                location = urllib.parse.urlsplit(req.url)
                if captured_token or location.scheme != "https" or location.hostname != "api.dealersocket.com":
                    return
                auth = req.headers.get("authorization", "")
                if auth.startswith("Bearer ") and len(auth) > 50:
                    candidate = auth[7:].strip()
                    try:
                        if decode_jwt_claims(candidate).get("iss") == EXPECTED_JWT_ISSUER:
                            captured_token = candidate
                    except Exception:
                        pass

            page.on("request", on_request)

            try:
                page.goto(BB_ENTRY_URL, wait_until="domcontentloaded", timeout=60000)

                for _ in range(45):
                    if captured_token:
                        break
                    url = page.url
                    location = urllib.parse.urlsplit(url)
                    frag_token = self._extract_token_from_fragment(url)
                    if frag_token:
                        captured_token = frag_token
                        break

                    try:
                        body_text = (page.locator("body").inner_text(timeout=1500) or "")
                    except Exception:
                        time.sleep(1.5)
                        continue

                    lower_text = body_text.lower()
                    if any(k in lower_text for k in ("captcha", "verify you are human", "cloudflare", "turnstile")):
                        raise RuntimeError(f"Blocked by CAPTCHA/anti-bot challenge at {url}")

                    if "invalid username or password" in lower_text:
                        raise RuntimeError("Authentication failed: Invalid username or password.")

                    if "bb.dealersocket.com" in url and ("landingpage" in url.lower() or "salesdashboard" in url.lower()):
                        time.sleep(1.5)
                        continue

                    # 1. 2FA / OTP step (na.login.solera.com)
                    otp_loc = page.locator(
                        "input#otpCode:visible, input[name*='otp' i]:visible, "
                        "input[name*='code' i]:visible, input[placeholder*='code' i]:visible, "
                        "input[autocomplete='one-time-code']:visible"
                    )
                    if location.scheme == "https" and location.hostname == "na.login.solera.com" and otp_loc.count() > 0 and any(
                        k in lower_text for k in ("verification", "authenticator", "two-factor", "2fa", "enter your code", "one-time")
                    ):
                        if otp_submitted:
                            raise RuntimeError("2FA verification code was rejected or did not advance.")
                        otp_loc.first.fill(self._generate_fresh_totp())
                        otp_submitted = True
                        submit = page.locator("button[type='submit']:visible, input[type='submit']:visible")
                        if submit.count() > 0:
                            submit.first.click()
                        else:
                            otp_loc.first.press("Enter")
                        time.sleep(2.5)
                        continue

                    # 2. Password step (sso.dealersocket.com)
                    pass_loc = page.locator("input[type='password']:visible")
                    if location.scheme == "https" and location.hostname == "sso.dealersocket.com" and pass_loc.count() > 0:
                        disabled_user = page.locator("input[disabled]")
                        if disabled_user.count() > 0 and disabled_user.first.input_value() != self.username:
                            change_btn = page.get_by_role("button", name="CHANGE", exact=True)
                            if change_btn.count() > 0:
                                change_btn.first.click()
                                time.sleep(1.5)
                                continue

                        if password_submitted:
                            time.sleep(1.5)
                            continue

                        pass_loc.first.fill(self.password)
                        password_submitted = True
                        for sel in (
                            "button[type='submit']:visible",
                            "button:has-text('LOGIN'):visible",
                            "button:has-text('Sign in'):visible",
                            "input[type='submit']:visible",
                        ):
                            btn = page.locator(sel)
                            if btn.count() > 0:
                                btn.first.click()
                                break
                        time.sleep(2.5)
                        continue

                    # 3. Username-only HRD step (bb.dealersocket.com or sso.dealersocket.com)
                    user_loc = page.locator("input[type='text']:visible, input[type='email']:visible")
                    if (location.scheme == "https" and location.hostname in {"bb.dealersocket.com", "sso.dealersocket.com"}
                            and user_loc.count() > 0 and "#/landingPage" not in url):
                        if user_loc.first.input_value() != self.username:
                            user_loc.first.fill(self.username)
                        clicked = False
                        for sel in (
                            "button:has-text('CONTINUE'):visible",
                            "button[type='submit']:visible",
                            "button:has-text('Next'):visible",
                            "button:has-text('Continue'):visible",
                            "input[type='submit']:visible",
                        ):
                            btn = page.locator(sel)
                            if btn.count() > 0:
                                btn.first.click()
                                clicked = True
                                break
                        if not clicked:
                            user_loc.first.press("Enter")
                        time.sleep(2.5)
                        continue

                    time.sleep(1.5)
            finally:
                browser.close()

        if not captured_token:
            raise RuntimeError("SSO login completed loop without capturing a Bearer token.")
        return captured_token


class DealerSocketClient:
    """Client for read-only Sales Opportunity resolution and Push-to-DMS execution."""

    def __init__(self, auth: DealerSocketAuth, release_pool: str = "AU", timeout: int = 25) -> None:
        self.auth = auth
        self.release_pool = release_pool
        self.timeout = timeout
        self.session = requests.Session()

    def _headers(self, dealership_id: int | str) -> dict[str, str]:
        token = self.auth.get_token()
        return {
            "Authorization": f"Bearer {token}",
            "DealershipId": str(dealership_id),
            "X-RP_rp": self.release_pool,
            "Accept": "application/json, text/plain, */*",
            "Content-Type": "application/json",
        }

    def get_push_permission(self, dealership_id: int) -> dict[str, Any] | None:
        """Fetch `PushtoDMS` role permission for the authenticated user on a dealership."""
        url = f"{API_BASE_URL}/api/permissions"
        resp = self.session.post(url, json={}, headers=self._headers(dealership_id), timeout=self.timeout)
        resp.raise_for_status()
        for perm in resp.json():
            if perm.get("Key") == "PushtoDMS":
                return {
                    "Title": perm.get("Title"),
                    "Key": perm.get("Key"),
                    "View": perm.get("View"),
                    "Add": perm.get("Add"),
                    "Edit": perm.get("Edit"),
                    "Delete": perm.get("Delete"),
                    "Restricted": perm.get("Restricted"),
                }
        return None

    def resolve_entity_id_from_desklog(
        self, dealership_id: int, event_id: int, lookback_days: int = 3
    ) -> int | None:
        """Attempt to resolve `entityId` for an `eventId` via recent Desk Log entries."""
        now_utc = datetime.now(timezone.utc)
        for offset in range(lookback_days):
            date_str = (now_utc - timedelta(days=offset)).strftime("%Y-%m-%d")
            for closed_only in ("false", "true"):
                url = (
                    f"{API_BASE_URL}/desklog/dealerships/{dealership_id}/deskLogResults"
                    f"?addressId=0&selectedDate={date_str}&assignedTo=-1&type=&roleId=-1"
                    f"&appointments=false&noAppointments=false&seeDesking=1"
                    f"&inStoreOnly=false&closedOnly={closed_only}"
                )
                resp = self.session.get(url, headers=self._headers(dealership_id), timeout=self.timeout)
                if not resp.ok:
                    continue
                for item in resp.json().get("deskLogItems") or []:
                    if item.get("eventId") == event_id and item.get("entityId"):
                        return int(item["entityId"])
        return None

    def get_opportunity(self, dealership_id: int, entity_id: int, event_id: int) -> dict[str, Any]:
        """Fetch full Sales Opportunity details (read-only)."""
        url = f"{API_BASE_URL}/salesOpportunities/{entity_id}/{event_id}?shouldReturnBlankVehicle=true"
        resp = self.session.get(url, headers=self._headers(dealership_id), timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()

    def get_quote_id(self, dealership_id: int, event_id: int) -> str:
        """Fetch active `QuoteId` for the Sales Opportunity."""
        url = f"{API_BASE_URL}/SalesOpportunities/quoteId/{dealership_id}/{event_id}"
        resp = self.session.get(url, headers=self._headers(dealership_id), timeout=self.timeout)
        resp.raise_for_status()
        return str(resp.json() or "").strip()

    def get_push_type(self, dealership_id: int, address_id: int) -> str:
        """Fetch configured `PushType` ('dms', 'secondary', 'both', or '') for dealership/franchise."""
        url = f"{API_BASE_URL}/SalesOpportunities/pushtype/{dealership_id}/{address_id}"
        resp = self.session.get(url, headers=self._headers(dealership_id), timeout=self.timeout)
        resp.raise_for_status()
        data = resp.json()
        return "" if data is None else str(data).strip().lower()

    def prepare_push(
        self,
        dealership_id: int,
        event_id: int,
        entity_id: int | None = None,
        push_type_override: str | None = None,
        allow_repost: bool = False,
    ) -> dict[str, Any]:
        """Resolve all 6 Push-to-DMS parameters via read-only GETs and validate readiness."""
        errors: list[str] = []
        warnings: list[str] = []

        permission = self.get_push_permission(dealership_id)
        if not permission or not permission.get("View") or not permission.get("Edit"):
            return {
                "ready": False,
                "errors": ["The DealerSocket account does not have permission to push deals for this dealership."],
                "warnings": [],
                "permission": permission,
                "opportunity_summary": None,
                "payload": None,
            }

        if entity_id is None:
            entity_id = self.resolve_entity_id_from_desklog(dealership_id, event_id)
            if entity_id is None:
                return {
                    "ready": False,
                    "errors": ["The DealerSocket contact could not be found. Open this opportunity in DealerSocket to check its details."],
                    "warnings": [],
                    "permission": permission,
                    "opportunity_summary": None,
                    "payload": None,
                }

        opp = self.get_opportunity(dealership_id, entity_id, event_id)
        address_id = int(opp["AddressId"])
        product_id = int(opp.get("ProductId") or 0)
        status_obj = opp.get("Status") or {}
        sold = bool(opp.get("Sold")) or status_obj.get("Key") == SOLD_STATUS_KEY
        dms_number = str(opp.get("DmsNumber") or "").strip()

        if dms_number and not allow_repost:
            return {
                "ready": False,
                "errors": ["This opportunity already has a DMS deal number."],
                "warnings": [],
                "permission": permission,
                "opportunity_summary": {"DmsNumber": dms_number},
                "payload": None,
            }
        if sold:
            errors.append(DMS_ERROR_MESSAGES["DEAL_IN_SOLD_STATUS"])
        if product_id <= 0:
            errors.append(DMS_ERROR_MESSAGES["NO_QUOTE_AVAILABLE"])

        vois = opp.get("VehiclesOfInterest") or []
        preferred_voi = next((v for v in vois if v.get("Preferred")), vois[0] if vois else None)
        stock_no = str((preferred_voi or {}).get("StockNumber") or "").strip()
        if not stock_no:
            errors.append(DMS_ERROR_MESSAGES["NO_STOCK_NUMBER"])

        quote_id = self.get_quote_id(dealership_id, event_id)
        if not re.fullmatch(r"[1-9][0-9]*", quote_id):
            errors.append(DMS_ERROR_MESSAGES["NO_QUOTE_AVAILABLE"])

        push_type = push_type_override if push_type_override is not None else self.get_push_type(dealership_id, address_id)
        if push_type not in {"dms", "secondary", "both"}:
            errors.append(DMS_ERROR_MESSAGES["SYSTEM_NOT_CONFIGURED"])
        if push_type == "both" and push_type_override is None:
            warnings.append("Dealership PushType is 'both'; DealerSocket UI prompts user to choose dms/secondary/both.")

        payload = {
            "DealershipId": int(dealership_id),
            "EntityId": int(entity_id),
            "EventId": int(event_id),
            "QuoteId": str(quote_id),
            "AddressId": address_id,
            "PushType": push_type,
        }

        summary = {
            "DealershipName": opp.get("DealershipName"),
            "Franchise": opp.get("Franchise"),
            "Status": status_obj,
            "Sold": sold,
            "ProductId": product_id,
            "DmsNumber": dms_number,
            "PrimaryAssigned": opp.get("PrimaryAssigned"),
            "PreferredVehicle": {
                k: (preferred_voi or {}).get(k)
                for k in ("Id", "Make", "Model", "Year", "Condition", "StockNumber", "Vin", "InventoryId", "Price")
            }
            if preferred_voi
            else None,
        }

        return {
            "ready": len(errors) == 0,
            "errors": errors,
            "warnings": warnings,
            "permission": permission,
            "opportunity_summary": summary,
            "payload": payload,
        }

    def push_to_dms(
        self,
        dealership_id: int,
        entity_id: int,
        event_id: int,
        quote_id: str,
        address_id: int,
        push_type: str,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Execute (or dry-run) `POST /SalesOpportunities/salesOpportunitiesDms`."""
        endpoint = f"{API_BASE_URL}/SalesOpportunities/salesOpportunitiesDms"
        payload = {
            "DealershipId": int(dealership_id),
            "EntityId": int(entity_id),
            "EventId": int(event_id),
            "QuoteId": str(quote_id),
            "AddressId": int(address_id),
            "PushType": push_type,
        }

        if dry_run:
            return {
                "executed": False,
                "dry_run": True,
                "method": "POST",
                "url": endpoint,
                "payload": payload,
            }

        resp = self.session.post(
            endpoint,
            json=payload,
            headers=self._headers(dealership_id),
            timeout=self.timeout,
            allow_redirects=False,
        )
        resp.raise_for_status()
        data = resp.json()
        message_type = str(data.get("messageType") or "").lower()
        raw_message = str(data.get("message") or "")
        friendly_message = DMS_ERROR_MESSAGES.get(raw_message, raw_message)

        return {
            "executed": True,
            "dry_run": False,
            "ok": message_type != "error",
            "dmsNumber": data.get("dmsNumber"),
            "messageType": data.get("messageType"),
            "message": friendly_message,
            "raw": data,
        }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Resolve DealerSocket Push-to-DMS parameters and optionally execute the push."
    )
    parser.add_argument("--deal-id", help="GoodShowroom deal_id, e.g. DEALERSOCKET-10876-163673")
    parser.add_argument("--dealership-id", type=int, help="DealerSocket Dealership/Site ID (e.g. 10876)")
    parser.add_argument("--event-id", type=int, help="DealerSocket Sales Opportunity Event ID (e.g. 163673)")
    parser.add_argument("--entity-id", type=int, help="DealerSocket Customer Entity ID (e.g. 56157)")
    parser.add_argument(
        "--push-type",
        choices=["dms", "secondary", "both"],
        help="Override PushType instead of using /SalesOpportunities/pushtype",
    )
    parser.add_argument("--allow-repost", action="store_true", help="Allow pushing even if DmsNumber is already set")
    parser.add_argument(
        "--token-cache",
        default=None,
        help="Optional path to cache the 2-hour JWT locally (e.g. .ds_token_cache.json)",
    )
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Actually POST to /SalesOpportunities/salesOpportunitiesDms (default is read-only dry-run)",
    )
    return parser


def main() -> int:
    load_dotenv_file()
    args = build_arg_parser().parse_args()

    dealership_id = args.dealership_id
    event_id = args.event_id
    if args.deal_id:
        parsed_site, parsed_event = parse_deal_id(args.deal_id)
        dealership_id = dealership_id or parsed_site
        event_id = event_id or parsed_event

    if not dealership_id or not event_id:
        print("Error: Provide --deal-id OR both --dealership-id and --event-id.", file=sys.stderr)
        return 2

    auth = DealerSocketAuth(
        username=os.environ.get("DS_USERNAME", ""),
        password=os.environ.get("DS_PASSWORD", ""),
        totp_secret=os.environ.get("DS_TOTP_SECRET"),
        token_cache_path=args.token_cache,
    )
    client = DealerSocketClient(
        auth=auth,
        release_pool=os.environ.get("DS_RELEASE_POOL", "AU"),
    )

    prepared = client.prepare_push(
        dealership_id=dealership_id,
        event_id=event_id,
        entity_id=args.entity_id,
        push_type_override=args.push_type,
        allow_repost=args.allow_repost,
    )

    if not prepared["ready"]:
        print(json.dumps({"prepared": prepared, "push_result": None}, indent=2))
        return 1

    payload = prepared["payload"]
    push_result = client.push_to_dms(
        dealership_id=payload["DealershipId"],
        entity_id=payload["EntityId"],
        event_id=payload["EventId"],
        quote_id=payload["QuoteId"],
        address_id=payload["AddressId"],
        push_type=payload["PushType"],
        dry_run=not args.execute,
    )
    print(json.dumps({"prepared": prepared, "push_result": push_result}, indent=2))
    return 0 if (not args.execute or push_result.get("ok")) else 1


if __name__ == "__main__":
    raise SystemExit(main())

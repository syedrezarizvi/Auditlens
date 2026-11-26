---
name: csrf-testing
description: Test state-changing requests for cross-site request forgery - missing or weak anti-CSRF tokens, SameSite gaps and permissive CORS-driven CSRF.
---
1. Target the right requests: CSRF only matters on state-changing, cookie-authenticated actions (profile/email change, add funds, create user, settings). list_endpoints for POST/PUT/PATCH/DELETE that rely on a session cookie, and get_message for each.
2. Token presence and strength: check for an anti-CSRF token (hidden field or header like `X-CSRF-Token`). replay_request with the token removed, blanked, and swapped for another user's/session's token. compare_messages - if the action still succeeds, CSRF protection is missing or not validated.
3. Cookie defences: inspect the session cookie's `SameSite` attribute. `SameSite=None` (or absent on older browsers) plus no token = exploitable; `Lax` still allows top-level GET-based state changes. Flag state-changing GET endpoints as an aggravating factor.
4. Method and content-type flips: try changing POST to GET, and `application/json` to `application/x-www-form-urlencoded` or `text/plain` (simple-request content types that skip CORS preflight). If the server accepts a simple-request form of a JSON action with no token, it is cross-site forgeable.
5. CORS-assisted CSRF: load_skill security-headers-cors. A reflected `Access-Control-Allow-Origin` with `Allow-Credentials: true` lets an attacker read responses and defeat token-in-body schemes - note the combination.
6. Non-destructive: confirm with a benign, reversible change on your own test account (e.g. toggle a display-name back). Never forge requests against real users. add_finding with the request ref, which defence is missing (token/SameSite/CORS), and a one-line PoC description; hand the HTML PoC to the pentester via send_to_repeater.

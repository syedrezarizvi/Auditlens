---
name: mfa-bypass-testing
description: Test multi-factor / 2FA and OTP flows for bypass, replay and brute-force weaknesses using controlled test accounts only.
---
1. Map the MFA flow with a test account: the primary login response, the "enter your code" step, the verify endpoint, and any "trust this device"/remember option. get_message for each request/response, noting what token or state carries the half-authenticated session.
2. Forced-browsing bypass: after submitting the first factor, try to reach post-login/authenticated endpoints directly (replay a known authenticated request with the half-auth session) skipping the verify step. If protected resources load, MFA is not enforced server-side.
3. Response/flag tampering: inspect the verify response for a client-trusted success flag (`"mfa":true`, `verified:1`, a status field) and test whether editing it, or replaying the pre-MFA session, is honoured (load_skill api-mass-assignment).
4. OTP strength and reuse: check code length/charset, whether a code is single-use (replay the same code twice), whether it expires, and whether old codes stay valid after a new one is sent. Check whether the code is ever returned in the HTTP response or set in a cookie.
5. Rate limiting on the verify endpoint: load_skill rate-limiting-abuse. Send a small, controlled burst (not a full brute force) to see whether attempts are limited/locked. A short numeric OTP with no throttling is brute-forceable - demonstrate the absence of limiting, do NOT actually brute the code.
6. Non-destructive and ethical: use only accounts you control; never lock out or brute a real user, and do not disable someone's MFA. add_finding with the flow refs, the specific weakness (not enforced / replayable / no rate limit / client-trusted flag), and the impact (MFA provides no real protection). Hand active brute-forcing to the pentester via send_to_repeater.

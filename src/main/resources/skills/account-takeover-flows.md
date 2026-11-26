---
name: account-takeover-flows
description: Test password-reset, email/phone-change and account-recovery flows for takeover weaknesses, confirming the flaw without hijacking a real account.
---
1. Enumerate the recovery surface: list_endpoints for `/forgot`, `/reset`, `/recover`, `/change-email`, `/verify`, `/magic-link`, and the profile update endpoint. get_message for each request/response pair.
2. Reset-link host poisoning: load_skill host-header-injection. Replay the password-reset request with a changed Host / X-Forwarded-Host / Forwarded header and check whether the generated reset link in the response or email echoes the attacker host - a classic reset-token-theft primitive. Confirm the reflection only.
3. Reset token quality: request two reset tokens and compare_messages - short, sequential, time-based or guessable tokens are a signal; tokens returned in the HTTP response (not only by email) are worse. Check the token is single-use and expires, by replaying it twice.
4. Email / phone change: check whether changing the account email requires the current password or re-authentication, whether the change takes effect before the new address is verified, and whether the verification token is bound to the requesting session. Missing re-auth on email change is a direct ATO lever.
5. Pre-account-takeover and response differences: check for user enumeration (different response/length/timing for known vs unknown accounts via compare_messages) and whether an account can be pre-registered with a victim email that later gets linked by SSO.
6. Non-destructive rule: use only accounts you control (two test accounts). Never reset, lock, or change a real user's credentials. add_finding with the exact header/parameter, the reproduced signal, and the takeover chain; hand the working exploit to the pentester via send_to_repeater. Cross-link to attack-chaining-impact and oauth-oidc-saml where relevant.

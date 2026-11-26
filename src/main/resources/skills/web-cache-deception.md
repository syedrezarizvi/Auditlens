---
name: web-cache-deception
description: Test for web cache deception - tricking a cache into storing an authenticated, user-specific page so another user can retrieve it.
---
1. Understand the distinction: cache poisoning (load_skill cache-poisoning-testing) corrupts a cached response for everyone; cache deception makes a cache store a victim's private page under a URL the attacker can then fetch. Both rely on how the cache keys and decides cacheability.
2. Find dynamic authenticated pages: list_endpoints for personalised, logged-in responses (account, profile, dashboard, API returning the current user's data). get_message and confirm the body contains user-specific data.
3. Path-confusion probes: request the authenticated page with an appended static-looking suffix or extra path segment the origin ignores but the cache treats as cacheable - e.g. `/account/profile.css`, `/account/profile/nonexistent.jpg`, `/account/profile%0Anonexistent.css`, `/account/profile;.css`. get_message and compare_messages against the clean URL.
4. Confirm the two signals: (a) the origin still returns the victim's private content for the suffixed URL (same personalised body), and (b) the response is cacheable - look for `Cache-Control: public`, `max-age`, `Age`, `X-Cache: HIT`, or a CDN hit header on a second request. Both together = deception.
5. Cross-user proof, non-destructive: with two test accounts, fetch the suffixed URL as victim A (to seed the cache), then as attacker B or unauthenticated, and compare_messages - if B receives A's private body, it is confirmed. Use only your own test accounts; never harvest a real user's cached data.
6. add_finding with the clean vs suffixed refs, the cache headers proving storage, and the cross-user retrieval proof. Note the cache key behaviour (extension-based cacheability, path normalisation) for remediation. Cross-link to attack-chaining-impact where the cached page exposes tokens or PII.

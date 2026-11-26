---
name: privilege-escalation
description: Systematically test horizontal and vertical privilege escalation across users, roles and tenants using two controlled accounts.
---
1. Establish the role matrix: with two test accounts (e.g. low-priv user A and user B, plus admin if available), map which endpoints and actions each role is meant to reach. list_endpoints and note the role that normally uses each.
2. Horizontal (same role, other user's data): take a request from account A that references an object id, tenant id, or username, and replay_request it with A's session but B's identifiers (and vice-versa). compare_messages - a 200 with the other user's data is horizontal privilege escalation / BOLA. load_skill api-bola-bfla for object-id depth.
3. Vertical (lower role reaching higher function): take an admin or privileged request and replay it with a low-priv session (and with no session). If the action succeeds, that is vertical escalation / missing function-level access control. Also test "forced browsing" to admin paths found via content-discovery.
4. Parameter / role tampering: look for role, is_admin, group, plan, tenant fields in requests or JWTs and test whether changing them is honoured (load_skill api-mass-assignment and jwt-review). Check the server authorises on the session, not a client-supplied role value.
5. Confirm, don't abuse: demonstrate access with a read or a harmless echo. Never delete, modify other users' data destructively, or escalate on real accounts - use your controlled test identities and hand destructive proof to the pentester via send_to_repeater.
6. add_finding per escalation with both session refs (authorized vs unauthorized), the exact identifier/field changed, and the privilege boundary crossed. Severity reflects the boundary: cross-tenant or user->admin is high/critical. Cross-link to attack-chaining-impact.

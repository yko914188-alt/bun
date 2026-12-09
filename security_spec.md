# Security Specification — 분실물 보관 대장 (`/lostItems/{itemId}`)

## 1. Data Invariants
1. **Identity Ownership**: Every `lostItems` document MUST belong to an authenticated, email-verified user (`ownerId == request.auth.uid` and `request.auth.token.email_verified == true`).
2. **Initial Custody State**: Every newly created `lostItems` document MUST start with `status == '보관중'` and MUST NOT contain `returnedAt`.
3. **Terminal State Locking**: Once a `lostItems` document reaches `status == '반환 완료'`, NO subsequent updates are permitted.
4. **Action-Scoped Mutation**: The only permitted update transition is `'보관중' -> '반환 완료'`, mutating strictly `['status', 'updatedAt', 'returnedAt']` while keeping `itemName`, `category`, `foundLocation`, `ownerId`, and `createdAt` immutable.
5. **Temporal Integrity**: `createdAt` and `updatedAt` on create, and `updatedAt` and `returnedAt` on return, MUST equal `request.time`.
6. **Strict Schema & Size Bounds**: Every string field enforces `minLength` and `maxLength` matching `firebase-blueprint.json` (`itemName` 1..100, `category` 1..50, `foundLocation` 1..120, `ownerId` `^[a-zA-Z0-9_\-]+$` <= 128). No shadow/extra fields are allowed.
7. **Path Hardening & Query Isolation**: Document IDs must match `^[a-zA-Z0-9_\-]+$` (<= 128 chars) on single-document ops (`get`, `create`, `update`, `delete`). `list` queries are strictly constrained to `resource.data.ownerId == request.auth.uid`.
8. **Immutable Ledger**: `delete` is denied (`allow delete: if false`) so custody records cannot be erased.

## 2. The "Dirty Dozen" Payloads (All MUST fail with `PERMISSION_DENIED`)

1. **Unauthenticated Create**: Create `/lostItems/item_1` with `auth == null`.
2. **Unverified Email Create**: Create `/lostItems/item_2` with `email_verified: false`.
3. **Identity Spoofing on Create**: Create `/lostItems/item_3` as `uid: "alice"` with `ownerId: "bob"`.
4. **State Shortcutting on Create**: Create `/lostItems/item_4` with `status: "반환 완료"` instead of `"보관중"`.
5. **Shadow Field Injection on Create**: Create `/lostItems/item_5` with an extra field `isVerified: true`.
6. **Client-Spoofed Timestamp on Create**: Create `/lostItems/item_6` with a client-supplied `createdAt` instead of `request.time`.
7. **Oversized String / Resource Poisoning**: Create `/lostItems/item_7` with `itemName` of 101+ characters.
8. **Path ID Poisoning**: Create `/lostItems/bad..id$poison` with invalid path characters or >128 chars.
9. **Cross-Owner Read / List Scraping**: Authenticated user `"bob"` attempting `get` or unfiltered `list` on `"alice"`'s item.
10. **Immutable Field Tampering on Update**: `"alice"` attempting to change `itemName` or `ownerId` while marking an item `'반환 완료'`.
11. **Terminal State Re-Opening**: `"alice"` attempting to update an item whose `existing().status == '반환 완료'` back to `'보관중'`.
12. **Value Poisoning on Allowed Update Key**: `"alice"` attempting to update `status` to a non-enum value (`"폐기"` or boolean `true`) or omitting `returnedAt == request.time`.

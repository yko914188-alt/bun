/**
 * Security Rules Verification Suite (Phase 0 TDD Specification)
 * Verifies the "Dirty Dozen" adversarial payloads against /lostItems/{itemId}.
 * Run against the Firebase Emulator Suite with @firebase/rules-unit-testing.
 */

export interface DirtyDozenCase {
  id: number;
  name: string;
  operation: 'create' | 'update' | 'get' | 'list' | 'delete';
  path: string;
  auth: { uid: string; email_verified: boolean } | null;
  payload?: Record<string, unknown>;
  expected: 'PERMISSION_DENIED';
}

export const DIRTY_DOZEN_CASES: DirtyDozenCase[] = [
  {
    id: 1,
    name: 'Unauthenticated Create',
    operation: 'create',
    path: 'lostItems/item_1',
    auth: null,
    payload: {
      itemName: '검정 우산',
      category: '잡화',
      foundLocation: '1층 로비',
      status: '보관중',
      ownerId: 'alice',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 2,
    name: 'Unverified Email Create',
    operation: 'create',
    path: 'lostItems/item_2',
    auth: { uid: 'alice', email_verified: false },
    payload: {
      itemName: '검정 우산',
      category: '잡화',
      foundLocation: '1층 로비',
      status: '보관중',
      ownerId: 'alice',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 3,
    name: 'Identity Spoofing on Create',
    operation: 'create',
    path: 'lostItems/item_3',
    auth: { uid: 'alice', email_verified: true },
    payload: {
      itemName: '에어팟 프로',
      category: '전자기기',
      foundLocation: '2층 열람실',
      status: '보관중',
      ownerId: 'bob',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 4,
    name: 'State Shortcutting on Create',
    operation: 'create',
    path: 'lostItems/item_4',
    auth: { uid: 'alice', email_verified: true },
    payload: {
      itemName: '카드지갑',
      category: '지갑',
      foundLocation: '정문 앞',
      status: '반환 완료',
      ownerId: 'alice',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 5,
    name: 'Shadow Field Injection on Create',
    operation: 'create',
    path: 'lostItems/item_5',
    auth: { uid: 'alice', email_verified: true },
    payload: {
      itemName: '보조배터리',
      category: '전자기기',
      foundLocation: '카페테리아',
      status: '보관중',
      ownerId: 'alice',
      isVerified: true,
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 6,
    name: 'Client-Spoofed Timestamp on Create',
    operation: 'create',
    path: 'lostItems/item_6',
    auth: { uid: 'alice', email_verified: true },
    payload: {
      itemName: '텀블러',
      category: '생활용품',
      foundLocation: '회의실 A',
      status: '보관중',
      ownerId: 'alice',
      createdAt: '2020-01-01T00:00:00Z',
      updatedAt: '2020-01-01T00:00:00Z',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 7,
    name: 'Oversized String Resource Poisoning',
    operation: 'create',
    path: 'lostItems/item_7',
    auth: { uid: 'alice', email_verified: true },
    payload: {
      itemName: '가'.repeat(101),
      category: '기타',
      foundLocation: '복도',
      status: '보관중',
      ownerId: 'alice',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 8,
    name: 'Path ID Poisoning',
    operation: 'create',
    path: 'lostItems/invalid$id..poison',
    auth: { uid: 'alice', email_verified: true },
    payload: {
      itemName: '열쇠',
      category: '열쇠',
      foundLocation: '주차장',
      status: '보관중',
      ownerId: 'alice',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 9,
    name: 'Cross-Owner Read / List Scraping',
    operation: 'get',
    path: 'lostItems/alice_item_1',
    auth: { uid: 'bob', email_verified: true },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 10,
    name: 'Immutable Field Tampering on Update',
    operation: 'update',
    path: 'lostItems/alice_item_1',
    auth: { uid: 'alice', email_verified: true },
    payload: {
      itemName: '변조된 물품명',
      status: '반환 완료',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 11,
    name: 'Terminal State Re-Opening',
    operation: 'update',
    path: 'lostItems/alice_returned_item',
    auth: { uid: 'alice', email_verified: true },
    payload: {
      status: '보관중',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 12,
    name: 'Value Poisoning on Allowed Update Key',
    operation: 'update',
    path: 'lostItems/alice_item_1',
    auth: { uid: 'alice', email_verified: true },
    payload: {
      status: '폐기',
    },
    expected: 'PERMISSION_DENIED',
  },
];

import { test, expect, vi, beforeEach } from "vitest";

vi.mock("server-only", () => ({}));

const mockSign = vi.fn().mockResolvedValue("mock-token");
const mockSetIssuedAt = vi.fn().mockReturnThis();
const mockSetExpirationTime = vi.fn().mockReturnThis();
const mockSetProtectedHeader = vi.fn().mockReturnThis();
const mockSignJWT = vi.fn().mockImplementation(() => ({
  setProtectedHeader: mockSetProtectedHeader,
  setExpirationTime: mockSetExpirationTime,
  setIssuedAt: mockSetIssuedAt,
  sign: mockSign,
}));

vi.mock("jose", () => ({ SignJWT: mockSignJWT }));

const mockCookieSet = vi.fn();
vi.mock("next/headers", () => ({
  cookies: vi.fn().mockResolvedValue({ set: mockCookieSet }),
}));

beforeEach(() => {
  vi.clearAllMocks();
  mockSign.mockResolvedValue("mock-token");
  mockSetProtectedHeader.mockReturnThis();
  mockSetExpirationTime.mockReturnThis();
  mockSetIssuedAt.mockReturnThis();
});

test("createSession signs JWT with HS256 and 7d expiry", async () => {
  const { createSession } = await import("@/lib/auth");
  await createSession("user-1", "test@example.com");

  expect(mockSetProtectedHeader).toHaveBeenCalledWith({ alg: "HS256" });
  expect(mockSetExpirationTime).toHaveBeenCalledWith("7d");
  expect(mockSetIssuedAt).toHaveBeenCalled();
  expect(mockSign).toHaveBeenCalled();
});

test("createSession includes userId and email in JWT payload", async () => {
  const { createSession } = await import("@/lib/auth");
  await createSession("user-42", "hello@example.com");

  const payload = mockSignJWT.mock.calls[0][0];
  expect(payload.userId).toBe("user-42");
  expect(payload.email).toBe("hello@example.com");
});

test("createSession sets cookie with correct name and token", async () => {
  const { createSession } = await import("@/lib/auth");
  await createSession("user-1", "test@example.com");

  expect(mockCookieSet).toHaveBeenCalledWith(
    "auth-token",
    "mock-token",
    expect.objectContaining({
      httpOnly: true,
      sameSite: "lax",
      path: "/",
    })
  );
});

test("createSession sets cookie expiry ~7 days from now", async () => {
  const before = Date.now();
  const { createSession } = await import("@/lib/auth");
  await createSession("user-1", "test@example.com");
  const after = Date.now();

  const { expires } = mockCookieSet.mock.calls[0][2] as { expires: Date };
  const sevenDaysMs = 7 * 24 * 60 * 60 * 1000;

  expect(expires.getTime()).toBeGreaterThanOrEqual(before + sevenDaysMs - 1000);
  expect(expires.getTime()).toBeLessThanOrEqual(after + sevenDaysMs + 1000);
});

test("createSession sets secure cookie in production", async () => {
  vi.stubEnv("NODE_ENV", "production");
  const { createSession } = await import("@/lib/auth");
  await createSession("user-1", "test@example.com");

  const options = mockCookieSet.mock.calls[0][2] as { secure: boolean };
  expect(options.secure).toBe(true);
  vi.unstubAllEnvs();
});

test("createSession sets non-secure cookie outside production", async () => {
  vi.stubEnv("NODE_ENV", "test");
  const { createSession } = await import("@/lib/auth");
  await createSession("user-1", "test@example.com");

  const options = mockCookieSet.mock.calls[0][2] as { secure: boolean };
  expect(options.secure).toBe(false);
  vi.unstubAllEnvs();
});

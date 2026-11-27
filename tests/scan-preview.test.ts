/**
 * The dashboard's Content column survives a reload.
 *
 * Before the `content_preview` column existed, the only stored copy of a scanned
 * body was the review queue's — so the feed showed content for the handful of
 * scans awaiting a decision and a dash for everything else the moment the page
 * was refreshed.
 */
import { describe, expect, test, beforeEach } from "bun:test";
import { contentPreview, getDb, insertScanResult, PREVIEW_CHARS } from "../src/store/db.ts";
import { recentScans } from "../src/api/analytics.ts";

const AGENT = "previewtest";

const insert = (content: unknown, at = Date.now()) => {
  const id = crypto.randomUUID();
  insertScanResult({
    id,
    agentId: AGENT,
    source: "email",
    action: "ALLOW",
    riskScore: 0,
    findings: [],
    trace: [{ stage: "total", ms: 1 }],
    contentPreview: contentPreview(content),
    createdAt: at,
  });
  return id;
};

beforeEach(() => {
  getDb().prepare("DELETE FROM scan_results WHERE agent_id = ?").run(AGENT);
});

describe("contentPreview", () => {
  test("collapses whitespace so the feed stays one line", () => {
    expect(contentPreview("  hello\n\n\tworld  ")).toBe("hello world");
  });

  test("truncates to a preview rather than storing a second copy", () => {
    expect(contentPreview("x".repeat(5000))).toHaveLength(PREVIEW_CHARS);
  });

  test("labels binary bodies instead of stringifying bytes", () => {
    expect(contentPreview(new Uint8Array([1, 2, 3]))).toBe("[binary]");
  });

  test("stores nothing for empty or absent content", () => {
    expect(contentPreview("   ")).toBeUndefined();
    expect(contentPreview(undefined)).toBeUndefined();
  });

  test("WARDEN_STORE_PREVIEW=0 keeps scanned content out of the database", () => {
    const prev = process.env.WARDEN_STORE_PREVIEW;
    process.env.WARDEN_STORE_PREVIEW = "0";
    try {
      expect(contentPreview("a payload that must not be stored")).toBeUndefined();
    } finally {
      if (prev === undefined) delete process.env.WARDEN_STORE_PREVIEW;
      else process.env.WARDEN_STORE_PREVIEW = prev;
    }
  });
});

describe("recentScans", () => {
  test("returns the preview for a scan that never reached the review queue", () => {
    const id = insert("Quarterly report attached — let me know if you have questions.");
    const row = recentScans(200).find((r) => r.id === id);
    expect(row?.preview).toBe("Quarterly report attached — let me know if you have questions.");
  });

  test("leaves the preview undefined when none was stored", () => {
    const id = insert("   ");
    const row = recentScans(200).find((r) => r.id === id);
    expect(row?.preview).toBeUndefined();
  });
});

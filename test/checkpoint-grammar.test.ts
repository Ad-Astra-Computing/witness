import { describe, it, expect } from "vitest";
import { parseCheckpoint, isValidCheckpointOrigin } from "../src/shared/checkpoint.js";

// The INK checkpoint grammar the reference implementations apply to a parsed
// body: no leading zero in the tree size, and an origin with no control
// character, DEL, '+', Unicode whitespace or lone surrogate.
const ROOT = "a".repeat(64);
const body = (origin: string, size: string) => `${origin}\n${size}\n${ROOT}\n`;

describe("witness parseCheckpoint: INK checkpoint grammar", () => {
  it.each(["0", "5", "1234567"])("accepts tree size %s", (size) => {
    expect(parseCheckpoint(body("example.com/log", size))?.treeSize).toBe(Number(size));
  });

  it.each(["05", "00", "007"])("rejects a tree size with a leading zero: %s", (size) => {
    expect(parseCheckpoint(body("example.com/log", size))).toBeNull();
  });

  it.each([
    ["a C0 control", "example.com/\u0001log"],
    ["DEL", "example.com/\u007flog"],
    ["a C1 control", "example.com/\u0085log"],
    ["a plus sign", "example.com/log+1"],
    ["a space", "example.com/my log"],
    ["a no-break space", "example.com/ log"],
    ["an ideographic space", "example.com/　log"],
    ["a lone high surrogate", "example.com/\ud800log"],
    ["a lone low surrogate", "example.com/\udc00log"],
  ])("rejects an origin containing %s", (_label, origin) => {
    expect(parseCheckpoint(body(origin, "5"))).toBeNull();
  });

  it("accepts a non-ASCII origin the grammar allows", () => {
    expect(parseCheckpoint(body("例え.jp/log", "5"))?.origin).toBe("例え.jp/log");
  });

  it("accepts a well-formed surrogate pair in the origin", () => {
    expect(parseCheckpoint(body("example.com/😀", "5"))).not.toBeNull();
  });
});

describe("witness isValidCheckpointOrigin: the origin this witness publishes under", () => {
  it("refuses a plus sign, which the INK parser rejects", () => {
    expect(isValidCheckpointOrigin("example.com/log+staging")).toBe(false);
  });

  it("still accepts printable ASCII without a plus sign", () => {
    expect(isValidCheckpointOrigin("example.com/log-staging_1")).toBe(true);
  });

  it("only allows origins the INK parser accepts", () => {
    for (let c = 0x21; c <= 0x7e; c++) {
      const origin = `example.com/${String.fromCharCode(c)}`;
      if (isValidCheckpointOrigin(origin)) {
        expect(parseCheckpoint(`${origin}\n1\n${"a".repeat(64)}\n`)).not.toBeNull();
      }
    }
  });
});

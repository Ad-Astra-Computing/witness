export interface CheckpointData {
  origin: string;
  treeSize: number;
  rootHash: string;
}

export function formatCheckpoint(data: CheckpointData): string {
  return `${data.origin}\n${data.treeSize}\n${data.rootHash}\n`;
}

/** A real checkpoint is origin (<=256) + treeSize (<=16) + rootHash (64) plus
 *  three newlines, so ~340 characters at most. 1024 leaves headroom while
 *  bounding the work a caller pays to discover an attacker-supplied blob is
 *  malformed; the per-line cap is defense in depth behind it. */
const MAX_CHECKPOINT_BODY = 1024;
const MAX_CHECKPOINT_LINE = 256;

/** A checkpoint origin appears twice in a signed checkpoint: as the first body
 *  line, and inside the `-- <origin> <signature>` line. A verifier splits that
 *  signature line at its first space, so an origin containing whitespace
 *  produces a checkpoint that cannot be verified by anyone. Control characters
 *  would break the line structure outright.
 *
 *  This is a rule about which origin a witness may publish under, not about
 *  which bodies parse. The INK profile accepts any non-empty origin within the
 *  line cap, including a non-ASCII one, and a parser that refuses those
 *  disagrees with every other implementation about bodies it will never
 *  produce itself. So the strict rule stays on the origin this witness chooses
 *  and `parseCheckpoint` follows the profile. */
const CHECKPOINT_ORIGIN_REGEX = /^[\x21-\x7e]+$/;

/** Whether an origin is usable in a signed checkpoint. Operators should
 *  validate `WITNESS_ORIGIN` with this at startup rather than discovering a
 *  bad value when a verifier rejects the log. */
export function isValidCheckpointOrigin(origin: unknown): origin is string {
  return (
    typeof origin === "string" &&
    origin.length > 0 &&
    origin.length <= MAX_CHECKPOINT_LINE &&
    CHECKPOINT_ORIGIN_REGEX.test(origin)
  );
}

/** The INK checkpoint origin grammar for a parsed body, as the reference
 *  implementations apply it: no C0 or C1 control, DEL, '+', Unicode
 *  whitespace or lone surrogate. Looser than the rule this witness applies
 *  to the origin it publishes under (`isValidCheckpointOrigin`). */
const PARSED_ORIGIN_FORBIDDEN = /[\u0000-\u001F\u007F-\u009F+]/;
const PARSED_ORIGIN_WHITESPACE = /\p{White_Space}/u;
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?:^|[^\uD800-\uDBFF])[\uDC00-\uDFFF]/;

function isWellFormedParsedOrigin(origin: string): boolean {
  return (
    origin.length > 0 &&
    !LONE_SURROGATE.test(origin) &&
    !PARSED_ORIGIN_FORBIDDEN.test(origin) &&
    !PARSED_ORIGIN_WHITESPACE.test(origin)
  );
}

/** Parse a checkpoint body under the INK profile. Accepting an origin here says
 *  the syntax is well formed, never that a log may publish under it: for that,
 *  see `isValidCheckpointOrigin`. */
export function parseCheckpoint(body: string): CheckpointData | null {
  // Reject oversized input before String.split allocates a partition array.
  if (typeof body !== "string" || body.length === 0 || body.length > MAX_CHECKPOINT_BODY) {
    return null;
  }
  const lines = body.split("\n");
  // Expect exactly: origin, treeSize, rootHash, trailing newline (produces 4 parts).
  // Strict equality eliminates parser differential with C2SP tlog-checkpoint
  // reference implementations that reject trailing junk.
  if (lines.length !== 4) return null;
  if (lines[3] !== "") return null;

  const origin = lines[0]!;
  const treeSizeLine = lines[1]!;
  const rootHash = lines[2]!;

  // Per-line caps before any regex or parseInt scan.
  if (origin.length > MAX_CHECKPOINT_LINE) return null;
  if (treeSizeLine.length > MAX_CHECKPOINT_LINE) return null;
  if (rootHash.length > MAX_CHECKPOINT_LINE) return null;

  // Origin must satisfy the INK checkpoint origin grammar.
  if (!isWellFormedParsedOrigin(origin)) return null;

  // Tree size must be a non-negative integer with no trailing junk and no
  // leading zero, so one value has exactly one spelling.
  if (!/^(0|[1-9]\d*)$/.test(treeSizeLine)) return null;
  const treeSize = parseInt(treeSizeLine, 10);
  if (isNaN(treeSize) || treeSize < 0 || treeSize > Number.MAX_SAFE_INTEGER) return null;

  // Root hash must be exactly 64 lowercase hex chars (SHA-256 output)
  if (!/^[0-9a-f]{64}$/.test(rootHash)) return null;

  return { origin, treeSize, rootHash };
}

// JSONL line splitting shared by the receipt-chain and audit-chain verifiers.

export interface Line {
  /** 1-based line number, counting blank lines. */
  n: number;
  /** The line without its terminator ("\n" or "\r\n"). */
  text: string;
  /** Only spaces, tabs and carriage returns. */
  blank: boolean;
  /** The final line, with no terminating newline. */
  unterminated: boolean;
}

export interface SplitLines {
  lines: Line[];
}

/**
 * Split on "\n", dropping one "\r" before it (CRLF files verify). A last line
 * without a newline is flagged: the writers always terminate a record, so an
 * unterminated one is a torn write until proven otherwise.
 */
export function splitLines(text: string): SplitLines {
  const parts = text.split("\n");
  const terminated = parts[parts.length - 1] === "";
  if (terminated) parts.pop();
  const lines: Line[] = parts.map((raw, idx) => {
    const t = raw.endsWith("\r") && (idx < parts.length - 1 || terminated) ? raw.slice(0, -1) : raw;
    return {
      n: idx + 1,
      text: t,
      blank: /^[ \t\r]*$/.test(t),
      unterminated: !terminated && idx === parts.length - 1,
    };
  });
  return { lines };
}

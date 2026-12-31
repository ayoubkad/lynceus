// Strict zero-I/O JSON parser rejecting duplicate object keys at every nesting level,
// excessive depth, oversized inputs, and unsafe prototype keys (docs/Architecture.md §5.2, §9.2).

const DEFAULT_MAX_JSON_BYTES = 2 * 1024 * 1024;
const MAX_NESTING_DEPTH = 64;

export type StrictJsonResult =
  | { readonly ok: true; readonly value: unknown }
  | { readonly ok: false; readonly error: string };

class StrictJsonParser {
  private pos = 0;

  constructor(private readonly input: string) {}

  parse(): unknown {
    this.skipWs();
    const value = this.parseValue(0);
    this.skipWs();
    if (this.pos !== this.input.length) {
      throw new Error(`Unexpected trailing character at offset ${this.pos}`);
    }
    return value;
  }

  private skipWs(): void {
    while (this.pos < this.input.length) {
      const ch = this.input.charCodeAt(this.pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        this.pos += 1;
      } else {
        break;
      }
    }
  }

  private parseValue(depth: number): unknown {
    if (depth > MAX_NESTING_DEPTH) {
      throw new Error(`JSON nesting depth exceeded ${MAX_NESTING_DEPTH}`);
    }
    this.skipWs();
    if (this.pos >= this.input.length) {
      throw new Error("Unexpected end of JSON input");
    }
    const ch = this.input[this.pos];
    if (ch === "{") return this.parseObject(depth + 1);
    if (ch === "[") return this.parseArray(depth + 1);
    if (ch === '"') return this.parseString();
    if (ch === "t") return this.parseLiteral("true", true);
    if (ch === "f") return this.parseLiteral("false", false);
    if (ch === "n") return this.parseLiteral("null", null);
    if (ch === "-" || (ch !== undefined && ch >= "0" && ch <= "9")) {
      return this.parseNumber();
    }
    throw new Error(`Unexpected token '${ch ?? ""}' at offset ${this.pos}`);
  }

  private parseLiteral(lit: string, val: boolean | null): boolean | null {
    if (this.input.startsWith(lit, this.pos)) {
      this.pos += lit.length;
      return val;
    }
    throw new Error(`Invalid literal at offset ${this.pos}`);
  }

  private parseObject(depth: number): Record<string, unknown> {
    this.pos += 1; // '{'
    this.skipWs();
    const obj: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    const seen = new Set<string>();
    if (this.input[this.pos] === "}") {
      this.pos += 1;
      return obj;
    }
    while (true) {
      this.skipWs();
      if (this.input[this.pos] !== '"') {
        throw new Error(`Expected object key string at offset ${this.pos}`);
      }
      const key = this.parseString();
      if (seen.has(key)) {
        throw new Error(`Duplicate JSON object key '${key}' rejected`);
      }
      seen.add(key);
      if (key === "__proto__" || key === "constructor" || key === "prototype") {
        throw new Error(`Forbidden JSON object key '${key}' rejected`);
      }
      this.skipWs();
      if (this.input[this.pos] !== ":") {
        throw new Error(`Expected ':' after key '${key}' at offset ${this.pos}`);
      }
      this.pos += 1;
      const value = this.parseValue(depth);
      Object.defineProperty(obj, key, {
        value,
        enumerable: true,
        writable: true,
        configurable: true,
      });
      this.skipWs();
      const sep = this.input[this.pos];
      if (sep === ",") {
        this.pos += 1;
        continue;
      }
      if (sep === "}") {
        this.pos += 1;
        return obj;
      }
      throw new Error(`Expected ',' or '}' in object at offset ${this.pos}`);
    }
  }

  private parseArray(depth: number): unknown[] {
    this.pos += 1; // '['
    this.skipWs();
    const arr: unknown[] = [];
    if (this.input[this.pos] === "]") {
      this.pos += 1;
      return arr;
    }
    while (true) {
      arr.push(this.parseValue(depth));
      this.skipWs();
      const sep = this.input[this.pos];
      if (sep === ",") {
        this.pos += 1;
        continue;
      }
      if (sep === "]") {
        this.pos += 1;
        return arr;
      }
      throw new Error(`Expected ',' or ']' in array at offset ${this.pos}`);
    }
  }

  private parseString(): string {
    this.pos += 1; // opening '"'
    let out = "";
    while (this.pos < this.input.length) {
      const ch = this.input[this.pos];
      if (ch === undefined) break;
      const code = ch.charCodeAt(0);
      if (ch === '"') {
        this.pos += 1;
        return out;
      }
      if (code < 0x20) {
        throw new Error(`Unescaped control character in string at offset ${this.pos}`);
      }
      if (ch === "\\") {
        this.pos += 1;
        const esc = this.input[this.pos];
        if (esc === undefined) {
          throw new Error("Unterminated escape sequence");
        }
        this.pos += 1;
        switch (esc) {
          case '"':
          case "\\":
          case "/":
            out += esc;
            break;
          case "b":
            out += "\b";
            break;
          case "f":
            out += "\f";
            break;
          case "n":
            out += "\n";
            break;
          case "r":
            out += "\r";
            break;
          case "t":
            out += "\t";
            break;
          case "u": {
            const hex = this.input.slice(this.pos, this.pos + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
              throw new Error(`Invalid unicode escape '\\u${hex}'`);
            }
            this.pos += 4;
            const unit = parseInt(hex, 16);
            if (unit >= 0xd800 && unit <= 0xdbff) {
              if (!this.input.startsWith("\\u", this.pos)) {
                throw new Error("Lone high UTF-16 surrogate rejected");
              }
              const lowHex = this.input.slice(this.pos + 2, this.pos + 6);
              if (!/^[0-9a-fA-F]{4}$/.test(lowHex)) {
                throw new Error("Invalid low UTF-16 surrogate escape");
              }
              const low = parseInt(lowHex, 16);
              if (low < 0xdc00 || low > 0xdfff) {
                throw new Error("Invalid low UTF-16 surrogate range");
              }
              this.pos += 6;
              out += String.fromCharCode(unit, low);
            } else if (unit >= 0xdc00 && unit <= 0xdfff) {
              throw new Error("Lone low UTF-16 surrogate rejected");
            } else {
              out += String.fromCharCode(unit);
            }
            break;
          }
          default:
            throw new Error(`Invalid escape sequence '\\${esc}'`);
        }
      } else {
        if (code >= 0xd800 && code <= 0xdbff) {
          const next = this.input.charCodeAt(this.pos + 1);
          if (!(next >= 0xdc00 && next <= 0xdfff)) {
            throw new Error("Lone high UTF-16 surrogate in string rejected");
          }
          out += ch + (this.input[this.pos + 1] ?? "");
          this.pos += 2;
        } else if (code >= 0xdc00 && code <= 0xdfff) {
          throw new Error("Lone low UTF-16 surrogate in string rejected");
        } else {
          out += ch;
          this.pos += 1;
        }
      }
    }
    throw new Error("Unterminated JSON string");
  }

  private parseNumber(): number {
    const start = this.pos;
    if (this.input[this.pos] === "-") this.pos += 1;
    if (this.input[this.pos] === "0") {
      this.pos += 1;
    } else {
      const first = this.input[this.pos];
      if (first === undefined || first < "1" || first > "9") {
        throw new Error(`Invalid number at offset ${start}`);
      }
      while (this.pos < this.input.length) {
        const d = this.input[this.pos];
        if (d !== undefined && d >= "0" && d <= "9") this.pos += 1;
        else break;
      }
    }
    if (this.input[this.pos] === ".") {
      this.pos += 1;
      const fracStart = this.pos;
      while (this.pos < this.input.length) {
        const d = this.input[this.pos];
        if (d !== undefined && d >= "0" && d <= "9") this.pos += 1;
        else break;
      }
      if (this.pos === fracStart) {
        throw new Error(`Invalid fractional number at offset ${start}`);
      }
    }
    const expCh = this.input[this.pos];
    if (expCh === "e" || expCh === "E") {
      this.pos += 1;
      const sign = this.input[this.pos];
      if (sign === "+" || sign === "-") this.pos += 1;
      const expStart = this.pos;
      while (this.pos < this.input.length) {
        const d = this.input[this.pos];
        if (d !== undefined && d >= "0" && d <= "9") this.pos += 1;
        else break;
      }
      if (this.pos === expStart) {
        throw new Error(`Invalid exponent in number at offset ${start}`);
      }
    }
    const raw = this.input.slice(start, this.pos);
    const num = Number(raw);
    if (!Number.isFinite(num)) {
      throw new Error(`Non-finite JSON number '${raw}'`);
    }
    if (Object.is(num, -0)) {
      throw new Error("Negative zero (-0) rejected");
    }
    return num;
  }
}

export function utf8ByteLength(text: string): number {
  let bytes = 0;
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code < 0x80) {
      bytes += 1;
    } else if (code < 0x800) {
      bytes += 2;
    } else if (code >= 0xd800 && code <= 0xdbff) {
      const next = text.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        bytes += 4;
        i += 1;
      } else {
        bytes += 3;
      }
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

/**
 * Parses a JSON string strictly, rejecting duplicate object keys at all depths,
 * lone surrogates, prototype-pollution keys, non-finite numbers, `-0`, and payloads
 * exceeding `maxBytes`. Always returns `unknown`.
 */
export function parseJsonRejectDuplicates(
  raw: string,
  maxBytes: number = DEFAULT_MAX_JSON_BYTES,
): StrictJsonResult {
  if (utf8ByteLength(raw) > maxBytes) {
    return {
      ok: false,
      error: `JSON payload exceeds maximum allowed size of ${maxBytes} bytes`,
    };
  }
  try {
    const value = new StrictJsonParser(raw).parse();
    return { ok: true, value };
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : "Invalid JSON";
    return { ok: false, error: message };
  }
}

/** Converts a strict `Object.create(null)` tree into regular plain objects for Zod v4. */
export function materializePlainObject(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(materializePlainObject);
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      Object.defineProperty(out, k, {
        value: materializePlainObject(v),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return out;
  }
  return value;
}

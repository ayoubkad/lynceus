// Architectural boundary rules for Lynceus (docs/Architecture.md v3.1, §2 & §3.1).
// Uses pinned `typescript-eslint` parser so every `packages/**/*.ts` file is AST-linted
// while preserving ALL F-A and F-17 zero-I/O and dynamic-escape restrictions.

import tseslint from "typescript-eslint";

const FORBIDDEN_RUNTIME_MODULES = [
  // Node.js built-ins (bare and node: prefixed)
  "fs",
  "fs/promises",
  "node:fs",
  "node:fs/promises",
  "path",
  "node:path",
  "os",
  "node:os",
  "process",
  "node:process",
  "child_process",
  "node:child_process",
  "worker_threads",
  "node:worker_threads",
  "cluster",
  "node:cluster",
  "net",
  "node:net",
  "tls",
  "node:tls",
  "dns",
  "node:dns",
  "dgram",
  "node:dgram",
  "http",
  "node:http",
  "https",
  "node:https",
  "http2",
  "node:http2",
  "readline",
  "node:readline",
  "stream",
  "node:stream",
  "module",
  "node:module",
  "vm",
  "node:vm",
  "inspector",
  "node:inspector",
  "sqlite",
  "node:sqlite",
  "crypto",
  "node:crypto",
  "buffer",
  "node:buffer",
  "util",
  "node:util",
  "url",
  "node:url",
  "zlib",
  "node:zlib",
  "perf_hooks",
  "node:perf_hooks",
  "async_hooks",
  "node:async_hooks",
  "diagnostics_channel",
  "node:diagnostics_channel",
  "v8",
  "node:v8",
  // Network, secrets, Docker, and native/privileged internal packages
  "undici",
  "axios",
  "node-fetch",
  "got",
  "dockerode",
  "dotenv",
  "@lynceus/core-napi",
  "@lynceus/model-transport",
  "@lynceus/intake",
  "@lynceus/cli",
];

export default [
  {
    ignores: [
      "target/**",
      "node_modules/**",
      "**/dist/**",
      "**/*.node",
      ".agents/**",
    ],
  },
  {
    // Parse all TypeScript files with pinned typescript-eslint parser (zero `any` at boundaries).
    files: ["packages/**/*.{ts,tsx,mts,cts}"],
    languageOptions: {
      parser: tseslint.parser,
      parserOptions: {
        ecmaVersion: "latest",
        sourceType: "module",
      },
    },
    plugins: {
      "@typescript-eslint": tseslint.plugin,
    },
    rules: {
      "@typescript-eslint/no-explicit-any": "error",
    },
  },
  {
    // Zero-I/O discipline for packages/agent-runtime (§2, §3.1, F-A, F-17).
    files: ["packages/agent-runtime/**/*.{js,mjs,cjs,ts,tsx,mts,cts}"],
    rules: {
      "no-restricted-imports": [
        "error",
        {
          paths: FORBIDDEN_RUNTIME_MODULES.map((name) => ({
            name,
            message:
              "packages/agent-runtime must have zero direct I/O and cannot depend on privileged or transport packages (docs/Architecture.md §3.1).",
          })),
          patterns: [
            {
              group: [
                "node:*",
                "*.node",
                "*/model-transport/*",
                "*/intake/*",
                "*/cli/*",
                "*/core-napi/*",
              ],
              message:
                "Disallowed boundary crossing in packages/agent-runtime (docs/Architecture.md §3.1).",
            },
          ],
        },
      ],
      "no-restricted-globals": [
        "error",
        {
          name: "fetch",
          message:
            "Direct network I/O is forbidden in packages/agent-runtime (§3.1, §3.3).",
        },
        {
          name: "process",
          message:
            "Direct process/env access is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          name: "XMLHttpRequest",
          message:
            "Direct network I/O is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          name: "WebSocket",
          message:
            "Direct network I/O is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          name: "EventSource",
          message:
            "Direct network I/O is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          name: "eval",
          message: "Dynamic code execution is forbidden in packages/agent-runtime.",
        },
        {
          name: "Function",
          message: "Dynamic code execution is forbidden in packages/agent-runtime.",
        },
        {
          name: "WebAssembly",
          message:
            "Dynamic WebAssembly execution is forbidden in packages/agent-runtime.",
        },
        {
          name: "Deno",
          message: "Runtime globals are forbidden in packages/agent-runtime (§3.1).",
        },
        {
          name: "Bun",
          message: "Runtime globals are forbidden in packages/agent-runtime (§3.1).",
        },
        {
          name: "frames",
          message: "Ambient window/frame globals are forbidden in packages/agent-runtime (§3.1).",
        },
        {
          name: "top",
          message: "Ambient window/top globals are forbidden in packages/agent-runtime (§3.1).",
        },
        {
          name: "parent",
          message: "Ambient window/parent globals are forbidden in packages/agent-runtime (§3.1).",
        },
        {
          name: "Buffer",
          message: "Node.js Buffer is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          name: "Reflect",
          message: "Reflect is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          name: "Date",
          message: "Ambient non-deterministic Date is forbidden in packages/agent-runtime; inject clock_ms().",
        },
      ],
      "no-restricted-properties": [
        "error",
        {
          object: "globalThis",
          property: "fetch",
          message:
            "Direct network I/O is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          object: "globalThis",
          property: "process",
          message:
            "Direct process/env access is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          object: "globalThis",
          property: "eval",
          message: "Dynamic code execution is forbidden in packages/agent-runtime.",
        },
        {
          object: "globalThis",
          property: "Function",
          message: "Dynamic code execution is forbidden in packages/agent-runtime.",
        },
        {
          object: "globalThis",
          property: "WebAssembly",
          message:
            "Dynamic WebAssembly execution is forbidden in packages/agent-runtime.",
        },
        {
          object: "globalThis",
          property: "Deno",
          message: "Runtime globals are forbidden in packages/agent-runtime (§3.1).",
        },
        {
          object: "globalThis",
          property: "Bun",
          message: "Runtime globals are forbidden in packages/agent-runtime (§3.1).",
        },
        {
          object: "global",
          property: "fetch",
          message: "Direct network I/O is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          object: "self",
          property: "fetch",
          message: "Direct network I/O is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          object: "window",
          property: "fetch",
          message: "Direct network I/O is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          object: "Object",
          property: "getOwnPropertyDescriptor",
          message: "Object.getOwnPropertyDescriptor is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          object: "Object",
          property: "getOwnPropertyDescriptors",
          message: "Object.getOwnPropertyDescriptors is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          object: "Math",
          property: "random",
          message: "Non-deterministic Math.random is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          object: "globalThis",
          property: "frames",
          message: "Ambient global access is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          object: "globalThis",
          property: "top",
          message: "Ambient global access is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          object: "globalThis",
          property: "parent",
          message: "Ambient global access is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          object: "globalThis",
          property: "Buffer",
          message: "Node.js Buffer is forbidden in packages/agent-runtime (§3.1).",
        },
      ],
      "no-restricted-syntax": [
        "error",
        {
          selector: "ImportExpression",
          message: "Dynamic import() is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          selector: "TSImportType",
          message:
            "Dynamic type import() is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          selector: "TSImportEqualsDeclaration",
          message:
            "CommonJS import = require() is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          selector: "CallExpression[callee.name='require']",
          message: "require() is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          selector: "Identifier[name='createRequire']",
          message:
            "createRequire is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          selector:
            "MemberExpression[computed=true][object.name=/^(globalThis|global|self|window|frames|top|parent)$/]",
          message:
            "Computed member access on global objects is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          selector: "MemberExpression[property.name='constructor']",
          message:
            "Accessing .constructor is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          selector: "MemberExpression[computed=true][property.value='constructor']",
          message:
            "Computed ['constructor'] access is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          selector: "Identifier[name='Reflect']",
          message:
            "Reflect is forbidden in packages/agent-runtime (prevents aliasing/destructuring escapes, §3.1).",
        },
        {
          selector: "Identifier[name='Buffer']",
          message:
            "Buffer is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          selector: "MetaProperty[meta.name='import']",
          message:
            "import.meta is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          selector:
            "MemberExpression[object.name='Object'][computed=true][property.value=/^(getOwnPropertyDescriptor|getOwnPropertyDescriptors)$/]",
          message:
            "Computed Object.getOwnPropertyDescriptor(s) access is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          selector:
            "MemberExpression[object.name='Math'][computed=true][property.value='random']",
          message:
            "Computed Math['random'] access is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          selector:
            "TSAsExpression > Identifier[name=/^(globalThis|global|self|window|frames|top|parent)$/]",
          message:
            "Type-asserting global objects is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          selector:
            "TSSatisfiesExpression > Identifier[name=/^(globalThis|global|self|window|frames|top|parent)$/]",
          message:
            "Type-narrowing global objects is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          selector:
            "TSTypeAssertion > Identifier[name=/^(globalThis|global|self|window|frames|top|parent)$/]",
          message:
            "Type-asserting global objects is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          selector:
            "ConditionalExpression[consequent.name=/^(globalThis|global|self|window|frames|top|parent)$/]",
          message:
            "Conditional access to global objects is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          selector:
            "ConditionalExpression[alternate.name=/^(globalThis|global|self|window|frames|top|parent)$/]",
          message:
            "Conditional access to global objects is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          selector:
            "VariableDeclarator[init.name=/^(globalThis|global|self|window|frames|top|parent)$/]",
          message:
            "Aliasing global objects is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          selector:
            "AssignmentExpression[right.name=/^(globalThis|global|self|window|frames|top|parent)$/]",
          message:
            "Aliasing global objects is forbidden in packages/agent-runtime (§3.1).",
        },
        {
          selector: "Property[value.name=/^(globalThis|global|self|window|frames|top|parent)$/]",
          message:
            "Aliasing global objects is forbidden in packages/agent-runtime (§3.1).",
        },
      ],
    },
  },
  {
    // Non-CLI packages must not bypass the single privileged RepoSession entry point (§3.2).
    files: [
      "packages/model-transport/**/*.{js,mjs,cjs,ts,tsx,mts,cts}",
      "packages/intake/**/*.{js,mjs,cjs,ts,tsx,mts,cts}",
    ],
    rules: {
      "no-restricted-imports": [
        "error",
        {
          paths: [
            {
              name: "@lynceus/cli",
              message: "Library packages cannot depend on @lynceus/cli (§2).",
            },
            {
              name: "dockerode",
              message: "Only crates/core-sandbox may drive Docker (§2, §7.1).",
            },
          ],
          patterns: [
            {
              group: ["*/cli/*", "*/core-napi/*", "*.node"],
              message:
                "Only packages/cli may access the native RepoSession entry point (§3.2).",
            },
          ],
        },
      ],
    },
  },
];

# `.hrl` — HIVE Registry Lang

`.hrl` is the source language compiled to `.hcr`
([HIVE_FORMAT.md](HIVE_FORMAT.md)) by `hivectl compile` (or the
`huesos-hive` crate). It is Haskell-*like* in feel — algebraic types,
pattern matching, pure functions, `let ... in`, `match ... with` — but
deliberately pragmatic: strict evaluation, no GC, no lazy semantics, no
monads, no typeclasses, no higher-kinded types. No academic nonsense.

Implementation: `crates/huesos-hive/src/hrl/` (lexer → parser → type &
ownership checker → SSA lowering + optimizer → constant evaluator).

## Declarations

```hrl
// hive blocks become directory nodes; key paths are relative to the
// enclosing block
hive services {
    hive wlan {
        key "/elf" = "/services/wlan.elf";
        key "/critical" = true;
        key "/caps/key-broker" = @caps(key-broker:wifi);
        key "/lease" = handle(DeviceLease, "net0");
    }
}

type StageId = String;
enum Security { Open, Wpa2Psk }
struct Profile { ssid: String, channel: Int }

fn doubled(x: Int) -> Int = x + x;

contract quotas {
    key "/channel-max" = 32;
};  // contracts land under /contracts/<name>/...
```

- `hive name { ... }` — directory node (identifiers may contain `-`
  before a letter, e.g. `driver-host-nvme`; write `a - b` with spaces
  for subtraction).
- `key "path" = expr;` — value at `path` below the enclosing block.
- `type`, `enum`, `struct`, `fn` — compile-time only; functions are
  inlined by the evaluator (depth-capped at 64). Builtins:
  `concat(a, b, ...)`, `upper(s)`, `lower(s)`.
- `contract name { ... };` — IPC contract data under `/contracts/<name>/`.

## Expressions

Literals (`42`, `0x60`, `"text"`, `true`/`false`), variables,
`let x = e in body`, `if c then a else b`, `match e with | pat -> body`,
calls, binary `+ - * / == !=` (unary `-` supported), tuples, lists and
records (encoded comma/`;`-joined scalar strings in v1 — hive values are
scalar), field access, enum variants (`Variant(args)`).

`@caps(Kind:arg:...)` produces a caps value, e.g.
`@caps(Resource:ioport:0x60:1:excl)` (hex args normalize to decimal).
`handle(Kind, "id")` produces a handle ref `Kind:id`.

Modified JSON is the alternative source: standard JSON plus `//`
comments, trailing commas, `@caps(...)`/`@handle(Kind, "id")` values,
and `"encrypted": true` subtree markers (encrypt at compile time with
`hivectl compile --key <64-hex>`).

## Types and ownership

The checker is structural (no inference): `Int`, `Bool`, `String`,
`Bytes`, handle types (`Handle`, `VMO`, `Channel`, `Port`,
`DeviceLease`, `MmioPartitionCap`, `IrqMintCap`, `IommuBindCap`,
`Resource`), `@caps(Kind)`, lists/tuples/records, enum names.

Handle types are **linear**: a handle binding must be moved exactly
once. Use-after-move and leaked (never moved) handles are compile
errors (`Ownership`). Returning the handle counts as the move.

## Pipeline

`parse → check_program (types + ownership) → SSA lower → constant fold →
dead-code elimination → string interning → evaluate → TreeNode → .hcr`.
The SSA passes run on every key expression; non-constant expressions
(operator/call trees over literals) are folded before evaluation.

## Examples in tree

`hives/init.hrl`, `hives/services/services.hrl`,
`hives/drivers/drivers.hrl`, `hives/win64/win64.hrl`.

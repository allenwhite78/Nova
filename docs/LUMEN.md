# Lumen: NOVA's language for apps

Lumen is a small language for writing NOVA apps. You can write one inside NOVA (open **Lumen Studio** from the intent bar) and run it seconds later. There's nothing to install and no toolchain on the machine.

```lumen
app "Counter" needs window

state count = 0

view {
  title "Counter"
  display "{count}"
  row {
    button "-" { count = count - 1 }
    button "+" { count = count + 1 }
  }
  status if count == 0 { "Ready" } else { "Count is {count}" }
}

on key "up" { count = count + 1 }
```

## What is different about it

| Idea | What it means |
|---|---|
| **Capabilities are part of the language** | The first line lists what the app may use: `needs window, random`. Using anything not listed is a compile error ("random() needs the 'random' capability"). So is listing something you never use ("'clock' is declared but never used"). The list becomes the app's manifest, so least privilege is checked before the app ever runs. |
| **The interface is part of the language** | A `view` describes the window: titles, text, a display, buttons, rows. Buttons carry their handler inline. After every event the view is rebuilt, and NOVA repaints only what changed. Apps never draw pixels, so they can't fake system UI. |
| **It compiles anywhere NOVA runs** | The compiler is about 1,800 lines of Rust with no dependencies. It runs inside NOVA as a sandboxed program, taking about 25 ms under emulation. Its output is WebAssembly, which NOVA's runtime compiles to native code, sealed. |
| **Errors speak plainly** | Every error has a line, a column and a sentence that says what to do. Studio jumps to it. |

## The language

### An app
```
app "Name" needs cap, cap, …
```
The available capabilities are:
- `window`: has a view;
- `random`: `random(n)`;
- `clock`: `now()`;
- `notify`: `notify`;
- `log`: `print`;
- `store`: `keep`.

An app has a `view` (a window) or a `main` block (a program that runs once), or both. `main` runs first.

### Values and types
There are three types: `int` (64-bit), `bool` and `str`. Types are checked when the program compiles.
- **Strings** interpolate with braces: `"{a} + {b} = {a + b}"`.
- **`+` on text:** if either side is text, `+` joins text.
- **Booleans:** `true`, `false`, `and`, `or`, `not`.
- **Comparisons:** `==` `!=` `<` `<=` `>` `>=`. Text compares with `==` and `!=`.
- **Arithmetic:** `+ - * / %`. Dividing by zero stops the app with an error.

### State, variables and functions
```lumen
state score = 0              # lives for the whole app; changes re-render the view
let x = 3                    # a local variable
x = x + 1

fn area(w, h) { return w * h }            # parameters are int unless typed
fn greet(name: str) -> str { return "Hello, {name}" }
```

### Data that survives restarts
```lumen
app "Tally" needs window, store
keep total = 0            # like state, but saved in the NOVA store on every change
```
`keep` needs the `store` capability. Each app gets its own space in the store and cannot see another app's data. Apps written in Studio keep their data across recompiles (their space is named after the app's title).

### Control
```lumen
if a > b { … } else if a == b { … } else { … }
while n > 0 { n = n - 1 }
for i in 0..10 { … }                     # 0 to 9
let label = if won { "Again" } else { "Play" }
```

### Built-in functions
| Function | What it does | Needs |
|---|---|---|
| `random(n)` | 0 … n-1 | `random` |
| `now()` | milliseconds since NOVA started | `clock` |
| `len(s)` | length of text | — |
| `str(x)` | any value as text | — |
| `abs(n)`, `min(a, b)`, `max(a, b)` | | — |

Statements that need a capability:
- `print x`: one line of output (needs `log`).
- `notify x`: a system notification (needs `notify`).
- `exit n`: stops the program; needs nothing.

### Views
```lumen
view {
  title "Heading"
  text "A paragraph (\n for a line break)"
  display "42"                       # large value
  field typed                        # an input box showing `typed`
  row {                              # buttons side by side
    button "Plain" { … }
    accent "Main action" { … }
    wide "Two cells" { … }
  }
  spacer
  status "A small footer"
  if ready { text "Ready" }          # if, for and let work inside views
  for i in 1..4 { button "{i}" { pick(i) } }   # handlers see loop variables
}
```

### Keys
```lumen
on key "up" { … }        # up down left right enter backspace escape tab delete space, or one character
on char c { line = line + c }   # any printable key, as text
```

## Where Lumen apps come from
- **Signed (built with NOVA).** `lumen-apps/*.lm` are compiled when NOVA is built. Each becomes a signed cell whose manifest is generated from the source, with the source inside the cell. These show an **APP** badge. Examples: Counter, Primes, Dice, Guess, Typer.
- **Local (written on this machine).** When NOVA has storage, their *source* is saved and they are rebuilt at boot by the sandboxed compiler, so their capabilities always come from what the source says. Studio, or the agent port's `lumen` command, compiles with the `lumenc` cell, a ring-3 program whose only capability is to hand back its result. The app runs with exactly the capabilities it declares and shows a **LOCAL** badge, because no signature vouches for it. The eight most recent local apps are kept in memory.

## Limits (version 1)
- No floating point, lists or records yet.
- Text stored in `state` lives in a 448 KiB area that is not reclaimed. An app that keeps replacing long text in state will eventually stop with an out-of-memory trap.
- At most 200 buttons in one view.
- A button can see at most 4 view variables (`let` and `for`) around it.
- Programs up to 64 KiB, nesting up to 64 levels.
- No timers yet (apps react to buttons and keys only).

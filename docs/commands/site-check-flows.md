# site/tools/check-flows.mjs

Checks the Visuals page of the documentation site: every flow file is well formed, and every source file and name a
flow cites is in this repository. Feature page: [features/site-visual-flows.md](../features/site-visual-flows.md).

## Synopsis

```
node site/tools/check-flows.mjs [--strict] [--json] [--only <flow id>]
```

Privileges: none. Run it as an ordinary user. It only reads files of the repository and writes nothing.

## Options

| Option | Argument | Default | What it does | Security note |
|---|---|---|---|---|
| `--strict` | none | off | Also fails when an older illustration that was never checked against the code is still on the page. | Use it once the last one is gone. |
| `--json` | none | off | Prints the result as JSON: `problems` (`id`, `msg`), `checked` (ids), `legacy` (ids). | Output only. |
| `--only` | a flow id: lower-case letters, digits and dashes | all flows | Checks one flow file. Cannot be combined with `--strict`. | The id is matched against a pattern before use (CWE-20). |

There is no short form of any option. An unknown argument stops the run with exit code 2. No option is dangerous:
the command cannot write, delete or reach the network.

## Environment, exit codes, output

- Environment variables read: none.
- Exit codes: `0` no problem, `1` at least one problem, `2` wrong command line.
- Text output: one `flow <id>: <message>` line per problem on standard error, then one summary line on standard
  output: `check-flows: N flow(s) checked against the code, M older illustration(s) left, P problem(s)`.

## Related commands

| Command | What it does |
|---|---|
| `node site/tools/build.mjs` | Writes the site pages. Stops with exit code 1 when a flow file is malformed. |
| `node site/tools/check.mjs` | Checks links, the Content-Security-Policy, the links between NEXUS sites, and runs the same flow rules. |
| `node --test site/tools/flows.test.mjs` | 13 tests of the rules, with hostile inputs. |

## Examples

```
# Basic: check every flow
node site/tools/check-flows.mjs

# Common: check the flow you are editing
node site/tools/check-flows.mjs --only workspace-search-confinement

# Advanced: fail if any unchecked illustration is left, and read the result in a script
node site/tools/check-flows.mjs --strict --json
```

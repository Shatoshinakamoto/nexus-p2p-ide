# Contributing to the IDE

Read [CLAUDE.md](CLAUDE.md) first (security rules, documentation, test records). Commit messages are conventional
commits.

## Where tests may fake, and where errors are logged

These rules are shared with NEXUS Engine and TandemForge. They apply to new code; older code follows when it is touched.

1. **Fake only at the side-effect boundary.** A boundary is where the program leaves its own code: the network, the
   clock, the file system of someone else's folder, a dialog, a model that is too large for a test, another process.
   Give that boundary one small interface (a Rust trait, a TypeScript type, a Python protocol) and pass a fake for it.
   Everything on our side of the boundary runs for real. Do not replace one of our own functions to make a test
   pass: the test then checks the replacement. Example: the source-control tests in
   `core/src/scm.rs` run the real installed git in a temporary repository.
2. **Use a temporary folder and a real file** instead of a fake file system, and a loopback server instead of a fake
   HTTP client where the wire format matters.
3. **Say what was faked.** A test with a fake model shows that the plumbing works, not that a model does. Results that
   are reported as measurements come from real models.
4. **One place logs the full error.** Code in the middle adds what it knows and returns the error (`?`, `throw`,
   `raise ... from`). Only the outermost handler of a request, job or command writes it to the log, once, with the
   request or job id. No "log and return": it makes three entries of one failure.
5. **The person sees a short message, the log the detail.** The answer says what happened and what to do next; file
   paths, stack traces and library texts stay out of it (CWE-209), and secrets stay out of both (CWE-532).

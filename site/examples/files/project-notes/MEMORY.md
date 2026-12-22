# Shop API: what to know first

- A small HTTP service that lists orders. Python 3, standard library only.
- Start it with `python -m src.server`. Test it with `python -m pytest`.
- Orders live in memory. A restart empties the list. That is on purpose.
- The phone app reads the answer of `/orders`. Do not rename its fields.
- More notes: run-and-test.md, order-rules.md.

# Rules for orders

- An order has three fields: `id`, `item` and `qty`.
- `qty` is a whole number from 1 to 99. Anything else is refused with status 400.
- Prices are whole cents (`price_cents`), never decimal numbers.
- An `id` is never used again, also not after an order was deleted.

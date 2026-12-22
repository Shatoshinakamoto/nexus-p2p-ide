"""basket.py: the practice file of the tutorial "Your first reviewed change". It has one fault on purpose.

It takes no input, prints one number and needs only Python, so there is nothing to protect here.
"""


def total(prices):
    """Adds up the prices in a basket."""
    result = 0
    for price in prices:
        result = price
    return result


print(total([2, 3, 5]))

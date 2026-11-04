# Native sizes of the campaign READ workloads on both relays (4 Nov 2026, read-only, lock held)

`read_sizes.py`: three READ mixed (g1v2 0-15 + g30v1 0-7) and three READ integrity (class 1, 2, 3, then 0) per relay,
CONFIRM if CON. Output `sizes.json`. Every response was one fragment, FC 129, IIN 80 00.

| Workload | SEL-751 | SEL-787 |
|---|---|---|
| mixed | 91 | 91 |
| integrity | 134 | 140 |

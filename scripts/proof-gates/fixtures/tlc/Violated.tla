---- MODULE Violated ----
\* Must FAIL the TLC gate: the invariant x < 3 is violated after three steps.
EXTENDS Naturals
VARIABLE x
Init == x = 0
Next == x' = (x + 1) % 5
Inv == x < 3
====

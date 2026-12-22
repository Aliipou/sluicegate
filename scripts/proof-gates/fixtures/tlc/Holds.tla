---- MODULE Holds ----
\* Control fixture: the TLC gate must PASS this spec (5 states, invariant holds, no deadlock).
EXTENDS Naturals
VARIABLE x
Init == x = 0
Next == x' = (x + 1) % 5
Inv == x < 5
====

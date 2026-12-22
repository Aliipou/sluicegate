---- MODULE Deadlock ----
\* Must FAIL the TLC gate: the system stops at x = 2 (deadlock), no invariant is violated.
EXTENDS Naturals
VARIABLE x
Init == x = 0
Next == x < 2 /\ x' = x + 1
Inv == x <= 2
====

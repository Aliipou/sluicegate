---- MODULE NoInvariant ----
\* Must FAIL: its .cfg names no INVARIANT or PROPERTY, so TLC would check nothing.
EXTENDS Naturals
VARIABLE x
Init == x = 0
Next == x' = (x + 1) % 5
Inv == x < 5
====
